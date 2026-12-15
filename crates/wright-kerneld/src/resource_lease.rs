//! Bare-Metal Hardware Lease Allocator & Temporal Deadline Governor (M23 v2.3.0).
//!
//! Enforces explicit CPU compute slots, available-memory ceilings, monotonic deadlines
//! (`CLOCK_MONOTONIC`), and live `/sys/class/hwmon` thermal ceilings (`>= 88.0 C` clamps
//! compute slots to 1 and yields `Ring1Cognitive` work with `LEASE_THERMAL_YIELD`).
//! Lane A (`FastControl`) never blocks on compute slot saturation.

use crate::wire::MsgValue;
use crate::wright_bus::{BusTopic, WrightBus, clock_monotonic_ns};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const THERMAL_CLAMP_C: f64 = 88.0;
pub const THERMAL_CACHE_TTL_NS: u64 = 250_000_000; // 250 ms
pub const THERMAL_HISTORY_CAPACITY: usize = 16;
pub const THERMAL_SAMPLE_MIN_DELTA_NS: u64 = 100_000_000; // 100 ms
pub const THERMAL_SLOPE_CLAMP_ABS: f64 = 20.0;
pub const DEFAULT_MAX_COMPUTE_SLOTS: u8 = 2;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ExecutionLane {
    FastControl,
    HeavyCompute,
    SwarmOverlay,
    CiCdStage,
    Ring1Cognitive,
}

impl ExecutionLane {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FastControl => "FastControl",
            Self::HeavyCompute => "HeavyCompute",
            Self::SwarmOverlay => "SwarmOverlay",
            Self::CiCdStage => "CiCdStage",
            Self::Ring1Cognitive => "Ring1Cognitive",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "FastControl" => Some(Self::FastControl),
            "HeavyCompute" => Some(Self::HeavyCompute),
            "SwarmOverlay" => Some(Self::SwarmOverlay),
            "CiCdStage" => Some(Self::CiCdStage),
            "Ring1Cognitive" => Some(Self::Ring1Cognitive),
            _ => None,
        }
    }

    pub fn consumes_compute_slot(self) -> bool {
        matches!(self, Self::HeavyCompute | Self::SwarmOverlay | Self::CiCdStage)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseError {
    pub code: &'static str,
    pub message: String,
}

impl LeaseError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for LeaseError {}

#[derive(Clone, Debug)]
pub struct ResourceLeaseRecord {
    pub lease_id: u64,
    pub actor_id: String,
    pub lane: ExecutionLane,
    pub cpu_slots: u8,
    pub mem_budget_bytes: u64,
    pub io_budget_bytes: u64,
    pub acquired_mono_ns: u64,
    pub deadline_mono_ns: u64,
    pub thermal_clamped: bool,
}

#[derive(Clone, Debug)]
pub struct ResourceLeasesSnapshot {
    pub max_compute_slots: u8,
    pub active_compute_slots: u8,
    pub thermal_temp_c: f64,
    pub thermal_slope_c_per_s: f64,
    pub thermal_clamped: bool,
    pub mem_avail_kib: u64,
    pub backpressure_total: u64,
    pub deadline_exceeded_total: u64,
    pub thermal_yields_total: u64,
    pub active_leases: Vec<ResourceLeaseRecord>,
}

struct HwSnapshot {
    mono_ns: u64,
    temp_c: f64,
    mem_avail_bytes: u64,
}

struct LeaseInner {
    active: BTreeMap<u64, ResourceLeaseRecord>,
    active_compute_slots: u8,
    active_mem_reserved_bytes: u64,
}

pub struct ResourceLeaseManager {
    bus: Arc<WrightBus>,
    inner: Mutex<LeaseInner>,
    hw_cache: Mutex<HwSnapshot>,
    thermal_history: Mutex<VecDeque<(u64, f64)>>,
    simulated_temp_c: Mutex<Option<f64>>,
    simulated_slope_c_per_s: Mutex<Option<f64>>,
    next_lease_id: AtomicU64,
    backpressure_total: AtomicU64,
    deadline_exceeded_total: AtomicU64,
    thermal_yields_total: AtomicU64,
    lock_poison_recoveries: AtomicU64,
}

/// RAII lease handle. Deterministically releases CPU/memory slots on drop (even across panics).
pub struct LeaseGuard {
    mgr: Arc<ResourceLeaseManager>,
    pub record: ResourceLeaseRecord,
    released: bool,
}

impl LeaseGuard {
    /// Checks live `CLOCK_MONOTONIC` against `deadline_mono_ns`.
    pub fn check_deadline(&self) -> Result<(), LeaseError> {
        let now = clock_monotonic_ns();
        if now >= self.record.deadline_mono_ns {
            self.mgr
                .deadline_exceeded_total
                .fetch_add(1, Ordering::AcqRel);
            let _ = self.mgr.bus.publish(
                BusTopic::QueuePressure,
                &self.record.actor_id,
                format!(
                    "TEMPORAL_DEADLINE_EXCEEDED on lease #{} ({})",
                    self.record.lease_id,
                    self.record.lane.as_str()
                ),
                MsgValue::Map(vec![
                    (MsgValue::Str("code".into()), MsgValue::Str("TEMPORAL_DEADLINE_EXCEEDED".into())),
                    (MsgValue::Str("lease_id".into()), MsgValue::Uint(self.record.lease_id)),
                    (MsgValue::Str("lane".into()), MsgValue::Str(self.record.lane.as_str().into())),
                ]),
            );
            return Err(LeaseError::new(
                "TEMPORAL_DEADLINE_EXCEEDED",
                format!(
                    "lease #{} ({}) exceeded monotonic deadline",
                    self.record.lease_id,
                    self.record.lane.as_str()
                ),
            ));
        }
        Ok(())
    }

    pub fn lease_id(&self) -> u64 {
        self.record.lease_id
    }

    pub fn thermal_clamped(&self) -> bool {
        self.record.thermal_clamped
    }
}

impl fmt::Debug for LeaseGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseGuard")
            .field("record", &self.record)
            .field("released", &self.released)
            .finish()
    }
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            self.mgr.release_internal(self.record.lease_id);
        }
    }
}

impl ResourceLeaseManager {
    pub fn new(bus: Arc<WrightBus>) -> Arc<Self> {
        let now = clock_monotonic_ns();
        let temp_c = probe_hwmon_package_temp_c();
        let mem_avail_bytes = probe_mem_available_bytes();
        let mut history = VecDeque::with_capacity(THERMAL_HISTORY_CAPACITY);
        history.push_back((now, temp_c));
        Arc::new(Self {
            bus,
            inner: Mutex::new(LeaseInner {
                active: BTreeMap::new(),
                active_compute_slots: 0,
                active_mem_reserved_bytes: 0,
            }),
            hw_cache: Mutex::new(HwSnapshot {
                mono_ns: now,
                temp_c,
                mem_avail_bytes,
            }),
            thermal_history: Mutex::new(history),
            simulated_temp_c: Mutex::new(None),
            simulated_slope_c_per_s: Mutex::new(None),
            next_lease_id: AtomicU64::new(1),
            backpressure_total: AtomicU64::new(0),
            deadline_exceeded_total: AtomicU64::new(0),
            thermal_yields_total: AtomicU64::new(0),
            lock_poison_recoveries: AtomicU64::new(0),
        })
    }

    fn lock_or<'a, T>(&self, m: &'a Mutex<T>) -> std::sync::MutexGuard<'a, T> {
        m.lock().unwrap_or_else(|e| {
            self.lock_poison_recoveries.fetch_add(1, Ordering::Relaxed);
            e.into_inner()
        })
    }

    /// Records a bounded `(mono_ns, temp_c)` sample deduplicated on `>= 100 ms` intervals.
    pub fn record_thermal_sample(&self, mono_ns: u64, temp_c: f64) {
        if !temp_c.is_finite() {
            return;
        }
        let mut hist = self.lock_or(&self.thermal_history);
        if let Some(&(last_ns, _)) = hist.back()
            && mono_ns.saturating_sub(last_ns) < THERMAL_SAMPLE_MIN_DELTA_NS
        {
            return;
        }
        if hist.len() >= THERMAL_HISTORY_CAPACITY {
            hist.pop_front();
        }
        hist.push_back((mono_ns, temp_c));
    }

    /// Deterministic test hook to simulate package temperature (e.g. `Some(90.0)` for clamp).
    pub fn set_simulated_temp_c(&self, temp_c: Option<f64>) {
        let cur_slope = if temp_c.is_none() {
            None
        } else {
            *self.lock_or(&self.simulated_slope_c_per_s)
        };
        self.set_simulated_thermal_profile(temp_c, cur_slope);
    }

    /// Deterministic test hook to simulate both package temperature and thermal velocity (`dT/dt`)
    /// while keeping Ring 0's hard `>= 88.0 C` clamp authoritative.
    pub fn set_simulated_thermal_profile(&self, temp_c: Option<f64>, slope_c_per_s: Option<f64>) {
        *self.lock_or(&self.simulated_temp_c) = temp_c;
        *self.lock_or(&self.simulated_slope_c_per_s) =
            slope_c_per_s.map(|s| s.clamp(-THERMAL_SLOPE_CLAMP_ABS, THERMAL_SLOPE_CLAMP_ABS));
        if let Some(t) = temp_c {
            let clamped = t >= THERMAL_CLAMP_C;
            let slope = self.thermal_velocity_c_per_s();
            let _ = self.bus.publish(
                BusTopic::HardwareTelemetry,
                "kernel-hwmon",
                format!(
                    "thermal={} ({:.1} C, dT/dt={:+.2} C/s, slots={})",
                    if clamped { "CLAMP" } else { "OK" },
                    t,
                    slope,
                    if clamped { 1 } else { DEFAULT_MAX_COMPUTE_SLOTS }
                ),
                MsgValue::Map(vec![
                    (MsgValue::Str("temp_c".into()), MsgValue::Str(format!("{t:.1}"))),
                    (
                        MsgValue::Str("thermal_slope_c_per_s".into()),
                        MsgValue::Str(format!("{slope:.2}")),
                    ),
                    (MsgValue::Str("thermal_clamped".into()), MsgValue::Bool(clamped)),
                ]),
            );
        }
    }

    /// Computes instantaneous thermal velocity `dT/dt` in deg C / sec via bounded OLS regression,
    /// clamped to `[-20.0, +20.0]` deg C / sec.
    pub fn thermal_velocity_c_per_s(&self) -> f64 {
        if let Some(sim_s) = *self.lock_or(&self.simulated_slope_c_per_s) {
            return sim_s.clamp(-THERMAL_SLOPE_CLAMP_ABS, THERMAL_SLOPE_CLAMP_ABS);
        }
        let hist = self.lock_or(&self.thermal_history);
        if hist.len() < 2 {
            return 0.0;
        }
        let t0 = hist.front().map_or(0, |&(ns, _)| ns);
        let n = hist.len() as f64;
        let mut sum_x = 0.0f64;
        let mut sum_y = 0.0f64;
        let mut sum_xx = 0.0f64;
        let mut sum_xy = 0.0f64;
        for &(ns, temp) in hist.iter() {
            let x = (ns.saturating_sub(t0) as f64) / 1_000_000_000.0;
            sum_x += x;
            sum_y += temp;
            sum_xx += x * x;
            sum_xy += x * temp;
        }
        let denom = n * sum_xx - sum_x * sum_x;
        if denom.abs() < 1e-9 {
            return 0.0;
        }
        let slope = (n * sum_xy - sum_x * sum_y) / denom;
        if !slope.is_finite() {
            return 0.0;
        }
        slope.clamp(-THERMAL_SLOPE_CLAMP_ABS, THERMAL_SLOPE_CLAMP_ABS)
    }

    fn read_hw_bounds(&self) -> (f64, bool, u8, u64) {
        let now = clock_monotonic_ns();
        let (live_temp, mem_avail, refreshed) = {
            let mut cache = self.lock_or(&self.hw_cache);
            if now.saturating_sub(cache.mono_ns) >= THERMAL_CACHE_TTL_NS {
                cache.temp_c = probe_hwmon_package_temp_c();
                cache.mem_avail_bytes = probe_mem_available_bytes();
                cache.mono_ns = now;
                (cache.temp_c, cache.mem_avail_bytes, true)
            } else {
                (cache.temp_c, cache.mem_avail_bytes, false)
            }
        };
        if refreshed {
            self.record_thermal_sample(now, live_temp);
        }
        let eff_temp = self.lock_or(&self.simulated_temp_c).unwrap_or(live_temp);
        let thermal_clamped = eff_temp >= THERMAL_CLAMP_C;
        let max_slots = if thermal_clamped {
            1
        } else {
            DEFAULT_MAX_COMPUTE_SLOTS
        };
        (eff_temp, thermal_clamped, max_slots, mem_avail)
    }

    pub fn current_thermal_policy(&self) -> (f64, bool, u8) {
        let (t, clamped, slots, _) = self.read_hw_bounds();
        (t, clamped, slots)
    }

    /// Returns `(temp_c, thermal_slope_c_per_s, thermal_clamped, max_compute_slots)`.
    pub fn current_thermal_velocity(&self) -> (f64, f64, bool, u8) {
        let (t, clamped, slots, _) = self.read_hw_bounds();
        let slope = self.thermal_velocity_c_per_s();
        (t, slope, clamped, slots)
    }

    /// Acquires an enforceable bare-metal hardware lease with monotonic deadline.
    pub fn acquire(
        self: &Arc<Self>,
        actor_id: impl Into<String>,
        lane: ExecutionLane,
        cpu_slots: u8,
        mem_budget_bytes: u64,
        io_budget_bytes: u64,
        timeout_ms: u64,
    ) -> Result<LeaseGuard, LeaseError> {
        let actor_id = actor_id.into();
        let (temp_c, thermal_clamped, max_compute_slots, mem_avail_bytes) = self.read_hw_bounds();
        let eff_slots = if lane.consumes_compute_slot() {
            cpu_slots.max(1)
        } else {
            0
        };
        let now = clock_monotonic_ns();
        let deadline = now.saturating_add(timeout_ms.saturating_mul(1_000_000));

        let lease_id = {
            let mut g = self.lock_or(&self.inner);

            // Lane A FastControl NEVER blocks on compute saturation or thermal clamp.
            if lane == ExecutionLane::Ring1Cognitive {
                if thermal_clamped {
                    self.thermal_yields_total.fetch_add(1, Ordering::AcqRel);
                    drop(g);
                    let _ = self.bus.publish(
                        BusTopic::QueuePressure,
                        &actor_id,
                        format!(
                            "LEASE_THERMAL_YIELD: Ring1Cognitive yielded at {:.1} C",
                            temp_c
                        ),
                        MsgValue::Map(vec![
                            (MsgValue::Str("code".into()), MsgValue::Str("LEASE_THERMAL_YIELD".into())),
                            (MsgValue::Str("lane".into()), MsgValue::Str(lane.as_str().into())),
                            (MsgValue::Str("temp_c".into()), MsgValue::Str(format!("{temp_c:.1}"))),
                        ]),
                    );
                    return Err(LeaseError::new(
                        "LEASE_THERMAL_YIELD",
                        format!("Ring1Cognitive yielded under thermal clamp ({temp_c:.1} C >= {THERMAL_CLAMP_C:.1} C)"),
                    ));
                }
                if g.active_compute_slots >= max_compute_slots {
                    self.backpressure_total.fetch_add(1, Ordering::AcqRel);
                    drop(g);
                    let _ = self.bus.publish(
                        BusTopic::QueuePressure,
                        &actor_id,
                        format!(
                            "LEASE_EXHAUSTED_BACKPRESSURE: Ring1Cognitive deferred ({}/{})",
                            max_compute_slots, max_compute_slots
                        ),
                        MsgValue::Map(vec![
                            (
                                MsgValue::Str("code".into()),
                                MsgValue::Str("LEASE_EXHAUSTED_BACKPRESSURE".into()),
                            ),
                            (MsgValue::Str("lane".into()), MsgValue::Str(lane.as_str().into())),
                        ]),
                    );
                    return Err(LeaseError::new(
                        "LEASE_EXHAUSTED_BACKPRESSURE",
                        "compute slots saturated; Ring1Cognitive deferred",
                    ));
                }
            } else if lane.consumes_compute_slot() {
                if g.active_compute_slots.saturating_add(eff_slots) > max_compute_slots {
                    let active_now = g.active_compute_slots;
                    self.backpressure_total.fetch_add(1, Ordering::AcqRel);
                    drop(g);
                    let _ = self.bus.publish(
                        BusTopic::QueuePressure,
                        &actor_id,
                        format!(
                            "LEASE_EXHAUSTED_BACKPRESSURE: {} requested {} slot(s) ({}/{} used, {:.1} C)",
                            lane.as_str(),
                            eff_slots,
                            active_now,
                            max_compute_slots,
                            temp_c
                        ),
                        MsgValue::Map(vec![
                            (
                                MsgValue::Str("code".into()),
                                MsgValue::Str("LEASE_EXHAUSTED_BACKPRESSURE".into()),
                            ),
                            (MsgValue::Str("lane".into()), MsgValue::Str(lane.as_str().into())),
                            (MsgValue::Str("active_slots".into()), MsgValue::Uint(active_now as u64)),
                            (MsgValue::Str("max_slots".into()), MsgValue::Uint(max_compute_slots as u64)),
                        ]),
                    );
                    return Err(LeaseError::new(
                        "LEASE_EXHAUSTED_BACKPRESSURE",
                        format!(
                            "compute slots exhausted ({active_now}/{max_compute_slots}, temp={temp_c:.1} C)"
                        ),
                    ));
                }
                if mem_avail_bytes > 0
                    && g.active_mem_reserved_bytes.saturating_add(mem_budget_bytes) > mem_avail_bytes
                {
                    self.backpressure_total.fetch_add(1, Ordering::AcqRel);
                    drop(g);
                    let _ = self.bus.publish(
                        BusTopic::QueuePressure,
                        &actor_id,
                        format!(
                            "LEASE_EXHAUSTED_BACKPRESSURE: {} memory budget {} exceeds available {}",
                            lane.as_str(),
                            mem_budget_bytes,
                            mem_avail_bytes
                        ),
                        MsgValue::Map(vec![
                            (
                                MsgValue::Str("code".into()),
                                MsgValue::Str("LEASE_EXHAUSTED_BACKPRESSURE".into()),
                            ),
                            (MsgValue::Str("lane".into()), MsgValue::Str(lane.as_str().into())),
                        ]),
                    );
                    return Err(LeaseError::new(
                        "LEASE_EXHAUSTED_BACKPRESSURE",
                        format!(
                            "memory budget {mem_budget_bytes} exceeds host available RAM {mem_avail_bytes}"
                        ),
                    ));
                }
            }

            let id = self.next_lease_id.fetch_add(1, Ordering::AcqRel);
            g.active_compute_slots = g.active_compute_slots.saturating_add(eff_slots);
            g.active_mem_reserved_bytes = g
                .active_mem_reserved_bytes
                .saturating_add(mem_budget_bytes);
            g.active.insert(
                id,
                ResourceLeaseRecord {
                    lease_id: id,
                    actor_id: actor_id.clone(),
                    lane,
                    cpu_slots: eff_slots,
                    mem_budget_bytes,
                    io_budget_bytes,
                    acquired_mono_ns: now,
                    deadline_mono_ns: deadline,
                    thermal_clamped,
                },
            );
            id
        };

        let rec = ResourceLeaseRecord {
            lease_id,
            actor_id: actor_id.clone(),
            lane,
            cpu_slots: eff_slots,
            mem_budget_bytes,
            io_budget_bytes,
            acquired_mono_ns: now,
            deadline_mono_ns: deadline,
            thermal_clamped,
        };

        if lane != ExecutionLane::FastControl {
            let _ = self.bus.publish(
                BusTopic::LeaseUpdated,
                &actor_id,
                format!(
                    "acquired lease #{} ({}, slots={}, clamp={})",
                    lease_id,
                    lane.as_str(),
                    eff_slots,
                    thermal_clamped
                ),
                MsgValue::Map(vec![
                    (MsgValue::Str("action".into()), MsgValue::Str("acquired".into())),
                    (MsgValue::Str("lease_id".into()), MsgValue::Uint(lease_id)),
                    (MsgValue::Str("lane".into()), MsgValue::Str(lane.as_str().into())),
                    (MsgValue::Str("cpu_slots".into()), MsgValue::Uint(eff_slots as u64)),
                    (MsgValue::Str("thermal_clamped".into()), MsgValue::Bool(thermal_clamped)),
                ]),
            );
        }

        Ok(LeaseGuard {
            mgr: Arc::clone(self),
            record: rec,
            released: false,
        })
    }

    fn release_internal(&self, lease_id: u64) {
        let removed = {
            let mut g = self.lock_or(&self.inner);
            let rec = g.active.remove(&lease_id);
            if let Some(ref r) = rec {
                g.active_compute_slots = g.active_compute_slots.saturating_sub(r.cpu_slots);
                g.active_mem_reserved_bytes = g
                    .active_mem_reserved_bytes
                    .saturating_sub(r.mem_budget_bytes);
            }
            rec
        };
        if let Some(r) = removed
            && r.lane != ExecutionLane::FastControl
        {
            let _ = self.bus.publish(
                BusTopic::LeaseUpdated,
                &r.actor_id,
                format!("released lease #{} ({})", r.lease_id, r.lane.as_str()),
                MsgValue::Map(vec![
                    (MsgValue::Str("action".into()), MsgValue::Str("released".into())),
                    (MsgValue::Str("lease_id".into()), MsgValue::Uint(r.lease_id)),
                    (MsgValue::Str("lane".into()), MsgValue::Str(r.lane.as_str().into())),
                ]),
            );
        }
    }

    pub fn snapshot(&self) -> ResourceLeasesSnapshot {
        let (temp_c, thermal_clamped, max_compute_slots, mem_avail_bytes) = self.read_hw_bounds();
        let thermal_slope_c_per_s = self.thermal_velocity_c_per_s();
        let (active_compute_slots, active_leases) = {
            let g = self.lock_or(&self.inner);
            (
                g.active_compute_slots,
                g.active.values().cloned().collect::<Vec<_>>(),
            )
        };
        ResourceLeasesSnapshot {
            max_compute_slots,
            active_compute_slots,
            thermal_temp_c: temp_c,
            thermal_slope_c_per_s,
            thermal_clamped,
            mem_avail_kib: mem_avail_bytes / 1024,
            backpressure_total: self.backpressure_total.load(Ordering::Acquire),
            deadline_exceeded_total: self.deadline_exceeded_total.load(Ordering::Acquire),
            thermal_yields_total: self.thermal_yields_total.load(Ordering::Acquire),
            active_leases,
        }
    }
}

fn probe_hwmon_package_temp_c() -> f64 {
    let hwmon_root = Path::new("/sys/class/hwmon");
    let Ok(entries) = fs::read_dir(hwmon_root) else {
        return 55.0;
    };
    let mut best_pkg: Option<f64> = None;
    let mut max_any: Option<f64> = None;
    for ent in entries.flatten() {
        let p = ent.path();
        let name = fs::read_to_string(p.join("name"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        for idx in 1..=8 {
            let input_path = p.join(format!("temp{idx}_input"));
            let Ok(raw) = fs::read_to_string(&input_path) else {
                continue;
            };
            let Ok(mc) = raw.trim().parse::<i64>() else {
                continue;
            };
            if !(1_000..=130_000).contains(&mc) {
                continue;
            }
            let c = (mc as f64) / 1000.0;
            max_any = Some(max_any.map_or(c, |prev| prev.max(c)));
            let label = fs::read_to_string(p.join(format!("temp{idx}_label")))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if name.contains("coretemp") && (label.contains("package") || idx == 1) {
                best_pkg = Some(best_pkg.map_or(c, |prev| prev.max(c)));
            }
        }
    }
    best_pkg.or(max_any).unwrap_or(55.0)
}

fn probe_mem_available_bytes() -> u64 {
    let Ok(text) = fs::read_to_string("/proc/meminfo") else {
        return 8u64 * 1024 * 1024 * 1024;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:")
            && let Some(tok) = rest.split_whitespace().next()
            && let Ok(kib) = tok.parse::<u64>()
        {
            return kib.saturating_mul(1024);
        }
    }
    8u64 * 1024 * 1024 * 1024
}
