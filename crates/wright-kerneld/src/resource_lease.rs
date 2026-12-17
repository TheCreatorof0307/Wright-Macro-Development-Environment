//! Bare-Metal Hardware Lease Allocator & Temporal Deadline Governor (M23 v2.3.0).
//!
//! Enforces explicit CPU compute slots, available-memory ceilings, monotonic deadlines
//! (`CLOCK_MONOTONIC`), and live `/sys/class/hwmon` thermal ceilings (shared policy:
//! `>= 84.0 C` enters a clamp with 80.0 C release hysteresis, clamps compute slots to 1,
//! and yields `Ring1Cognitive` work with `LEASE_THERMAL_YIELD`).
//! Lane A (`FastControl`) never blocks on compute slot saturation.

use crate::oss_kinematics::{HARDWARE_POLICY, SensorState, thermal_clamp_engaged};
use crate::wire::MsgValue;
use crate::wright_bus::{BusTopic, WrightBus, clock_monotonic_ns};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Shared entry threshold in Celsius from [`HARDWARE_POLICY`] (84.0 C).
pub const THERMAL_CLAMP_C: f64 = HARDWARE_POLICY.thermal_clamp_enter_milli_c as f64 / 1000.0;
/// Shared release threshold in Celsius from [`HARDWARE_POLICY`] (80.0 C).
pub const THERMAL_CLAMP_EXIT_C: f64 = HARDWARE_POLICY.thermal_clamp_exit_milli_c as f64 / 1000.0;
pub const THERMAL_CACHE_TTL_NS: u64 = 250_000_000; // 250 ms
pub const THERMAL_HISTORY_CAPACITY: usize = 16;
pub const THERMAL_SAMPLE_MIN_DELTA_NS: u64 = 100_000_000; // 100 ms
pub const THERMAL_SLOPE_CLAMP_ABS: f64 = 20.0;
pub const DEFAULT_MAX_COMPUTE_SLOTS: u8 = 2;
/// Stable lease error code for Tier-2 compute-slot shed on sensor unavailable.
pub const LEASE_SENSOR_UNAVAILABLE_CODE: &str = "LEASE_SENSOR_UNAVAILABLE";
/// Conservative sentinel placed in legacy f64 thermal fields when thermal is
/// unavailable. Positive infinity is never a valid measurement and forces every
/// numeric threshold comparison into a clamp; callers must inspect
/// `thermal_available`/`thermal_state()` for authoritative availability.
pub const UNAVAILABLE_THERMAL_C_SENTINEL: f64 = f64::INFINITY;
/// Conservative sentinel placed in legacy `mem_avail_kib` when memory is
/// unavailable: `0` KiB so numeric-only budget checks fail closed instead of
/// seeing apparently abundant memory. Callers must inspect `mem_available`/
/// `mem_state()` for authoritative availability.
pub const UNAVAILABLE_MEM_KIB_SENTINEL: u64 = 0;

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
    /// Effective compute-slot cap. `0` when any sensor is unavailable (Tier-2
    /// background/swarm compute lanes are shed); `1` under thermal clamp; `2` nominal.
    pub max_compute_slots: u8,
    pub active_compute_slots: u8,
    /// Live thermal reading in Celsius. Set to the conservative
    /// [`UNAVAILABLE_THERMAL_C_SENTINEL`] (`+inf` clamp-forcing sentinel) when
    /// `thermal_available == false`; never treat it as a measurement.
    pub thermal_temp_c: f64,
    pub thermal_slope_c_per_s: f64,
    /// Actual thermal clamp (`>= 84.0 C` entry, 80.0 C release hysteresis);
    /// sensor unavailability is reported separately via
    /// `thermal_available`/`sensor_unavailable`.
    pub thermal_clamped: bool,
    /// True only when the thermal probe returned a real reading (or a test
    /// simulation supplied one).
    pub thermal_available: bool,
    /// True only when the memory probe returned a real reading (or a test
    /// simulation supplied one).
    pub mem_available: bool,
    /// True when either sensor is unavailable; Tier-2 compute lanes are shed to 0.
    pub sensor_unavailable: bool,
    /// Count of compute-slot lease requests shed due to sensor unavailability.
    pub sensor_unavailable_sheds_total: u64,
    /// Available host memory in KiB. Set to [`UNAVAILABLE_MEM_KIB_SENTINEL`]
    /// (`0`, fail-closed) when `mem_available == false`; never treat it as a
    /// fabricated 8 GiB fallback or abundant memory.
    pub mem_avail_kib: u64,
    pub backpressure_total: u64,
    pub deadline_exceeded_total: u64,
    pub thermal_yields_total: u64,
    pub active_leases: Vec<ResourceLeaseRecord>,
}

impl ResourceLeasesSnapshot {
    /// Explicit thermal state without fabricated fallback values.
    pub fn thermal_state(&self) -> SensorState<f64> {
        if self.thermal_available {
            SensorState::Available(self.thermal_temp_c)
        } else {
            SensorState::Unavailable
        }
    }

    /// Explicit memory state without fabricated fallback values.
    pub fn mem_state(&self) -> SensorState<u64> {
        if self.mem_available {
            SensorState::Available(self.mem_avail_kib.saturating_mul(1024))
        } else {
            SensorState::Unavailable
        }
    }
}

/// Explicit hardware envelope returned by [`ResourceLeaseManager::current_hardware_envelope`].
/// Unavailable sensors carry no fabricated readings.
#[derive(Clone, Debug, PartialEq)]
pub struct HardwareEnvelope {
    pub thermal_c: SensorState<f64>,
    pub mem_avail_bytes: SensorState<u64>,
    pub thermal_clamped: bool,
    pub max_compute_slots: u8,
    pub sensor_unavailable: bool,
}

struct HwSnapshot {
    mono_ns: u64,
    temp_c: Option<f64>,
    mem_avail_bytes: Option<u64>,
    thermal_available: bool,
    mem_available: bool,
}

struct HwBounds {
    effective_temp_c: Option<f64>,
    thermal_available: bool,
    mem_avail_bytes: Option<u64>,
    mem_available: bool,
    thermal_clamped: bool,
    max_compute_slots: u8,
    sensor_unavailable: bool,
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
    simulated_thermal_unavailable: AtomicBool,
    simulated_mem_unavailable: AtomicBool,
    simulated_mem_avail_bytes: Mutex<Option<u64>>,
    thermal_clamp_latched: AtomicBool,
    next_lease_id: AtomicU64,
    backpressure_total: AtomicU64,
    deadline_exceeded_total: AtomicU64,
    thermal_yields_total: AtomicU64,
    sensor_unavailable_sheds_total: AtomicU64,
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
        if let Some(temp_c) = temp_c {
            history.push_back((now, temp_c));
        }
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
                thermal_available: temp_c.is_some(),
                mem_available: mem_avail_bytes.is_some(),
            }),
            thermal_history: Mutex::new(history),
            simulated_temp_c: Mutex::new(None),
            simulated_slope_c_per_s: Mutex::new(None),
            simulated_thermal_unavailable: AtomicBool::new(false),
            simulated_mem_unavailable: AtomicBool::new(false),
            simulated_mem_avail_bytes: Mutex::new(None),
            thermal_clamp_latched: AtomicBool::new(false),
            next_lease_id: AtomicU64::new(1),
            backpressure_total: AtomicU64::new(0),
            deadline_exceeded_total: AtomicU64::new(0),
            thermal_yields_total: AtomicU64::new(0),
            sensor_unavailable_sheds_total: AtomicU64::new(0),
            lock_poison_recoveries: AtomicU64::new(0),
        })
    }

    fn lock_or<'a, T>(&self, m: &'a Mutex<T>) -> std::sync::MutexGuard<'a, T> {
        m.lock().unwrap_or_else(|e| {
            self.lock_poison_recoveries.fetch_add(1, Ordering::Relaxed);
            e.into_inner()
        })
    }

    /// Deterministic test hook to simulate live thermal sensor unavailability.
    /// When `true`, the effective thermal state is `Unavailable` and Tier-2
    /// compute lanes are shed; no fabricated `55 C`/`0 C` value is produced.
    pub fn set_simulated_thermal_unavailable(&self, unavailable: bool) {
        self.simulated_thermal_unavailable
            .store(unavailable, Ordering::Release);
    }

    /// Deterministic test hook to simulate live memory sensor unavailability.
    /// When `true`, memory-budget checks fail closed and Tier-2 compute lanes
    /// are shed; no fabricated `8 GiB`/`100%` value is produced.
    pub fn set_simulated_mem_unavailable(&self, unavailable: bool) {
        self.simulated_mem_unavailable
            .store(unavailable, Ordering::Release);
    }

    /// Deterministic test hook to override available memory bytes (`None` uses
    /// the live probe). Unavailability still takes precedence when forced.
    pub fn set_simulated_mem_available_bytes(&self, bytes: Option<u64>) {
        *self.lock_or(&self.simulated_mem_avail_bytes) = bytes;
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
    /// while keeping Ring 0's shared `>= 84.0 C` clamp (80.0 C release hysteresis) authoritative.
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

    fn read_hw_bounds(&self) -> HwBounds {
        let now = clock_monotonic_ns();
        let (live_temp, live_thermal_available, live_mem, live_mem_available, refreshed) = {
            let mut cache = self.lock_or(&self.hw_cache);
            if now.saturating_sub(cache.mono_ns) >= THERMAL_CACHE_TTL_NS {
                cache.temp_c = probe_hwmon_package_temp_c();
                cache.thermal_available = cache.temp_c.is_some();
                cache.mem_avail_bytes = probe_mem_available_bytes();
                cache.mem_available = cache.mem_avail_bytes.is_some();
                cache.mono_ns = now;
                (
                    cache.temp_c,
                    cache.thermal_available,
                    cache.mem_avail_bytes,
                    cache.mem_available,
                    true,
                )
            } else {
                (
                    cache.temp_c,
                    cache.thermal_available,
                    cache.mem_avail_bytes,
                    cache.mem_available,
                    false,
                )
            }
        };
        if refreshed && let Some(temp_c) = live_temp {
            self.record_thermal_sample(now, temp_c);
        }
        let (effective_temp_c, thermal_available) =
            if self.simulated_thermal_unavailable.load(Ordering::Acquire) {
                (None, false)
            } else if let Some(sim_temp) = *self.lock_or(&self.simulated_temp_c) {
                (Some(sim_temp), true)
            } else {
                (live_temp, live_thermal_available)
            };
        let (mem_avail_bytes, mem_available) =
            if self.simulated_mem_unavailable.load(Ordering::Acquire) {
                (None, false)
            } else if let Some(sim_mem) = *self.lock_or(&self.simulated_mem_avail_bytes) {
                (Some(sim_mem), true)
            } else {
                (live_mem, live_mem_available)
            };
        let sensor_unavailable = !thermal_available || !mem_available;
        let previous_clamped = self.thermal_clamp_latched.load(Ordering::Acquire);
        let thermal_clamped = effective_temp_c.is_some_and(|temp| {
            if !temp.is_finite() {
                true
            } else {
                let milli = (temp * 1000.0).round() as i32;
                thermal_clamp_engaged(milli, previous_clamped)
            }
        });
        if effective_temp_c.is_some() {
            self.thermal_clamp_latched
                .store(thermal_clamped, Ordering::Release);
        }
        let max_compute_slots = if sensor_unavailable {
            0
        } else if thermal_clamped {
            1
        } else {
            DEFAULT_MAX_COMPUTE_SLOTS
        };
        HwBounds {
            effective_temp_c,
            thermal_available,
            mem_avail_bytes,
            mem_available,
            thermal_clamped,
            max_compute_slots,
            sensor_unavailable,
        }
    }

    /// Explicit hardware availability envelope with no fabricated readings.
    pub fn current_hardware_envelope(&self) -> HardwareEnvelope {
        let hb = self.read_hw_bounds();
        let thermal_c = match hb.effective_temp_c {
            Some(temp) => SensorState::Available(temp),
            None => SensorState::Unavailable,
        };
        let mem_avail_bytes = match hb.mem_avail_bytes {
            Some(bytes) => SensorState::Available(bytes),
            None => SensorState::Unavailable,
        };
        HardwareEnvelope {
            thermal_c,
            mem_avail_bytes,
            thermal_clamped: hb.thermal_clamped,
            max_compute_slots: hb.max_compute_slots,
            sensor_unavailable: hb.sensor_unavailable,
        }
    }

    /// Compatibility tuple `(temp_c, clamped_or_unavailable, max_compute_slots)`.
    /// When a sensor is unavailable, `temp_c` is the conservative infinite
    /// sentinel [`UNAVAILABLE_THERMAL_C_SENTINEL`] and the boolean is `true` so
    /// legacy callers fail closed. New callers should use
    /// [`ResourceLeaseManager::current_hardware_envelope`] for explicit state.
    pub fn current_thermal_policy(&self) -> (f64, bool, u8) {
        let hb = self.read_hw_bounds();
        let temp_c = hb
            .effective_temp_c
            .unwrap_or(UNAVAILABLE_THERMAL_C_SENTINEL);
        let clamped_or_unavailable = hb.thermal_clamped || hb.sensor_unavailable;
        (temp_c, clamped_or_unavailable, hb.max_compute_slots)
    }

    /// Returns `(temp_c, thermal_slope_c_per_s, thermal_clamped, max_compute_slots)`.
    /// Compatibility wrapper: when a sensor is unavailable, `temp_c` is the
    /// conservative infinite sentinel [`UNAVAILABLE_THERMAL_C_SENTINEL`], and
    /// `thermal_clamped` reports `true` to fail closed with
    /// `max_compute_slots == 0`. New callers should use
    /// [`ResourceLeaseManager::current_hardware_envelope`] for explicit state.
    pub fn current_thermal_velocity(&self) -> (f64, f64, bool, u8) {
        let hb = self.read_hw_bounds();
        let temp_c = hb
            .effective_temp_c
            .unwrap_or(UNAVAILABLE_THERMAL_C_SENTINEL);
        let slope = if hb.thermal_available {
            self.thermal_velocity_c_per_s()
        } else {
            0.0
        };
        let clamped_or_unavailable = hb.thermal_clamped || hb.sensor_unavailable;
        (temp_c, slope, clamped_or_unavailable, hb.max_compute_slots)
    }

    fn shed_sensor_unavailable(
        &self,
        actor_id: &str,
        lane: ExecutionLane,
        thermal_available: bool,
        mem_available: bool,
    ) -> LeaseError {
        self.backpressure_total.fetch_add(1, Ordering::AcqRel);
        self.sensor_unavailable_sheds_total
            .fetch_add(1, Ordering::AcqRel);
        let _ = self.bus.publish(
            BusTopic::QueuePressure,
            actor_id,
            format!(
                "LEASE_SENSOR_UNAVAILABLE: {} shed to 0 compute slots (thermal_available={thermal_available}, mem_available={mem_available})",
                lane.as_str()
            ),
            MsgValue::Map(vec![
                (
                    MsgValue::Str("code".into()),
                    MsgValue::Str(LEASE_SENSOR_UNAVAILABLE_CODE.into()),
                ),
                (
                    MsgValue::Str("lane".into()),
                    MsgValue::Str(lane.as_str().into()),
                ),
                (
                    MsgValue::Str("thermal_available".into()),
                    MsgValue::Bool(thermal_available),
                ),
                (
                    MsgValue::Str("mem_available".into()),
                    MsgValue::Bool(mem_available),
                ),
            ]),
        );
        LeaseError::new(
            LEASE_SENSOR_UNAVAILABLE_CODE,
            format!(
                "{} shed: sensor unavailable (thermal_available={thermal_available}, mem_available={mem_available}); no fabricated readings used and Tier-2 compute slots are capped at 0",
                lane.as_str()
            ),
        )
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
        let hb = self.read_hw_bounds();
        let temp_c = hb
            .effective_temp_c
            .unwrap_or(UNAVAILABLE_THERMAL_C_SENTINEL);
        let thermal_clamped = hb.thermal_clamped;
        let max_compute_slots = hb.max_compute_slots;
        let mem_avail_bytes = hb.mem_avail_bytes;
        let eff_slots = if lane.consumes_compute_slot() {
            cpu_slots.max(1)
        } else {
            0
        };
        let now = clock_monotonic_ns();
        let deadline = now.saturating_add(timeout_ms.saturating_mul(1_000_000));

        let lease_id = {
            let mut g = self.lock_or(&self.inner);

            // Lane A FastControl NEVER blocks on compute saturation, thermal clamp,
            // or sensor unavailability; it skips all compute-slot checks below.
            if lane == ExecutionLane::Ring1Cognitive {
                if hb.sensor_unavailable {
                    drop(g);
                    return Err(self.shed_sensor_unavailable(
                        &actor_id,
                        lane,
                        hb.thermal_available,
                        hb.mem_available,
                    ));
                }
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
                            (
                                MsgValue::Str("code".into()),
                                MsgValue::Str("LEASE_THERMAL_YIELD".into()),
                            ),
                            (
                                MsgValue::Str("lane".into()),
                                MsgValue::Str(lane.as_str().into()),
                            ),
                            (
                                MsgValue::Str("temp_c".into()),
                                MsgValue::Str(format!("{temp_c:.1}")),
                            ),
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
                            (
                                MsgValue::Str("lane".into()),
                                MsgValue::Str(lane.as_str().into()),
                            ),
                        ]),
                    );
                    return Err(LeaseError::new(
                        "LEASE_EXHAUSTED_BACKPRESSURE",
                        "compute slots saturated; Ring1Cognitive deferred",
                    ));
                }
            } else if lane.consumes_compute_slot() {
                if hb.sensor_unavailable {
                    drop(g);
                    return Err(self.shed_sensor_unavailable(
                        &actor_id,
                        lane,
                        hb.thermal_available,
                        hb.mem_available,
                    ));
                }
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
                            (
                                MsgValue::Str("active_slots".into()),
                                MsgValue::Uint(active_now as u64),
                            ),
                            (
                                MsgValue::Str("max_slots".into()),
                                MsgValue::Uint(max_compute_slots as u64),
                            ),
                        ]),
                    );
                    return Err(LeaseError::new(
                        "LEASE_EXHAUSTED_BACKPRESSURE",
                        format!(
                            "compute slots exhausted ({active_now}/{max_compute_slots}, temp={temp_c:.1} C)"
                        ),
                    ));
                }
                // Memory-budget check fails closed: a slot lane can never pass
                // when the memory sensor is unavailable.
                let Some(mem_avail_bytes) = mem_avail_bytes else {
                    drop(g);
                    return Err(self.shed_sensor_unavailable(
                        &actor_id,
                        lane,
                        hb.thermal_available,
                        hb.mem_available,
                    ));
                };
                if mem_budget_bytes > 0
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
        let hb = self.read_hw_bounds();
        let thermal_slope_c_per_s = if hb.thermal_available {
            self.thermal_velocity_c_per_s()
        } else {
            0.0
        };
        let (active_compute_slots, active_leases) = {
            let g = self.lock_or(&self.inner);
            (
                g.active_compute_slots,
                g.active.values().cloned().collect::<Vec<_>>(),
            )
        };
        let thermal_temp_c = hb
            .effective_temp_c
            .unwrap_or(UNAVAILABLE_THERMAL_C_SENTINEL);
        let mem_avail_kib = hb
            .mem_avail_bytes
            .map_or(UNAVAILABLE_MEM_KIB_SENTINEL, |bytes| bytes / 1024);
        ResourceLeasesSnapshot {
            max_compute_slots: hb.max_compute_slots,
            active_compute_slots,
            thermal_temp_c,
            thermal_slope_c_per_s,
            thermal_clamped: hb.thermal_clamped,
            thermal_available: hb.thermal_available,
            mem_available: hb.mem_available,
            sensor_unavailable: hb.sensor_unavailable,
            sensor_unavailable_sheds_total: self
                .sensor_unavailable_sheds_total
                .load(Ordering::Acquire),
            mem_avail_kib,
            backpressure_total: self.backpressure_total.load(Ordering::Acquire),
            deadline_exceeded_total: self.deadline_exceeded_total.load(Ordering::Acquire),
            thermal_yields_total: self.thermal_yields_total.load(Ordering::Acquire),
            active_leases,
        }
    }
}

fn probe_hwmon_package_temp_c() -> Option<f64> {
    let hwmon_root = Path::new("/sys/class/hwmon");
    let entries = fs::read_dir(hwmon_root).ok()?;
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
    best_pkg.or(max_any)
}

fn probe_mem_available_bytes() -> Option<u64> {
    let text = fs::read_to_string("/proc/meminfo").ok()?;
    let mut total_kib: Option<u64> = None;
    let mut avail_kib: Option<u64> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let tok = rest.split_whitespace().next()?;
            total_kib = Some(tok.parse().ok()?);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let tok = rest.split_whitespace().next()?;
            avail_kib = Some(tok.parse().ok()?);
        }
    }
    let total_kib = total_kib?;
    if total_kib == 0 {
        return None;
    }
    let avail_kib = avail_kib?;
    Some(avail_kib.saturating_mul(1024))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager() -> (Arc<ResourceLeaseManager>, Arc<WrightBus>) {
        let bus = Arc::new(WrightBus::new());
        let mgr = ResourceLeaseManager::new(Arc::clone(&bus));
        (mgr, bus)
    }

    #[test]
    fn unavailable_memory_sensor_fails_closed_for_slot_lanes_and_never_fabricates_memory() {
        let (mgr, bus) = manager();
        mgr.set_simulated_temp_c(Some(58.0));
        mgr.set_simulated_mem_available_bytes(Some(64 * 1024 * 1024));
        let healthy = mgr.snapshot();
        assert!(healthy.thermal_available);
        assert!(healthy.mem_available);
        assert!(!healthy.sensor_unavailable);
        assert_eq!(healthy.max_compute_slots, 2);
        assert_eq!(healthy.mem_avail_kib, 64 * 1024);

        mgr.set_simulated_mem_unavailable(true);
        let snap = mgr.snapshot();
        assert!(snap.thermal_available);
        assert!(!snap.mem_available);
        assert!(snap.sensor_unavailable);
        assert_eq!(snap.max_compute_slots, 0);
        assert_eq!(snap.mem_avail_kib, UNAVAILABLE_MEM_KIB_SENTINEL);
        assert_eq!(snap.mem_state(), SensorState::Unavailable);
        assert_ne!(snap.mem_avail_kib, 8 * 1024 * 1024);

        let err = mgr
            .acquire("worker", ExecutionLane::HeavyCompute, 1, 1024, 1024, 1_000)
            .expect_err("slot lane must be shed when memory sensor is unavailable");
        assert_eq!(err.code, LEASE_SENSOR_UNAVAILABLE_CODE);
        let r1 = mgr
            .acquire("ring1", ExecutionLane::Ring1Cognitive, 0, 1024, 1024, 1_000)
            .expect_err("Ring1Cognitive must be shed when memory sensor is unavailable");
        assert_eq!(r1.code, LEASE_SENSOR_UNAVAILABLE_CODE);
        let fast = mgr
            .acquire("operator", ExecutionLane::FastControl, 0, 0, 0, 1_000)
            .expect("Lane A FastControl must remain immune to sensor unavailability");
        drop(fast);

        let after = mgr.snapshot();
        assert_eq!(after.active_compute_slots, 0);
        assert!(after.sensor_unavailable_sheds_total >= 2);
        assert!(after.backpressure_total >= 2);
        bus.shutdown_all();
    }

    #[test]
    fn unavailable_thermal_sensor_sheds_tier2_without_fabricating_temperature() {
        let (mgr, bus) = manager();
        mgr.set_simulated_thermal_unavailable(true);
        mgr.set_simulated_mem_available_bytes(Some(64 * 1024 * 1024));
        let snap = mgr.snapshot();
        assert!(!snap.thermal_available);
        assert!(snap.mem_available);
        assert!(snap.sensor_unavailable);
        assert_eq!(snap.max_compute_slots, 0);
        assert!(
            snap.thermal_temp_c.is_infinite() && snap.thermal_temp_c.is_sign_positive(),
            "conservative +inf sentinel only, never a reading"
        );
        assert_eq!(snap.thermal_state(), SensorState::Unavailable);
        assert_ne!(snap.thermal_temp_c, 55.0);
        assert!(!snap.thermal_clamped);

        let err = mgr
            .acquire("swarm", ExecutionLane::SwarmOverlay, 1, 1024, 1024, 1_000)
            .expect_err("Tier-2 compute lane must be shed when thermal is unavailable");
        assert_eq!(err.code, LEASE_SENSOR_UNAVAILABLE_CODE);
        let fast = mgr
            .acquire("operator", ExecutionLane::FastControl, 0, 0, 0, 1_000)
            .expect("Lane A FastControl immune under thermal sensor unavailable");
        drop(fast);
        bus.shutdown_all();
    }

    #[test]
    fn available_sensors_preserve_nominal_and_thermal_clamp_semantics() {
        let (mgr, bus) = manager();
        mgr.set_simulated_temp_c(Some(58.0));
        mgr.set_simulated_mem_available_bytes(Some(128 * 1024 * 1024));
        let nominal = mgr.snapshot();
        assert_eq!(nominal.max_compute_slots, 2);
        assert!(nominal.thermal_available && nominal.mem_available);
        assert!(!nominal.thermal_clamped);
        assert!(!nominal.sensor_unavailable);
        let slot = mgr
            .acquire("worker", ExecutionLane::HeavyCompute, 1, 1024, 1024, 1_000)
            .expect("nominal compute slot");
        drop(slot);

        mgr.set_simulated_temp_c(Some(90.0));
        let hot = mgr.snapshot();
        assert_eq!(hot.max_compute_slots, 1);
        assert!(hot.thermal_clamped);
        assert!(hot.thermal_available);
        assert!(!hot.sensor_unavailable);
        bus.shutdown_all();
    }

    #[test]
    fn explicit_envelope_reports_sensor_state_without_fabrication() {
        let (mgr, bus) = manager();
        mgr.set_simulated_thermal_unavailable(true);
        mgr.set_simulated_mem_unavailable(true);
        let env = mgr.current_hardware_envelope();
        assert_eq!(env.thermal_c, SensorState::Unavailable);
        assert_eq!(env.mem_avail_bytes, SensorState::Unavailable);
        assert_eq!(env.max_compute_slots, 0);
        assert!(env.sensor_unavailable);

        let (temp, clamped, slots) = mgr.current_thermal_policy();
        assert!(temp.is_infinite());
        assert!(clamped);
        assert_eq!(slots, 0);
        let (temp, slope, clamped, slots) = mgr.current_thermal_velocity();
        assert!(temp.is_infinite());
        assert_eq!(slope, 0.0);
        assert!(clamped);
        assert_eq!(slots, 0);
        bus.shutdown_all();
    }

    #[test]
    fn shared_thermal_threshold_boundary_and_hysteresis_apply_to_lease() {
        assert_eq!(THERMAL_CLAMP_C, 84.0);
        assert_eq!(THERMAL_CLAMP_EXIT_C, 80.0);
        assert_eq!(
            THERMAL_CLAMP_C,
            HARDWARE_POLICY.thermal_clamp_enter_milli_c as f64 / 1000.0
        );
        let (mgr, bus) = manager();
        mgr.set_simulated_mem_available_bytes(Some(128 * 1024 * 1024));

        mgr.set_simulated_temp_c(Some(83.999));
        let cool = mgr.snapshot();
        assert!(!cool.thermal_clamped);
        assert_eq!(cool.max_compute_slots, 2);

        mgr.set_simulated_temp_c(Some(84.0));
        let entered = mgr.snapshot();
        assert!(entered.thermal_clamped);
        assert_eq!(entered.max_compute_slots, 1);

        // Hysteresis: remains clamped inside the 80.0..84.0 C release band.
        mgr.set_simulated_temp_c(Some(80.0));
        let held = mgr.snapshot();
        assert!(held.thermal_clamped, "clamp must remain latched at 80.0 C");
        assert_eq!(held.max_compute_slots, 1);

        mgr.set_simulated_temp_c(Some(79.999));
        let released = mgr.snapshot();
        assert!(!released.thermal_clamped);
        assert_eq!(released.max_compute_slots, 2);

        // Re-entry requires crossing the 84.0 C enter threshold again.
        mgr.set_simulated_temp_c(Some(83.5));
        assert!(!mgr.snapshot().thermal_clamped);
        bus.shutdown_all();
    }

    #[test]
    fn unavailable_numeric_sentinels_never_compare_as_healthy() {
        assert_eq!(UNAVAILABLE_MEM_KIB_SENTINEL, 0);
        assert!(UNAVAILABLE_THERMAL_C_SENTINEL.is_infinite());
        assert!(UNAVAILABLE_THERMAL_C_SENTINEL >= THERMAL_CLAMP_C);
        let (mgr, bus) = manager();
        mgr.set_simulated_thermal_unavailable(true);
        mgr.set_simulated_mem_unavailable(true);
        let snap = mgr.snapshot();
        assert_eq!(snap.mem_avail_kib, UNAVAILABLE_MEM_KIB_SENTINEL);
        assert!(
            snap.mem_avail_kib < 1024,
            "legacy memory field must not look abundant"
        );
        assert!(
            snap.thermal_temp_c >= THERMAL_CLAMP_C,
            "legacy thermal field must clamp numeric-only consumers"
        );
        assert_eq!(snap.thermal_state(), SensorState::Unavailable);
        assert_eq!(snap.mem_state(), SensorState::Unavailable);
        bus.shutdown_all();
    }
}
