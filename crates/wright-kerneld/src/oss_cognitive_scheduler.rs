//! Cognitive & Thermal Adaptive Resource Scheduler (OSS v5.0).
//!
//! A pure, deterministic scheduling decision engine for PolyARCH. Unlike a
//! POSIX blind time-slice scheduler, work is placed into four sovereign lanes
//! with explicit, auditable priorities:
//!
//! - [`Lane::LaneAOperator`] - the operator surface: active UI, shared-memory
//!   IPC (below five microseconds per round trip), terminal and editor. This
//!   lane owns a reserved CPU and RAM floor and is **never** throttled,
//!   deferred or quarantined, under any posture.
//! - [`Lane::LaneBSovereignCompute`] - WheatML OpenBLAS builds, Manta-Ray
//!   world simulation and Rust/C++ compilation. Hard capped at two threads
//!   (`-j 2`) on the 4-core / 8-thread PolyARCH laptop and scaled down
//!   further by thermal slope, RAM headroom and TENSA immune posture.
//! - [`Lane::LaneCSynthesis`] - Konektika SEI ingestion, corpus staging and
//!   background indexing. Runs only under `NOMINAL` posture and yields first
//!   under any pressure.
//! - [`Lane::LaneDQuarantine`] - untrusted work, Ring-2 drills and suspended
//!   jobs. Quarantined whenever the TENSA immune severity crosses the
//!   lockdown threshold.
//!
//! # Posture lattice
//!
//! Guards are evaluated independently over the telemetry window and the
//! reported posture is the highest-precedence active guard:
//!
//! `KILL_SWITCH` > `IMMUNE_LOCKDOWN` > `THERMAL_GUARD` > `MEMORY_GUARD` > `NOMINAL`
//!
//! Restrictions from simultaneously active guards compose by taking the most
//! restrictive value for every lane budget (for example a window that is both
//! thermally hot and immune-escalated reports `IMMUNE_LOCKDOWN` while Lane B
//! keeps the stricter 40% thermal quota).
//!
//! # Numerical precision
//!
//! Rolling telemetry statistics (thermal slope, RAM headroom) are accumulated
//! with [`KahanAccumulator`] compensated summation, so small increments are
//! never silently swallowed by large magnitudes. The thermal slope is the
//! least-squares gradient of peak temperature over epoch time, accumulated
//! with Kahan compensation on both the covariance and the time variance.
//!
//! # Determinism and tamper evidence
//!
//! [`compute_cognitive_schedule`] is a pure function: no clocks, no
//! environment reads, no network, no process or cgroup mutation. Every field
//! of the resulting [`CognitiveScheduleDecision`] is folded into a canonical
//! byte encoding and digested with BLAKE3 via [`crate::vcs::blake3_hex`], so
//! any tampered field changes `decision_blake3`.

#![forbid(unsafe_code)]

use crate::vcs::blake3_hex;
use std::collections::BTreeSet;
use std::fmt;

/// Logical CPUs on PolyARCH (Intel i5-10210U, 4 cores / 8 threads).
pub const POLYARCH_LOGICAL_CPUS: u32 = 8;

/// Hard parallel-build cap for Lane B (`-j 2`) on the PolyARCH laptop.
pub const LANE_B_THREAD_CAP: u32 = 2;

/// CPU threads reserved for Lane A (UI, SHM IPC, terminal/editor).
pub const LANE_A_RESERVED_THREADS: u32 = 2;

/// RAM floor reserved for Lane A in MiB.
pub const LANE_A_RESERVED_MEM_MIB: u64 = 2_048;

/// Thermal guard threshold on the Kahan mean peak temperature (milli-degrees C).
pub const THERMAL_GUARD_TEMP_MILLIC: i32 = 82_000;

/// Thermal guard threshold on the Kahan least-squares slope (milli-degrees C per second).
pub const THERMAL_GUARD_SLOPE_MILLIC_PER_SEC: i64 = 1_500;

/// TENSA immune severity that forces `IMMUNE_LOCKDOWN`.
pub const IMMUNE_LOCKDOWN_SEVERITY: u32 = 80;

/// Available-RAM percentage below which `MEMORY_GUARD` engages.
pub const MEMORY_GUARD_MIN_AVAIL_PCT: u8 = 20;

/// Posture label: no guard active.
pub const POSTURE_NOMINAL: &str = "NOMINAL";
/// Posture label: thermal pressure guard.
pub const POSTURE_THERMAL_GUARD: &str = "THERMAL_GUARD";
/// Posture label: memory pressure guard.
pub const POSTURE_MEMORY_GUARD: &str = "MEMORY_GUARD";
/// Posture label: TENSA immune lockdown.
pub const POSTURE_IMMUNE_LOCKDOWN: &str = "IMMUNE_LOCKDOWN";
/// Posture label: operator kill switch.
pub const POSTURE_KILL_SWITCH: &str = "KILL_SWITCH";

/// Compile-time capacity invariant: the Lane A reservation plus the Lane B
/// `-j 2` cap must always fit inside the PolyARCH logical CPU count.
const _: () = assert!(LANE_A_RESERVED_THREADS + LANE_B_THREAD_CAP <= POLYARCH_LOGICAL_CPUS);

const LANE_A_QUOTA_PCT: u32 = 100;
const LANE_B_QUOTA_PCT: u32 = 100;
const LANE_B_QUOTA_THERMAL_PCT: u32 = 40;
const LANE_B_QUOTA_MEMORY_PCT: u32 = 50;
const LANE_B_QUOTA_LOCKDOWN_PCT: u32 = 50;
const LANE_C_QUOTA_PCT: u32 = 50;
const LANE_D_QUOTA_PCT: u32 = 25;

const LANE_B_MEM_SHARE_PCT: u32 = 50;
const LANE_B_MEM_SHARE_THERMAL_PCT: u32 = 25;
const LANE_B_MEM_SHARE_MEMORY_PCT: u32 = 25;
const LANE_B_MEM_SHARE_LOCKDOWN_PCT: u32 = 20;
const LANE_C_MEM_SHARE_PCT: u32 = 15;
const LANE_D_MEM_SHARE_PCT: u32 = 5;

const REASON_LANE_A: &str =
    "lane A reserved floor: UI, SHM IPC, terminal/editor are never throttled";
const REASON_B_ADMITTED: &str = "lane B admitted within the PolyARCH -j 2 thread cap";
const REASON_B_THROTTLED: &str =
    "lane B throttled within the PolyARCH -j 2 thread and RAM share bounds";
const REASON_B_THERMAL: &str = "lane B deferred: THERMAL_GUARD lane cap reached";
const REASON_B_MEMORY: &str = "lane B deferred: MEMORY_GUARD lane cap reached";
const REASON_B_LOCKDOWN: &str = "lane B deferred: IMMUNE_LOCKDOWN lane cap reached";
const REASON_B_CAPACITY: &str = "lane B deferred: -j 2 thread budget exhausted";
const REASON_B_NO_MEMORY: &str = "lane B deferred: zero RAM headroom above the lane A floor";
const REASON_C_ADMITTED: &str = "lane C admitted as the single background synthesis worker";
const REASON_C_THROTTLED: &str = "lane C throttled to the background synthesis share";
const REASON_C_PRESSURE: &str = "lane C yields first under resource pressure";
const REASON_C_LOCKDOWN: &str = "lane C deferred: IMMUNE_LOCKDOWN";
const REASON_C_SERIALIZED: &str = "lane C serialized: single background worker slot";
const REASON_C_NO_MEMORY: &str = "lane C deferred: zero RAM headroom above the lane A floor";
const REASON_D_ADMITTED: &str = "lane D admitted in the quarantine lane with the minimal share";
const REASON_D_THROTTLED: &str = "lane D throttled to the quarantine lane share";
const REASON_D_QUARANTINED: &str = "lane D quarantined: TENSA immune threat escalated";
const REASON_D_PRESSURE: &str = "lane D deferred under resource pressure";
const REASON_D_SERIALIZED: &str = "lane D serialized: quarantine lane single slot";
const REASON_D_NO_MEMORY: &str = "lane D deferred: zero RAM headroom above the lane A floor";
const REASON_KILL_SWITCH: &str = "kill switch active: all non-lane-A work suspended";

/// The four sovereign scheduling lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Lane {
    /// Operator surface: UI, SHM IPC, terminal/editor. Never throttled.
    LaneAOperator,
    /// Sovereign compute: WheatML, Manta-Ray, Rust/C++ builds. `-j 2` capped.
    LaneBSovereignCompute,
    /// Synthesis: Konektika SEI ingestion, corpus staging, indexing.
    LaneCSynthesis,
    /// Quarantine: untrusted work, Ring-2 drills, suspended jobs.
    LaneDQuarantine,
}

impl Lane {
    /// Stable textual token used in reasons and documentation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LaneAOperator => "lane-a-operator",
            Self::LaneBSovereignCompute => "lane-b-sovereign-compute",
            Self::LaneCSynthesis => "lane-c-synthesis",
            Self::LaneDQuarantine => "lane-d-quarantine",
        }
    }

    /// Stable numeric tag used in the canonical decision digest.
    pub const fn tag(self) -> u8 {
        match self {
            Self::LaneAOperator => 0,
            Self::LaneBSovereignCompute => 1,
            Self::LaneCSynthesis => 2,
            Self::LaneDQuarantine => 3,
        }
    }

    /// All lanes in precedence order.
    pub const ALL: [Lane; 4] = [
        Lane::LaneAOperator,
        Lane::LaneBSovereignCompute,
        Lane::LaneCSynthesis,
        Lane::LaneDQuarantine,
    ];
}

impl fmt::Display for Lane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of scheduling a single task.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ScheduleAction {
    /// Granted the full request for this lane.
    Admitted,
    /// Granted a reduced share (threads, quota or memory) but still running.
    Throttled,
    /// Granted nothing this cycle; re-queued.
    Deferred,
    /// Held in the quarantine lane because the immune posture escalated.
    Quarantined,
}

impl ScheduleAction {
    /// Stable textual token used in documentation and receipts.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "Admitted",
            Self::Throttled => "Throttled",
            Self::Deferred => "Deferred",
            Self::Quarantined => "Quarantined",
        }
    }

    /// Stable numeric tag used in the canonical decision digest.
    pub const fn tag(self) -> u8 {
        match self {
            Self::Admitted => 0,
            Self::Throttled => 1,
            Self::Deferred => 2,
            Self::Quarantined => 3,
        }
    }
}

impl fmt::Display for ScheduleAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One deterministic thermal/memory telemetry sample from the PolyARCH host.
///
/// `epoch_ms` is a monotonic millisecond timestamp, `peak_temp_millic` the
/// hottest package sensor reading in milli-degrees Celsius, and
/// `tensa_peak_severity` the highest TENSA immune severity observed in the
/// sample period (0-100 scale). `kill_switch_active` is the operator's
/// emergency stop flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThermalMemSample {
    pub epoch_ms: u64,
    pub peak_temp_millic: i32,
    pub mem_avail_mib: u64,
    pub mem_total_mib: u64,
    pub cpu_avg_mhz: u64,
    pub tensa_peak_severity: u32,
    pub kill_switch_active: bool,
}

/// Kahan compensated summation accumulator.
///
/// `sum` holds the running total, `comp` the accumulated rounding error that
/// was lost when adding small values to large ones, and `count` the number of
/// added values. All telemetry means in this module are derived from it so
/// that no small increment is silently dropped.
#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub struct KahanAccumulator {
    pub sum: f64,
    pub comp: f64,
    pub count: u64,
}

impl KahanAccumulator {
    /// Empty accumulator at the additive identity.
    pub const fn new() -> Self {
        Self {
            sum: 0.0,
            comp: 0.0,
            count: 0,
        }
    }

    /// Add one value with compensated summation.
    ///
    /// Callers pass finite telemetry values; a non-finite value would poison
    /// the accumulator exactly as IEEE 754 arithmetic requires.
    pub fn add(&mut self, val: f64) {
        let y = val - self.comp;
        let t = self.sum + y;
        self.comp = (t - self.sum) - y;
        self.sum = t;
        self.count += 1;
    }

    /// Compensated arithmetic mean, or `None` when nothing was added.
    pub fn mean(&self) -> Option<f64> {
        if self.count == 0 {
            None
        } else {
            Some(self.sum / self.count as f64)
        }
    }
}

/// Least-squares thermal slope over the window in milli-degrees C per second.
///
/// Both the centroid means and the covariance/variance sums are accumulated
/// with [`KahanAccumulator`], so the slope is the exact compensated gradient
/// of peak temperature against epoch time. Returns `0` for windows shorter
/// than two samples or when every sample shares the same timestamp (zero time
/// variance, so no slope is defined).
pub fn kahan_thermal_slope_millic_per_sec(window: &[ThermalMemSample]) -> i64 {
    if window.len() < 2 {
        return 0;
    }
    let mut x_mean_acc = KahanAccumulator::new();
    let mut y_mean_acc = KahanAccumulator::new();
    for sample in window {
        x_mean_acc.add(sample.epoch_ms as f64);
        y_mean_acc.add(f64::from(sample.peak_temp_millic));
    }
    let x_mean = x_mean_acc.mean().map_or(0.0, |value| value);
    let y_mean = y_mean_acc.mean().map_or(0.0, |value| value);
    let mut covariance = KahanAccumulator::new();
    let mut variance = KahanAccumulator::new();
    for sample in window {
        let dx = sample.epoch_ms as f64 - x_mean;
        let dy = f64::from(sample.peak_temp_millic) - y_mean;
        covariance.add(dx * dy);
        variance.add(dx * dx);
    }
    if variance.sum <= 0.0 {
        return 0;
    }
    // Epoch time is in milliseconds, so the per-millisecond gradient is scaled
    // by 1000 to obtain milli-degrees C per second.
    round_i64(covariance.sum / variance.sum * 1_000.0)
}

/// One task submitted to the cognitive scheduler.
///
/// `priority` is an urgency score where a **higher** value wins the lane
/// budget first; equal priorities are ordered by `task_id` for determinism.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledTaskSpec {
    pub task_id: String,
    pub name: String,
    pub lane: Lane,
    pub requested_threads: u32,
    pub requested_mem_mib: u64,
    pub priority: u8,
}

/// The scheduler's deterministic grant for one task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaneAllocation {
    pub task_id: String,
    pub lane: Lane,
    pub action: ScheduleAction,
    pub granted_threads: u32,
    pub granted_cpu_quota_pct: u32,
    pub granted_mem_high_mib: u64,
    pub reason: String,
}

/// Complete scheduling decision for one telemetry window, with a
/// tamper-evident digest over every field.
///
/// `posture` is one of `NOMINAL`, `THERMAL_GUARD`, `MEMORY_GUARD`,
/// `IMMUNE_LOCKDOWN` or `KILL_SWITCH`. `max_lane_b_jobs` is the effective
/// Lane B job cap applied to this decision (2 nominal, 1 under any guard,
/// 0 under the kill switch). Allocations appear in the same order as the
/// submitted tasks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CognitiveScheduleDecision {
    pub posture: String,
    pub thermal_slope_millic_per_s: i64,
    pub mean_temp_millic: i32,
    pub mean_mem_avail_pct: u8,
    pub lane_a_inviolate: bool,
    pub max_lane_b_jobs: u32,
    pub allocations: Vec<LaneAllocation>,
    pub decision_blake3: String,
}

impl CognitiveScheduleDecision {
    /// Recompute the canonical BLAKE3 digest over every field except
    /// `decision_blake3` itself.
    ///
    /// The encoding is length-prefixed for strings, fixed-width little-endian
    /// for integers and single tags for enums and booleans. It contains no
    /// wall-clock, pointer or environment data, so equal decisions always
    /// digest equally and any field tamper changes the digest.
    pub fn recompute_decision_blake3(&self) -> String {
        let mut buffer: Vec<u8> = Vec::with_capacity(256 + self.allocations.len() * 128);
        buffer.extend_from_slice(b"wright-oss-cognitive-schedule-v1\0");
        feed_str(&mut buffer, &self.posture);
        feed_i64(&mut buffer, self.thermal_slope_millic_per_s);
        feed_i32(&mut buffer, self.mean_temp_millic);
        buffer.push(self.mean_mem_avail_pct);
        feed_bool(&mut buffer, self.lane_a_inviolate);
        feed_u32(&mut buffer, self.max_lane_b_jobs);
        feed_u64(&mut buffer, self.allocations.len() as u64);
        for allocation in &self.allocations {
            feed_str(&mut buffer, &allocation.task_id);
            buffer.push(allocation.lane.tag());
            buffer.push(allocation.action.tag());
            feed_u32(&mut buffer, allocation.granted_threads);
            feed_u32(&mut buffer, allocation.granted_cpu_quota_pct);
            feed_u64(&mut buffer, allocation.granted_mem_high_mib);
            feed_str(&mut buffer, &allocation.reason);
        }
        blake3_hex(&buffer)
    }
}

fn feed_str(buffer: &mut Vec<u8>, value: &str) {
    buffer.extend_from_slice(&(value.len() as u64).to_le_bytes());
    buffer.extend_from_slice(value.as_bytes());
}

fn feed_u32(buffer: &mut Vec<u8>, value: u32) {
    buffer.extend_from_slice(&value.to_le_bytes());
}

fn feed_u64(buffer: &mut Vec<u8>, value: u64) {
    buffer.extend_from_slice(&value.to_le_bytes());
}

fn feed_i32(buffer: &mut Vec<u8>, value: i32) {
    buffer.extend_from_slice(&value.to_le_bytes());
}

fn feed_i64(buffer: &mut Vec<u8>, value: i64) {
    buffer.extend_from_slice(&value.to_le_bytes());
}

fn feed_bool(buffer: &mut Vec<u8>, value: bool) {
    buffer.push(u8::from(value));
}

/// Fail-closed scheduler error carrying a stable machine code and a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulerError {
    pub code: String,
    pub message: String,
}

impl SchedulerError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for SchedulerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for SchedulerError {}

/// Invariant proof that no Lane A operator task was ever constrained.
///
/// Returns `true` only when the recorded `lane_a_inviolate` flag is set and
/// every [`Lane::LaneAOperator`] allocation is `Admitted` with a positive
/// thread grant and the full 100% CPU quota. With zero Lane A tasks the
/// allocation check is vacuously satisfied.
pub fn verify_lane_a_invariance(decision: &CognitiveScheduleDecision) -> bool {
    decision.lane_a_inviolate && lane_a_allocations_inviolate(&decision.allocations)
}

fn lane_a_allocations_inviolate(allocations: &[LaneAllocation]) -> bool {
    allocations
        .iter()
        .filter(|allocation| allocation.lane == Lane::LaneAOperator)
        .all(|allocation| {
            allocation.action == ScheduleAction::Admitted
                && allocation.granted_threads > 0
                && allocation.granted_cpu_quota_pct == LANE_A_QUOTA_PCT
        })
}

/// How Lane D is treated under the current posture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LaneDPolicy {
    Admit,
    Defer,
    Quarantine,
}

/// Compute the deterministic lane schedule for one telemetry window.
///
/// # Guarantees
///
/// - Every [`Lane::LaneAOperator`] task is `Admitted` with its full thread,
///   quota and memory request, under every posture including `KILL_SWITCH`.
/// - Total threads granted to [`Lane::LaneBSovereignCompute`] never exceed
///   [`LANE_B_THREAD_CAP`] (2), even when callers request 8.
/// - `kill_switch_active` on any sample defers every non-Lane-A task.
/// - `tensa_peak_severity >= 80` quarantines Lane D and defers Lane C.
/// - Mean temperature `>= 82_000` mC or slope `>= 1500` mC/s caps Lane B to
///   one job at 40% quota and defers Lanes C and D.
/// - Mean available RAM `< 20%` caps Lane B to one job at 50% quota and
///   defers Lanes C and D.
///
/// # Errors
///
/// [`SchedulerError`] with a stable code for an empty window, a zero
/// `mem_total_mib`, available memory above total memory, an empty `task_id`,
/// zero requested threads, or a duplicate `task_id`.
pub fn compute_cognitive_schedule(
    window: &[ThermalMemSample],
    tasks: &[ScheduledTaskSpec],
) -> Result<CognitiveScheduleDecision, SchedulerError> {
    validate_window(window)?;
    validate_tasks(tasks)?;

    let thermal_slope_millic_per_s = kahan_thermal_slope_millic_per_sec(window);
    let mut temp_acc = KahanAccumulator::new();
    let mut mem_pct_acc = KahanAccumulator::new();
    let mut mem_avail_acc = KahanAccumulator::new();
    let mut severity_peak: u32 = 0;
    let mut kill_switch_active = false;
    for sample in window {
        temp_acc.add(f64::from(sample.peak_temp_millic));
        mem_pct_acc.add(sample.mem_avail_mib as f64 * 100.0 / sample.mem_total_mib as f64);
        mem_avail_acc.add(sample.mem_avail_mib as f64);
        severity_peak = severity_peak.max(sample.tensa_peak_severity);
        kill_switch_active = kill_switch_active || sample.kill_switch_active;
    }
    let mean_temp_millic = round_i32(temp_acc.mean().map_or(0.0, |value| value));
    let mean_mem_pct_exact = mem_pct_acc
        .mean()
        .map_or(0.0, |value| value.clamp(0.0, 100.0));
    // Truncated toward zero: never over-reports RAM headroom.
    let mean_mem_avail_pct = mean_mem_pct_exact.floor() as u8;
    let mean_avail_mib = mem_avail_acc.mean().map_or(0.0, |value| value);

    let thermal_guard = mean_temp_millic >= THERMAL_GUARD_TEMP_MILLIC
        || thermal_slope_millic_per_s >= THERMAL_GUARD_SLOPE_MILLIC_PER_SEC;
    let memory_guard = mean_mem_avail_pct < MEMORY_GUARD_MIN_AVAIL_PCT;
    let immune_lockdown = severity_peak >= IMMUNE_LOCKDOWN_SEVERITY;

    let posture = if kill_switch_active {
        POSTURE_KILL_SWITCH
    } else if immune_lockdown {
        POSTURE_IMMUNE_LOCKDOWN
    } else if thermal_guard {
        POSTURE_THERMAL_GUARD
    } else if memory_guard {
        POSTURE_MEMORY_GUARD
    } else {
        POSTURE_NOMINAL
    };

    // Most restrictive guard wins for every lane budget.
    let mut lane_b_threads: u32 = LANE_B_THREAD_CAP;
    let mut lane_b_quota: u32 = LANE_B_QUOTA_PCT;
    let mut lane_b_max_jobs: u32 = LANE_B_THREAD_CAP;
    let mut lane_b_mem_share: u32 = LANE_B_MEM_SHARE_PCT;
    let mut lane_c_open = true;
    let mut lane_d_policy = LaneDPolicy::Admit;
    if thermal_guard {
        lane_b_threads = lane_b_threads.min(1);
        lane_b_quota = lane_b_quota.min(LANE_B_QUOTA_THERMAL_PCT);
        lane_b_max_jobs = lane_b_max_jobs.min(1);
        lane_b_mem_share = lane_b_mem_share.min(LANE_B_MEM_SHARE_THERMAL_PCT);
        lane_c_open = false;
        lane_d_policy = LaneDPolicy::Defer;
    }
    if memory_guard {
        lane_b_threads = lane_b_threads.min(1);
        lane_b_quota = lane_b_quota.min(LANE_B_QUOTA_MEMORY_PCT);
        lane_b_max_jobs = lane_b_max_jobs.min(1);
        lane_b_mem_share = lane_b_mem_share.min(LANE_B_MEM_SHARE_MEMORY_PCT);
        lane_c_open = false;
        lane_d_policy = LaneDPolicy::Defer;
    }
    if immune_lockdown {
        lane_b_threads = lane_b_threads.min(1);
        lane_b_quota = lane_b_quota.min(LANE_B_QUOTA_LOCKDOWN_PCT);
        lane_b_max_jobs = lane_b_max_jobs.min(1);
        lane_b_mem_share = lane_b_mem_share.min(LANE_B_MEM_SHARE_LOCKDOWN_PCT);
        lane_c_open = false;
        lane_d_policy = LaneDPolicy::Quarantine;
    }
    if kill_switch_active {
        lane_b_threads = 0;
        lane_b_quota = 0;
        lane_b_max_jobs = 0;
        lane_c_open = false;
        lane_d_policy = LaneDPolicy::Defer;
    }

    // Lanes B/C/D may only draw from headroom above the Lane A RAM floor.
    let memory_basis_mib = (mean_avail_mib - LANE_A_RESERVED_MEM_MIB as f64).max(0.0);
    let lane_b_mem_cap = lane_memory_cap_mib(memory_basis_mib, lane_b_mem_share);
    let lane_c_mem_cap = lane_memory_cap_mib(memory_basis_mib, LANE_C_MEM_SHARE_PCT);
    let lane_d_mem_cap = lane_memory_cap_mib(memory_basis_mib, LANE_D_MEM_SHARE_PCT);

    let mut slots: Vec<Option<LaneAllocation>> = vec![None; tasks.len()];

    // Lane A: admitted at the full request, forever.
    for (index, task) in tasks.iter().enumerate() {
        if task.lane == Lane::LaneAOperator {
            slots[index] = Some(LaneAllocation {
                task_id: task.task_id.clone(),
                lane: Lane::LaneAOperator,
                action: ScheduleAction::Admitted,
                granted_threads: task.requested_threads,
                granted_cpu_quota_pct: LANE_A_QUOTA_PCT,
                granted_mem_high_mib: task.requested_mem_mib,
                reason: REASON_LANE_A.to_string(),
            });
        }
    }

    // Lane B: priority order, hard -j 2 thread cap, guard-scaled quota.
    let mut lane_b_threads_left = lane_b_threads;
    let mut lane_b_jobs_left = lane_b_max_jobs;
    for index in lane_order(tasks, Lane::LaneBSovereignCompute) {
        let task = &tasks[index];
        if kill_switch_active {
            slots[index] = Some(deferred(task, REASON_KILL_SWITCH));
            continue;
        }
        if lane_b_jobs_left == 0 || lane_b_threads_left == 0 {
            let reason = if immune_lockdown {
                REASON_B_LOCKDOWN
            } else if thermal_guard {
                REASON_B_THERMAL
            } else if memory_guard {
                REASON_B_MEMORY
            } else {
                REASON_B_CAPACITY
            };
            slots[index] = Some(deferred(task, reason));
            continue;
        }
        let granted_threads = task.requested_threads.min(lane_b_threads_left);
        let granted_mem = task.requested_mem_mib.min(lane_b_mem_cap);
        if task.requested_mem_mib > 0 && granted_mem == 0 {
            slots[index] = Some(deferred(task, REASON_B_NO_MEMORY));
            continue;
        }
        lane_b_threads_left -= granted_threads;
        lane_b_jobs_left -= 1;
        let action =
            if granted_threads < task.requested_threads || granted_mem < task.requested_mem_mib {
                ScheduleAction::Throttled
            } else {
                ScheduleAction::Admitted
            };
        let reason = if action == ScheduleAction::Throttled {
            REASON_B_THROTTLED
        } else {
            REASON_B_ADMITTED
        };
        slots[index] = Some(LaneAllocation {
            task_id: task.task_id.clone(),
            lane: Lane::LaneBSovereignCompute,
            action,
            granted_threads,
            granted_cpu_quota_pct: lane_b_quota,
            granted_mem_high_mib: granted_mem,
            reason: reason.to_string(),
        });
    }

    // Lane C: single background synthesis worker, only under NOMINAL.
    let mut lane_c_slots_left: u32 = 1;
    for index in lane_order(tasks, Lane::LaneCSynthesis) {
        let task = &tasks[index];
        if kill_switch_active {
            slots[index] = Some(deferred(task, REASON_KILL_SWITCH));
            continue;
        }
        if !lane_c_open {
            let reason = if immune_lockdown {
                REASON_C_LOCKDOWN
            } else {
                REASON_C_PRESSURE
            };
            slots[index] = Some(deferred(task, reason));
            continue;
        }
        if lane_c_slots_left == 0 {
            slots[index] = Some(deferred(task, REASON_C_SERIALIZED));
            continue;
        }
        let granted_threads = task.requested_threads.min(1);
        let granted_mem = task.requested_mem_mib.min(lane_c_mem_cap);
        if task.requested_mem_mib > 0 && granted_mem == 0 {
            slots[index] = Some(deferred(task, REASON_C_NO_MEMORY));
            continue;
        }
        lane_c_slots_left -= 1;
        let action =
            if granted_threads < task.requested_threads || granted_mem < task.requested_mem_mib {
                ScheduleAction::Throttled
            } else {
                ScheduleAction::Admitted
            };
        let reason = if action == ScheduleAction::Throttled {
            REASON_C_THROTTLED
        } else {
            REASON_C_ADMITTED
        };
        slots[index] = Some(LaneAllocation {
            task_id: task.task_id.clone(),
            lane: Lane::LaneCSynthesis,
            action,
            granted_threads,
            granted_cpu_quota_pct: LANE_C_QUOTA_PCT,
            granted_mem_high_mib: granted_mem,
            reason: reason.to_string(),
        });
    }

    // Lane D: quarantine lane, minimal share, policy-driven.
    let mut lane_d_slots_left: u32 = 1;
    for index in lane_order(tasks, Lane::LaneDQuarantine) {
        let task = &tasks[index];
        match lane_d_policy {
            LaneDPolicy::Quarantine => {
                slots[index] = Some(quarantined(task, REASON_D_QUARANTINED));
            }
            LaneDPolicy::Defer => {
                let reason = if kill_switch_active {
                    REASON_KILL_SWITCH
                } else {
                    REASON_D_PRESSURE
                };
                slots[index] = Some(deferred(task, reason));
            }
            LaneDPolicy::Admit => {
                if lane_d_slots_left == 0 {
                    slots[index] = Some(deferred(task, REASON_D_SERIALIZED));
                    continue;
                }
                let granted_threads = task.requested_threads.min(1);
                let granted_mem = task.requested_mem_mib.min(lane_d_mem_cap);
                if task.requested_mem_mib > 0 && granted_mem == 0 {
                    slots[index] = Some(deferred(task, REASON_D_NO_MEMORY));
                    continue;
                }
                lane_d_slots_left -= 1;
                let action = if granted_threads < task.requested_threads
                    || granted_mem < task.requested_mem_mib
                {
                    ScheduleAction::Throttled
                } else {
                    ScheduleAction::Admitted
                };
                let reason = if action == ScheduleAction::Throttled {
                    REASON_D_THROTTLED
                } else {
                    REASON_D_ADMITTED
                };
                slots[index] = Some(LaneAllocation {
                    task_id: task.task_id.clone(),
                    lane: Lane::LaneDQuarantine,
                    action,
                    granted_threads,
                    granted_cpu_quota_pct: LANE_D_QUOTA_PCT,
                    granted_mem_high_mib: granted_mem,
                    reason: reason.to_string(),
                });
            }
        }
    }

    let mut allocations: Vec<LaneAllocation> = Vec::with_capacity(tasks.len());
    for slot in slots {
        match slot {
            Some(allocation) => allocations.push(allocation),
            None => {
                // Defensive: unreachable because every lane variant is handled
                // exactly once above, but fail closed instead of dropping a task.
                return Err(SchedulerError::new(
                    "ERR_INTERNAL_ALLOCATION_GAP",
                    "internal error: a task was not assigned to any lane pass",
                ));
            }
        }
    }

    let mut decision = CognitiveScheduleDecision {
        posture: posture.to_string(),
        thermal_slope_millic_per_s,
        mean_temp_millic,
        mean_mem_avail_pct,
        lane_a_inviolate: false,
        max_lane_b_jobs: lane_b_max_jobs,
        allocations,
        decision_blake3: String::new(),
    };
    decision.lane_a_inviolate = lane_a_allocations_inviolate(&decision.allocations);
    decision.decision_blake3 = decision.recompute_decision_blake3();
    Ok(decision)
}

fn validate_window(window: &[ThermalMemSample]) -> Result<(), SchedulerError> {
    if window.is_empty() {
        return Err(SchedulerError::new(
            "ERR_EMPTY_WINDOW",
            "thermal/memory window must contain at least one sample",
        ));
    }
    for (position, sample) in window.iter().enumerate() {
        if sample.mem_total_mib == 0 {
            return Err(SchedulerError::new(
                "ERR_ZERO_MEM_TOTAL",
                format!("window sample {position} reports zero total memory"),
            ));
        }
        if sample.mem_avail_mib > sample.mem_total_mib {
            return Err(SchedulerError::new(
                "ERR_MEM_AVAIL_EXCEEDS_TOTAL",
                format!("window sample {position} reports available memory above total memory"),
            ));
        }
    }
    Ok(())
}

fn validate_tasks(tasks: &[ScheduledTaskSpec]) -> Result<(), SchedulerError> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for task in tasks {
        if task.task_id.is_empty() {
            return Err(SchedulerError::new(
                "ERR_EMPTY_TASK_ID",
                "task_id must not be empty",
            ));
        }
        if task.requested_threads == 0 {
            return Err(SchedulerError::new(
                "ERR_ZERO_THREADS",
                format!("task '{}' requests zero threads", task.task_id),
            ));
        }
        if !seen.insert(task.task_id.as_str()) {
            return Err(SchedulerError::new(
                "ERR_DUPLICATE_TASK_ID",
                format!("duplicate task_id '{}'", task.task_id),
            ));
        }
    }
    Ok(())
}

/// Task indices for one lane, ordered by descending priority then `task_id`.
fn lane_order(tasks: &[ScheduledTaskSpec], lane: Lane) -> Vec<usize> {
    let mut order: Vec<usize> = tasks
        .iter()
        .enumerate()
        .filter(|(_, task)| task.lane == lane)
        .map(|(index, _)| index)
        .collect();
    order.sort_by(|&left, &right| {
        tasks[right]
            .priority
            .cmp(&tasks[left].priority)
            .then_with(|| tasks[left].task_id.cmp(&tasks[right].task_id))
    });
    order
}

fn lane_memory_cap_mib(memory_basis_mib: f64, share_pct: u32) -> u64 {
    let capped = memory_basis_mib * f64::from(share_pct) / 100.0;
    if capped <= 0.0 { 0 } else { capped as u64 }
}

fn round_i32(value: f64) -> i32 {
    value.round() as i32
}

fn round_i64(value: f64) -> i64 {
    value.round() as i64
}

fn deferred(task: &ScheduledTaskSpec, reason: &str) -> LaneAllocation {
    LaneAllocation {
        task_id: task.task_id.clone(),
        lane: task.lane,
        action: ScheduleAction::Deferred,
        granted_threads: 0,
        granted_cpu_quota_pct: 0,
        granted_mem_high_mib: 0,
        reason: reason.to_string(),
    }
}

fn quarantined(task: &ScheduledTaskSpec, reason: &str) -> LaneAllocation {
    LaneAllocation {
        task_id: task.task_id.clone(),
        lane: task.lane,
        action: ScheduleAction::Quarantined,
        granted_threads: 0,
        granted_cpu_quota_pct: 0,
        granted_mem_high_mib: 0,
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB_PER_GIB: u64 = 1024;
    const HOST_MEM_TOTAL_MIB: u64 = 23 * MIB_PER_GIB;
    const HOST_MEM_AVAIL_MIB: u64 = 20 * MIB_PER_GIB;

    fn sample(epoch_ms: u64, peak_temp_millic: i32) -> ThermalMemSample {
        ThermalMemSample {
            epoch_ms,
            peak_temp_millic,
            mem_avail_mib: HOST_MEM_AVAIL_MIB,
            mem_total_mib: HOST_MEM_TOTAL_MIB,
            cpu_avg_mhz: 2_400,
            tensa_peak_severity: 0,
            kill_switch_active: false,
        }
    }

    fn sample_with_memory(
        epoch_ms: u64,
        peak_temp_millic: i32,
        mem_avail_mib: u64,
    ) -> ThermalMemSample {
        ThermalMemSample {
            mem_avail_mib,
            ..sample(epoch_ms, peak_temp_millic)
        }
    }

    fn sample_with_severity(severity: u32) -> ThermalMemSample {
        ThermalMemSample {
            tensa_peak_severity: severity,
            ..sample(0, 60_000)
        }
    }

    fn kill_switch_sample() -> ThermalMemSample {
        ThermalMemSample {
            kill_switch_active: true,
            ..sample(0, 60_000)
        }
    }

    fn task(
        task_id: &str,
        lane: Lane,
        requested_threads: u32,
        requested_mem_mib: u64,
        priority: u8,
    ) -> ScheduledTaskSpec {
        ScheduledTaskSpec {
            task_id: task_id.to_string(),
            name: format!("{task_id}-name"),
            lane,
            requested_threads,
            requested_mem_mib,
            priority,
        }
    }

    fn mixed_tasks() -> Vec<ScheduledTaskSpec> {
        vec![
            task("op-terminal", Lane::LaneAOperator, 4, 2_048, 200),
            task("wheatml-build", Lane::LaneBSovereignCompute, 8, 4_096, 90),
            task("manta-sim", Lane::LaneBSovereignCompute, 4, 2_048, 80),
            task("konektika-index", Lane::LaneCSynthesis, 4, 1_024, 40),
            task("untrusted-drill", Lane::LaneDQuarantine, 2, 256, 10),
        ]
    }

    fn nominal_window() -> Vec<ThermalMemSample> {
        vec![
            sample(0, 60_000),
            sample(1_000, 61_000),
            sample(2_000, 62_000),
        ]
    }

    fn allocation<'a>(
        decision: &'a CognitiveScheduleDecision,
        task_id: &str,
    ) -> &'a LaneAllocation {
        decision
            .allocations
            .iter()
            .find(|entry| entry.task_id == task_id)
            .expect("allocation for task")
    }

    fn assert_lane_a_inviolate(decision: &CognitiveScheduleDecision) {
        assert!(decision.lane_a_inviolate, "lane_a_inviolate flag");
        assert!(verify_lane_a_invariance(decision), "lane A invariant");
        for entry in decision
            .allocations
            .iter()
            .filter(|entry| entry.lane == Lane::LaneAOperator)
        {
            assert_eq!(entry.action, ScheduleAction::Admitted);
            assert_eq!(entry.granted_cpu_quota_pct, 100);
            assert!(entry.granted_threads > 0);
        }
    }

    fn error_code(result: Result<CognitiveScheduleDecision, SchedulerError>) -> String {
        match result {
            Ok(_) => "OK".to_string(),
            Err(error) => error.code,
        }
    }

    fn assert_digest_changes(
        base: &CognitiveScheduleDecision,
        mutate: impl FnOnce(&mut CognitiveScheduleDecision),
    ) {
        let reference = base.recompute_decision_blake3();
        let mut tampered = base.clone();
        mutate(&mut tampered);
        assert_ne!(
            tampered.recompute_decision_blake3(),
            reference,
            "digest must change when a covered field is tampered"
        );
    }

    // ---- Kahan summation -------------------------------------------------

    #[test]
    fn kahan_recovers_small_addends_lost_by_naive_summation() {
        let sequence = [
            1.0e16_f64, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, -1.0e16,
        ];
        let mut kahan = KahanAccumulator::new();
        let mut naive = 0.0_f64;
        for value in sequence {
            kahan.add(value);
            naive += value;
        }
        assert_eq!(naive, 0.0, "naive accumulation swallows the small addends");
        assert_eq!(kahan.count, 12);
        assert!(
            (kahan.sum - 10.0).abs() < 1e-9,
            "kahan sum {} must recover the ten lost units",
            kahan.sum
        );
    }

    #[test]
    fn kahan_mean_of_empty_accumulator_is_none() {
        assert_eq!(KahanAccumulator::new().mean(), None);
        let mut accumulator = KahanAccumulator::new();
        accumulator.add(4.0);
        accumulator.add(6.0);
        assert_eq!(accumulator.mean(), Some(5.0));
    }

    // ---- Thermal slope ---------------------------------------------------

    #[test]
    fn thermal_slope_rising_is_exactly_positive() {
        let window: Vec<ThermalMemSample> = (0..4)
            .map(|index| sample(index * 1_000, 60_000 + index as i32 * 1_000))
            .collect();
        assert_eq!(kahan_thermal_slope_millic_per_sec(&window), 1_000);
    }

    #[test]
    fn thermal_slope_cooling_is_exactly_negative() {
        let window: Vec<ThermalMemSample> = (0..4)
            .map(|index| sample(index * 1_000, 63_000 - index as i32 * 1_000))
            .collect();
        assert_eq!(kahan_thermal_slope_millic_per_sec(&window), -1_000);
    }

    #[test]
    fn thermal_slope_steady_window_is_zero() {
        let window: Vec<ThermalMemSample> =
            (0..5).map(|index| sample(index * 500, 61_500)).collect();
        assert_eq!(kahan_thermal_slope_millic_per_sec(&window), 0);
    }

    #[test]
    fn thermal_slope_single_sample_is_zero() {
        assert_eq!(kahan_thermal_slope_millic_per_sec(&[]), 0);
        assert_eq!(kahan_thermal_slope_millic_per_sec(&[sample(0, 70_000)]), 0);
    }

    #[test]
    fn thermal_slope_zero_time_variance_is_zero() {
        let window = vec![sample(1_000, 60_000), sample(1_000, 70_000)];
        assert_eq!(kahan_thermal_slope_millic_per_sec(&window), 0);
    }

    // ---- Lane A inviolability under every posture ------------------------

    #[test]
    fn lane_a_inviolate_under_nominal() {
        let decision =
            compute_cognitive_schedule(&nominal_window(), &mixed_tasks()).expect("nominal");
        assert_eq!(decision.posture, POSTURE_NOMINAL);
        assert_lane_a_inviolate(&decision);
        let operator = allocation(&decision, "op-terminal");
        assert_eq!(operator.granted_threads, 4, "lane A keeps its full request");
        assert_eq!(operator.granted_mem_high_mib, 2_048);
    }

    #[test]
    fn lane_a_inviolate_under_thermal_guard() {
        let window = vec![sample(0, 83_000)];
        let decision = compute_cognitive_schedule(&window, &mixed_tasks()).expect("thermal guard");
        assert_eq!(decision.posture, POSTURE_THERMAL_GUARD);
        assert_lane_a_inviolate(&decision);
    }

    #[test]
    fn lane_a_inviolate_under_memory_guard() {
        let window = vec![sample_with_memory(0, 60_000, 4_000)];
        let decision = compute_cognitive_schedule(&window, &mixed_tasks()).expect("memory guard");
        assert_eq!(decision.posture, POSTURE_MEMORY_GUARD);
        assert_lane_a_inviolate(&decision);
        // Lane A memory is never capped even when RAM is scarce.
        let operator = allocation(&decision, "op-terminal");
        assert_eq!(operator.granted_mem_high_mib, 2_048);
    }

    #[test]
    fn lane_a_inviolate_under_immune_lockdown() {
        let window = vec![sample_with_severity(90)];
        let decision =
            compute_cognitive_schedule(&window, &mixed_tasks()).expect("immune lockdown");
        assert_eq!(decision.posture, POSTURE_IMMUNE_LOCKDOWN);
        assert_lane_a_inviolate(&decision);
    }

    #[test]
    fn lane_a_inviolate_under_kill_switch() {
        let window = vec![kill_switch_sample()];
        let decision = compute_cognitive_schedule(&window, &mixed_tasks()).expect("kill switch");
        assert_eq!(decision.posture, POSTURE_KILL_SWITCH);
        assert_lane_a_inviolate(&decision);
        for entry in decision
            .allocations
            .iter()
            .filter(|entry| entry.lane != Lane::LaneAOperator)
        {
            assert_eq!(entry.action, ScheduleAction::Deferred);
            assert_eq!(entry.reason, REASON_KILL_SWITCH);
        }
    }

    #[test]
    fn verify_lane_a_invariance_rejects_tampered_flag_and_grants() {
        let decision =
            compute_cognitive_schedule(&nominal_window(), &mixed_tasks()).expect("nominal");
        let mut flag_tampered = decision.clone();
        flag_tampered.lane_a_inviolate = false;
        assert!(!verify_lane_a_invariance(&flag_tampered));
        let mut quota_tampered = decision;
        if let Some(entry) = quota_tampered
            .allocations
            .iter_mut()
            .find(|entry| entry.lane == Lane::LaneAOperator)
        {
            entry.granted_cpu_quota_pct = 50;
        }
        assert!(!verify_lane_a_invariance(&quota_tampered));
    }

    // ---- PolyARCH -j 2 hard cap ------------------------------------------

    #[test]
    fn lane_b_is_capped_to_two_threads_when_caller_requests_eight() {
        let tasks = vec![task("wheatml", Lane::LaneBSovereignCompute, 8, 512, 50)];
        let decision = compute_cognitive_schedule(&nominal_window(), &tasks).expect("schedule");
        let entry = allocation(&decision, "wheatml");
        assert_eq!(entry.granted_threads, 2);
        assert_eq!(entry.action, ScheduleAction::Throttled);
        assert_eq!(decision.max_lane_b_jobs, 2);
    }

    #[test]
    fn lane_b_total_granted_threads_never_exceeds_two() {
        let tasks = vec![
            task("low", Lane::LaneBSovereignCompute, 4, 128, 1),
            task("high", Lane::LaneBSovereignCompute, 4, 128, 9),
            task("mid", Lane::LaneBSovereignCompute, 4, 128, 5),
        ];
        let decision = compute_cognitive_schedule(&nominal_window(), &tasks).expect("schedule");
        let total: u32 = decision
            .allocations
            .iter()
            .filter(|entry| entry.lane == Lane::LaneBSovereignCompute)
            .map(|entry| entry.granted_threads)
            .sum();
        assert!(
            total <= LANE_B_THREAD_CAP,
            "lane B total {total} exceeds -j 2"
        );
        assert_eq!(total, 2);
        let high = allocation(&decision, "high");
        assert_eq!(high.granted_threads, 2, "highest priority wins the budget");
        assert_eq!(
            allocation(&decision, "mid").action,
            ScheduleAction::Deferred
        );
        assert_eq!(
            allocation(&decision, "low").action,
            ScheduleAction::Deferred
        );
    }

    #[test]
    fn lane_b_memory_grant_is_capped_by_lane_share() {
        let tasks = vec![task(
            "big-mem",
            Lane::LaneBSovereignCompute,
            2,
            1_000_000,
            50,
        )];
        let decision = compute_cognitive_schedule(&nominal_window(), &tasks).expect("schedule");
        let entry = allocation(&decision, "big-mem");
        // basis = 20480 - 2048 = 18432 MiB, 50% share = 9216 MiB.
        assert_eq!(entry.granted_mem_high_mib, 9_216);
        assert_eq!(entry.action, ScheduleAction::Throttled);
    }

    // ---- Determinism and tamper evidence ---------------------------------

    #[test]
    fn decision_blake3_is_deterministic_and_hex() {
        let first = compute_cognitive_schedule(&nominal_window(), &mixed_tasks()).expect("first");
        let second = compute_cognitive_schedule(&nominal_window(), &mixed_tasks()).expect("second");
        assert_eq!(first, second);
        assert_eq!(first.decision_blake3, second.decision_blake3);
        assert_eq!(first.decision_blake3.len(), 64);
        assert!(
            first
                .decision_blake3
                .chars()
                .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
        );
        assert_eq!(first.recompute_decision_blake3(), first.decision_blake3);
    }

    #[test]
    fn decision_blake3_detects_tampering_on_every_scalar_field() {
        let base = compute_cognitive_schedule(&nominal_window(), &mixed_tasks()).expect("base");
        assert_digest_changes(&base, |decision| decision.posture.push('x'));
        assert_digest_changes(&base, |decision| {
            decision.thermal_slope_millic_per_s =
                decision.thermal_slope_millic_per_s.wrapping_add(1);
        });
        assert_digest_changes(&base, |decision| {
            decision.mean_temp_millic = decision.mean_temp_millic.wrapping_add(1);
        });
        assert_digest_changes(&base, |decision| {
            decision.mean_mem_avail_pct = decision.mean_mem_avail_pct.wrapping_add(1);
        });
        assert_digest_changes(&base, |decision| {
            decision.lane_a_inviolate = !decision.lane_a_inviolate;
        });
        assert_digest_changes(&base, |decision| {
            decision.max_lane_b_jobs = decision.max_lane_b_jobs.wrapping_add(1);
        });
    }

    #[test]
    fn decision_blake3_detects_tampering_on_every_allocation_field() {
        let base = compute_cognitive_schedule(&nominal_window(), &mixed_tasks()).expect("base");
        assert_digest_changes(&base, |decision| decision.allocations[0].task_id.push('x'));
        assert_digest_changes(&base, |decision| {
            decision.allocations[0].lane = if decision.allocations[0].lane == Lane::LaneAOperator {
                Lane::LaneBSovereignCompute
            } else {
                Lane::LaneAOperator
            };
        });
        assert_digest_changes(&base, |decision| {
            decision.allocations[0].action =
                if decision.allocations[0].action == ScheduleAction::Admitted {
                    ScheduleAction::Deferred
                } else {
                    ScheduleAction::Admitted
                };
        });
        assert_digest_changes(&base, |decision| {
            let value = decision.allocations[0].granted_threads;
            decision.allocations[0].granted_threads = value.wrapping_add(1);
        });
        assert_digest_changes(&base, |decision| {
            let value = decision.allocations[0].granted_cpu_quota_pct;
            decision.allocations[0].granted_cpu_quota_pct = value.wrapping_add(1);
        });
        assert_digest_changes(&base, |decision| {
            let value = decision.allocations[0].granted_mem_high_mib;
            decision.allocations[0].granted_mem_high_mib = value.wrapping_add(1);
        });
        assert_digest_changes(&base, |decision| decision.allocations[0].reason.push('x'));
        assert_digest_changes(&base, |decision| {
            decision.allocations.pop();
        });
    }

    #[test]
    fn decision_blake3_excludes_its_own_field() {
        let base = compute_cognitive_schedule(&nominal_window(), &mixed_tasks()).expect("base");
        let mut tampered = base.clone();
        tampered.decision_blake3 = "0".repeat(64);
        assert_eq!(tampered.recompute_decision_blake3(), base.decision_blake3);
    }

    // ---- Validation errors ----------------------------------------------

    #[test]
    fn validation_rejects_empty_window() {
        assert_eq!(
            error_code(compute_cognitive_schedule(&[], &[])),
            "ERR_EMPTY_WINDOW"
        );
    }

    #[test]
    fn validation_rejects_zero_mem_total() {
        let window = vec![ThermalMemSample {
            mem_total_mib: 0,
            ..sample(0, 60_000)
        }];
        assert_eq!(
            error_code(compute_cognitive_schedule(&window, &[])),
            "ERR_ZERO_MEM_TOTAL"
        );
    }

    #[test]
    fn validation_rejects_avail_above_total() {
        let window = vec![ThermalMemSample {
            mem_avail_mib: 500,
            mem_total_mib: 100,
            ..sample(0, 60_000)
        }];
        assert_eq!(
            error_code(compute_cognitive_schedule(&window, &[])),
            "ERR_MEM_AVAIL_EXCEEDS_TOTAL"
        );
    }

    #[test]
    fn validation_rejects_duplicate_task_id() {
        let tasks = vec![
            task("dup", Lane::LaneBSovereignCompute, 1, 0, 1),
            task("dup", Lane::LaneCSynthesis, 1, 0, 1),
        ];
        assert_eq!(
            error_code(compute_cognitive_schedule(&nominal_window(), &tasks)),
            "ERR_DUPLICATE_TASK_ID"
        );
    }

    #[test]
    fn validation_rejects_zero_threads() {
        let tasks = vec![task("idle", Lane::LaneAOperator, 0, 0, 1)];
        assert_eq!(
            error_code(compute_cognitive_schedule(&nominal_window(), &tasks)),
            "ERR_ZERO_THREADS"
        );
    }

    #[test]
    fn validation_rejects_empty_task_id() {
        let tasks = vec![task("", Lane::LaneAOperator, 1, 0, 1)];
        assert_eq!(
            error_code(compute_cognitive_schedule(&nominal_window(), &tasks)),
            "ERR_EMPTY_TASK_ID"
        );
    }

    #[test]
    fn validation_error_display_carries_code_and_message() {
        let error = compute_cognitive_schedule(&[], &[]).expect_err("empty window must fail");
        let rendered = error.to_string();
        assert!(rendered.starts_with("ERR_EMPTY_WINDOW: "));
        assert!(rendered.contains("window"));
    }

    // ---- Posture behaviour ----------------------------------------------

    #[test]
    fn kill_switch_outranks_every_other_guard() {
        let extreme = ThermalMemSample {
            epoch_ms: 0,
            peak_temp_millic: 88_000,
            mem_avail_mib: 1_024,
            mem_total_mib: HOST_MEM_TOTAL_MIB,
            cpu_avg_mhz: 4_000,
            tensa_peak_severity: 99,
            kill_switch_active: true,
        };
        let decision = compute_cognitive_schedule(&[extreme], &mixed_tasks()).expect("extreme");
        assert_eq!(decision.posture, POSTURE_KILL_SWITCH);
        assert_eq!(decision.max_lane_b_jobs, 0);
        assert_lane_a_inviolate(&decision);
        for entry in decision
            .allocations
            .iter()
            .filter(|entry| entry.lane != Lane::LaneAOperator)
        {
            assert_eq!(entry.action, ScheduleAction::Deferred);
        }
    }

    #[test]
    fn immune_lockdown_quarantines_lane_d_and_defers_lane_c() {
        let window = vec![sample_with_severity(90)];
        let decision = compute_cognitive_schedule(&window, &mixed_tasks()).expect("lockdown");
        assert_eq!(decision.posture, POSTURE_IMMUNE_LOCKDOWN);
        let drill = allocation(&decision, "untrusted-drill");
        assert_eq!(drill.action, ScheduleAction::Quarantined);
        assert_eq!(drill.reason, REASON_D_QUARANTINED);
        let index = allocation(&decision, "konektika-index");
        assert_eq!(index.action, ScheduleAction::Deferred);
        assert_eq!(index.reason, REASON_C_LOCKDOWN);
        assert_eq!(decision.max_lane_b_jobs, 1);
    }

    #[test]
    fn thermal_guard_caps_lane_b_to_one_job_at_forty_percent() {
        let window = vec![sample(0, 83_000)];
        let tasks = vec![
            task("first", Lane::LaneBSovereignCompute, 4, 128, 90),
            task("second", Lane::LaneBSovereignCompute, 4, 128, 80),
            task("index", Lane::LaneCSynthesis, 2, 128, 10),
            task("drill", Lane::LaneDQuarantine, 1, 16, 5),
        ];
        let decision = compute_cognitive_schedule(&window, &tasks).expect("thermal guard");
        assert_eq!(decision.posture, POSTURE_THERMAL_GUARD);
        assert_eq!(decision.max_lane_b_jobs, 1);
        let first = allocation(&decision, "first");
        assert_eq!(first.granted_threads, 1);
        assert_eq!(first.granted_cpu_quota_pct, 40);
        assert_eq!(
            allocation(&decision, "second").action,
            ScheduleAction::Deferred
        );
        assert_eq!(
            allocation(&decision, "index").action,
            ScheduleAction::Deferred
        );
        assert_eq!(
            allocation(&decision, "drill").action,
            ScheduleAction::Deferred
        );
    }

    #[test]
    fn thermal_slope_alone_triggers_thermal_guard() {
        let window: Vec<ThermalMemSample> = (0..4)
            .map(|index| sample(index * 1_000, 60_000 + index as i32 * 2_000))
            .collect();
        let decision = compute_cognitive_schedule(&window, &mixed_tasks()).expect("slope guard");
        assert_eq!(decision.thermal_slope_millic_per_s, 2_000);
        assert_eq!(decision.posture, POSTURE_THERMAL_GUARD);
    }

    #[test]
    fn memory_guard_defers_lane_c_and_halves_lane_b() {
        let window = vec![sample_with_memory(0, 60_000, 4_000)];
        let tasks = vec![
            task("build", Lane::LaneBSovereignCompute, 4, 128, 90),
            task("index", Lane::LaneCSynthesis, 2, 128, 10),
            task("drill", Lane::LaneDQuarantine, 1, 16, 5),
        ];
        let decision = compute_cognitive_schedule(&window, &tasks).expect("memory guard");
        assert_eq!(decision.posture, POSTURE_MEMORY_GUARD);
        assert_eq!(decision.mean_mem_avail_pct, 16);
        let build = allocation(&decision, "build");
        assert_eq!(build.granted_threads, 1);
        assert_eq!(build.granted_cpu_quota_pct, 50);
        assert_eq!(
            allocation(&decision, "index").action,
            ScheduleAction::Deferred
        );
        assert_eq!(
            allocation(&decision, "drill").action,
            ScheduleAction::Deferred
        );
    }

    #[test]
    fn simultaneous_guards_compose_most_restrictive_budget() {
        let window = vec![ThermalMemSample {
            tensa_peak_severity: 90,
            ..sample(0, 83_000)
        }];
        let decision =
            compute_cognitive_schedule(&window, &mixed_tasks()).expect("combined guards");
        // Immune lockdown outranks the thermal guard for the posture label...
        assert_eq!(decision.posture, POSTURE_IMMUNE_LOCKDOWN);
        // ...while Lane B keeps the stricter 40% thermal quota.
        let build = allocation(&decision, "wheatml-build");
        assert_eq!(build.granted_cpu_quota_pct, 40);
        assert_eq!(build.granted_threads, 1);
        assert_eq!(decision.max_lane_b_jobs, 1);
    }

    // ---- Structural properties ------------------------------------------

    #[test]
    fn allocations_preserve_submission_order() {
        let tasks = vec![
            task("drill", Lane::LaneDQuarantine, 1, 16, 5),
            task("op", Lane::LaneAOperator, 2, 512, 9),
            task("index", Lane::LaneCSynthesis, 2, 128, 4),
            task("build", Lane::LaneBSovereignCompute, 2, 128, 7),
        ];
        let decision = compute_cognitive_schedule(&nominal_window(), &tasks).expect("schedule");
        assert_eq!(decision.allocations.len(), tasks.len());
        for (entry, spec) in decision.allocations.iter().zip(tasks.iter()) {
            assert_eq!(entry.task_id, spec.task_id);
            assert_eq!(entry.lane, spec.lane);
        }
    }

    #[test]
    fn empty_task_set_still_produces_a_decision() {
        let decision = compute_cognitive_schedule(&nominal_window(), &[]).expect("schedule");
        assert_eq!(decision.posture, POSTURE_NOMINAL);
        assert!(decision.allocations.is_empty());
        assert!(decision.lane_a_inviolate);
        assert!(verify_lane_a_invariance(&decision));
        assert_eq!(decision.decision_blake3.len(), 64);
    }

    #[test]
    fn lane_tokens_are_stable_and_distinct() {
        let mut tokens: Vec<&str> = Lane::ALL.iter().map(|lane| lane.as_str()).collect();
        tokens.sort_unstable();
        tokens.dedup();
        assert_eq!(tokens.len(), Lane::ALL.len());
        assert_eq!(Lane::LaneAOperator.to_string(), "lane-a-operator");
        assert_eq!(ScheduleAction::Quarantined.to_string(), "Quarantined");
    }
}
