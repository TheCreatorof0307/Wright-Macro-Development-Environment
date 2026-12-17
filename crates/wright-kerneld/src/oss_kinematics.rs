//! M30 Operational Super System/s (OSS v5.0) Adaptive Kinematic Primitives (AKP) Engine.
//!
//! The AKP engine turns live host pressure into small, deterministic, reversible
//! operational decisions:
//!
//! * **Resource rebalance** - reads thermal and memory pressure and decides how
//!   much background concurrency Lane B may use. Lane A (the active UI, editor,
//!   and PTY sessions) is *never* throttled or disrupted: the plan always
//!   reports `lane_a_protected == true`.
//! * **Adaptive firmware profile** - selects the A/B slot and the Ring-2
//!   capability envelope for the next OSS handoff. Capabilities are strictly
//!   Ring-2 safe (`<= 0x07`): `OSS_CAP_OTA_COMMIT` (`0x08`) and
//!   `OSS_CAP_RING0_HALT` (`0x10`) are never granted.
//! * **Authenticated execution ledger** - every applied, adapted, rolled back,
//!   or blocked primitive execution is sealed into
//!   `<workspace>/.wright/oss_kinematics.db` through `flight_recorder::journal`,
//!   the same workspace-bound MAC journal used by [`crate::oss_fleet`]. Records
//!   carry a BLAKE3 pre/post state digest, a rollback token for reversible
//!   primitives, and a per-record entry MAC. Tampering or transplanting the
//!   ledger across workspaces fails closed with `INTEGRITY_ERROR`.
//!
//! The pure decision functions contain no I/O and are trivially unit-testable;
//! only [`live_resource_rebalance`] touches `/sys/class/hwmon` and
//! `/proc/meminfo`. Sensor failures are explicit ([`SensorState::Unavailable`]):
//! they never fabricate `55 C`, `0 C`, `100%`, or `8 GiB` readings. An
//! unavailable sensor sheds Tier-2 background/swarm concurrency to 0 while Lane A
//! (active UI, editor, PTY) remains unthrottled.

use crate::flight_recorder::journal::{self, digest, flag, id, invalid, now, number, text, Stream};
use crate::maia_ir::{sealed::Signer, MaiaError as Error};
use crate::vcs::blake3_hex;
use std::fmt;
use std::fs;
use std::path::Path;

// ============================================================================
// Bounds, capability constants and probe paths
// ============================================================================

/// Shared hardware policy thresholds and hysteresis used by the kinematics
/// engine, the OSS sentinel, and the bare-metal resource lease allocator.
///
/// The table is the single source of truth for thermal/memory policy in these
/// modules. Hysteresis helpers ([`thermal_clamp_engaged`] and
/// [`memory_guard_engaged`]) keep a latched clamp engaged until the reading
/// drops below the release threshold, preventing rapid chatter at the boundary.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HardwarePolicy {
    /// Package temperature (milli-Celsius) at which a thermal clamp enters: 84.0 C.
    pub thermal_clamp_enter_milli_c: i32,
    /// Package temperature (milli-Celsius) below which a latched clamp releases: 80.0 C.
    pub thermal_clamp_exit_milli_c: i32,
    /// Warm thermal threshold (milli-Celsius) at which the indexer paces: 70.0 C.
    pub thermal_warm_milli_c: i32,
    /// Thermal ramp rate (milli-Celsius/second) that triggers a clamp: 1.500 C/s.
    pub thermal_ramp_clamp_enter_milli_per_sec: i32,
    /// Available-memory percentage below which memory pressure enters: 20%.
    pub memory_guard_enter_pct: u8,
    /// Available-memory percentage at or above which latched memory pressure releases: 28%.
    pub memory_guard_exit_pct: u8,
    /// Available-memory percentage below which a cache trim is recommended: 25%.
    pub memory_cache_trim_pct: u8,
}

/// Canonical hardware threshold and hysteresis policy table.
pub const HARDWARE_POLICY: HardwarePolicy = HardwarePolicy {
    thermal_clamp_enter_milli_c: 84_000,
    thermal_clamp_exit_milli_c: 80_000,
    thermal_warm_milli_c: 70_000,
    thermal_ramp_clamp_enter_milli_per_sec: 1_500,
    memory_guard_enter_pct: 20,
    memory_guard_exit_pct: 28,
    memory_cache_trim_pct: 25,
};

/// Returns whether the thermal clamp should be engaged for `temp_milli_c`,
/// honoring the shared hysteresis band when `previously_clamped` is true.
pub const fn thermal_clamp_engaged(temp_milli_c: i32, previously_clamped: bool) -> bool {
    if previously_clamped {
        temp_milli_c >= HARDWARE_POLICY.thermal_clamp_exit_milli_c
    } else {
        temp_milli_c >= HARDWARE_POLICY.thermal_clamp_enter_milli_c
    }
}

/// Returns whether the memory guard should be engaged for `avail_pct`,
/// honoring the shared hysteresis band when `previously_guarded` is true.
pub const fn memory_guard_engaged(avail_pct: u8, previously_guarded: bool) -> bool {
    if previously_guarded {
        avail_pct < HARDWARE_POLICY.memory_guard_exit_pct
    } else {
        avail_pct < HARDWARE_POLICY.memory_guard_enter_pct
    }
}

/// Bounded, deterministic thermal/memory hysteresis latch carried between
/// successive kinematic rebalance windows.
///
/// The latch stores only the two engaged booleans for the shared
/// [`HARDWARE_POLICY`] band: a latched thermal clamp holds through 80.0 C and
/// a latched memory guard holds through 27% available memory (releasing at
/// 28%). A fresh latch applies the enter thresholds (84.0 C / 20%). Use
/// [`ResourceRebalanceLatch::observe`] or
/// [`compute_resource_rebalance_with_hysteresis`] to carry state across ticks;
/// the stateless entry points behave as a fresh latch.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceRebalanceLatch {
    /// Whether the thermal clamp was engaged on the previous available reading.
    pub thermal_clamped: bool,
    /// Whether the memory guard was engaged on the previous available reading.
    pub memory_guarded: bool,
}

impl ResourceRebalanceLatch {
    /// Fresh latch with both guards released.
    pub const fn new() -> Self {
        Self {
            thermal_clamped: false,
            memory_guarded: false,
        }
    }

    /// Evaluates one rebalance window and advances the bounded latch state.
    ///
    /// Unavailable sensors shed Tier-2 work to 0 without inventing readings and
    /// leave the latch unchanged, matching the sentinel and resource-lease
    /// hysteresis behavior; hysteresis resumes from the preserved latch when
    /// the sensor returns.
    pub fn observe(
        &mut self,
        thermal_state: SensorState<i32>,
        mem_state: SensorState<u8>,
        active_background_jobs: u32,
    ) -> ResourceRebalancePlan {
        let (plan, next) = compute_resource_rebalance_with_hysteresis(
            thermal_state,
            mem_state,
            active_background_jobs,
            *self,
        );
        *self = next;
        plan
    }
}

/// Ambient thermal reading (milli-Celsius) at which Lane B clamps to one job
/// and the indexer is paced: 84.0 C (shared [`HARDWARE_POLICY`]).
pub const THERMAL_CLAMP_MILLI: i32 = HARDWARE_POLICY.thermal_clamp_enter_milli_c;
/// Thermal release threshold (milli-Celsius) for the shared clamp hysteresis: 80.0 C.
pub const THERMAL_CLAMP_EXIT_MILLI: i32 = HARDWARE_POLICY.thermal_clamp_exit_milli_c;
/// Warm thermal threshold (milli-Celsius) at which the indexer is gently
/// paced: 70.0 C (shared [`HARDWARE_POLICY`]).
pub const THERMAL_WARM_MILLI: i32 = HARDWARE_POLICY.thermal_warm_milli_c;
/// Available-host-memory percentage below which the memory guard engages
/// (shared [`HARDWARE_POLICY`]).
pub const MEMORY_GUARD_PCT: u8 = HARDWARE_POLICY.memory_guard_enter_pct;
/// Available-host-memory percentage at or above which latched memory pressure releases.
pub const MEMORY_GUARD_EXIT_PCT: u8 = HARDWARE_POLICY.memory_guard_exit_pct;
/// Available-host-memory percentage below which a cache trim is recommended.
pub const CACHE_TRIM_PCT: u8 = HARDWARE_POLICY.memory_cache_trim_pct;
/// Background Lane B concurrency when the host is unconstrained.
pub const LANE_B_MAX_NOMINAL: u8 = 2;
/// Indexer pacing under nominal conditions (no delay).
pub const PACING_NOMINAL_MS: u32 = 0;
/// Indexer pacing in the warm band.
pub const PACING_WARM_MS: u32 = 250;
/// Indexer pacing under a thermal or memory clamp.
pub const PACING_CLAMP_MS: u32 = 750;

/// Conservative compatibility sentinel returned by [`read_live_thermal_milli_c`]
/// when the live thermal sensor is unavailable. It equals the clamp threshold
/// so legacy callers fail closed instead of treating an unreadable sensor as
/// cool. This is **not** a measurement; new callers must use
/// [`read_live_thermal_state`].
pub const COMPAT_THERMAL_UNAVAILABLE_MILLI_C: i32 = THERMAL_CLAMP_MILLI;
/// Conservative compatibility sentinel returned by [`read_live_mem_avail_pct`]
/// when `/proc/meminfo` cannot be read. It forces legacy callers into the memory
/// guard. This is **not** a measurement; new callers must use
/// [`read_live_mem_state`].
pub const COMPAT_MEM_UNAVAILABLE_PCT: u8 = 0;

/// Conservative sentinel stored in the legacy [`ResourceRebalancePlan::thermal_c_milli`]
/// field when `thermal_state` is `Unavailable`. It equals the clamp threshold so
/// numeric-only consumers clamp instead of treating unavailability as cool.
/// This is **not** a measurement; callers must use `thermal_state`.
pub const UNAVAILABLE_THERMAL_MILLI_SENTINEL: i32 = COMPAT_THERMAL_UNAVAILABLE_MILLI_C;
/// Conservative sentinel stored in the legacy [`ResourceRebalancePlan::host_mem_avail_pct`]
/// field when `mem_state` is `Unavailable`. It is `0`, forcing numeric-only
/// consumers into the memory guard. Never a measurement; use `mem_state`.
pub const UNAVAILABLE_MEM_PCT_SENTINEL: u8 = COMPAT_MEM_UNAVAILABLE_PCT;

/// Ring-2 capability: transmit structured telemetry.
pub const OSS_CAP_TELEMETRY_TX: u32 = 0x01;
/// Ring-2 capability: read sealed OTA bundles.
pub const OSS_CAP_BUNDLE_READ: u32 = 0x02;
/// Ring-2 capability: observe the scheduler.
pub const OSS_CAP_SCHED_OBSERVE: u32 = 0x04;
/// Ring-2 safe ceiling: the three unprivileged bits only.
pub const OSS_CAP_RING2_SAFE_MAX: u32 =
    OSS_CAP_TELEMETRY_TX | OSS_CAP_BUNDLE_READ | OSS_CAP_SCHED_OBSERVE;
/// Ring-0 capability: commit an OTA image. NEVER granted to Ring-2 payloads.
pub const OSS_CAP_OTA_COMMIT: u32 = 0x08;
/// Ring-0 capability: halt the kernel. NEVER granted to Ring-2 payloads.
pub const OSS_CAP_RING0_HALT: u32 = 0x10;
/// Privileged bits a Ring-2 capability mask must never contain.
pub const OSS_CAP_PRIV_FORBIDDEN: u32 = OSS_CAP_OTA_COMMIT | OSS_CAP_RING0_HALT;

const HWMON_ROOT: &str = "/sys/class/hwmon";
const MEMINFO_PATH: &str = "/proc/meminfo";
const MAX_TARGET_ID: usize = 32;
const MAX_NOTE_BYTES: usize = 96;
const MAX_STATE_BYTES: usize = 1024;
const MAX_DETAIL_BYTES: usize = 512;
const MAX_ACTOR_BYTES: usize = 256;
const MAX_SENSOR_MILLI_C: i32 = 200_000;
const KINEMATIC_MAC_DOMAIN: &[u8] = b"wright-oss-kinematics-v5";

// ============================================================================
// Errors
// ============================================================================

/// Fail-closed error returned by every fallible AKP operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KinematicError(pub String);

impl KinematicError {
    /// Build an error with a stable `CODE: message` shape.
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self(format!("{code}: {}", message.into()))
    }

    /// Leading machine code, e.g. `INTEGRITY_ERROR` or `INVALID_ARGUMENT`.
    pub fn code(&self) -> &str {
        self.0
            .split_once(':')
            .map_or(self.0.as_str(), |(code, _)| code)
    }
}

impl fmt::Display for KinematicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for KinematicError {}

impl From<Error> for KinematicError {
    fn from(e: Error) -> Self {
        Self(format!("{}: {}", e.code, e.message))
    }
}

// ============================================================================
// Public types
// ============================================================================

/// Explicit availability state for a live sensor reading.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SensorState<T> {
    /// Probe succeeded and carries the measured value.
    Available(T),
    /// Probe failed or was absent; no fabricated value is carried.
    Unavailable,
}

impl<T: Copy> SensorState<T> {
    /// Returns the measured value only when the sensor is available.
    pub fn value(self) -> Option<T> {
        match self {
            Self::Available(value) => Some(value),
            Self::Unavailable => None,
        }
    }

    /// Whether this state carries a real sensor reading.
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available(_))
    }
}

/// Deterministic Lane A/Lane B resource posture for the next scheduling window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceRebalancePlan {
    /// Live thermal reading in milli-Celsius (68000 = 68.0 C). Set to the
    /// conservative [`UNAVAILABLE_THERMAL_MILLI_SENTINEL`] (clamp threshold) when
    /// `thermal_state` is `Unavailable`; never treat it as a measurement.
    pub thermal_c_milli: i32,
    /// Available host memory as a percentage (0..=100) from `/proc/meminfo`.
    /// Set to the conservative [`UNAVAILABLE_MEM_PCT_SENTINEL`] (`0`) when
    /// `mem_state` is `Unavailable`; never treat it as a measurement.
    pub host_mem_avail_pct: u8,
    /// Explicit thermal sensor state. When `Unavailable`, Tier-2 concurrency is
    /// shed to 0 and `posture == "SENSOR_UNAVAILABLE"`.
    pub thermal_state: SensorState<i32>,
    /// Explicit host-memory sensor state. When `Unavailable`, Tier-2
    /// concurrency is shed to 0 and `posture == "SENSOR_UNAVAILABLE"`.
    pub mem_state: SensorState<u8>,
    /// Convenience flag derived from `thermal_state`.
    pub thermal_available: bool,
    /// Convenience flag derived from `mem_state`.
    pub mem_available: bool,
    /// Convenience flag: true when either live sensor was unavailable.
    pub sensor_unavailable: bool,
    /// ALWAYS `true`: active UI, editor, and PTY lanes are never throttled.
    pub lane_a_protected: bool,
    /// Background Lane B concurrency: 2 nominal, 1 under a clamp, 0 when a
    /// sensor is unavailable (shed Tier-2 background/swarm work).
    pub lane_b_max_jobs: u8,
    /// Indexer pacing delay: 0 nominal, 250 warm, 750 thermal/memory clamp or
    /// sensor-unavailable shed.
    pub indexer_pacing_ms: u32,
    /// Whether a page-cache trim is recommended for this window.
    pub cache_trim_recommended: bool,
    /// `"NOMINAL"`, `"ADAPTIVE_PACE"`, `"THERMAL_CLAMP"`, `"MEMORY_GUARD"`, or
    /// `"SENSOR_UNAVAILABLE"`.
    pub posture: String,
    /// Crisp plain-language explanation of the decision.
    pub rationale: String,
}

/// Ring-2-safe firmware envelope for the next OSS handoff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptiveFirmwareProfile {
    /// Validated target identifier.
    pub target_id: String,
    /// A/B slot to boot: 0 or 1. Flips away from a rollback/faulted slot.
    pub chosen_slot: u16,
    /// Ring-2 capability mask: `<= 0x07`, never `0x08` or `0x10`.
    pub cap_mask: u32,
    /// Scheduler duty cycle: 100 nominal, 70 thermal clamp, 50 fault recovery.
    pub duty_cycle_pct: u8,
    /// Deterministic `key=value` operational firmware config manifest.
    pub adapted_payload: String,
    /// Plain-language explanation of the adaptation.
    pub adaptation_reason: String,
}

/// One authenticated kinematic primitive execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KinematicExecutionRecord {
    /// Unique execution identifier (`akp-<epoch-hex>-<seq-hex>`).
    pub exec_id: String,
    /// Primitive that ran, e.g. `akp.resource.rebalance`.
    pub primitive_id: String,
    /// `"Workspace"`, `"Compute"`, `"Firmware"`, or `"Security"`.
    pub domain: String,
    /// Actor that requested the execution.
    pub actor_id: String,
    /// Whether the primitive can be rolled back with `rollback_token`.
    pub reversible: bool,
    /// Rollback token (64-hex) for reversible primitives, empty otherwise.
    pub rollback_token: String,
    /// BLAKE3 digest of the pre-execution state.
    pub pre_state_blake3: String,
    /// BLAKE3 digest of the post-execution state.
    pub post_state_blake3: String,
    /// `"APPLIED"`, `"ADAPTED"`, `"ROLLED_BACK"`, or `"BLOCKED"`.
    pub status: String,
    /// Human-readable execution detail.
    pub detail: String,
    /// Wall-clock timestamp in milliseconds since the Unix epoch.
    pub epoch_ms: u64,
    /// Workspace-bound MAC sealing this record in the ledger chain.
    pub entry_mac: String,
}

/// Authenticated view of the kinematic ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KinematicLedgerSnapshot {
    /// Workspace-bound MAC anchor of the current ledger head.
    pub anchor_mac: String,
    /// Total authenticated executions in the ledger.
    pub total_executions: u64,
    /// Requested slice of records, most recent first.
    pub records: Vec<KinematicExecutionRecord>,
}

// ============================================================================
// Pure resource rebalance decision
// ============================================================================

/// Pure, deterministic Lane A/Lane B decision.
///
/// Guarantees:
/// * `lane_a_protected` is ALWAYS `true`.
/// * `lane_b_max_jobs` is capped to 1 when the thermal reading is at least
///   84.0 C or available memory is below 20%, and shed to 0 when either sensor
///   is explicitly `Unavailable`.
/// * `cache_trim_recommended` when memory is below 25%, memory is unavailable,
///   or more than two background jobs are active.
pub fn compute_resource_rebalance(
    thermal_c_milli: i32,
    host_mem_avail_pct: u8,
    active_background_jobs: u32,
) -> ResourceRebalancePlan {
    compute_resource_rebalance_with_state(
        SensorState::Available(thermal_c_milli),
        SensorState::Available(host_mem_avail_pct),
        active_background_jobs,
    )
}

/// Pure, deterministic Lane A/Lane B decision over explicit sensor states.
///
/// Available readings behave identically to [`compute_resource_rebalance`].
/// When either sensor is `Unavailable`, Tier-2 background/swarm concurrency is
/// shed to 0 (`lane_b_max_jobs == 0`), indexer pacing is clamped, and posture is
/// `"SENSOR_UNAVAILABLE"`; Lane A is never throttled.
///
/// This stateless entry point applies a fresh latch (enter thresholds 84.0 C /
/// 20%). Callers evaluating successive windows should use
/// [`ResourceRebalanceLatch::observe`] or
/// [`compute_resource_rebalance_with_hysteresis`] to honor the shared release
/// hysteresis.
pub fn compute_resource_rebalance_with_state(
    thermal_state: SensorState<i32>,
    mem_state: SensorState<u8>,
    active_background_jobs: u32,
) -> ResourceRebalancePlan {
    let thermal_state = match thermal_state {
        SensorState::Available(temp) => SensorState::Available(temp.max(0)),
        SensorState::Unavailable => SensorState::Unavailable,
    };
    let mem_state = match mem_state {
        SensorState::Available(pct) => SensorState::Available(pct.min(100)),
        SensorState::Unavailable => SensorState::Unavailable,
    };
    let thermal_available = thermal_state.is_available();
    let mem_available = mem_state.is_available();
    let sensor_unavailable = !thermal_available || !mem_available;
    let thermal_c_milli = thermal_state
        .value()
        .unwrap_or(UNAVAILABLE_THERMAL_MILLI_SENTINEL);
    let host_mem_avail_pct = mem_state.value().unwrap_or(UNAVAILABLE_MEM_PCT_SENTINEL);

    let thermal_hot = thermal_available && thermal_c_milli >= THERMAL_CLAMP_MILLI;
    let thermal_warm = thermal_available && thermal_c_milli >= THERMAL_WARM_MILLI;
    let memory_low = mem_available && host_mem_avail_pct < MEMORY_GUARD_PCT;
    let memory_warm = mem_available && host_mem_avail_pct < CACHE_TRIM_PCT;

    let (lane_b_max_jobs, indexer_pacing_ms, cache_trim_recommended, posture, rationale) =
        if sensor_unavailable {
            let missing = match (thermal_available, mem_available) {
                (false, false) => "thermal and memory sensors",
                (false, true) => "thermal sensor",
                (true, false) => "memory sensor",
                (true, true) => "",
            };
            (
                0,
                PACING_CLAMP_MS,
                !mem_available || memory_warm || active_background_jobs > 2,
                "SENSOR_UNAVAILABLE",
                format!(
                    "Sensor unavailable ({missing} unreadable): background Lane B and Tier-2 swarm concurrency shed to 0 with indexer paced at 750ms; no fabricated temperature or memory reading is used. Lane A (active UI, editor, PTY) is never throttled. CDDRM diagnostic: SENSOR_UNAVAILABLE."
                ),
            )
        } else {
            let lane_b_max_jobs = if thermal_hot || memory_low {
                1
            } else {
                LANE_B_MAX_NOMINAL
            };

            let indexer_pacing_ms = if thermal_hot || memory_low {
                PACING_CLAMP_MS
            } else if thermal_warm || memory_warm {
                PACING_WARM_MS
            } else {
                PACING_NOMINAL_MS
            };

            let cache_trim_recommended = memory_warm || active_background_jobs > 2;

            let posture = if thermal_hot {
                "THERMAL_CLAMP"
            } else if memory_low {
                "MEMORY_GUARD"
            } else if indexer_pacing_ms > PACING_NOMINAL_MS {
                "ADAPTIVE_PACE"
            } else {
                "NOMINAL"
            };

            let rationale = match posture {
                "THERMAL_CLAMP" => format!(
                    "Thermal clamp at {:.1}C (>= 84.0C): background Lane B limited to 1 job and indexer paced at 750ms. Lane A (active UI, editor, PTY) is never throttled.",
                    thermal_c_milli as f64 / 1000.0
                ),
                "MEMORY_GUARD" => format!(
                    "Memory guard: only {host_mem_avail_pct}% of host memory available (< 20%): background Lane B limited to 1 job and indexer paced at 750ms. Lane A is never throttled."
                ),
                "ADAPTIVE_PACE" => format!(
                    "Adaptive pace: thermal {:.1}C and {host_mem_avail_pct}% memory headroom sit in the warm band; Lane B keeps 2 jobs with the indexer paced at 250ms. Lane A is untouched.",
                    thermal_c_milli as f64 / 1000.0
                ),
                _ => format!(
                    "Nominal: thermal {:.1}C and {host_mem_avail_pct}% memory headroom; Lane B may run 2 jobs with the indexer unpaced. Lane A is untouched.",
                    thermal_c_milli as f64 / 1000.0
                ),
            };
            (
                lane_b_max_jobs,
                indexer_pacing_ms,
                cache_trim_recommended,
                posture,
                rationale,
            )
        };

    ResourceRebalancePlan {
        thermal_c_milli,
        host_mem_avail_pct,
        thermal_state,
        mem_state,
        thermal_available,
        mem_available,
        sensor_unavailable,
        lane_a_protected: true,
        lane_b_max_jobs,
        indexer_pacing_ms,
        cache_trim_recommended,
        posture: posture.to_string(),
        rationale,
    }
}

/// Pure, deterministic Lane A/Lane B decision over explicit sensor states and
/// the bounded hysteresis latch carried from the previous window.
///
/// Thermal and memory engagement follows [`HARDWARE_POLICY`] via
/// [`thermal_clamp_engaged`] and [`memory_guard_engaged`]: a fresh latch uses
/// the enter thresholds (84.0 C / 20%), while a latched guard holds through the
/// band until release (below 80.0 C / at or above 28%). Unavailable sensors
/// shed Tier-2 work to 0 and leave the latch unchanged, matching the sentinel
/// and resource-lease semantics. Returns the plan together with the next latch;
/// no hidden or unbounded state is kept.
pub fn compute_resource_rebalance_with_hysteresis(
    thermal_state: SensorState<i32>,
    mem_state: SensorState<u8>,
    active_background_jobs: u32,
    previous: ResourceRebalanceLatch,
) -> (ResourceRebalancePlan, ResourceRebalanceLatch) {
    let mut plan =
        compute_resource_rebalance_with_state(thermal_state, mem_state, active_background_jobs);
    let next = ResourceRebalanceLatch {
        thermal_clamped: match thermal_state {
            SensorState::Available(milli) => {
                thermal_clamp_engaged(milli.max(0), previous.thermal_clamped)
            }
            SensorState::Unavailable => previous.thermal_clamped,
        },
        memory_guarded: match mem_state {
            SensorState::Available(pct) => {
                memory_guard_engaged(pct.min(100), previous.memory_guarded)
            }
            SensorState::Unavailable => previous.memory_guarded,
        },
    };
    if plan.sensor_unavailable {
        return (plan, next);
    }
    if next.thermal_clamped {
        plan.lane_b_max_jobs = 1;
        plan.indexer_pacing_ms = PACING_CLAMP_MS;
        plan.posture = "THERMAL_CLAMP".to_string();
        plan.rationale = format!(
            "Thermal clamp latched at {:.1}C (enter >= 84.0C, hold >= 80.0C, release < 80.0C): background Lane B limited to 1 job and indexer paced at 750ms. Lane A (active UI, editor, PTY) is never throttled.",
            plan.thermal_c_milli as f64 / 1000.0
        );
    } else if next.memory_guarded {
        plan.lane_b_max_jobs = 1;
        plan.indexer_pacing_ms = PACING_CLAMP_MS;
        plan.posture = "MEMORY_GUARD".to_string();
        plan.rationale = format!(
            "Memory guard latched: only {}% of host memory available (enter < 20%, hold < 28%, release >= 28%): background Lane B limited to 1 job and indexer paced at 750ms. Lane A is never throttled.",
            plan.host_mem_avail_pct
        );
    }
    (plan, next)
}

/// Read the live host thermal and memory states, then decide.
///
/// Unavailable sensors are represented explicitly and shed Tier-2 concurrency to
/// 0; no `55 C`, `0 C`, `100%`, or `8 GiB` values are fabricated as valid. This
/// stateless entry point applies a fresh latch; per-tick callers should use
/// [`live_resource_rebalance_with_hysteresis`] to retain release hysteresis.
pub fn live_resource_rebalance(active_background_jobs: u32) -> ResourceRebalancePlan {
    let thermal_state = read_live_thermal_state();
    let mem_state = read_live_mem_state();
    compute_resource_rebalance_with_state(thermal_state, mem_state, active_background_jobs)
}

/// Read live host sensors and decide, advancing a caller-owned bounded latch so
/// consecutive windows share the thermal/memory release hysteresis.
pub fn live_resource_rebalance_with_hysteresis(
    active_background_jobs: u32,
    latch: &mut ResourceRebalanceLatch,
) -> ResourceRebalancePlan {
    let thermal_state = read_live_thermal_state();
    let mem_state = read_live_mem_state();
    latch.observe(thermal_state, mem_state, active_background_jobs)
}

/// Read the live host thermal sensor state without fabricating a value.
pub fn read_live_thermal_state() -> SensorState<i32> {
    match read_max_thermal_milli_c() {
        Some(milli) => SensorState::Available(milli),
        None => SensorState::Unavailable,
    }
}

/// Read the live host memory state without fabricating a percentage.
pub fn read_live_mem_state() -> SensorState<u8> {
    match read_host_mem_avail_pct() {
        Some(pct) => SensorState::Available(pct),
        None => SensorState::Unavailable,
    }
}

/// Conservative compatibility wrapper for legacy callers that still require an
/// `i32`. Returns the real reading when the thermal probe succeeds and the clamp
/// sentinel [`COMPAT_THERMAL_UNAVAILABLE_MILLI_C`] when it does not, so legacy
/// callers fail closed rather than seeing a fake cool `0 C`. New callers must
/// use [`read_live_thermal_state`] and [`compute_resource_rebalance_with_state`].
pub fn read_live_thermal_milli_c() -> i32 {
    match read_live_thermal_state() {
        SensorState::Available(milli) => milli,
        SensorState::Unavailable => COMPAT_THERMAL_UNAVAILABLE_MILLI_C,
    }
}

/// Conservative compatibility wrapper for legacy callers that still require a
/// `u8`. Returns the real percentage when `/proc/meminfo` parses and
/// [`COMPAT_MEM_UNAVAILABLE_PCT`] when it does not, forcing legacy callers into
/// the memory guard instead of a fake `100%`. New callers must use
/// [`read_live_mem_state`] and [`compute_resource_rebalance_with_state`].
pub fn read_live_mem_avail_pct() -> u8 {
    match read_live_mem_state() {
        SensorState::Available(pct) => pct,
        SensorState::Unavailable => COMPAT_MEM_UNAVAILABLE_PCT,
    }
}

/// Highest sane thermal reading across all `/sys/class/hwmon/*/temp*_input`.
fn read_max_thermal_milli_c() -> Option<i32> {
    let mut max_temp: Option<i32> = None;
    for entry in fs::read_dir(Path::new(HWMON_ROOT)).ok()?.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let sensors = match fs::read_dir(&dir) {
            Ok(sensors) => sensors,
            Err(_) => continue,
        };
        for sensor in sensors.flatten() {
            let file_name = sensor.file_name();
            let name = file_name.to_string_lossy();
            if !name.starts_with("temp") || !name.ends_with("_input") {
                continue;
            }
            let raw = match fs::read_to_string(sensor.path()) {
                Ok(raw) => raw,
                Err(_) => continue,
            };
            let milli: i32 = match raw.trim().parse() {
                Ok(milli) => milli,
                Err(_) => continue,
            };
            if !(0..=MAX_SENSOR_MILLI_C).contains(&milli) {
                continue;
            }
            max_temp = Some(max_temp.map_or(milli, |current| current.max(milli)));
        }
    }
    max_temp
}

/// Available host memory as a percentage from `/proc/meminfo`.
/// Returns `None` when either `MemTotal` or `MemAvailable` cannot be read/parsed.
fn read_host_mem_avail_pct() -> Option<u8> {
    let meminfo = fs::read_to_string(MEMINFO_PATH).ok()?;
    let mut total_kb: Option<u64> = None;
    let mut available_kb: Option<u64> = None;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = Some(parse_kb(rest)?);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            available_kb = Some(parse_kb(rest)?);
        }
    }
    let total_kb = total_kb?;
    if total_kb == 0 {
        return None;
    }
    let available_kb = available_kb?;
    let pct = available_kb.saturating_mul(100) / total_kb;
    u8::try_from(pct.min(100)).ok()
}

fn parse_kb(field: &str) -> Option<u64> {
    field.split_whitespace().next()?.parse().ok()
}

// ============================================================================
// Adaptive firmware profile synthesis
// ============================================================================

/// Synthesize a Ring-2-safe firmware envelope for the next OSS handoff.
///
/// The A/B slot flips whenever the previous target status carried a rollback or
/// a containment event. The Ring-2 capability mask starts at `0x07` and is
/// tightened to `0x03` after containment. `OSS_CAP_OTA_COMMIT` (`0x08`) and
/// `OSS_CAP_RING0_HALT` (`0x10`) are never granted.
pub fn synthesize_adaptive_firmware_profile(
    target_id: &str,
    active_slot: u16,
    prior_contained_count: u32,
    prior_rollback: bool,
    thermal_c_milli: i32,
    custom_note: &str,
) -> Result<AdaptiveFirmwareProfile, KinematicError> {
    if !valid_target_id(target_id) {
        return Err(KinematicError::new(
            "INVALID_ARGUMENT",
            "target_id must be 1..=32 chars of [A-Za-z0-9._-]",
        ));
    }
    if active_slot > 1 {
        return Err(KinematicError::new(
            "INVALID_ARGUMENT",
            "active_slot must be 0 or 1",
        ));
    }
    let thermal_c_milli = thermal_c_milli.max(0);
    let fault_recovery = prior_rollback || prior_contained_count > 0;

    let chosen_slot = if fault_recovery {
        active_slot ^ 1
    } else {
        active_slot
    };

    let cap_mask = if prior_contained_count > 0 {
        OSS_CAP_TELEMETRY_TX | OSS_CAP_BUNDLE_READ // 0x03
    } else {
        OSS_CAP_RING2_SAFE_MAX // 0x07
    };
    // Hard Ring-2 invariant: unprivileged bits only, never Ring-0 authority.
    if cap_mask > OSS_CAP_RING2_SAFE_MAX || (cap_mask & OSS_CAP_PRIV_FORBIDDEN) != 0 {
        return Err(KinematicError::new(
            "POLICY_BLOCKED",
            "Ring-2 capability mask must never grant Ring-0 privileges",
        ));
    }

    let duty_cycle_pct = if fault_recovery {
        50
    } else if thermal_c_milli >= THERMAL_CLAMP_MILLI {
        70
    } else {
        100
    };

    let note = sanitize_note(custom_note);
    let adapted_payload = [
        format!("target_id={target_id}"),
        format!("slot={chosen_slot}"),
        "ring=2".to_string(),
        format!("cap_mask=0x{cap_mask:02x}"),
        format!("duty_cycle_pct={duty_cycle_pct}"),
        format!("thermal_c_milli={thermal_c_milli}"),
        format!("fault_recovery={fault_recovery}"),
        format!("note={note}"),
    ]
    .join("\n");

    let mut reasons: Vec<String> = Vec::new();
    if prior_rollback {
        reasons.push(format!("prior rollback on slot {active_slot}"));
    }
    if prior_contained_count > 0 {
        reasons.push(format!(
            "{prior_contained_count} prior containment event(s)"
        ));
    }
    if thermal_c_milli >= THERMAL_CLAMP_MILLI {
        reasons.push(format!(
            "thermal clamp at {:.1}C",
            thermal_c_milli as f64 / 1000.0
        ));
    }
    let adaptation_reason = if reasons.is_empty() {
        format!(
            "Nominal: no fault history or thermal pressure; slot {active_slot} retained with Ring-2 cap_mask 0x{cap_mask:02x} at {duty_cycle_pct}% duty."
        )
    } else {
        format!(
            "{} => slot {active_slot}->{chosen_slot}, cap_mask 0x{cap_mask:02x}, duty_cycle {duty_cycle_pct}%.",
            reasons.join("; ")
        )
    };

    Ok(AdaptiveFirmwareProfile {
        target_id: target_id.to_string(),
        chosen_slot,
        cap_mask,
        duty_cycle_pct,
        adapted_payload,
        adaptation_reason,
    })
}

fn valid_target_id(target_id: &str) -> bool {
    !target_id.is_empty()
        && target_id.len() <= MAX_TARGET_ID
        && target_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// Keep the operator note on a single printable ASCII line so the manifest
/// stays deterministic and parseable.
fn sanitize_note(note: &str) -> String {
    let mut out = String::with_capacity(note.len().min(MAX_NOTE_BYTES));
    for ch in note.chars() {
        if out.len() >= MAX_NOTE_BYTES {
            break;
        }
        if ch.is_ascii_graphic() || ch == ' ' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "none".to_string()
    } else {
        out
    }
}

// ============================================================================
// Authenticated kinematic execution ledger
// ============================================================================

fn valid_domain(domain: &str) -> bool {
    matches!(domain, "Workspace" | "Compute" | "Firmware" | "Security")
}

fn valid_status(status: &str) -> bool {
    matches!(status, "APPLIED" | "ADAPTED" | "ROLLED_BACK" | "BLOCKED")
}

/// Bound and reject control characters while allowing an empty value.
fn bounded_clean(s: &str, limit: usize) -> bool {
    s.len() <= limit && !s.chars().any(char::is_control)
}

/// Current writers seal reversible records with a 64-hex BLAKE3 rollback
/// token. Ledgers written before that hardening stored a compact
/// `rb_<16 lowercase hex>` token. The journal entry MAC still authenticates
/// every field of those legacy rows, so accepting the legacy shape on replay
/// preserves the integrity guarantee while letting existing workspaces keep
/// reading their sealed kinematic ledger (fail-closed policy otherwise).
fn valid_rollback_token(token: &str) -> bool {
    digest(token)
        || (token.len() == 19
            && token.starts_with("rb_")
            && token[3..]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

fn seal_execution(signer: &Signer, seq: u64, prev: &str, rec: &KinematicExecutionRecord) -> String {
    let seq_b = seq.to_be_bytes();
    let epoch_b = rec.epoch_ms.to_be_bytes();
    let reversible: &[u8] = if rec.reversible { b"1" } else { b"0" };
    signer.mac(
        KINEMATIC_MAC_DOMAIN,
        &[
            &seq_b,
            prev.as_bytes(),
            rec.exec_id.as_bytes(),
            rec.primitive_id.as_bytes(),
            rec.domain.as_bytes(),
            rec.actor_id.as_bytes(),
            reversible,
            rec.rollback_token.as_bytes(),
            rec.pre_state_blake3.as_bytes(),
            rec.post_state_blake3.as_bytes(),
            rec.status.as_bytes(),
            rec.detail.as_bytes(),
            &epoch_b,
        ],
    )
}

/// Replayed ledger state: an ordered chain of sealed execution records.
#[derive(Default)]
struct KinematicLedger {
    records: Vec<KinematicExecutionRecord>,
}

impl Stream for KinematicLedger {
    const NAME: &'static str = "oss_kinematics";
    const LIMIT: u64 = 32_768;

    fn apply(
        &mut self,
        signer: &Signer,
        seq: u64,
        kind: &str,
        fields: &[&str],
    ) -> Result<(), Error> {
        match (kind, fields) {
            (
                "exec",
                [exec_id, primitive_id, domain, actor_id, reversible, rollback_token, pre_hash, post_hash, status, detail, epoch],
            ) => {
                if !id(exec_id)
                    || !id(primitive_id)
                    || !text(actor_id, MAX_ACTOR_BYTES)
                    || !bounded_clean(detail, MAX_DETAIL_BYTES)
                {
                    return Err(invalid("invalid kinematic execution fields"));
                }
                if !valid_domain(domain) {
                    return Err(invalid("invalid kinematic domain"));
                }
                if !valid_status(status) {
                    return Err(invalid("invalid kinematic status"));
                }
                let reversible = flag(reversible)?;
                if !digest(pre_hash) || !digest(post_hash) {
                    return Err(invalid("invalid kinematic state digest"));
                }
                let rollback_token = *rollback_token;
                if reversible && !valid_rollback_token(rollback_token) {
                    return Err(invalid(
                        "reversible execution requires a 64-hex digest or legacy rb_ token",
                    ));
                }
                if !reversible && !rollback_token.is_empty() {
                    return Err(invalid("non-reversible execution must not carry a token"));
                }
                let epoch_ms = number(epoch)?;
                if self.records.iter().any(|r| r.exec_id == *exec_id) {
                    return Err(Error::integrity("duplicate kinematic execution id"));
                }
                let prev = self.records.last().map_or("", |r| r.entry_mac.as_str());
                let mut rec = KinematicExecutionRecord {
                    exec_id: (*exec_id).to_string(),
                    primitive_id: (*primitive_id).to_string(),
                    domain: (*domain).to_string(),
                    actor_id: (*actor_id).to_string(),
                    reversible,
                    rollback_token: rollback_token.to_string(),
                    pre_state_blake3: (*pre_hash).to_string(),
                    post_state_blake3: (*post_hash).to_string(),
                    status: (*status).to_string(),
                    detail: (*detail).to_string(),
                    epoch_ms,
                    entry_mac: String::new(),
                };
                rec.entry_mac = seal_execution(signer, seq, prev, &rec);
                self.records.push(rec);
            }
            _ => return Err(invalid("unknown kinematic journal event")),
        }
        Ok(())
    }
}

/// Explicitly provisions the sealed kinematic ledger store in
/// `<workspace_root>/.wright` (marker, lock, database, and MAC anchor).
///
/// Runtime reads and writes never create this store implicitly; callers must
/// invoke this provisioning function once per workspace before reading or
/// recording executions.
pub fn initialize_kinematic_ledger_store(workspace_root: &Path) -> Result<(), KinematicError> {
    crate::maia_ir::sealed::provision_journal_named(workspace_root, KinematicLedger::NAME)
        .map_err(KinematicError::from)
}

/// Record one authenticated kinematic primitive execution.
///
/// The ledger lives at `<workspace_root>/.wright/oss_kinematics.db`; its MAC
/// anchor is bound to the canonical workspace root, so a ledger transplanted
/// from another workspace fails closed. The store must already be provisioned
/// with [`initialize_kinematic_ledger_store`].
#[allow(clippy::too_many_arguments)]
pub fn record_kinematic_execution(
    workspace_root: &Path,
    primitive_id: &str,
    domain: &str,
    actor_id: &str,
    reversible: bool,
    pre_state: &str,
    post_state: &str,
    status: &str,
    detail: &str,
) -> Result<KinematicExecutionRecord, KinematicError> {
    if !id(primitive_id) {
        return Err(KinematicError::new(
            "INVALID_ARGUMENT",
            "primitive_id must be a bounded identifier",
        ));
    }
    if !valid_domain(domain) {
        return Err(KinematicError::new(
            "INVALID_ARGUMENT",
            "unknown kinematic domain",
        ));
    }
    if !text(actor_id, MAX_ACTOR_BYTES) {
        return Err(KinematicError::new(
            "INVALID_ARGUMENT",
            "actor_id must be non-empty printable text",
        ));
    }
    if !valid_status(status) {
        return Err(KinematicError::new(
            "INVALID_ARGUMENT",
            "unknown kinematic status",
        ));
    }
    if !bounded_clean(pre_state, MAX_STATE_BYTES) || !bounded_clean(post_state, MAX_STATE_BYTES) {
        return Err(KinematicError::new(
            "INVALID_ARGUMENT",
            "pre/post state must be bounded text without control characters",
        ));
    }
    if !bounded_clean(detail, MAX_DETAIL_BYTES) {
        return Err(KinematicError::new(
            "INVALID_ARGUMENT",
            "detail must be bounded text without control characters",
        ));
    }

    let record = journal::update::<KinematicLedger, _>(workspace_root, |edit| {
        let epoch_ms = now()?;
        let seq = edit.state.records.len() as u64 + 1;
        let exec_id = format!("akp-{epoch_ms:016x}-{seq:04x}");
        let pre_hash = blake3_hex(pre_state.as_bytes());
        let post_hash = blake3_hex(post_state.as_bytes());
        let rollback_token = if reversible {
            blake3_hex(format!("{exec_id}:{primitive_id}:{pre_hash}:{post_hash}").as_bytes())
        } else {
            String::new()
        };
        let reversible_s = reversible.to_string();
        let epoch_s = epoch_ms.to_string();
        let (mut ledger, _anchor) = edit.append(
            "exec",
            &[
                &exec_id,
                primitive_id,
                domain,
                actor_id,
                &reversible_s,
                &rollback_token,
                &pre_hash,
                &post_hash,
                status,
                detail,
                &epoch_s,
            ],
        )?;
        ledger
            .records
            .pop()
            .ok_or_else(|| Error::integrity("missing kinematic record after append"))
    })?;
    Ok(record)
}

/// List at most `limit` authenticated executions, most recent first.
pub fn list_kinematic_executions(
    workspace_root: &Path,
    limit: usize,
) -> Result<KinematicLedgerSnapshot, KinematicError> {
    let (ledger, anchor_mac) = journal::read::<KinematicLedger>(workspace_root)?;
    let total_executions = ledger.records.len() as u64;
    let records = ledger.records.into_iter().rev().take(limit).collect();
    Ok(KinematicLedgerSnapshot {
        anchor_mac,
        total_executions,
        records,
    })
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maia_ir::sealed::scratch;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn resource_rebalance_nominal_keeps_full_lane_b() {
        let plan = compute_resource_rebalance(55_000, 64, 0);
        assert!(plan.lane_a_protected, "Lane A must always be protected");
        assert_eq!(plan.lane_b_max_jobs, 2);
        assert_eq!(plan.indexer_pacing_ms, PACING_NOMINAL_MS);
        assert!(!plan.cache_trim_recommended);
        assert_eq!(plan.posture, "NOMINAL");
        assert_eq!(plan.host_mem_avail_pct, 64);
        assert_eq!(plan.thermal_state, SensorState::Available(55_000));
        assert_eq!(plan.mem_state, SensorState::Available(64));
        assert!(plan.thermal_available && plan.mem_available);
        assert!(!plan.sensor_unavailable);
    }

    #[test]
    fn resource_rebalance_warm_band_paces_indexer() {
        let plan = compute_resource_rebalance(72_000, 60, 0);
        assert!(plan.lane_a_protected);
        assert_eq!(plan.lane_b_max_jobs, 2);
        assert_eq!(plan.indexer_pacing_ms, PACING_WARM_MS);
        assert_eq!(plan.posture, "ADAPTIVE_PACE");
    }

    #[test]
    fn resource_rebalance_thermal_clamp_protects_lane_a() {
        let plan = compute_resource_rebalance(84_000, 80, 1);
        assert!(plan.lane_a_protected, "Lane A must never be throttled");
        assert_eq!(plan.lane_b_max_jobs, 1);
        assert_eq!(plan.indexer_pacing_ms, PACING_CLAMP_MS);
        assert_eq!(plan.posture, "THERMAL_CLAMP");
        assert!(plan.rationale.contains("Lane A"));
    }

    #[test]
    fn resource_rebalance_memory_guard_and_cache_trim() {
        let plan = compute_resource_rebalance(45_000, 15, 4);
        assert!(plan.lane_a_protected);
        assert_eq!(plan.lane_b_max_jobs, 1);
        assert_eq!(plan.indexer_pacing_ms, PACING_CLAMP_MS);
        assert!(plan.cache_trim_recommended);
        assert_eq!(plan.posture, "MEMORY_GUARD");
        // Absurd percentages are clamped, never trusted.
        assert_eq!(
            compute_resource_rebalance(0, 255, 0).host_mem_avail_pct,
            100
        );
        assert_eq!(compute_resource_rebalance(-5_000, 50, 0).thermal_c_milli, 0);
    }

    #[test]
    fn live_resource_rebalance_reads_host_without_panicking() {
        let plan = live_resource_rebalance(0);
        assert!(plan.lane_a_protected);
        assert_eq!(plan.thermal_available, plan.thermal_state.is_available());
        assert_eq!(plan.mem_available, plan.mem_state.is_available());
        assert_eq!(
            plan.sensor_unavailable,
            !(plan.thermal_available && plan.mem_available)
        );
        match (plan.thermal_state, plan.mem_state) {
            (SensorState::Available(thermal), SensorState::Available(mem)) => {
                assert_eq!(thermal, plan.thermal_c_milli);
                assert_eq!(mem, plan.host_mem_avail_pct);
                assert!(plan.thermal_c_milli >= 0);
                assert!(plan.host_mem_avail_pct <= 100);
                assert!((1..=2).contains(&plan.lane_b_max_jobs));
                assert!(matches!(
                    plan.posture.as_str(),
                    "NOMINAL" | "ADAPTIVE_PACE" | "THERMAL_CLAMP" | "MEMORY_GUARD"
                ));
            }
            _ => {
                assert!(plan.sensor_unavailable);
                assert_eq!(plan.posture, "SENSOR_UNAVAILABLE");
                assert_eq!(plan.lane_b_max_jobs, 0);
                assert_eq!(plan.indexer_pacing_ms, PACING_CLAMP_MS);
                assert!(plan.rationale.contains("SENSOR_UNAVAILABLE"));
                assert!(!plan.thermal_state.is_available() || plan.thermal_c_milli >= 0);
                assert!(!plan.mem_state.is_available() || plan.host_mem_avail_pct <= 100);
            }
        }
    }

    #[test]
    fn resource_rebalance_unavailable_thermal_sheds_all_tier2_lanes() {
        let plan = compute_resource_rebalance_with_state(
            SensorState::Unavailable,
            SensorState::Available(70),
            0,
        );
        assert!(plan.lane_a_protected, "Lane A must never be throttled");
        assert_eq!(plan.posture, "SENSOR_UNAVAILABLE");
        assert_eq!(plan.lane_b_max_jobs, 0);
        assert_eq!(plan.indexer_pacing_ms, PACING_CLAMP_MS);
        assert!(!plan.thermal_available);
        assert!(plan.mem_available);
        assert!(plan.sensor_unavailable);
        assert_eq!(plan.thermal_state, SensorState::Unavailable);
        assert_eq!(plan.mem_state, SensorState::Available(70));
        assert_eq!(
            plan.thermal_c_milli, UNAVAILABLE_THERMAL_MILLI_SENTINEL,
            "invalid sentinel only, never a reading"
        );
        assert_ne!(plan.thermal_c_milli, 0);
        assert!(plan.rationale.contains("thermal sensor"));
        assert!(plan.rationale.contains("shed to 0"));
        assert!(plan.rationale.contains("Lane A"));
    }

    #[test]
    fn resource_rebalance_unavailable_memory_sheds_and_recommends_trim() {
        let plan = compute_resource_rebalance_with_state(
            SensorState::Available(60_000),
            SensorState::Unavailable,
            0,
        );
        assert!(plan.lane_a_protected);
        assert_eq!(plan.posture, "SENSOR_UNAVAILABLE");
        assert_eq!(plan.lane_b_max_jobs, 0);
        assert_eq!(plan.indexer_pacing_ms, PACING_CLAMP_MS);
        assert!(plan.thermal_available);
        assert!(!plan.mem_available);
        assert!(plan.cache_trim_recommended);
        assert_eq!(
            plan.host_mem_avail_pct, UNAVAILABLE_MEM_PCT_SENTINEL,
            "invalid sentinel only, never a reading"
        );
        assert_ne!(plan.host_mem_avail_pct, 100);
        assert!(plan.rationale.contains("memory sensor"));

        let both = compute_resource_rebalance_with_state(
            SensorState::Unavailable,
            SensorState::Unavailable,
            5,
        );
        assert_eq!(both.posture, "SENSOR_UNAVAILABLE");
        assert_eq!(both.lane_b_max_jobs, 0);
        assert!(both.rationale.contains("thermal and memory sensors"));
        assert!(both.lane_a_protected);
    }

    #[test]
    fn compatibility_wrappers_fail_closed_only_when_probe_unavailable() {
        let thermal = read_live_thermal_state();
        let thermal_compat = read_live_thermal_milli_c();
        match thermal {
            SensorState::Available(milli) => assert_eq!(thermal_compat, milli),
            SensorState::Unavailable => {
                assert_eq!(thermal_compat, COMPAT_THERMAL_UNAVAILABLE_MILLI_C);
                assert_eq!(thermal_compat, THERMAL_CLAMP_MILLI);
            }
        }

        let mem = read_live_mem_state();
        let mem_compat = read_live_mem_avail_pct();
        match mem {
            SensorState::Available(pct) => assert_eq!(mem_compat, pct),
            SensorState::Unavailable => assert_eq!(mem_compat, COMPAT_MEM_UNAVAILABLE_PCT),
        }
    }

    #[test]
    fn shared_hardware_policy_boundaries_and_hysteresis_are_unified() {
        assert_eq!(THERMAL_CLAMP_MILLI, 84_000);
        assert_eq!(THERMAL_CLAMP_EXIT_MILLI, 80_000);
        assert_eq!(MEMORY_GUARD_PCT, 20);
        assert_eq!(MEMORY_GUARD_EXIT_PCT, 28);
        assert_eq!(
            THERMAL_CLAMP_MILLI,
            HARDWARE_POLICY.thermal_clamp_enter_milli_c
        );
        assert_eq!(
            MEMORY_GUARD_PCT,
            HARDWARE_POLICY.memory_guard_enter_pct
        );

        // Below the enter threshold no clamp; at/above it clamp.
        assert!(!thermal_clamp_engaged(83_999, false));
        assert!(thermal_clamp_engaged(84_000, false));
        // Once latched, the clamp holds through the hysteresis band to 80.0 C.
        assert!(thermal_clamp_engaged(84_000, true));
        assert!(thermal_clamp_engaged(80_000, true));
        assert!(!thermal_clamp_engaged(79_999, true));

        assert!(!memory_guard_engaged(20, false));
        // Once guarded, memory pressure stays latched below the 28% exit threshold.
        assert!(memory_guard_engaged(19, true));
        assert!(memory_guard_engaged(20, true));
        assert!(memory_guard_engaged(19, false));
        assert!(memory_guard_engaged(27, true));
        assert!(!memory_guard_engaged(28, true));

        // Fresh stateless calls apply enter thresholds only: 83.999 C is not
        // clamped, but 20% memory is still in the <25% cache-trim warm band.
        let just_cool = compute_resource_rebalance(83_999, 20, 0);
        assert_eq!(just_cool.posture, "ADAPTIVE_PACE");
        assert_eq!(just_cool.lane_b_max_jobs, 2);
        assert_eq!(just_cool.indexer_pacing_ms, PACING_WARM_MS);
        let at_clamp = compute_resource_rebalance(84_000, 20, 0);
        assert_eq!(at_clamp.posture, "THERMAL_CLAMP");
        assert_eq!(at_clamp.lane_b_max_jobs, 1);
        // 20% is not below the 20% guard entry, but remains <25% warm pacing.
        let at_guard = compute_resource_rebalance(55_000, 20, 0);
        assert_eq!(at_guard.posture, "ADAPTIVE_PACE");
        assert_eq!(at_guard.lane_b_max_jobs, 2);
        let below_guard = compute_resource_rebalance(55_000, 19, 0);
        assert_eq!(below_guard.posture, "MEMORY_GUARD");
        assert_eq!(below_guard.lane_b_max_jobs, 1);
    }

    #[test]
    fn kinematics_hysteresis_state_matches_shared_policy_band() {
        // Thermal: fresh entry at 84.0 C, latched hold through 80.0 C, release at 79.999 C.
        let mut latch = ResourceRebalanceLatch::new();
        let fresh_cool =
            latch.observe(SensorState::Available(83_999), SensorState::Available(60), 0);
        assert!(!latch.thermal_clamped);
        assert_eq!(fresh_cool.posture, "ADAPTIVE_PACE");
        assert_eq!(fresh_cool.lane_b_max_jobs, 2);

        let entered =
            latch.observe(SensorState::Available(84_000), SensorState::Available(60), 0);
        assert!(latch.thermal_clamped);
        assert_eq!(entered.posture, "THERMAL_CLAMP");
        assert_eq!(entered.lane_b_max_jobs, 1);
        assert_eq!(entered.indexer_pacing_ms, PACING_CLAMP_MS);

        let held = latch.observe(SensorState::Available(80_000), SensorState::Available(60), 0);
        assert!(latch.thermal_clamped, "clamp holds at 80.0 C");
        assert_eq!(held.posture, "THERMAL_CLAMP");
        assert_eq!(held.lane_b_max_jobs, 1);
        assert_eq!(held.thermal_c_milli, 80_000);

        let released =
            latch.observe(SensorState::Available(79_999), SensorState::Available(60), 0);
        assert!(!latch.thermal_clamped, "clamp releases below 80.0 C");
        assert_eq!(released.posture, "ADAPTIVE_PACE");
        assert_eq!(released.lane_b_max_jobs, 2);
        assert_eq!(released.indexer_pacing_ms, PACING_WARM_MS);

        let reentry_blocked =
            latch.observe(SensorState::Available(83_999), SensorState::Available(60), 0);
        assert!(!latch.thermal_clamped, "re-entry requires 84.0 C");
        assert_eq!(reentry_blocked.posture, "ADAPTIVE_PACE");
        assert_eq!(reentry_blocked.lane_b_max_jobs, 2);

        // Memory: fresh entry at 19%, latched hold through 27%, release at 28%.
        let mut latch = ResourceRebalanceLatch::new();
        let at_enter =
            latch.observe(SensorState::Available(55_000), SensorState::Available(20), 0);
        assert!(!latch.memory_guarded);
        assert_eq!(at_enter.posture, "ADAPTIVE_PACE");
        assert_eq!(at_enter.lane_b_max_jobs, 2);

        let entered =
            latch.observe(SensorState::Available(55_000), SensorState::Available(19), 0);
        assert!(latch.memory_guarded);
        assert_eq!(entered.posture, "MEMORY_GUARD");
        assert_eq!(entered.lane_b_max_jobs, 1);

        let held =
            latch.observe(SensorState::Available(55_000), SensorState::Available(27), 0);
        assert!(latch.memory_guarded, "guard holds through 27%");
        assert_eq!(held.posture, "MEMORY_GUARD");
        assert_eq!(held.lane_b_max_jobs, 1);
        assert_eq!(held.host_mem_avail_pct, 27);

        let released =
            latch.observe(SensorState::Available(55_000), SensorState::Available(28), 0);
        assert!(!latch.memory_guarded, "guard releases at 28%");
        assert_eq!(released.posture, "NOMINAL");
        assert_eq!(released.lane_b_max_jobs, 2);
        assert_eq!(released.indexer_pacing_ms, PACING_NOMINAL_MS);

        // Pure function returns the same latch transition without hidden state.
        let (pure_plan, pure_next) = compute_resource_rebalance_with_hysteresis(
            SensorState::Available(55_000),
            SensorState::Available(27),
            0,
            ResourceRebalanceLatch {
                thermal_clamped: false,
                memory_guarded: true,
            },
        );
        assert_eq!(pure_plan.posture, "MEMORY_GUARD");
        assert_eq!(pure_plan.lane_b_max_jobs, 1);
        assert!(pure_next.memory_guarded);
        assert!(!pure_next.thermal_clamped);
    }

    #[test]
    fn kinematics_unavailable_sensor_preserves_latch_without_fabrication() {
        let mut latch = ResourceRebalanceLatch::new();
        let entered =
            latch.observe(SensorState::Available(84_000), SensorState::Available(60), 0);
        assert_eq!(entered.posture, "THERMAL_CLAMP");
        assert!(latch.thermal_clamped);
        let shed = latch.observe(SensorState::Unavailable, SensorState::Available(60), 0);
        assert_eq!(shed.posture, "SENSOR_UNAVAILABLE");
        assert_eq!(shed.lane_b_max_jobs, 0);
        assert!(latch.thermal_clamped, "thermal latch preserved across dropout");
        let resumed =
            latch.observe(SensorState::Available(82_000), SensorState::Available(60), 0);
        assert!(latch.thermal_clamped);
        assert_eq!(resumed.posture, "THERMAL_CLAMP");
        assert_eq!(resumed.lane_b_max_jobs, 1);
        assert_eq!(resumed.thermal_c_milli, 82_000);

        let mut latch = ResourceRebalanceLatch::new();
        let entered =
            latch.observe(SensorState::Available(55_000), SensorState::Available(19), 0);
        assert_eq!(entered.posture, "MEMORY_GUARD");
        assert!(latch.memory_guarded);
        let shed = latch.observe(SensorState::Available(55_000), SensorState::Unavailable, 0);
        assert_eq!(shed.posture, "SENSOR_UNAVAILABLE");
        assert_eq!(shed.lane_b_max_jobs, 0);
        assert!(shed.cache_trim_recommended);
        assert!(latch.memory_guarded, "memory latch preserved across dropout");
        let resumed =
            latch.observe(SensorState::Available(55_000), SensorState::Available(27), 0);
        assert!(latch.memory_guarded);
        assert_eq!(resumed.posture, "MEMORY_GUARD");
        assert_eq!(resumed.lane_b_max_jobs, 1);
        assert_eq!(resumed.host_mem_avail_pct, 27);
    }

    #[test]
    fn unavailable_numeric_sentinels_never_compare_as_healthy() {
        assert_eq!(
            UNAVAILABLE_THERMAL_MILLI_SENTINEL, THERMAL_CLAMP_MILLI,
            "legacy thermal sentinel must clamp numeric-only consumers"
        );
        assert!(
            UNAVAILABLE_THERMAL_MILLI_SENTINEL >= THERMAL_CLAMP_MILLI,
            "legacy thermal sentinel must not read as cool"
        );
        assert_eq!(
            UNAVAILABLE_MEM_PCT_SENTINEL, 0,
            "legacy memory sentinel must trigger the memory guard"
        );
        assert!(
            UNAVAILABLE_MEM_PCT_SENTINEL < MEMORY_GUARD_PCT,
            "legacy memory sentinel must not read as plenty of headroom"
        );

        let both = compute_resource_rebalance_with_state(
            SensorState::Unavailable,
            SensorState::Unavailable,
            0,
        );
        assert_eq!(both.thermal_c_milli, UNAVAILABLE_THERMAL_MILLI_SENTINEL);
        assert_eq!(both.host_mem_avail_pct, UNAVAILABLE_MEM_PCT_SENTINEL);
        assert_eq!(both.posture, "SENSOR_UNAVAILABLE");
        assert_eq!(both.lane_b_max_jobs, 0);
        assert_eq!(both.thermal_state, SensorState::Unavailable);
        assert_eq!(both.mem_state, SensorState::Unavailable);
    }

    #[test]
    fn firmware_profile_flips_slot_and_tightens_ring2_on_containment() {
        let contained = synthesize_adaptive_firmware_profile(
            "qemu-x86.1",
            0,
            2,
            false,
            50_000,
            "post containment",
        )
        .expect("valid profile");
        assert_eq!(contained.chosen_slot, 1);
        assert_eq!(contained.cap_mask, 0x03);
        assert_eq!(contained.cap_mask & OSS_CAP_PRIV_FORBIDDEN, 0);
        assert!(contained.cap_mask <= OSS_CAP_RING2_SAFE_MAX);
        assert_eq!(contained.duty_cycle_pct, 50);
        assert!(contained.adapted_payload.contains("cap_mask=0x03"));
        assert!(contained.adapted_payload.contains("slot=1"));

        let rolled_back =
            synthesize_adaptive_firmware_profile("qemu-x86.1", 1, 0, true, 50_000, "")
                .expect("valid profile");
        assert_eq!(rolled_back.chosen_slot, 0, "rollback must flip the slot");
        assert_eq!(rolled_back.cap_mask, 0x07);
        assert_eq!(rolled_back.duty_cycle_pct, 50);
        assert_eq!(rolled_back.cap_mask & OSS_CAP_PRIV_FORBIDDEN, 0);
    }

    #[test]
    fn firmware_profile_thermal_clamp_lowers_duty_cycle() {
        let hot = synthesize_adaptive_firmware_profile("node.a", 0, 0, false, 84_000, "hot")
            .expect("valid profile");
        assert_eq!(hot.chosen_slot, 0);
        assert_eq!(hot.cap_mask, 0x07);
        assert_eq!(hot.duty_cycle_pct, 70);
        let nominal = synthesize_adaptive_firmware_profile("node.a", 0, 0, false, 40_000, "ok")
            .expect("valid profile");
        assert_eq!(nominal.duty_cycle_pct, 100);
        // Never grant privileged bits even when asked through the note.
        assert!(hot.cap_mask & (OSS_CAP_OTA_COMMIT | OSS_CAP_RING0_HALT) == 0);
    }

    #[test]
    fn firmware_profile_rejects_invalid_target_fail_closed() {
        let too_long = "x".repeat(MAX_TARGET_ID + 1);
        for bad in [
            "",
            "has space",
            "slash/bad",
            "semi;colon",
            too_long.as_str(),
        ] {
            let err = synthesize_adaptive_firmware_profile(bad, 0, 0, false, 0, "")
                .expect_err("invalid target must be rejected");
            assert!(err.0.contains("INVALID_ARGUMENT"));
        }
        let slot_err = synthesize_adaptive_firmware_profile("ok.id-1", 2, 0, false, 0, "")
            .expect_err("invalid slot must be rejected");
        assert!(slot_err.0.contains("INVALID_ARGUMENT"));
    }

    #[test]
    fn kinematic_ledger_records_lists_and_seals() {
        let root = scratch();
        initialize_kinematic_ledger_store(&root).expect("provision kinematic ledger");
        let rec = record_kinematic_execution(
            &root,
            "akp.resource.rebalance",
            "Compute",
            "worker-3",
            true,
            "posture=NOMINAL",
            "posture=ADAPTIVE_PACE",
            "APPLIED",
            "paced indexer",
        )
        .expect("record execution");
        assert_eq!(rec.entry_mac.len(), 64);
        assert!(rec.entry_mac.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(rec.rollback_token.len(), 64);
        assert_eq!(rec.pre_state_blake3, blake3_hex(b"posture=NOMINAL"));
        assert_eq!(rec.post_state_blake3, blake3_hex(b"posture=ADAPTIVE_PACE"));

        let rec2 = record_kinematic_execution(
            &root,
            "akp.firmware.adapt",
            "Firmware",
            "worker-3",
            false,
            "cap_mask=0x07",
            "cap_mask=0x03",
            "ADAPTED",
            "containment tightened Ring-2",
        )
        .expect("record second execution");
        assert!(rec2.rollback_token.is_empty());
        assert_ne!(rec.exec_id, rec2.exec_id);

        let snapshot = list_kinematic_executions(&root, 10).expect("list executions");
        assert_eq!(snapshot.total_executions, 2);
        assert_eq!(snapshot.records.len(), 2);
        assert_eq!(snapshot.records[0], rec2, "most recent first");
        assert_eq!(snapshot.records[1], rec);
        assert_eq!(snapshot.anchor_mac.len(), 64);

        let limited = list_kinematic_executions(&root, 1).expect("limited list");
        assert_eq!(limited.total_executions, 2);
        assert_eq!(limited.records.len(), 1);
        assert_eq!(limited.records[0], rec2);
    }

    #[test]
    fn kinematic_ledger_tamper_and_transplant_fail_closed() {
        let ws_a = scratch();
        initialize_kinematic_ledger_store(&ws_a).expect("provision workspace A ledger");
        record_kinematic_execution(
            &ws_a,
            "akp.security.contain",
            "Security",
            "worker-3",
            true,
            "contained=0",
            "contained=1",
            "APPLIED",
            "contained rogue task",
        )
        .expect("record in workspace A");

        // Direct SQLite tampering of the MAC chain must fail closed.
        let db = rusqlite::Connection::open(ws_a.join(".wright/oss_kinematics.db"))
            .expect("open ledger DB");
        assert_eq!(
            db.execute("UPDATE events SET entry_mac='corrupt'", [])
                .expect("tamper row"),
            1
        );
        drop(db);
        let tamper_err = list_kinematic_executions(&ws_a, 10).expect_err("tamper must fail");
        assert!(tamper_err.0.contains("INTEGRITY_ERROR"));

        // Cross-workspace transplant of the (.db, .anchor) pair must fail closed.
        let ws_b = scratch();
        let ws_c = scratch();
        initialize_kinematic_ledger_store(&ws_b).expect("provision workspace B ledger");
        initialize_kinematic_ledger_store(&ws_c).expect("provision workspace C ledger");
        record_kinematic_execution(
            &ws_c,
            "akp.workspace.reindex",
            "Workspace",
            "worker-3",
            false,
            "index=stale",
            "index=fresh",
            "APPLIED",
            "reindexed workspace",
        )
        .expect("record in workspace C");
        let target_dir = ws_b.join(".wright");
        fs::create_dir_all(&target_dir).expect("create transplant dir");
        fs::set_permissions(&target_dir, fs::Permissions::from_mode(0o700))
            .expect("harden transplant dir");
        for name in ["oss_kinematics.db", "oss_kinematics.anchor"] {
            let dst = target_dir.join(name);
            fs::copy(ws_c.join(".wright").join(name), &dst).expect("copy ledger file");
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o600))
                .expect("harden transplanted file");
        }
        let transplant_err =
            list_kinematic_executions(&ws_b, 10).expect_err("transplant must fail");
        assert!(transplant_err.0.contains("INTEGRITY_ERROR"));
    }

    #[test]
    fn legacy_rb_rollback_token_ledger_replays_with_mac_intact() {
        use crate::flight_recorder::journal::{self, Stream};
        use crate::maia_ir::sealed::Signer;

        #[derive(Default)]
        struct LegacyLedgerWriter;
        impl Stream for LegacyLedgerWriter {
            const NAME: &'static str = "oss_kinematics";
            const LIMIT: u64 = 32_768;
            fn apply(
                &mut self,
                _signer: &Signer,
                _seq: u64,
                kind: &str,
                fields: &[&str],
            ) -> Result<(), Error> {
                if kind == "exec" && fields.len() == 11 {
                    Ok(())
                } else {
                    Err(invalid("bad legacy event"))
                }
            }
        }

        let root = scratch();
        initialize_kinematic_ledger_store(&root).expect("provision legacy ledger");
        let pre = blake3_hex(b"posture=NOMINAL");
        let post = blake3_hex(b"posture=ADAPTIVE_PACE");
        let fields = [
            "kin_1_ff238c88",
            "workspace.evolve_layout",
            "Workspace",
            "local-operator",
            "true",
            "rb_00da954522492ed8",
            &pre,
            &post,
            "APPLIED",
            "legacy compact rollback token",
            "1797408731662",
        ];
        journal::update::<LegacyLedgerWriter, _>(&root, |edit| {
            edit.append("exec", &fields)?;
            Ok(())
        })
        .expect("write authenticated legacy record");

        let snap = list_kinematic_executions(&root, 10).expect("legacy ledger must replay");
        assert_eq!(snap.total_executions, 1);
        assert_eq!(snap.records[0].rollback_token, "rb_00da954522492ed8");
        assert_eq!(snap.records[0].entry_mac.len(), 64);

        // Any other malformed rollback token still fails the reducer.
        for bad in ["rb_00DA954522492ED8", "rb_1234", "digest", &"z".repeat(64)] {
            let root_bad = scratch();
            initialize_kinematic_ledger_store(&root_bad).expect("provision bad-token ledger");
            let bad_fields = [
                "kin_bad_1",
                "workspace.evolve_layout",
                "Workspace",
                "local-operator",
                "true",
                bad,
                &pre,
                &post,
                "APPLIED",
                "bad token",
                "1797408731662",
            ];
            journal::update::<LegacyLedgerWriter, _>(&root_bad, |edit| {
                edit.append("exec", &bad_fields)?;
                Ok(())
            })
            .expect("write bad-token record");
            let err = list_kinematic_executions(&root_bad, 10).expect_err("bad token must reject");
            assert!(err.0.contains("INTEGRITY_ERROR"));
        }
    }

    #[test]
    fn kinematic_ledger_missing_store_fails_closed_until_explicitly_provisioned() {
        let root = scratch();
        let read_err = list_kinematic_executions(&root, 10).expect_err("unprovisioned read");
        assert!(read_err.0.contains("INTEGRITY_ERROR"));
        assert!(read_err.0.contains("uninitialized sealed store"));
        let write_err = record_kinematic_execution(
            &root,
            "akp.security.contain",
            "Security",
            "worker-3",
            true,
            "contained=0",
            "contained=1",
            "APPLIED",
            "must not implicitly provision",
        )
        .expect_err("unprovisioned write");
        assert!(write_err.0.contains("INTEGRITY_ERROR"));
        assert!(
            !root.join(".wright/oss_kinematics.db").exists(),
            "runtime write must not create a missing store"
        );

        initialize_kinematic_ledger_store(&root).expect("explicit provisioning");
        let snapshot = list_kinematic_executions(&root, 10).expect("provisioned read");
        assert_eq!(snapshot.total_executions, 0);
        assert!(snapshot.records.is_empty());
    }
}
