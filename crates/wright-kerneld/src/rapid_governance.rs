//! Rapid Resource Governance policy core for the Wright MDE kernel.
//!
//! This module is a pure, deterministic, allocation-free decision function over a
//! `PressureSnapshot`. It has no dependencies outside `core`/`std` and is designed to
//! be compiled standalone for unit verification:
//!
//! ```text
//! rustc --test --edition=2024 -o /tmp/rapid_gov_test rapid_governance.rs
//! ```
//!
//! Design invariants:
//!
//! 1. `OperatorLaneA` is never throttled, deferred, or reduced. It always keeps its
//!    reserved concurrency cap and 100% quota, regardless of pressure, breaker state,
//!    compute-slot saturation, kill switch, or immune lockdown.
//! 2. `HeavyComputeB` concurrency is hard-capped at `<= 2` in every state.
//! 3. Kill switch and immune lockdown fail closed: the circuit breaker opens, all
//!    non-operator lanes (`B`, `C`, `D`) are denied/deferred, and the plan reports
//!    `fail_closed = true`.
//! 4. The thermal clamp engages at `>= 88_000` milli-Celsius (`88 C`) and only releases
//!    below `84_000` milli-Celsius, with a secondary warning tier for early slope/temperature
//!    throttling that cannot engage the hard clamp below `88 C`.
//! 5. Memory pressure uses percentage and absolute-byte thresholds with explicit
//!    enter/exit hysteresis so readings hovering near a boundary do not oscillate.
//! 6. Queue, p99 RPC latency, and backpressure signals are latched with hysteresis.
//! 7. The circuit breaker is a deterministic `Closed -> Open -> HalfOpen -> Closed`
//!    state machine driven by caller-supplied monotonic nanoseconds. No wall clock or
//!    sleep is used. A fault during `HalfOpen` re-opens the breaker with a fresh cooldown.
//! 8. No heap allocation occurs on the decision path: all inputs, state, and outputs are
//!    fixed-size `Copy` values.
//!
//! Determinism digest:
//!
//! Plans carry a 64-bit FNV-1a checksum over canonical fields. FNV-1a is a stable,
//! non-cryptographic checksum included solely for deterministic receipts and change
//! detection. It is explicitly *not* BLAKE3, SHA-2, or any cryptographic primitive and
//! must not be used for authentication or tamper resistance.

/// Maximum concurrency cap for the operator interactive lane. Never reduced by governance.
pub const LANE_A_CONCURRENCY_CAP: u32 = 4;

/// Absolute maximum concurrency cap for heavy compute regardless of pressure state.
pub const LANE_B_MAX_CONCURRENCY_CAP: u32 = 2;

/// Normal-state concurrency cap for background work (before compute-slot clamping).
pub const LANE_C_NORMAL_CONCURRENCY_CAP: u32 = 4;

/// Normal-state concurrency cap for quarantined work (before compute-slot clamping).
pub const LANE_D_NORMAL_CONCURRENCY_CAP: u32 = 1;

/// Thermal reading at or above which the hard thermal clamp engages (milli-Celsius).
pub const THERMAL_CLAMP_ENTER_MILLIC: i32 = 88_000;

/// Hard thermal clamp releases only strictly below this reading (milli-Celsius).
pub const THERMAL_CLAMP_EXIT_MILLIC: i32 = 84_000;

/// Thermal warning tier entry temperature (milli-Celsius).
pub const THERMAL_WARN_ENTER_MILLIC: i32 = 82_000;

/// Thermal warning tier exit temperature (milli-Celsius); requires slope exit too.
pub const THERMAL_WARN_EXIT_MILLIC: i32 = 79_000;

/// Thermal slope at or above which the predictive warning tier can engage (milli-C/s).
pub const THERMAL_WARN_SLOPE_ENTER_MILLIC_PER_S: i32 = 3_000;

/// Minimum temperature for the slope-driven warning entry (milli-Celsius).
pub const THERMAL_WARN_SLOPE_MIN_TEMP_MILLIC: i32 = 78_000;

/// Thermal slope at or below which the slope part of the warning tier can clear.
pub const THERMAL_WARN_SLOPE_EXIT_MILLIC_PER_S: i32 = 1_000;

/// Available memory percentage at or below which pressure enters.
pub const MEM_PRESSURE_ENTER_PCT: u32 = 12;

/// Available memory percentage at or above which pressure can clear (with bytes clear).
pub const MEM_PRESSURE_EXIT_PCT: u32 = 18;

/// Available memory percentage at or below which critical pressure enters.
pub const MEM_CRITICAL_ENTER_PCT: u32 = 6;

/// Available memory percentage at or above which critical pressure can clear (with bytes clear).
pub const MEM_CRITICAL_EXIT_PCT: u32 = 10;

/// One mebibyte in bytes.
pub const MIB: u64 = 1024 * 1024;

/// Available memory bytes at or below which pressure enters (512 MiB).
pub const MEM_PRESSURE_ENTER_BYTES: u64 = 512 * MIB;

/// Available memory bytes at or above which pressure can clear (640 MiB).
pub const MEM_PRESSURE_EXIT_BYTES: u64 = 640 * MIB;

/// Available memory bytes at or below which critical pressure enters (192 MiB).
pub const MEM_CRITICAL_ENTER_BYTES: u64 = 192 * MIB;

/// Available memory bytes at or above which critical pressure can clear (256 MiB).
pub const MEM_CRITICAL_EXIT_BYTES: u64 = 256 * MIB;

/// Queue depth at or above which queue pressure enters.
pub const QUEUE_PRESSURE_ENTER_DEPTH: u32 = 64;

/// Queue depth at or below which queue pressure clears.
pub const QUEUE_PRESSURE_EXIT_DEPTH: u32 = 32;

/// Recent p99 RPC latency at or above which latency pressure enters (25 ms in nanoseconds).
pub const RPC_P99_PRESSURE_ENTER_NS: u64 = 25_000_000;

/// Recent p99 RPC latency at or below which latency pressure clears (10 ms in nanoseconds).
pub const RPC_P99_PRESSURE_EXIT_NS: u64 = 10_000_000;

/// Backpressure count at or above which backpressure enters.
pub const BACKPRESSURE_ENTER_COUNT: u32 = 4;

/// Backpressure count at or below which backpressure clears.
pub const BACKPRESSURE_EXIT_COUNT: u32 = 1;

/// Open-circuit cooldown duration in nanoseconds (2 seconds).
pub const BREAKER_COOLDOWN_NS: u64 = 2_000_000_000;

/// Stable observation window for a half-open circuit before closing (1 second).
pub const HALF_OPEN_STABLE_NS: u64 = 1_000_000_000;

/// FNV-1a 64-bit offset basis.
const FNV1A64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64-bit prime.
const FNV1A64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Lane classes governed by rapid resource governance.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LaneClass {
    /// Operator interactive lane: never throttled or deferred.
    OperatorLaneA = 0,
    /// Heavy compute lane: hard concurrency ceiling of `2`.
    HeavyComputeB = 1,
    /// Background lane: first to throttle/defer.
    BackgroundC = 2,
    /// Quarantine lane: admitted only in nominal state.
    QuarantineD = 3,
}

impl LaneClass {
    /// Stable numeric tag used for deterministic checksums.
    pub const fn tag(self) -> u8 {
        self as u8
    }
}

/// Aggregate pressure tier derived from latched thermal, memory, queue, latency,
/// backpressure, kill-switch, and immune-lockdown state.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PressureLevel {
    /// No active pressure signals.
    Nominal = 0,
    /// Exactly one elevated pressure signal is latched.
    Elevated = 1,
    /// Two or more elevated pressure signals are latched, or a half-open probe fault.
    High = 2,
    /// Hard clamp, critical memory, kill switch, or immune lockdown.
    Critical = 3,
}

impl PressureLevel {
    /// Stable numeric tag used for deterministic checksums.
    pub const fn tag(self) -> u8 {
        self as u8
    }
}

/// Memory pressure tier with independent enter/exit hysteresis thresholds.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MemoryTier {
    /// Normal available memory.
    Normal = 0,
    /// Low-memory throttle tier.
    Pressure = 1,
    /// Critical-memory fail-closed tier.
    Critical = 2,
}

impl MemoryTier {
    /// Stable numeric tag used for deterministic checksums.
    pub const fn tag(self) -> u8 {
        self as u8
    }
}

/// Circuit breaker state for heavy/background/quarantine admission.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CircuitBreakerState {
    /// Normal admission under current pressure tier.
    Closed = 0,
    /// Fail-closed: non-operator lanes denied until cooldown elapses.
    Open = 1,
    /// Cooldown elapsed: a single probe slot is allowed and stability is observed.
    HalfOpen = 2,
}

impl CircuitBreakerState {
    /// Stable numeric tag used for deterministic checksums.
    pub const fn tag(self) -> u8 {
        self as u8
    }
}

/// Input pressure snapshot for one governance tick.
///
/// All time values are caller-supplied monotonic nanoseconds. Using caller-supplied time
/// keeps decisions deterministic and testable without sleeping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PressureSnapshot {
    /// Monotonic timestamp for this decision tick in nanoseconds.
    pub now_ns: u64,
    /// Thermal reading in milli-Celsius.
    pub thermal_temp_millic: i32,
    /// Thermal slope in milli-Celsius per second (positive means heating).
    pub thermal_slope_millic_per_s: i32,
    /// Available memory as a percentage (values above 100 are clamped to 100).
    pub mem_avail_pct: u32,
    /// Available memory in bytes.
    pub mem_avail_bytes: u64,
    /// Current pending work / queue depth.
    pub queue_depth: u32,
    /// Recent p99 RPC latency in nanoseconds.
    pub p99_rpc_latency_ns: u64,
    /// Active heavy compute slots.
    pub active_compute_slots: u32,
    /// Maximum configured heavy compute slots.
    pub max_compute_slots: u32,
    /// Backpressure event count.
    pub backpressure_count: u32,
    /// Explicit operator/security kill switch.
    pub kill_switch: bool,
    /// Immune system lockdown flag.
    pub immune_lockdown: bool,
}

impl PressureSnapshot {
    /// Construct a healthy, nominal snapshot at the given monotonic timestamp.
    pub const fn healthy(now_ns: u64) -> Self {
        Self {
            now_ns,
            thermal_temp_millic: 60_000,
            thermal_slope_millic_per_s: 0,
            mem_avail_pct: 80,
            mem_avail_bytes: 8 * 1024 * MIB,
            queue_depth: 0,
            p99_rpc_latency_ns: 1_000_000,
            active_compute_slots: 0,
            max_compute_slots: 4,
            backpressure_count: 0,
            kill_switch: false,
            immune_lockdown: false,
        }
    }
}

impl Default for PressureSnapshot {
    fn default() -> Self {
        Self::healthy(0)
    }
}

/// Admission decision and budget for a single lane class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaneDecision {
    /// Lane class this decision applies to.
    pub lane: LaneClass,
    /// Whether new work may be admitted in this tick.
    pub admitted: bool,
    /// Whether work must be deferred/retried (`!admitted`).
    pub deferred: bool,
    /// Whether the lane is restricted by pressure, breaker state, or denial.
    pub throttled: bool,
    /// Maximum concurrent work units permitted in this tick.
    pub concurrency_cap: u32,
    /// Relative quota percentage granted in this tick (`0` when not admitted).
    pub quota_pct: u8,
}

/// Complete deterministic governance decision for one tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RapidGovernancePlan {
    /// Monotonic decision tick (1-based, saturating).
    pub tick: u64,
    /// Operator interactive lane decision (never throttled).
    pub lane_a: LaneDecision,
    /// Heavy compute lane decision (hard cap `<= 2`).
    pub lane_b: LaneDecision,
    /// Background lane decision.
    pub lane_c: LaneDecision,
    /// Quarantine lane decision.
    pub lane_d: LaneDecision,
    /// Free heavy-compute slots computed from `max - active` (saturating).
    pub available_compute_slots: u32,
    /// Aggregate pressure tier for this tick.
    pub pressure_level: PressureLevel,
    /// Whether the hard thermal clamp is active.
    pub thermal_clamped: bool,
    /// Whether the thermal warning tier is active (includes clamped state).
    pub thermal_warned: bool,
    /// Latched memory pressure tier.
    pub mem_tier: MemoryTier,
    /// Latched queue-pressure flag.
    pub queue_pressured: bool,
    /// Latched p99 RPC latency-pressure flag.
    pub rpc_pressured: bool,
    /// Latched backpressure flag.
    pub backpressure_pressured: bool,
    /// Circuit breaker state after this tick.
    pub circuit_state: CircuitBreakerState,
    /// Remaining open cooldown in nanoseconds (`0` when not `Open`).
    pub cooldown_remaining_ns: u64,
    /// Total number of transitions into `Open` since governor creation.
    pub breaker_trips_total: u64,
    /// Whether non-operator admission is fail-closed this tick.
    pub fail_closed: bool,
    /// Whether the explicit kill switch is active in this tick.
    pub kill_switch_active: bool,
    /// Whether immune lockdown is active in this tick.
    pub immune_lockdown_active: bool,
    /// Deterministic FNV-1a 64-bit checksum of all fields above (non-cryptographic).
    pub plan_checksum_fnv1a64: u64,
}

impl RapidGovernancePlan {
    /// Recompute and compare the deterministic checksum for this plan.
    pub fn checksum_valid(&self) -> bool {
        self.plan_checksum_fnv1a64 == plan_checksum_fnv1a64(self)
    }
}

/// Stateful but bounded, allocation-free governor carrying hysteresis and breaker state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RapidGovernor {
    tick: u64,
    thermal_clamped: bool,
    thermal_warned: bool,
    mem_tier: MemoryTier,
    queue_pressured: bool,
    rpc_pressured: bool,
    backpressure_pressured: bool,
    breaker_state: CircuitBreakerState,
    cooldown_until_ns: u64,
    half_open_until_ns: u64,
    breaker_trips_total: u64,
}

impl RapidGovernor {
    /// Create a fresh governor in nominal/clamped-safe initial state.
    pub const fn new() -> Self {
        Self {
            tick: 0,
            thermal_clamped: false,
            thermal_warned: false,
            mem_tier: MemoryTier::Normal,
            queue_pressured: false,
            rpc_pressured: false,
            backpressure_pressured: false,
            breaker_state: CircuitBreakerState::Closed,
            cooldown_until_ns: 0,
            half_open_until_ns: 0,
            breaker_trips_total: 0,
        }
    }

    /// Evaluate one governance tick against a pressure snapshot.
    ///
    /// This function performs no heap allocation, no I/O, and no wall-clock reads.
    /// Identical initial state plus identical snapshot sequences always produce
    /// identical plans.
    #[inline]
    pub fn decide(&mut self, snap: &PressureSnapshot) -> RapidGovernancePlan {
        self.tick = self.tick.saturating_add(1);

        // --- Thermal state with hysteresis ---
        if self.thermal_clamped {
            if snap.thermal_temp_millic < THERMAL_CLAMP_EXIT_MILLIC {
                self.thermal_clamped = false;
            }
        } else if snap.thermal_temp_millic >= THERMAL_CLAMP_ENTER_MILLIC {
            self.thermal_clamped = true;
        }

        if self.thermal_clamped {
            self.thermal_warned = true;
        } else if self.thermal_warned {
            if snap.thermal_temp_millic <= THERMAL_WARN_EXIT_MILLIC
                && snap.thermal_slope_millic_per_s <= THERMAL_WARN_SLOPE_EXIT_MILLIC_PER_S
            {
                self.thermal_warned = false;
            }
        } else if snap.thermal_temp_millic >= THERMAL_WARN_ENTER_MILLIC
            || (snap.thermal_temp_millic >= THERMAL_WARN_SLOPE_MIN_TEMP_MILLIC
                && snap.thermal_slope_millic_per_s >= THERMAL_WARN_SLOPE_ENTER_MILLIC_PER_S)
        {
            self.thermal_warned = true;
        }

        // --- Memory tier with enter/exit hysteresis on percent and bytes ---
        let mem_pct = snap.mem_avail_pct.min(100);
        let mem_bytes = snap.mem_avail_bytes;
        let mem_critical_in = mem_pct <= MEM_CRITICAL_ENTER_PCT
            || mem_bytes <= MEM_CRITICAL_ENTER_BYTES;
        let mem_critical_cleared = mem_pct >= MEM_CRITICAL_EXIT_PCT
            && mem_bytes >= MEM_CRITICAL_EXIT_BYTES;
        let mem_pressure_in =
            mem_pct <= MEM_PRESSURE_ENTER_PCT || mem_bytes <= MEM_PRESSURE_ENTER_BYTES;
        let mem_pressure_cleared =
            mem_pct >= MEM_PRESSURE_EXIT_PCT && mem_bytes >= MEM_PRESSURE_EXIT_BYTES;

        self.mem_tier = match self.mem_tier {
            MemoryTier::Normal => {
                if mem_critical_in {
                    MemoryTier::Critical
                } else if mem_pressure_in {
                    MemoryTier::Pressure
                } else {
                    MemoryTier::Normal
                }
            }
            MemoryTier::Pressure => {
                if mem_critical_in {
                    MemoryTier::Critical
                } else if mem_pressure_cleared {
                    MemoryTier::Normal
                } else {
                    MemoryTier::Pressure
                }
            }
            MemoryTier::Critical => {
                if !mem_critical_cleared {
                    MemoryTier::Critical
                } else if mem_pressure_cleared {
                    MemoryTier::Normal
                } else {
                    MemoryTier::Pressure
                }
            }
        };

        // --- Queue pressure latch ---
        if self.queue_pressured {
            if snap.queue_depth <= QUEUE_PRESSURE_EXIT_DEPTH {
                self.queue_pressured = false;
            }
        } else if snap.queue_depth >= QUEUE_PRESSURE_ENTER_DEPTH {
            self.queue_pressured = true;
        }

        // --- p99 RPC latency pressure latch ---
        if self.rpc_pressured {
            if snap.p99_rpc_latency_ns <= RPC_P99_PRESSURE_EXIT_NS {
                self.rpc_pressured = false;
            }
        } else if snap.p99_rpc_latency_ns >= RPC_P99_PRESSURE_ENTER_NS {
            self.rpc_pressured = true;
        }

        // --- Backpressure latch ---
        if self.backpressure_pressured {
            if snap.backpressure_count <= BACKPRESSURE_EXIT_COUNT {
                self.backpressure_pressured = false;
            }
        } else if snap.backpressure_count >= BACKPRESSURE_ENTER_COUNT {
            self.backpressure_pressured = true;
        }

        // --- Aggregate pressure tier ---
        let critical = snap.kill_switch
            || snap.immune_lockdown
            || self.thermal_clamped
            || self.mem_tier == MemoryTier::Critical;

        let elevated_count = u8::from(self.thermal_warned)
            + u8::from(self.mem_tier == MemoryTier::Pressure)
            + u8::from(self.queue_pressured)
            + u8::from(self.rpc_pressured)
            + u8::from(self.backpressure_pressured);

        let pressure_level = if critical {
            PressureLevel::Critical
        } else {
            match elevated_count {
                0 => PressureLevel::Nominal,
                1 => PressureLevel::Elevated,
                _ => PressureLevel::High,
            }
        };

        // --- Circuit breaker state machine ---
        let high_pressure = pressure_level >= PressureLevel::High;
        let breaker_fault = critical
            || (self.breaker_state == CircuitBreakerState::HalfOpen && high_pressure);

        if breaker_fault {
            if self.breaker_state != CircuitBreakerState::Open {
                self.breaker_trips_total = self.breaker_trips_total.saturating_add(1);
            }
            self.breaker_state = CircuitBreakerState::Open;
            self.cooldown_until_ns = snap.now_ns.saturating_add(BREAKER_COOLDOWN_NS);
            self.half_open_until_ns = 0;
        } else {
            match self.breaker_state {
                CircuitBreakerState::Closed => {}
                CircuitBreakerState::Open => {
                    if snap.now_ns >= self.cooldown_until_ns && !high_pressure {
                        self.breaker_state = CircuitBreakerState::HalfOpen;
                        self.half_open_until_ns =
                            snap.now_ns.saturating_add(HALF_OPEN_STABLE_NS);
                    }
                }
                CircuitBreakerState::HalfOpen => {
                    if snap.now_ns >= self.half_open_until_ns {
                        self.breaker_state = CircuitBreakerState::Closed;
                        self.half_open_until_ns = 0;
                    }
                }
            }
        }

        let cooldown_remaining_ns = if self.breaker_state == CircuitBreakerState::Open {
            self.cooldown_until_ns
                .saturating_sub(snap.now_ns)
                .min(BREAKER_COOLDOWN_NS)
        } else {
            0
        };

        let fail_closed = snap.kill_switch
            || snap.immune_lockdown
            || self.breaker_state == CircuitBreakerState::Open;

        // --- Lane decisions ---
        let available_compute_slots = snap
            .max_compute_slots
            .saturating_sub(snap.active_compute_slots);

        // Lane A: non-negotiable operator interactive exemption.
        let lane_a = LaneDecision {
            lane: LaneClass::OperatorLaneA,
            admitted: true,
            deferred: false,
            throttled: false,
            concurrency_cap: LANE_A_CONCURRENCY_CAP,
            quota_pct: 100,
        };

        // Lane B base policy.
        let (b_base_cap, b_base_quota) = match self.breaker_state {
            CircuitBreakerState::Open => (0, 0),
            CircuitBreakerState::HalfOpen => (1, 25),
            CircuitBreakerState::Closed => match pressure_level {
                PressureLevel::Nominal => (LANE_B_MAX_CONCURRENCY_CAP, 60),
                PressureLevel::Elevated => (1, 30),
                PressureLevel::High | PressureLevel::Critical => (0, 0),
            },
        };
        let b_cap = b_base_cap
            .min(LANE_B_MAX_CONCURRENCY_CAP)
            .min(available_compute_slots);
        let b_admitted = b_cap > 0;
        let lane_b = LaneDecision {
            lane: LaneClass::HeavyComputeB,
            admitted: b_admitted,
            deferred: !b_admitted,
            throttled: self.breaker_state != CircuitBreakerState::Closed
                || pressure_level != PressureLevel::Nominal
                || !b_admitted,
            concurrency_cap: if b_admitted { b_cap } else { 0 },
            quota_pct: if b_admitted { b_base_quota } else { 0 },
        };

        // Lane C base policy.
        let (c_base_cap, c_base_quota) = match self.breaker_state {
            CircuitBreakerState::Open | CircuitBreakerState::HalfOpen => (0, 0),
            CircuitBreakerState::Closed => match pressure_level {
                PressureLevel::Nominal => (LANE_C_NORMAL_CONCURRENCY_CAP, 25),
                PressureLevel::Elevated => (1, 10),
                PressureLevel::High | PressureLevel::Critical => (0, 0),
            },
        };
        let c_cap = c_base_cap.min(available_compute_slots);
        let c_admitted = c_cap > 0;
        let lane_c = LaneDecision {
            lane: LaneClass::BackgroundC,
            admitted: c_admitted,
            deferred: !c_admitted,
            throttled: self.breaker_state != CircuitBreakerState::Closed
                || pressure_level != PressureLevel::Nominal
                || !c_admitted,
            concurrency_cap: if c_admitted { c_cap } else { 0 },
            quota_pct: if c_admitted { c_base_quota } else { 0 },
        };

        // Lane D base policy: quarantined work only runs at nominal pressure and closed breaker.
        let (d_base_cap, d_base_quota) = match self.breaker_state {
            CircuitBreakerState::Open | CircuitBreakerState::HalfOpen => (0, 0),
            CircuitBreakerState::Closed => match pressure_level {
                PressureLevel::Nominal => (LANE_D_NORMAL_CONCURRENCY_CAP, 10),
                PressureLevel::Elevated
                | PressureLevel::High
                | PressureLevel::Critical => (0, 0),
            },
        };
        let d_cap = d_base_cap.min(available_compute_slots);
        let d_admitted = d_cap > 0;
        let lane_d = LaneDecision {
            lane: LaneClass::QuarantineD,
            admitted: d_admitted,
            deferred: !d_admitted,
            throttled: self.breaker_state != CircuitBreakerState::Closed
                || pressure_level != PressureLevel::Nominal
                || !d_admitted,
            concurrency_cap: if d_admitted { d_cap } else { 0 },
            quota_pct: if d_admitted { d_base_quota } else { 0 },
        };

        debug_assert!(lane_a.admitted && !lane_a.deferred && !lane_a.throttled);
        debug_assert!(lane_b.concurrency_cap <= LANE_B_MAX_CONCURRENCY_CAP);

        let mut plan = RapidGovernancePlan {
            tick: self.tick,
            lane_a,
            lane_b,
            lane_c,
            lane_d,
            available_compute_slots,
            pressure_level,
            thermal_clamped: self.thermal_clamped,
            thermal_warned: self.thermal_warned,
            mem_tier: self.mem_tier,
            queue_pressured: self.queue_pressured,
            rpc_pressured: self.rpc_pressured,
            backpressure_pressured: self.backpressure_pressured,
            circuit_state: self.breaker_state,
            cooldown_remaining_ns,
            breaker_trips_total: self.breaker_trips_total,
            fail_closed,
            kill_switch_active: snap.kill_switch,
            immune_lockdown_active: snap.immune_lockdown,
            plan_checksum_fnv1a64: 0,
        };
        plan.plan_checksum_fnv1a64 = plan_checksum_fnv1a64(&plan);
        plan
    }
}

impl Default for RapidGovernor {
    fn default() -> Self {
        Self::new()
    }
}

/// Stable FNV-1a 64-bit checksum over a byte slice.
///
/// Non-cryptographic; intended for deterministic plan receipts, change detection, and
/// test assertions only.
pub fn stable_checksum_fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A64_OFFSET_BASIS;
    fnv1a64_update(&mut hash, bytes);
    hash
}

#[inline]
fn fnv1a64_update(hash: &mut u64, bytes: &[u8]) {
    for &byte in bytes {
        *hash ^= u64::from(byte);
        *hash = hash.wrapping_mul(FNV1A64_PRIME);
    }
}

#[inline]
fn hash_lane_decision(hash: &mut u64, lane: &LaneDecision) {
    fnv1a64_update(hash, &[lane.lane.tag()]);
    fnv1a64_update(
        hash,
        &[
            u8::from(lane.admitted),
            u8::from(lane.deferred),
            u8::from(lane.throttled),
        ],
    );
    fnv1a64_update(hash, &lane.concurrency_cap.to_le_bytes());
    fnv1a64_update(hash, &[lane.quota_pct]);
}

/// Recompute the canonical FNV-1a 64-bit checksum for a plan.
///
/// The checksum field itself is excluded from the digest input. All other fields are
/// hashed in a fixed field order using little-endian integer encoding.
pub fn plan_checksum_fnv1a64(plan: &RapidGovernancePlan) -> u64 {
    let mut hash = FNV1A64_OFFSET_BASIS;
    fnv1a64_update(&mut hash, &plan.tick.to_le_bytes());
    hash_lane_decision(&mut hash, &plan.lane_a);
    hash_lane_decision(&mut hash, &plan.lane_b);
    hash_lane_decision(&mut hash, &plan.lane_c);
    hash_lane_decision(&mut hash, &plan.lane_d);
    fnv1a64_update(&mut hash, &plan.available_compute_slots.to_le_bytes());
    fnv1a64_update(
        &mut hash,
        &[
            plan.pressure_level.tag(),
            u8::from(plan.thermal_clamped),
            u8::from(plan.thermal_warned),
            plan.mem_tier.tag(),
            u8::from(plan.queue_pressured),
            u8::from(plan.rpc_pressured),
            u8::from(plan.backpressure_pressured),
            plan.circuit_state.tag(),
        ],
    );
    fnv1a64_update(&mut hash, &plan.cooldown_remaining_ns.to_le_bytes());
    fnv1a64_update(&mut hash, &plan.breaker_trips_total.to_le_bytes());
    fnv1a64_update(
        &mut hash,
        &[
            u8::from(plan.fail_closed),
            u8::from(plan.kill_switch_active),
            u8::from(plan.immune_lockdown_active),
        ],
    );
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hint::black_box;
    use std::time::Instant;

    const GIB: u64 = 1024 * MIB;

    fn healthy(now_ns: u64) -> PressureSnapshot {
        PressureSnapshot::healthy(now_ns)
    }

    fn assert_lane_budget(lane: &LaneDecision) {
        assert_eq!(lane.deferred, !lane.admitted);
        if lane.admitted {
            assert!(lane.concurrency_cap > 0);
            assert!(lane.quota_pct > 0);
        } else {
            assert_eq!(lane.concurrency_cap, 0);
            assert_eq!(lane.quota_pct, 0);
            assert!(lane.throttled);
        }
    }

    fn assert_structural_invariants(plan: &RapidGovernancePlan) {
        assert!(plan.checksum_valid(), "plan checksum must be self-consistent");
        assert_eq!(plan.lane_a.lane, LaneClass::OperatorLaneA);
        assert_eq!(plan.lane_b.lane, LaneClass::HeavyComputeB);
        assert_eq!(plan.lane_c.lane, LaneClass::BackgroundC);
        assert_eq!(plan.lane_d.lane, LaneClass::QuarantineD);

        // Lane A invariant: never throttled/deferred/reduced.
        assert!(plan.lane_a.admitted);
        assert!(!plan.lane_a.deferred);
        assert!(!plan.lane_a.throttled);
        assert_eq!(plan.lane_a.concurrency_cap, LANE_A_CONCURRENCY_CAP);
        assert!(plan.lane_a.concurrency_cap >= 1);
        assert_eq!(plan.lane_a.quota_pct, 100);

        // Lane B hard cap.
        assert!(
            plan.lane_b.concurrency_cap <= LANE_B_MAX_CONCURRENCY_CAP,
            "lane B cap {} exceeds hard cap {}",
            plan.lane_b.concurrency_cap,
            LANE_B_MAX_CONCURRENCY_CAP
        );
        assert!(plan.lane_c.concurrency_cap <= LANE_C_NORMAL_CONCURRENCY_CAP);
        assert!(plan.lane_d.concurrency_cap <= LANE_D_NORMAL_CONCURRENCY_CAP);

        assert_lane_budget(&plan.lane_b);
        assert_lane_budget(&plan.lane_c);
        assert_lane_budget(&plan.lane_d);

        if plan.kill_switch_active || plan.immune_lockdown_active {
            assert!(plan.fail_closed);
            assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
            assert!(!plan.lane_b.admitted);
            assert!(!plan.lane_c.admitted);
            assert!(!plan.lane_d.admitted);
        }

        if plan.thermal_clamped {
            assert_eq!(plan.pressure_level, PressureLevel::Critical);
            assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
            assert!(plan.fail_closed);
            assert!(!plan.lane_b.admitted);
            assert!(!plan.lane_c.admitted);
            assert!(!plan.lane_d.admitted);
        }

        if plan.mem_tier == MemoryTier::Critical {
            assert_eq!(plan.pressure_level, PressureLevel::Critical);
            assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
            assert!(plan.fail_closed);
        }

        match plan.circuit_state {
            CircuitBreakerState::Closed => {}
            CircuitBreakerState::Open => {
                assert!(plan.fail_closed);
                assert!(!plan.lane_b.admitted);
                assert!(!plan.lane_c.admitted);
                assert!(!plan.lane_d.admitted);
                assert!(plan.cooldown_remaining_ns <= BREAKER_COOLDOWN_NS);
            }
            CircuitBreakerState::HalfOpen => {
                assert_eq!(plan.cooldown_remaining_ns, 0);
                assert!(plan.lane_b.concurrency_cap <= 1);
                assert!(!plan.lane_c.admitted);
                assert!(!plan.lane_d.admitted);
            }
        }

        if plan.circuit_state != CircuitBreakerState::Closed {
            assert!(plan.lane_b.throttled);
            assert!(plan.lane_c.throttled);
            assert!(plan.lane_d.throttled);
        }

        if plan.pressure_level == PressureLevel::Critical {
            assert!(plan.fail_closed);
            assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        }
    }

    #[test]
    fn healthy_plan_is_nominal_and_admits_all_lanes() {
        let mut gov = RapidGovernor::new();
        let plan = gov.decide(&healthy(1_000_000));
        assert_structural_invariants(&plan);
        assert_eq!(plan.tick, 1);
        assert_eq!(plan.pressure_level, PressureLevel::Nominal);
        assert_eq!(plan.mem_tier, MemoryTier::Normal);
        assert!(!plan.thermal_warned);
        assert!(!plan.thermal_clamped);
        assert!(!plan.queue_pressured);
        assert!(!plan.rpc_pressured);
        assert!(!plan.backpressure_pressured);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Closed);
        assert_eq!(plan.cooldown_remaining_ns, 0);
        assert_eq!(plan.breaker_trips_total, 0);
        assert!(!plan.fail_closed);
        assert_eq!(plan.available_compute_slots, 4);

        assert_eq!(plan.lane_a.concurrency_cap, 4);
        assert_eq!(plan.lane_a.quota_pct, 100);
        assert!(plan.lane_a.admitted && !plan.lane_a.throttled);

        assert_eq!(plan.lane_b.concurrency_cap, 2);
        assert_eq!(plan.lane_b.quota_pct, 60);
        assert!(plan.lane_b.admitted && !plan.lane_b.throttled);

        assert_eq!(plan.lane_c.concurrency_cap, 4);
        assert_eq!(plan.lane_c.quota_pct, 25);
        assert!(plan.lane_c.admitted && !plan.lane_c.throttled);

        assert_eq!(plan.lane_d.concurrency_cap, 1);
        assert_eq!(plan.lane_d.quota_pct, 10);
        assert!(plan.lane_d.admitted && !plan.lane_d.throttled);
    }

    #[test]
    fn lane_a_never_throttled_and_lane_b_bounded_across_scenarios() {
        let mut scenarios: [PressureSnapshot; 11] = [healthy(0); 11];
        scenarios[0] = healthy(1);
        let mut s = healthy(2);
        s.thermal_temp_millic = 82_000;
        scenarios[1] = s;
        let mut s = healthy(3);
        s.thermal_temp_millic = 88_000;
        scenarios[2] = s;
        let mut s = healthy(4);
        s.mem_avail_pct = 10;
        scenarios[3] = s;
        let mut s = healthy(5);
        s.mem_avail_pct = 5;
        scenarios[4] = s;
        let mut s = healthy(6);
        s.queue_depth = 80;
        s.p99_rpc_latency_ns = 30_000_000;
        scenarios[5] = s;
        let mut s = healthy(7);
        s.active_compute_slots = 4;
        s.max_compute_slots = 4;
        scenarios[6] = s;
        let mut s = healthy(8);
        s.max_compute_slots = 0;
        scenarios[7] = s;
        let mut s = healthy(9);
        s.kill_switch = true;
        scenarios[8] = s;
        let mut s = healthy(10);
        s.immune_lockdown = true;
        scenarios[9] = s;
        let mut s = healthy(11);
        s.kill_switch = true;
        s.immune_lockdown = true;
        s.thermal_temp_millic = 95_000;
        s.mem_avail_pct = 2;
        s.mem_avail_bytes = 100 * MIB;
        s.queue_depth = 500;
        s.p99_rpc_latency_ns = 100_000_000;
        s.backpressure_count = 9;
        scenarios[10] = s;

        for snap in scenarios {
            let mut gov = RapidGovernor::new();
            let plan = gov.decide(&snap);
            assert_structural_invariants(&plan);
            assert!(plan.lane_a.admitted);
            assert!(!plan.lane_a.deferred);
            assert!(!plan.lane_a.throttled);
            assert!(plan.lane_a.concurrency_cap >= 1);
            assert_eq!(plan.lane_a.quota_pct, 100);
            assert!(plan.lane_b.concurrency_cap <= LANE_B_MAX_CONCURRENCY_CAP);
        }

        // Max-slot-zero snapshot must deny B/C/D via slot capacity while Lane A survives.
        let plan_zero_slots = RapidGovernor::new().decide(&scenarios[7]);
        assert_eq!(plan_zero_slots.available_compute_slots, 0);
        assert!(!plan_zero_slots.lane_b.admitted);
        assert!(!plan_zero_slots.lane_c.admitted);
        assert!(!plan_zero_slots.lane_d.admitted);
        assert!(plan_zero_slots.lane_a.admitted && !plan_zero_slots.lane_a.throttled);
    }

    #[test]
    fn exact_thermal_clamp_boundary() {
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1_000_000);
        snap.thermal_temp_millic = 87_999;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert!(!plan.thermal_clamped);
        assert!(plan.thermal_warned);
        assert_eq!(plan.pressure_level, PressureLevel::Elevated);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Closed);

        snap.now_ns += 1_000_000;
        snap.thermal_temp_millic = THERMAL_CLAMP_ENTER_MILLIC;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert!(plan.thermal_clamped);
        assert!(plan.thermal_warned);
        assert_eq!(plan.pressure_level, PressureLevel::Critical);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert!(plan.fail_closed);
        assert_eq!(plan.cooldown_remaining_ns, BREAKER_COOLDOWN_NS);
        assert_eq!(plan.breaker_trips_total, 1);
        assert!(!plan.lane_b.admitted && !plan.lane_c.admitted && !plan.lane_d.admitted);
        assert!(plan.lane_a.admitted && !plan.lane_a.throttled);

        // A fresh governor with high slope but temperature below 88 C must never clamp.
        let mut gov2 = RapidGovernor::new();
        let mut snap2 = healthy(1);
        snap2.thermal_temp_millic = 85_000;
        snap2.thermal_slope_millic_per_s = 50_000;
        let plan2 = gov2.decide(&snap2);
        assert_structural_invariants(&plan2);
        assert!(!plan2.thermal_clamped);
        assert!(plan2.thermal_warned);
    }

    #[test]
    fn thermal_clamp_and_warning_hysteresis() {
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1_000);
        snap.thermal_temp_millic = 88_000;
        let plan = gov.decide(&snap);
        assert!(plan.thermal_clamped);
        assert!(plan.thermal_warned);

        for temp in [87_999, 86_000, 85_000, 84_000] {
            snap.now_ns += 1;
            snap.thermal_temp_millic = temp;
            let plan = gov.decide(&snap);
            assert!(plan.thermal_clamped, "temp {temp} must remain clamped");
            assert!(plan.thermal_warned);
            assert_eq!(plan.pressure_level, PressureLevel::Critical);
            assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        }

        snap.now_ns += 1;
        snap.thermal_temp_millic = 83_999;
        let plan = gov.decide(&snap);
        assert!(!plan.thermal_clamped);
        assert!(plan.thermal_warned);
        assert_eq!(plan.pressure_level, PressureLevel::Elevated);

        snap.now_ns += 1;
        snap.thermal_temp_millic = 80_000;
        snap.thermal_slope_millic_per_s = 0;
        let plan = gov.decide(&snap);
        assert!(plan.thermal_warned);

        snap.now_ns += 1;
        snap.thermal_temp_millic = 79_000;
        snap.thermal_slope_millic_per_s = 1_001;
        let plan = gov.decide(&snap);
        assert!(plan.thermal_warned);

        snap.now_ns += 1;
        snap.thermal_temp_millic = 79_000;
        snap.thermal_slope_millic_per_s = 1_000;
        let plan = gov.decide(&snap);
        assert!(!plan.thermal_warned);
        assert!(!plan.thermal_clamped);
        assert_eq!(plan.pressure_level, PressureLevel::Nominal);
    }

    #[test]
    fn thermal_warn_boundaries_and_slope_entry() {
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);
        snap.thermal_temp_millic = 81_999;
        let plan = gov.decide(&snap);
        assert!(!plan.thermal_warned);
        assert_eq!(plan.pressure_level, PressureLevel::Nominal);

        snap.now_ns = 2;
        snap.thermal_temp_millic = THERMAL_WARN_ENTER_MILLIC;
        let plan = gov.decide(&snap);
        assert!(plan.thermal_warned);
        assert_eq!(plan.pressure_level, PressureLevel::Elevated);

        let mut gov2 = RapidGovernor::new();
        let mut snap2 = healthy(1);
        snap2.thermal_temp_millic = THERMAL_WARN_SLOPE_MIN_TEMP_MILLIC;
        snap2.thermal_slope_millic_per_s = THERMAL_WARN_SLOPE_ENTER_MILLIC_PER_S - 1;
        let plan2 = gov2.decide(&snap2);
        assert!(!plan2.thermal_warned);

        snap2.now_ns = 2;
        snap2.thermal_slope_millic_per_s = THERMAL_WARN_SLOPE_ENTER_MILLIC_PER_S;
        let plan2 = gov2.decide(&snap2);
        assert!(plan2.thermal_warned);

        let mut gov3 = RapidGovernor::new();
        let mut snap3 = healthy(1);
        snap3.thermal_temp_millic = THERMAL_WARN_SLOPE_MIN_TEMP_MILLIC - 1;
        snap3.thermal_slope_millic_per_s = 100_000;
        let plan3 = gov3.decide(&snap3);
        assert!(!plan3.thermal_warned);
        assert_eq!(plan3.pressure_level, PressureLevel::Nominal);
    }

    #[test]
    fn memory_percent_thresholds_and_hysteresis() {
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);
        snap.mem_avail_bytes = 8 * GIB;

        snap.mem_avail_pct = 13;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Normal);
        assert_eq!(plan.pressure_level, PressureLevel::Nominal);

        snap.now_ns += 1;
        snap.mem_avail_pct = MEM_PRESSURE_ENTER_PCT;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Pressure);
        assert_eq!(plan.pressure_level, PressureLevel::Elevated);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Closed);

        snap.now_ns += 1;
        snap.mem_avail_pct = MEM_PRESSURE_EXIT_PCT - 1;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Pressure);

        snap.now_ns += 1;
        snap.mem_avail_pct = MEM_PRESSURE_EXIT_PCT;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Normal);
        assert_eq!(plan.pressure_level, PressureLevel::Nominal);

        snap.now_ns += 1;
        snap.mem_avail_pct = MEM_CRITICAL_ENTER_PCT;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Critical);
        assert_eq!(plan.pressure_level, PressureLevel::Critical);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);

        snap.now_ns += 1;
        snap.mem_avail_pct = MEM_CRITICAL_EXIT_PCT - 1;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Critical);

        snap.now_ns += 1;
        snap.mem_avail_pct = MEM_CRITICAL_EXIT_PCT;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Pressure);

        snap.now_ns += 1;
        snap.mem_avail_pct = MEM_PRESSURE_EXIT_PCT;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Normal);
    }

    #[test]
    fn memory_bytes_thresholds_and_hysteresis() {
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);
        snap.mem_avail_pct = 90;

        snap.mem_avail_bytes = MEM_PRESSURE_EXIT_BYTES + MIB;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Normal);

        snap.now_ns += 1;
        snap.mem_avail_bytes = MEM_PRESSURE_EXIT_BYTES;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Normal);

        snap.now_ns += 1;
        snap.mem_avail_bytes = MEM_PRESSURE_ENTER_BYTES;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Pressure);

        snap.now_ns += 1;
        snap.mem_avail_bytes = MEM_PRESSURE_EXIT_BYTES - MIB;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Pressure);

        snap.now_ns += 1;
        snap.mem_avail_bytes = MEM_PRESSURE_EXIT_BYTES;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Normal);

        snap.now_ns += 1;
        snap.mem_avail_bytes = MEM_CRITICAL_ENTER_BYTES + MIB;
        let plan = gov.decide(&snap);
        // 193 MiB is above the critical threshold but still below the 512 MiB pressure threshold.
        assert_eq!(plan.mem_tier, MemoryTier::Pressure);

        snap.now_ns += 1;
        snap.mem_avail_bytes = MEM_CRITICAL_ENTER_BYTES;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Critical);

        snap.now_ns += 1;
        snap.mem_avail_bytes = MEM_CRITICAL_EXIT_BYTES - MIB;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Critical);

        snap.now_ns += 1;
        snap.mem_avail_bytes = MEM_CRITICAL_EXIT_BYTES;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Pressure);

        snap.now_ns += 1;
        snap.mem_avail_bytes = MEM_PRESSURE_EXIT_BYTES;
        let plan = gov.decide(&snap);
        assert_eq!(plan.mem_tier, MemoryTier::Normal);
    }

    #[test]
    fn queue_hysteresis_exact_boundaries() {
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);

        snap.queue_depth = QUEUE_PRESSURE_ENTER_DEPTH - 1;
        let plan = gov.decide(&snap);
        assert!(!plan.queue_pressured);
        assert_eq!(plan.pressure_level, PressureLevel::Nominal);

        snap.now_ns += 1;
        snap.queue_depth = QUEUE_PRESSURE_ENTER_DEPTH;
        let plan = gov.decide(&snap);
        assert!(plan.queue_pressured);
        assert_eq!(plan.pressure_level, PressureLevel::Elevated);

        snap.now_ns += 1;
        snap.queue_depth = QUEUE_PRESSURE_EXIT_DEPTH + 1;
        let plan = gov.decide(&snap);
        assert!(plan.queue_pressured);

        snap.now_ns += 1;
        snap.queue_depth = QUEUE_PRESSURE_EXIT_DEPTH;
        let plan = gov.decide(&snap);
        assert!(!plan.queue_pressured);
        assert_eq!(plan.pressure_level, PressureLevel::Nominal);

        snap.now_ns += 1;
        snap.queue_depth = QUEUE_PRESSURE_ENTER_DEPTH - 1;
        let plan = gov.decide(&snap);
        assert!(!plan.queue_pressured);
    }

    #[test]
    fn rpc_latency_hysteresis_exact_boundaries() {
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);

        snap.p99_rpc_latency_ns = RPC_P99_PRESSURE_ENTER_NS - 1;
        let plan = gov.decide(&snap);
        assert!(!plan.rpc_pressured);

        snap.now_ns += 1;
        snap.p99_rpc_latency_ns = RPC_P99_PRESSURE_ENTER_NS;
        let plan = gov.decide(&snap);
        assert!(plan.rpc_pressured);
        assert_eq!(plan.pressure_level, PressureLevel::Elevated);

        snap.now_ns += 1;
        snap.p99_rpc_latency_ns = RPC_P99_PRESSURE_EXIT_NS + 1;
        let plan = gov.decide(&snap);
        assert!(plan.rpc_pressured);

        snap.now_ns += 1;
        snap.p99_rpc_latency_ns = RPC_P99_PRESSURE_EXIT_NS;
        let plan = gov.decide(&snap);
        assert!(!plan.rpc_pressured);
        assert_eq!(plan.pressure_level, PressureLevel::Nominal);

        snap.now_ns += 1;
        snap.p99_rpc_latency_ns = RPC_P99_PRESSURE_ENTER_NS - 1;
        let plan = gov.decide(&snap);
        assert!(!plan.rpc_pressured);
    }

    #[test]
    fn backpressure_hysteresis_exact_boundaries() {
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);

        snap.backpressure_count = BACKPRESSURE_ENTER_COUNT - 1;
        let plan = gov.decide(&snap);
        assert!(!plan.backpressure_pressured);

        snap.now_ns += 1;
        snap.backpressure_count = BACKPRESSURE_ENTER_COUNT;
        let plan = gov.decide(&snap);
        assert!(plan.backpressure_pressured);
        assert_eq!(plan.pressure_level, PressureLevel::Elevated);

        snap.now_ns += 1;
        snap.backpressure_count = BACKPRESSURE_EXIT_COUNT + 1;
        let plan = gov.decide(&snap);
        assert!(plan.backpressure_pressured);

        snap.now_ns += 1;
        snap.backpressure_count = BACKPRESSURE_EXIT_COUNT;
        let plan = gov.decide(&snap);
        assert!(!plan.backpressure_pressured);
        assert_eq!(plan.pressure_level, PressureLevel::Nominal);

        snap.now_ns += 1;
        snap.backpressure_count = BACKPRESSURE_ENTER_COUNT - 1;
        let plan = gov.decide(&snap);
        assert!(!plan.backpressure_pressured);
    }

    #[test]
    fn multiple_signals_escalate_to_high_then_recover() {
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);
        snap.mem_avail_pct = 11;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.pressure_level, PressureLevel::Elevated);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Closed);
        assert!(!plan.fail_closed);
        assert_eq!(plan.lane_b.concurrency_cap, 1);
        assert_eq!(plan.lane_c.concurrency_cap, 1);
        assert!(!plan.lane_d.admitted);

        snap.now_ns += 1;
        snap.queue_depth = 80;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.pressure_level, PressureLevel::High);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Closed);
        assert!(!plan.fail_closed);
        for lane in [&plan.lane_b, &plan.lane_c, &plan.lane_d] {
            assert!(!lane.admitted);
            assert!(lane.deferred);
            assert!(lane.throttled);
            assert_eq!(lane.concurrency_cap, 0);
            assert_eq!(lane.quota_pct, 0);
        }
        assert!(plan.lane_a.admitted && !plan.lane_a.throttled);

        snap.now_ns += 1;
        snap.queue_depth = QUEUE_PRESSURE_EXIT_DEPTH;
        let plan = gov.decide(&snap);
        assert_eq!(plan.pressure_level, PressureLevel::Elevated);
        assert!(plan.lane_b.admitted);
        assert_eq!(plan.lane_b.concurrency_cap, 1);

        snap.now_ns += 1;
        snap.mem_avail_pct = MEM_PRESSURE_EXIT_PCT;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.pressure_level, PressureLevel::Nominal);
        assert_eq!(plan.lane_b.concurrency_cap, 2);
        assert_eq!(plan.lane_c.concurrency_cap, 4);
        assert_eq!(plan.lane_d.concurrency_cap, 1);
    }

    #[test]
    fn kill_switch_fails_closed_with_full_breaker_cycle() {
        let base = 1_000_000_000u64;
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(base);
        snap.kill_switch = true;

        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert!(plan.kill_switch_active);
        assert!(!plan.immune_lockdown_active);
        assert!(plan.fail_closed);
        assert_eq!(plan.pressure_level, PressureLevel::Critical);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert_eq!(plan.cooldown_remaining_ns, BREAKER_COOLDOWN_NS);
        assert_eq!(plan.breaker_trips_total, 1);
        assert!(!plan.lane_b.admitted && !plan.lane_c.admitted && !plan.lane_d.admitted);
        assert!(plan.lane_a.admitted && !plan.lane_a.throttled);

        // Kill switch released, cooldown still has 1 ns remaining.
        snap.kill_switch = false;
        snap.now_ns = base + BREAKER_COOLDOWN_NS - 1;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert!(!plan.kill_switch_active);
        assert_eq!(plan.pressure_level, PressureLevel::Nominal);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert_eq!(plan.cooldown_remaining_ns, 1);
        assert!(plan.fail_closed);
        assert!(!plan.lane_b.admitted && !plan.lane_c.admitted && !plan.lane_d.admitted);

        // Exact cooldown boundary -> HalfOpen with a single Lane B probe slot.
        snap.now_ns = base + BREAKER_COOLDOWN_NS;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.circuit_state, CircuitBreakerState::HalfOpen);
        assert_eq!(plan.cooldown_remaining_ns, 0);
        assert!(!plan.fail_closed);
        assert!(plan.lane_b.admitted);
        assert!(plan.lane_b.throttled);
        assert_eq!(plan.lane_b.concurrency_cap, 1);
        assert_eq!(plan.lane_b.quota_pct, 25);
        assert!(!plan.lane_c.admitted && !plan.lane_d.admitted);
        assert!(plan.lane_a.admitted && !plan.lane_a.throttled);
        assert_eq!(plan.breaker_trips_total, 1);

        // Half-open remains until the stable window elapses.
        let half_open_start = snap.now_ns;
        snap.now_ns = half_open_start + HALF_OPEN_STABLE_NS - 1;
        let plan = gov.decide(&snap);
        assert_eq!(plan.circuit_state, CircuitBreakerState::HalfOpen);
        assert_eq!(plan.lane_b.concurrency_cap, 1);

        // Exact stable-window boundary -> Closed, normal caps restored.
        snap.now_ns = half_open_start + HALF_OPEN_STABLE_NS;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Closed);
        assert_eq!(plan.lane_b.concurrency_cap, 2);
        assert_eq!(plan.lane_b.quota_pct, 60);
        assert_eq!(plan.lane_c.concurrency_cap, 4);
        assert_eq!(plan.lane_d.concurrency_cap, 1);
        assert!(!plan.fail_closed);
        assert_eq!(plan.breaker_trips_total, 1);
    }

    #[test]
    fn immune_lockdown_fails_closed_identically_to_kill_switch() {
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(5_000);
        snap.immune_lockdown = true;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert!(plan.immune_lockdown_active);
        assert!(!plan.kill_switch_active);
        assert!(plan.fail_closed);
        assert_eq!(plan.pressure_level, PressureLevel::Critical);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert_eq!(plan.breaker_trips_total, 1);
        assert!(!plan.lane_b.admitted && !plan.lane_c.admitted && !plan.lane_d.admitted);
        assert!(plan.lane_a.admitted && !plan.lane_a.throttled);
    }

    #[test]
    fn circuit_breaker_reopens_on_high_pressure_during_half_open() {
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(0);
        snap.thermal_temp_millic = 88_000;
        let plan = gov.decide(&snap);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert_eq!(plan.breaker_trips_total, 1);

        // Fully cool off; still inside cooldown -> remains Open.
        snap.now_ns = 1_000_000_000;
        snap.thermal_temp_millic = 70_000;
        snap.thermal_slope_millic_per_s = -500;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert!(!plan.thermal_clamped);
        assert!(!plan.thermal_warned);
        assert_eq!(plan.pressure_level, PressureLevel::Nominal);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert_eq!(plan.cooldown_remaining_ns, 1_000_000_000);

        // Cooldown elapsed -> HalfOpen.
        snap.now_ns = 2_000_000_000;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.circuit_state, CircuitBreakerState::HalfOpen);
        assert_eq!(plan.lane_b.concurrency_cap, 1);

        // Pressure escalates to High during half-open -> re-open with fresh cooldown.
        snap.now_ns = 2_500_000_000;
        snap.queue_depth = QUEUE_PRESSURE_ENTER_DEPTH;
        snap.p99_rpc_latency_ns = RPC_P99_PRESSURE_ENTER_NS;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.pressure_level, PressureLevel::High);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert!(plan.fail_closed);
        assert_eq!(plan.breaker_trips_total, 2);
        assert_eq!(plan.cooldown_remaining_ns, BREAKER_COOLDOWN_NS);

        // Clear latches; still open until fresh cooldown expires.
        snap.now_ns = 3_000_000_000;
        snap.queue_depth = QUEUE_PRESSURE_EXIT_DEPTH;
        snap.p99_rpc_latency_ns = RPC_P99_PRESSURE_EXIT_NS;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert!(!plan.queue_pressured);
        assert!(!plan.rpc_pressured);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert_eq!(plan.cooldown_remaining_ns, 1_500_000_000);

        snap.now_ns = 4_500_000_000;
        let plan = gov.decide(&snap);
        assert_eq!(plan.circuit_state, CircuitBreakerState::HalfOpen);
        assert_eq!(plan.breaker_trips_total, 2);

        snap.now_ns = 5_500_000_000;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Closed);
        assert_eq!(plan.breaker_trips_total, 2);
        assert_eq!(plan.lane_b.concurrency_cap, 2);
    }

    #[test]
    fn open_waits_for_high_pressure_to_clear_before_half_open() {
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(0);
        snap.mem_avail_pct = 5;
        let plan = gov.decide(&snap);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert_eq!(plan.breaker_trips_total, 1);

        // Cooldown elapsed, but pressure stays High -> Open with zero remaining cooldown.
        snap.now_ns = 2_000_000_000;
        snap.mem_avail_pct = 15; // Pressure tier
        snap.queue_depth = QUEUE_PRESSURE_ENTER_DEPTH; // second elevated latch
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.mem_tier, MemoryTier::Pressure);
        assert_eq!(plan.pressure_level, PressureLevel::High);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert_eq!(plan.cooldown_remaining_ns, 0);
        assert!(plan.fail_closed);
        assert_eq!(plan.breaker_trips_total, 1);

        // High clears to Elevated -> now transitions to HalfOpen without a new trip.
        snap.now_ns = 2_100_000_000;
        snap.queue_depth = QUEUE_PRESSURE_EXIT_DEPTH;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.pressure_level, PressureLevel::Elevated);
        assert_eq!(plan.circuit_state, CircuitBreakerState::HalfOpen);
        assert_eq!(plan.breaker_trips_total, 1);
        assert_eq!(plan.lane_b.concurrency_cap, 1);
        assert!(!plan.lane_c.admitted && !plan.lane_d.admitted);
    }

    #[test]
    fn kill_switch_during_half_open_reopens_with_fresh_cooldown() {
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(0);
        snap.kill_switch = true;
        let plan = gov.decide(&snap);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert_eq!(plan.breaker_trips_total, 1);

        snap.kill_switch = false;
        snap.now_ns = 2_000_000_000;
        let plan = gov.decide(&snap);
        assert_eq!(plan.circuit_state, CircuitBreakerState::HalfOpen);

        // Kill switch re-engages inside the half-open observation window.
        snap.kill_switch = true;
        snap.now_ns = 2_500_000_000;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert_eq!(plan.breaker_trips_total, 2);
        assert_eq!(plan.cooldown_remaining_ns, BREAKER_COOLDOWN_NS);
        assert!(plan.fail_closed);

        snap.kill_switch = false;
        snap.now_ns = 3_000_000_000;
        let plan = gov.decide(&snap);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert_eq!(plan.cooldown_remaining_ns, 1_500_000_000);

        snap.now_ns = 4_500_000_000;
        let plan = gov.decide(&snap);
        assert_eq!(plan.circuit_state, CircuitBreakerState::HalfOpen);

        snap.now_ns = 5_500_000_000;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Closed);
        assert_eq!(plan.breaker_trips_total, 2);
    }

    #[test]
    fn latch_band_jitter_does_not_oscillate() {
        // Queue latch jitter within (exit, enter).
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);
        snap.queue_depth = QUEUE_PRESSURE_ENTER_DEPTH;
        let first = gov.decide(&snap);
        assert!(first.queue_pressured);
        let mut previous_level = first.pressure_level;
        let mut previous_b_cap = first.lane_b.concurrency_cap;
        for (i, depth) in [63u32, 33, 64, 50, 40, 33, 63, 45].into_iter().enumerate() {
            snap.now_ns += 1;
            snap.queue_depth = depth;
            let plan = gov.decide(&snap);
            assert!(plan.queue_pressured, "iter {i} depth {depth} should stay latched");
            assert_eq!(plan.pressure_level, previous_level);
            assert_eq!(plan.lane_b.concurrency_cap, previous_b_cap);
            assert_structural_invariants(&plan);
            previous_level = plan.pressure_level;
            previous_b_cap = plan.lane_b.concurrency_cap;
        }
        assert_eq!(previous_level, PressureLevel::Elevated);
        assert_eq!(previous_b_cap, 1);

        // Thermal latch jitter below release threshold.
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);
        snap.thermal_temp_millic = THERMAL_CLAMP_ENTER_MILLIC;
        let first = gov.decide(&snap);
        assert!(first.thermal_clamped);
        for temp in [87_999, 86_000, 84_000, 87_500, 85_250, 84_000] {
            snap.now_ns += 1;
            snap.thermal_temp_millic = temp;
            let plan = gov.decide(&snap);
            assert!(plan.thermal_clamped);
            assert_eq!(plan.pressure_level, PressureLevel::Critical);
            assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
            assert!(!plan.lane_b.admitted);
            assert_structural_invariants(&plan);
        }

        // Memory percent latch jitter within (exit, enter].
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);
        snap.mem_avail_pct = MEM_PRESSURE_ENTER_PCT;
        let first = gov.decide(&snap);
        assert_eq!(first.mem_tier, MemoryTier::Pressure);
        for pct in [13u32, 11, 17, 15, 13, 12, 16] {
            snap.now_ns += 1;
            snap.mem_avail_pct = pct;
            let plan = gov.decide(&snap);
            assert_eq!(plan.mem_tier, MemoryTier::Pressure);
            assert_eq!(plan.pressure_level, PressureLevel::Elevated);
            assert_eq!(plan.lane_b.concurrency_cap, 1);
            assert_structural_invariants(&plan);
        }

        // RPC + backpressure latches hold inside their bands.
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);
        snap.p99_rpc_latency_ns = RPC_P99_PRESSURE_ENTER_NS;
        snap.backpressure_count = BACKPRESSURE_ENTER_COUNT;
        let first = gov.decide(&snap);
        assert!(first.rpc_pressured && first.backpressure_pressured);
        assert_eq!(first.pressure_level, PressureLevel::High);
        for (rpc, bp) in [
            (RPC_P99_PRESSURE_EXIT_NS + 1, 2u32),
            (24_000_000, 3),
            (11_000_000, 2),
            (RPC_P99_PRESSURE_ENTER_NS - 1, 2),
        ] {
            snap.now_ns += 1;
            snap.p99_rpc_latency_ns = rpc;
            snap.backpressure_count = bp;
            let plan = gov.decide(&snap);
            assert!(plan.rpc_pressured && plan.backpressure_pressured);
            assert_eq!(plan.pressure_level, PressureLevel::High);
            assert!(!plan.lane_b.admitted && !plan.lane_c.admitted && !plan.lane_d.admitted);
            assert_structural_invariants(&plan);
        }
    }

    #[test]
    fn lane_budget_exact_values_by_state() {
        // Elevated via thermal warning.
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);
        snap.thermal_temp_millic = THERMAL_WARN_ENTER_MILLIC;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.pressure_level, PressureLevel::Elevated);
        assert_eq!(plan.lane_a.concurrency_cap, 4);
        assert_eq!(plan.lane_a.quota_pct, 100);
        assert_eq!(plan.lane_b.concurrency_cap, 1);
        assert_eq!(plan.lane_b.quota_pct, 30);
        assert!(plan.lane_b.admitted && plan.lane_b.throttled);
        assert_eq!(plan.lane_c.concurrency_cap, 1);
        assert_eq!(plan.lane_c.quota_pct, 10);
        assert!(plan.lane_c.admitted && plan.lane_c.throttled);
        assert!(!plan.lane_d.admitted);
        assert_eq!(plan.lane_d.quota_pct, 0);

        // Critical via thermal clamp.
        snap.now_ns += 1;
        snap.thermal_temp_millic = THERMAL_CLAMP_ENTER_MILLIC;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.pressure_level, PressureLevel::Critical);
        assert_eq!(plan.lane_a.concurrency_cap, 4);
        assert_eq!(plan.lane_a.quota_pct, 100);
        assert!(plan.lane_a.admitted && !plan.lane_a.throttled);
        for lane in [&plan.lane_b, &plan.lane_c, &plan.lane_d] {
            assert!(!lane.admitted);
            assert_eq!(lane.concurrency_cap, 0);
            assert_eq!(lane.quota_pct, 0);
        }

        // Healthy but only one compute slot available -> Lane B capped to 1.
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);
        snap.max_compute_slots = 3;
        snap.active_compute_slots = 2;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.available_compute_slots, 1);
        assert_eq!(plan.lane_b.concurrency_cap, 1);
        assert_eq!(plan.lane_b.quota_pct, 60);
        assert!(plan.lane_b.admitted);

        // Healthy but zero slots available -> B/C/D deferred, Lane A unaffected.
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);
        snap.max_compute_slots = 2;
        snap.active_compute_slots = 2;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.available_compute_slots, 0);
        assert!(!plan.lane_b.admitted && !plan.lane_c.admitted && !plan.lane_d.admitted);
        assert_eq!(plan.lane_b.quota_pct, 0);
        assert!(plan.lane_a.admitted && !plan.lane_a.throttled);
    }

    #[test]
    fn quarantine_lane_admitted_only_at_nominal() {
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);
        let plan = gov.decide(&snap);
        assert!(plan.lane_d.admitted);
        assert_eq!(plan.lane_d.concurrency_cap, 1);
        assert_eq!(plan.lane_d.quota_pct, 10);

        snap.now_ns += 1;
        snap.mem_avail_pct = MEM_PRESSURE_ENTER_PCT;
        let plan = gov.decide(&snap);
        assert_eq!(plan.pressure_level, PressureLevel::Elevated);
        assert!(!plan.lane_d.admitted);
        assert_eq!(plan.lane_d.concurrency_cap, 0);
        assert_eq!(plan.lane_d.quota_pct, 0);
        assert!(plan.lane_d.throttled);
    }

    #[test]
    fn identical_input_sequences_produce_identical_plans() {
        let mut sequence: [PressureSnapshot; 12] = [healthy(0); 12];

        let mut s = healthy(1_000_000_000);
        sequence[0] = s;
        s.now_ns += 100_000_000;
        s.queue_depth = QUEUE_PRESSURE_ENTER_DEPTH;
        sequence[1] = s;
        s.now_ns += 100_000_000;
        s.mem_avail_pct = MEM_PRESSURE_ENTER_PCT;
        sequence[2] = s;
        s.now_ns += 100_000_000;
        s.thermal_temp_millic = THERMAL_CLAMP_ENTER_MILLIC;
        sequence[3] = s;
        s.now_ns += 100_000_000;
        s.thermal_temp_millic = 80_000;
        s.thermal_slope_millic_per_s = -100;
        sequence[4] = s;
        s.now_ns += BREAKER_COOLDOWN_NS;
        s.queue_depth = QUEUE_PRESSURE_EXIT_DEPTH;
        s.mem_avail_pct = MEM_PRESSURE_EXIT_PCT;
        sequence[5] = s;
        s.now_ns += 500_000_000;
        sequence[6] = s;
        s.now_ns += HALF_OPEN_STABLE_NS;
        sequence[7] = s;
        s.now_ns += 100_000_000;
        s.backpressure_count = BACKPRESSURE_ENTER_COUNT;
        sequence[8] = s;
        s.now_ns += 100_000_000;
        s.immune_lockdown = true;
        sequence[9] = s;
        s.now_ns += BREAKER_COOLDOWN_NS;
        s.immune_lockdown = false;
        s.backpressure_count = 0;
        sequence[10] = s;
        s.now_ns += HALF_OPEN_STABLE_NS;
        sequence[11] = s;

        let mut gov_a = RapidGovernor::new();
        let mut gov_b = RapidGovernor::new();
        for snap in sequence {
            let plan_a = gov_a.decide(&snap);
            let plan_b = gov_b.decide(&snap);
            assert_eq!(plan_a, plan_b);
            assert_structural_invariants(&plan_a);
            assert!(plan_a.checksum_valid());
            assert_eq!(plan_a.plan_checksum_fnv1a64, plan_checksum_fnv1a64(&plan_a));
        }

        // Known FNV-1a test vectors prove the checksum implementation identity.
        assert_eq!(stable_checksum_fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(stable_checksum_fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(stable_checksum_fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);

        // Distinct states produce distinct checksums.
        let healthy_plan = RapidGovernor::new().decide(&healthy(1));
        let mut kill_snap = healthy(2);
        kill_snap.kill_switch = true;
        let kill_plan = RapidGovernor::new().decide(&kill_snap);
        assert_ne!(
            healthy_plan.plan_checksum_fnv1a64,
            kill_plan.plan_checksum_fnv1a64
        );
    }

    #[test]
    fn clock_regression_and_saturation_fail_safe() {
        // Clock regression while Open keeps breaker open and clamps reported remaining time.
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(10_000_000_000);
        snap.kill_switch = true;
        let plan = gov.decide(&snap);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert_eq!(plan.cooldown_remaining_ns, BREAKER_COOLDOWN_NS);

        snap.kill_switch = false;
        snap.now_ns = 5_000_000_000; // moves backwards
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert_eq!(plan.cooldown_remaining_ns, BREAKER_COOLDOWN_NS);

        // Saturation at u64::MAX must not panic.
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(u64::MAX - 10);
        snap.kill_switch = true;
        let plan = gov.decide(&snap);
        assert_eq!(plan.circuit_state, CircuitBreakerState::Open);
        assert_eq!(plan.cooldown_remaining_ns, 10);
        snap.kill_switch = false;
        snap.now_ns = u64::MAX;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.circuit_state, CircuitBreakerState::HalfOpen);

        // Half-open clock regression stays half-open.
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(100);
        snap.kill_switch = true;
        gov.decide(&snap);
        snap.kill_switch = false;
        snap.now_ns = 100 + BREAKER_COOLDOWN_NS;
        let plan = gov.decide(&snap);
        assert_eq!(plan.circuit_state, CircuitBreakerState::HalfOpen);
        snap.now_ns = 50; // backwards
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.circuit_state, CircuitBreakerState::HalfOpen);
    }

    #[test]
    fn saturating_and_out_of_range_inputs_are_fail_safe() {
        let mut gov = RapidGovernor::new();
        let mut snap = healthy(1);
        snap.mem_avail_pct = 999;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.mem_tier, MemoryTier::Normal);
        assert_eq!(plan.pressure_level, PressureLevel::Nominal);

        snap.now_ns += 1;
        snap.active_compute_slots = 99;
        snap.max_compute_slots = 4;
        let plan = gov.decide(&snap);
        assert_structural_invariants(&plan);
        assert_eq!(plan.available_compute_slots, 0);
        assert!(!plan.lane_b.admitted && !plan.lane_c.admitted && !plan.lane_d.admitted);
        assert!(plan.lane_a.admitted && !plan.lane_a.throttled);

        // Tick counter saturates rather than wrapping/panicking.
        let mut gov = RapidGovernor::new();
        gov.tick = u64::MAX - 1;
        let p1 = gov.decide(&healthy(1));
        let p2 = gov.decide(&healthy(2));
        assert_eq!(p1.tick, u64::MAX);
        assert_eq!(p2.tick, u64::MAX);
    }

    #[test]
    fn bounded_fixed_size_state() {
        assert!(std::mem::size_of::<PressureSnapshot>() <= 64);
        assert!(std::mem::size_of::<LaneDecision>() <= 16);
        assert!(std::mem::size_of::<RapidGovernancePlan>() <= 128);
        assert!(std::mem::size_of::<RapidGovernor>() <= 64);

        // Static Copy guarantees: no drop glue or heap ownership on the decision path.
        fn assert_copy<T: Copy>() {}
        assert_copy::<PressureSnapshot>();
        assert_copy::<LaneDecision>();
        assert_copy::<RapidGovernancePlan>();
        assert_copy::<RapidGovernor>();
    }

    #[test]
    fn deterministic_pressure_sweep_preserves_invariants() {
        let mut gov_a = RapidGovernor::new();
        let mut gov_b = RapidGovernor::new();
        let mut lcg = 0x9E37_79B9_7F4A_7C15u64;
        let mut now_ns = 0u64;

        for _ in 0..4096 {
            lcg = lcg
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            now_ns = now_ns.saturating_add(1 + (lcg % 250_000_000));

            let mut snap = PressureSnapshot::healthy(now_ns);
            snap.thermal_temp_millic = 40_000 + ((lcg >> 8) % 60_000) as i32;
            snap.thermal_slope_millic_per_s = ((lcg >> 16) % 8_000) as i32 - 2_000;
            snap.mem_avail_pct = ((lcg >> 24) % 101) as u32;
            snap.mem_avail_bytes = 64 * MIB + ((lcg >> 32) % (16 * 1024)) * MIB;
            snap.queue_depth = ((lcg >> 40) % 200) as u32;
            snap.p99_rpc_latency_ns = ((lcg >> 20) % 60_000_000) as u64;
            snap.active_compute_slots = ((lcg >> 48) % 8) as u32;
            snap.max_compute_slots = ((lcg >> 52) % 9) as u32;
            snap.backpressure_count = ((lcg >> 56) % 10) as u32;
            snap.kill_switch = (lcg & 0x1F) == 0;
            snap.immune_lockdown = (lcg & 0x3F) == 0x12;

            let plan_a = gov_a.decide(&snap);
            let plan_b = gov_b.decide(&snap);
            assert_eq!(plan_a, plan_b);
            assert_structural_invariants(&plan_a);

            let available = snap.max_compute_slots.saturating_sub(snap.active_compute_slots);
            assert_eq!(plan_a.available_compute_slots, available);
            assert!(plan_a.lane_b.concurrency_cap <= available);
            assert!(plan_a.lane_c.concurrency_cap <= available);
            assert!(plan_a.lane_d.concurrency_cap <= available);
            assert!(plan_a.lane_b.concurrency_cap <= LANE_B_MAX_CONCURRENCY_CAP);

            if snap.kill_switch || snap.immune_lockdown {
                assert!(plan_a.fail_closed);
                assert!(!plan_a.lane_b.admitted);
                assert!(!plan_a.lane_c.admitted);
                assert!(!plan_a.lane_d.admitted);
            }
            if plan_a.lane_a.admitted {
                assert!(!plan_a.lane_a.throttled && !plan_a.lane_a.deferred);
            }
        }
    }

    #[test]
    fn benchmark_decision_under_five_microseconds() {
        // Prebuild scenarios so the timed region measures decide() and loop overhead only.
        let mut base = healthy(0);
        base.queue_depth = 64;
        let mut hot = base;
        hot.now_ns = 1_000_000_000;
        hot.thermal_temp_millic = 88_000;
        let mut mem = base;
        mem.now_ns = 2_000_000_000;
        mem.mem_avail_pct = 10;
        let mut kill = base;
        kill.now_ns = 3_000_000_000;
        kill.kill_switch = true;
        let mut calm = healthy(4_000_000_000);
        calm.now_ns = 4_000_000_000;
        let mut rpc = base;
        rpc.now_ns = 5_000_000_000;
        rpc.queue_depth = 0;
        rpc.p99_rpc_latency_ns = RPC_P99_PRESSURE_ENTER_NS;
        let mut immune = base;
        immune.now_ns = 6_000_000_000;
        immune.queue_depth = 0;
        immune.immune_lockdown = true;
        let scenarios = [
            healthy(100_000),
            base,
            hot,
            mem,
            kill,
            calm,
            rpc,
            immune,
        ];

        let mut gov = RapidGovernor::new();
        let mut checksum = 0u64;
        for _ in 0..2_000 {
            for snap in &scenarios {
                checksum ^= black_box(gov.decide(black_box(snap))).plan_checksum_fnv1a64;
            }
        }
        black_box(checksum);

        // Advance timestamps so cooldown/half-open transitions are exercised too.
        let mut sequential = scenarios;
        for (i, snap) in sequential.iter_mut().enumerate() {
            snap.now_ns = (i as u64 + 1) * 1_000_000_000;
        }

        const ITERATIONS: u64 = 50_000;
        let start = Instant::now();
        for i in 0..ITERATIONS {
            let snap = &sequential[(i as usize) % sequential.len()];
            let plan = black_box(gov.decide(black_box(snap)));
            checksum ^= plan.plan_checksum_fnv1a64;
        }
        let elapsed = start.elapsed();
        black_box(checksum);

        let avg_ns = elapsed.as_nanos() as f64 / ITERATIONS as f64;
        eprintln!(
            "rapid_governance::RapidGovernor::decide benchmark: {ITERATIONS} calls in {:?} ({avg_ns:.1} ns/call)",
            elapsed
        );
        assert!(
            avg_ns < 5_000.0,
            "average decide latency {avg_ns:.1} ns/call exceeds 5000 ns budget"
        );
    }
}
