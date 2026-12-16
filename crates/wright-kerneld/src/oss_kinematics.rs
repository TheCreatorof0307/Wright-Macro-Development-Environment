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
//! `/proc/meminfo`, always with fail-safe defaults.

use crate::flight_recorder::journal::{self, digest, flag, id, invalid, now, number, text, Stream};
use crate::maia_ir::{sealed::Signer, MaiaError as Error};
use crate::vcs::blake3_hex;
use std::fmt;
use std::fs;
use std::path::Path;

// ============================================================================
// Bounds, capability constants and probe paths
// ============================================================================

/// Ambient thermal reading (milli-Celsius) at which Lane B clamps to one job
/// and the indexer is paced: 84.0 C.
pub const THERMAL_CLAMP_MILLI: i32 = 84_000;
/// Warm thermal threshold (milli-Celsius) at which the indexer is gently
/// paced: 70.0 C.
pub const THERMAL_WARM_MILLI: i32 = 70_000;
/// Available-host-memory percentage below which the memory guard engages.
pub const MEMORY_GUARD_PCT: u8 = 20;
/// Available-host-memory percentage below which a cache trim is recommended.
pub const CACHE_TRIM_PCT: u8 = 25;
/// Background Lane B concurrency when the host is unconstrained.
pub const LANE_B_MAX_NOMINAL: u8 = 2;
/// Indexer pacing under nominal conditions (no delay).
pub const PACING_NOMINAL_MS: u32 = 0;
/// Indexer pacing in the warm band.
pub const PACING_WARM_MS: u32 = 250;
/// Indexer pacing under a thermal or memory clamp.
pub const PACING_CLAMP_MS: u32 = 750;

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

/// Deterministic Lane A/Lane B resource posture for the next scheduling window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceRebalancePlan {
    /// Live thermal reading in milli-Celsius (68000 = 68.0 C), or 0 if unavailable.
    pub thermal_c_milli: i32,
    /// Available host memory as a percentage (0..=100) from `/proc/meminfo`.
    pub host_mem_avail_pct: u8,
    /// ALWAYS `true`: active UI, editor, and PTY lanes are never throttled.
    pub lane_a_protected: bool,
    /// Background Lane B concurrency: 1 under a clamp, otherwise 2.
    pub lane_b_max_jobs: u8,
    /// Indexer pacing delay: 0 nominal, 250 warm, 750 thermal/memory clamp.
    pub indexer_pacing_ms: u32,
    /// Whether a page-cache trim is recommended for this window.
    pub cache_trim_recommended: bool,
    /// `"NOMINAL"`, `"ADAPTIVE_PACE"`, `"THERMAL_CLAMP"`, or `"MEMORY_GUARD"`.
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
///   84.0 C or available memory is below 20%.
/// * `cache_trim_recommended` when memory is below 25% or more than two
///   background jobs are active.
pub fn compute_resource_rebalance(
    thermal_c_milli: i32,
    host_mem_avail_pct: u8,
    active_background_jobs: u32,
) -> ResourceRebalancePlan {
    let thermal_c_milli = thermal_c_milli.max(0);
    let host_mem_avail_pct = host_mem_avail_pct.min(100);

    let thermal_hot = thermal_c_milli >= THERMAL_CLAMP_MILLI;
    let thermal_warm = thermal_c_milli >= THERMAL_WARM_MILLI;
    let memory_low = host_mem_avail_pct < MEMORY_GUARD_PCT;
    let memory_warm = host_mem_avail_pct < CACHE_TRIM_PCT;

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

    ResourceRebalancePlan {
        thermal_c_milli,
        host_mem_avail_pct,
        lane_a_protected: true,
        lane_b_max_jobs,
        indexer_pacing_ms,
        cache_trim_recommended,
        posture: posture.to_string(),
        rationale,
    }
}

/// Read the live host thermal and memory posture, then decide.
///
/// Fail-safe defaults: an unreadable sensor yields 0 milli-Celsius and an
/// unreadable `/proc/meminfo` yields 100% available memory, so a probe failure
/// never manufactures a false clamp.
pub fn live_resource_rebalance(active_background_jobs: u32) -> ResourceRebalancePlan {
    let thermal_c_milli = read_live_thermal_milli_c();
    let host_mem_avail_pct = read_live_mem_avail_pct();
    compute_resource_rebalance(thermal_c_milli, host_mem_avail_pct, active_background_jobs)
}

/// Public live thermal sensor reading in milli-Celsius (0 if unavailable).
pub fn read_live_thermal_milli_c() -> i32 {
    read_max_thermal_milli_c().unwrap_or(0)
}

/// Public live available host memory percentage (100 if unavailable).
pub fn read_live_mem_avail_pct() -> u8 {
    read_host_mem_avail_pct().unwrap_or(100)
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
fn read_host_mem_avail_pct() -> Option<u8> {
    let meminfo = fs::read_to_string(MEMINFO_PATH).ok()?;
    let mut total_kb = 0u64;
    let mut available_kb = 0u64;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = parse_kb(rest)?;
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            available_kb = parse_kb(rest)?;
        }
    }
    if total_kb == 0 {
        return None;
    }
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
                if reversible && !digest(rollback_token) {
                    return Err(invalid(
                        "reversible execution requires a 64-hex rollback token",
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

/// Record one authenticated kinematic primitive execution.
///
/// The ledger lives at `<workspace_root>/.wright/oss_kinematics.db`; its MAC
/// anchor is bound to the canonical workspace root, so a ledger transplanted
/// from another workspace fails closed.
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
        assert!(plan.thermal_c_milli >= 0);
        assert!(plan.host_mem_avail_pct <= 100);
        assert!((1..=2).contains(&plan.lane_b_max_jobs));
        assert!(matches!(
            plan.posture.as_str(),
            "NOMINAL" | "ADAPTIVE_PACE" | "THERMAL_CLAMP" | "MEMORY_GUARD"
        ));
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
}
