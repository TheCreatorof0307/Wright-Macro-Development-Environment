//! Frontier Catastrophe & Disaster Recovery Management (CDRM) for Wright MDE.
//!
//! This module is the deterministic, MAC-sealed control plane for catastrophic
//! incidents and recovery/continuity management inside the MDE ecosystem:
//!
//! * **Assessment** - classify host/workspace/journal catastrophe inputs into a
//!   bounded severity ladder with fail-closed behaviour on invalid, tampered or
//!   unavailable state. Lane A (operator interactive surfaces) is always
//!   reported protected.
//! * **Recovery planning** - build an ordered, bounded recovery runbook with
//!   RTO/RPO estimates and explicit operator acknowledgement requirements.
//! * **Sealed incident ledger** - persist assessments, recovery events, tabletop
//!   drills and verification records in `<workspace>/.wright/frontier_cdr.db`
//!   through the crate's authenticated journal (per-record MAC chained through
//!   the anchor). Tampering or cross-workspace transplant fails closed.
//!
//! Pure functions perform no I/O; only the ledger helpers touch the workspace
//! journal. There are no timers and no background threads.

use crate::flight_recorder::journal::{self, flag, id, invalid, now, number, text, Stream};
use crate::maia_ir::sealed::Signer;
use crate::maia_ir::MaiaError as Error;
use std::fmt;
use std::path::Path;

// ============================================================================
// Bounds and error type
// ============================================================================

/// Maximum ordered recovery steps encoded in a plan (matches `contracts/frontier_cdr.h`).
pub const MAX_RECOVERY_STEPS: usize = 12;
/// Maximum incident events retained in the sealed ledger.
pub const LEDGER_LIMIT: u64 = 4096;
/// Maximum records returned in one list call.
pub const MAX_LIST_RECORDS: usize = 128;
/// Maximum actor identifier bytes.
pub const MAX_ACTOR_BYTES: usize = 128;
/// Maximum detail bytes.
pub const MAX_DETAIL_BYTES: usize = 512;
/// Maximum incident identifier bytes.
pub const MAX_INCIDENT_ID_BYTES: usize = 64;
/// Default RTO budget when not supplied.
pub const DEFAULT_RTO_BUDGET_SECONDS: u32 = 300;
/// Default RPO budget when not supplied.
pub const DEFAULT_RPO_BUDGET_SECONDS: u32 = 60;
/// Thermal clamp threshold for catastrophe-triage watch (88.0 C).
pub const THERMAL_DEGRADED_MILLI: i32 = 88_000;
/// Runaway thermal threshold (95.0 C).
pub const THERMAL_CATASTROPHE_MILLI: i32 = 95_000;
/// Rapid heating slope threshold (milli-C per second).
pub const THERMAL_SLOPE_WATCH_MILLI_PER_S: i32 = 3_000;
/// Rapid heating slope that promotes to catastrophe alongside 88 C.
pub const THERMAL_SLOPE_CATASTROPHE_MILLI_PER_S: i32 = 5_000;
/// Memory availability thresholds (percent).
pub const MEMORY_WATCH_PCT: u8 = 20;
pub const MEMORY_DEGRADED_PCT: u8 = 12;
pub const MEMORY_CATASTROPHE_PCT: u8 = 5;
/// Storage free thresholds (percent).
pub const STORAGE_WATCH_PCT: u8 = 10;
pub const STORAGE_DEGRADED_PCT: u8 = 5;
pub const STORAGE_CATASTROPHE_PCT: u8 = 2;
/// Kernel restart count thresholds.
pub const RESTART_WATCH: u8 = 1;
pub const RESTART_DEGRADED: u8 = 2;
pub const RESTART_CATASTROPHE: u8 = 3;
/// Background job pressure watch threshold.
pub const BACKGROUND_JOBS_WATCH: u8 = 8;

const CDR_MAC_DOMAIN: &[u8] = b"wright-frontier-cdr-v1";

/// Fail-closed CDR error carrying a stable `CODE: message` shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CdrError(pub String);

impl CdrError {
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

impl fmt::Display for CdrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for CdrError {}

impl From<Error> for CdrError {
    fn from(e: Error) -> Self {
        Self(format!("{}: {}", e.code, e.message))
    }
}

// ============================================================================
// Public enums (string forms are the wire/UI contract)
// ============================================================================

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CatastropheClass {
    #[default]
    None,
    ThermalRunaway,
    MemoryExhaustion,
    StorageExhaustion,
    StorageCorruption,
    KernelCrash,
    JournalCompromise,
    SecurityContainment,
    WorkspaceLoss,
    OperatorAbort,
    Unknown,
}

impl CatastropheClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::ThermalRunaway => "THERMAL_RUNAWAY",
            Self::MemoryExhaustion => "MEMORY_EXHAUSTION",
            Self::StorageExhaustion => "STORAGE_EXHAUSTION",
            Self::StorageCorruption => "STORAGE_CORRUPTION",
            Self::KernelCrash => "KERNEL_CRASH",
            Self::JournalCompromise => "JOURNAL_COMPROMISE",
            Self::SecurityContainment => "SECURITY_CONTAINMENT",
            Self::WorkspaceLoss => "WORKSPACE_LOSS",
            Self::OperatorAbort => "OPERATOR_ABORT",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "NONE" => Self::None,
            "THERMAL_RUNAWAY" => Self::ThermalRunaway,
            "MEMORY_EXHAUSTION" => Self::MemoryExhaustion,
            "STORAGE_EXHAUSTION" => Self::StorageExhaustion,
            "STORAGE_CORRUPTION" => Self::StorageCorruption,
            "KERNEL_CRASH" => Self::KernelCrash,
            "JOURNAL_COMPROMISE" => Self::JournalCompromise,
            "SECURITY_CONTAINMENT" => Self::SecurityContainment,
            "WORKSPACE_LOSS" => Self::WorkspaceLoss,
            "OPERATOR_ABORT" => Self::OperatorAbort,
            "UNKNOWN" => Self::Unknown,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    #[default]
    Nominal,
    Watch,
    Degraded,
    Catastrophe,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "NOMINAL",
            Self::Watch => "WATCH",
            Self::Degraded => "DEGRADED",
            Self::Catastrophe => "CATASTROPHE",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "NOMINAL" => Self::Nominal,
            "WATCH" => Self::Watch,
            "DEGRADED" => Self::Degraded,
            "CATASTROPHE" => Self::Catastrophe,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ContinuityMode {
    #[default]
    Nominal,
    Degraded,
    Recovery,
    FailClosed,
}

impl ContinuityMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "NOMINAL",
            Self::Degraded => "DEGRADED",
            Self::Recovery => "RECOVERY",
            Self::FailClosed => "FAIL_CLOSED",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IncidentPhase {
    #[default]
    Monitoring,
    Detected,
    Triage,
    Containment,
    Recovery,
    Verification,
    Closed,
}

impl IncidentPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Monitoring => "MONITORING",
            Self::Detected => "DETECTED",
            Self::Triage => "TRIAGE",
            Self::Containment => "CONTAINMENT",
            Self::Recovery => "RECOVERY",
            Self::Verification => "VERIFICATION",
            Self::Closed => "CLOSED",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RecoveryStep {
    #[default]
    FreezeBackground,
    ProtectInteractiveLane,
    QuarantineState,
    VerifyJournalChain,
    RestoreCheckpoint,
    FailoverStandby,
    RollbackLastChange,
    RebuildWorkspaceIndex,
    RestoreTelemetry,
    ConfirmOperator,
    SealEvidence,
    ReopenGates,
}

impl RecoveryStep {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FreezeBackground => "FREEZE_BACKGROUND",
            Self::ProtectInteractiveLane => "PROTECT_INTERACTIVE_LANE",
            Self::QuarantineState => "QUARANTINE_STATE",
            Self::VerifyJournalChain => "VERIFY_JOURNAL_CHAIN",
            Self::RestoreCheckpoint => "RESTORE_CHECKPOINT",
            Self::FailoverStandby => "FAILOVER_STANDBY",
            Self::RollbackLastChange => "ROLLBACK_LAST_CHANGE",
            Self::RebuildWorkspaceIndex => "REBUILD_WORKSPACE_INDEX",
            Self::RestoreTelemetry => "RESTORE_TELEMETRY",
            Self::ConfirmOperator => "CONFIRM_OPERATOR",
            Self::SealEvidence => "SEAL_EVIDENCE",
            Self::ReopenGates => "REOPEN_GATES",
        }
    }

    pub fn bit(self) -> u32 {
        match self {
            Self::FreezeBackground => 1 << 0,
            Self::ProtectInteractiveLane => 1 << 1,
            Self::QuarantineState => 1 << 2,
            Self::VerifyJournalChain => 1 << 3,
            Self::RestoreCheckpoint => 1 << 4,
            Self::FailoverStandby => 1 << 5,
            Self::RollbackLastChange => 1 << 6,
            Self::RebuildWorkspaceIndex => 1 << 7,
            Self::RestoreTelemetry => 1 << 8,
            Self::ConfirmOperator => 1 << 9,
            Self::SealEvidence => 1 << 10,
            Self::ReopenGates => 1 << 11,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IncidentKind {
    #[default]
    Assessment,
    Recovery,
    Drill,
    Verification,
}

impl IncidentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Assessment => "ASSESSMENT",
            Self::Recovery => "RECOVERY",
            Self::Drill => "DRILL",
            Self::Verification => "VERIFICATION",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "ASSESSMENT" => Self::Assessment,
            "RECOVERY" => Self::Recovery,
            "DRILL" => Self::Drill,
            "VERIFICATION" => Self::Verification,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IncidentStatus {
    #[default]
    Open,
    Recovering,
    Recovered,
    Blocked,
    Verified,
}

impl IncidentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::Recovering => "RECOVERING",
            Self::Recovered => "RECOVERED",
            Self::Blocked => "BLOCKED",
            Self::Verified => "VERIFIED",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "OPEN" => Self::Open,
            "RECOVERING" => Self::Recovering,
            "RECOVERED" => Self::Recovered,
            "BLOCKED" => Self::Blocked,
            "VERIFIED" => Self::Verified,
            _ => return None,
        })
    }
}

// ============================================================================
// Inputs, assessment and plan
// ============================================================================

/// Deterministic catastrophe/recovery inputs. Fields mirror
/// `WrightCdrInputs` in `contracts/frontier_cdr.h`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CdrInputs {
    pub thermal_c_milli: i32,
    pub thermal_slope_milli_per_s: i32,
    pub memory_avail_pct: u8,
    pub storage_free_pct: u8,
    pub kernel_restarts: u8,
    pub active_background_jobs: u8,
    pub rto_budget_seconds: u32,
    pub rpo_budget_seconds: u32,
    pub checkpoint_age_seconds: u64,
    pub journal_integrity_ok: bool,
    pub workspace_accessible: bool,
    pub checkpoint_available: bool,
    pub standby_available: bool,
    pub kill_switch_active: bool,
    pub lockdown_active: bool,
    pub valid: bool,
}

impl Default for CdrInputs {
    fn default() -> Self {
        Self {
            thermal_c_milli: 45_000,
            thermal_slope_milli_per_s: 0,
            memory_avail_pct: 60,
            storage_free_pct: 50,
            kernel_restarts: 0,
            active_background_jobs: 0,
            rto_budget_seconds: DEFAULT_RTO_BUDGET_SECONDS,
            rpo_budget_seconds: DEFAULT_RPO_BUDGET_SECONDS,
            checkpoint_age_seconds: 30,
            journal_integrity_ok: true,
            workspace_accessible: true,
            checkpoint_available: true,
            standby_available: true,
            kill_switch_active: false,
            lockdown_active: false,
            valid: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CdrAssessment {
    pub primary_class: CatastropheClass,
    pub severity: Severity,
    pub continuity_mode: ContinuityMode,
    pub phase: IncidentPhase,
    pub lane_a_protected: bool,
    pub fail_closed: bool,
    pub operator_ack_required: bool,
    pub recommended_rto_seconds: u32,
    pub recommended_rpo_seconds: u32,
    pub estimated_rto_seconds: u32,
    pub estimated_rpo_seconds: u32,
    pub step_mask: u32,
    pub rationale: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPlan {
    pub incident_id: String,
    pub primary_class: CatastropheClass,
    pub severity: Severity,
    pub requires_operator_ack: bool,
    pub fail_closed: bool,
    pub steps: Vec<RecoveryStep>,
    pub estimated_rto_seconds: u32,
    pub estimated_rpo_seconds: u32,
    pub summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedIncident {
    pub seq: u64,
    pub kind: IncidentKind,
    pub class: CatastropheClass,
    pub severity: Severity,
    pub status: IncidentStatus,
    pub lane_a_protected: bool,
    pub fail_closed: bool,
    pub step_mask: u32,
    pub incident_id: String,
    pub actor_id: String,
    pub detail: String,
    pub epoch_ms: u64,
    pub entry_mac: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentSnapshot {
    pub anchor_mac: String,
    pub total_records: u64,
    pub records: Vec<SealedIncident>,
}

fn invalid_inputs(i: &CdrInputs) -> bool {
    !i.valid
        || i.memory_avail_pct > 100
        || i.storage_free_pct > 100
        || i.rto_budget_seconds == 0
        || i.rpo_budget_seconds == 0
        || !(0..=200_000).contains(&i.thermal_c_milli)
        || !(-50_000..=50_000).contains(&i.thermal_slope_milli_per_s)
}

fn class_base_rto(class: CatastropheClass, rto_budget: u32) -> u32 {
    match class {
        CatastropheClass::None => 0,
        CatastropheClass::ThermalRunaway => 45,
        CatastropheClass::MemoryExhaustion => 60,
        CatastropheClass::StorageExhaustion => 180,
        CatastropheClass::StorageCorruption => 180,
        CatastropheClass::KernelCrash => 90,
        CatastropheClass::JournalCompromise => 300,
        CatastropheClass::SecurityContainment => 120,
        CatastropheClass::WorkspaceLoss => 240,
        CatastropheClass::OperatorAbort => 15,
        CatastropheClass::Unknown => rto_budget.max(1),
    }
}

/// Deterministically evaluate catastrophe inputs. Never panics; malformed or
/// incomplete state is treated as an Unknown fail-closed catastrophe.
pub fn evaluate(i: &CdrInputs) -> CdrAssessment {
    let mut class = CatastropheClass::None;
    let mut severity = Severity::Nominal;
    let mut fail_closed = false;
    let mut rationale = String::from("Nominal continuity: all catastrophe inputs within budget.");

    let mut consider = |sev: Severity, cls: CatastropheClass, why: &str| {
        if sev > severity {
            severity = sev;
            class = cls;
            rationale = why.to_string();
        }
    };

    if invalid_inputs(i) {
        severity = Severity::Catastrophe;
        class = CatastropheClass::Unknown;
        fail_closed = true;
        rationale = String::from("Invalid or incomplete catastrophe inputs; failing closed.");
    } else {
        if i.kill_switch_active || i.lockdown_active {
            consider(
                Severity::Catastrophe,
                CatastropheClass::SecurityContainment,
                "Kill switch or lockdown active; security containment required.",
            );
            fail_closed = true;
        }
        if !i.journal_integrity_ok {
            consider(
                Severity::Catastrophe,
                CatastropheClass::JournalCompromise,
                "Journal integrity verification failed; fail closed and verify chain.",
            );
            fail_closed = true;
        }
        if !i.workspace_accessible {
            consider(
                Severity::Catastrophe,
                CatastropheClass::WorkspaceLoss,
                "Workspace root inaccessible; enter disaster recovery.",
            );
        }
        if i.thermal_c_milli >= THERMAL_CATASTROPHE_MILLI
            || (i.thermal_c_milli >= THERMAL_DEGRADED_MILLI
                && i.thermal_slope_milli_per_s >= THERMAL_SLOPE_CATASTROPHE_MILLI_PER_S)
        {
            consider(
                Severity::Catastrophe,
                CatastropheClass::ThermalRunaway,
                "Thermal runaway threshold reached; freeze background and recover.",
            );
        } else if i.thermal_c_milli >= THERMAL_DEGRADED_MILLI {
            consider(
                Severity::Degraded,
                CatastropheClass::ThermalRunaway,
                "Thermal clamp band reached; degraded continuity mode.",
            );
        } else if i.thermal_c_milli >= 82_000
            || i.thermal_slope_milli_per_s >= THERMAL_SLOPE_WATCH_MILLI_PER_S
        {
            consider(
                Severity::Watch,
                CatastropheClass::ThermalRunaway,
                "Thermal watch band; monitor and reduce background pressure.",
            );
        }
        if i.memory_avail_pct <= MEMORY_CATASTROPHE_PCT {
            consider(
                Severity::Catastrophe,
                CatastropheClass::MemoryExhaustion,
                "Memory exhaustion threshold reached; recovery mode.",
            );
        } else if i.memory_avail_pct <= MEMORY_DEGRADED_PCT {
            consider(
                Severity::Degraded,
                CatastropheClass::MemoryExhaustion,
                "Low available memory; degraded continuity mode.",
            );
        } else if i.memory_avail_pct <= MEMORY_WATCH_PCT {
            consider(
                Severity::Watch,
                CatastropheClass::MemoryExhaustion,
                "Memory watch band; monitor reclamation.",
            );
        }
        if i.storage_free_pct <= STORAGE_CATASTROPHE_PCT {
            consider(
                Severity::Catastrophe,
                CatastropheClass::StorageExhaustion,
                "Storage exhaustion threshold reached; recovery mode.",
            );
        } else if i.storage_free_pct <= STORAGE_DEGRADED_PCT {
            consider(
                Severity::Degraded,
                CatastropheClass::StorageExhaustion,
                "Low storage headroom; degraded continuity mode.",
            );
        } else if i.storage_free_pct <= STORAGE_WATCH_PCT {
            consider(
                Severity::Watch,
                CatastropheClass::StorageExhaustion,
                "Storage watch band; monitor workspace growth.",
            );
        }
        if i.kernel_restarts >= RESTART_CATASTROPHE {
            consider(
                Severity::Catastrophe,
                CatastropheClass::KernelCrash,
                "Repeated kernel restarts; enter crash recovery.",
            );
        } else if i.kernel_restarts >= RESTART_DEGRADED {
            consider(
                Severity::Degraded,
                CatastropheClass::KernelCrash,
                "Repeated kernel restarts; degraded continuity mode.",
            );
        } else if i.kernel_restarts >= RESTART_WATCH {
            consider(
                Severity::Watch,
                CatastropheClass::KernelCrash,
                "Kernel restart observed; watch continuity.",
            );
        }
        if i.active_background_jobs >= BACKGROUND_JOBS_WATCH {
            consider(
                Severity::Watch,
                CatastropheClass::None,
                "Background job pressure elevated; watch admission.",
            );
        }
        if i.checkpoint_age_seconds > u64::from(i.rpo_budget_seconds) {
            consider(
                Severity::Watch,
                CatastropheClass::None,
                "Checkpoint age exceeds RPO budget; refresh continuity point.",
            );
        }
    }

    // Security containment / kill switch / journal compromise dominate tie
    // ordering even when another signal has the same Catastrophe severity.
    if i.kill_switch_active || i.lockdown_active {
        class = CatastropheClass::SecurityContainment;
        severity = Severity::Catastrophe;
        fail_closed = true;
    } else if !i.journal_integrity_ok && !invalid_inputs(i) {
        class = CatastropheClass::JournalCompromise;
        severity = Severity::Catastrophe;
        fail_closed = true;
    }

    let continuity_mode = match (severity, fail_closed) {
        (Severity::Catastrophe, true) => ContinuityMode::FailClosed,
        (Severity::Catastrophe, false) => ContinuityMode::Recovery,
        (Severity::Degraded, _) => ContinuityMode::Degraded,
        _ => ContinuityMode::Nominal,
    };
    let phase = if fail_closed {
        IncidentPhase::Containment
    } else {
        match severity {
            Severity::Nominal => IncidentPhase::Monitoring,
            Severity::Watch => IncidentPhase::Detected,
            Severity::Degraded => IncidentPhase::Triage,
            Severity::Catastrophe => IncidentPhase::Recovery,
        }
    };

    let rto_budget = if i.rto_budget_seconds == 0 {
        DEFAULT_RTO_BUDGET_SECONDS
    } else {
        i.rto_budget_seconds
    };
    let rpo_budget = if i.rpo_budget_seconds == 0 {
        DEFAULT_RPO_BUDGET_SECONDS
    } else {
        i.rpo_budget_seconds
    };
    let mut estimated_rto = class_base_rto(class, rto_budget);
    if severity == Severity::Watch && estimated_rto == 0 {
        estimated_rto = 15;
    }
    if severity >= Severity::Degraded {
        if !i.checkpoint_available {
            estimated_rto = estimated_rto.saturating_add(60);
        }
        if !i.standby_available
            && matches!(
                class,
                CatastropheClass::KernelCrash
                    | CatastropheClass::StorageExhaustion
                    | CatastropheClass::StorageCorruption
                    | CatastropheClass::WorkspaceLoss
            )
        {
            estimated_rto = estimated_rto.saturating_add(60);
        }
    }
    if severity == Severity::Nominal {
        estimated_rto = 0;
    }
    let estimated_rpo = if i.checkpoint_available {
        i.checkpoint_age_seconds.min(u64::from(rpo_budget)) as u32
    } else {
        rpo_budget
    };
    let recommended_rto = estimated_rto.min(rto_budget);
    let recommended_rpo = estimated_rpo.min(rpo_budget);

    let mut assessment = CdrAssessment {
        primary_class: class,
        severity,
        continuity_mode,
        phase,
        lane_a_protected: true,
        fail_closed,
        operator_ack_required: severity == Severity::Catastrophe || fail_closed,
        recommended_rto_seconds: recommended_rto,
        recommended_rpo_seconds: recommended_rpo,
        estimated_rto_seconds: estimated_rto,
        estimated_rpo_seconds: estimated_rpo,
        step_mask: 0,
        rationale,
    };
    // The plan derives step_mask; fill it from the same deterministic steps
    // without computing the plan twice when the caller will plan next.
    let steps = build_steps(i, &assessment);
    assessment.step_mask = steps.iter().fold(0u32, |m, s| m | s.bit());
    assessment
}

fn build_steps(i: &CdrInputs, a: &CdrAssessment) -> Vec<RecoveryStep> {
    let mut steps = Vec::with_capacity(MAX_RECOVERY_STEPS);
    steps.push(RecoveryStep::FreezeBackground);
    steps.push(RecoveryStep::ProtectInteractiveLane);

    if matches!(
        a.primary_class,
        CatastropheClass::ThermalRunaway
            | CatastropheClass::MemoryExhaustion
            | CatastropheClass::StorageExhaustion
            | CatastropheClass::StorageCorruption
            | CatastropheClass::KernelCrash
            | CatastropheClass::WorkspaceLoss
            | CatastropheClass::JournalCompromise
            | CatastropheClass::SecurityContainment
            | CatastropheClass::Unknown
    ) {
        steps.push(RecoveryStep::QuarantineState);
    }

    if matches!(
        a.primary_class,
        CatastropheClass::JournalCompromise
            | CatastropheClass::StorageExhaustion
            | CatastropheClass::StorageCorruption
            | CatastropheClass::KernelCrash
            | CatastropheClass::WorkspaceLoss
            | CatastropheClass::Unknown
    ) {
        steps.push(RecoveryStep::VerifyJournalChain);
    }

    if i.checkpoint_available
        && a.severity >= Severity::Degraded
        && a.primary_class != CatastropheClass::SecurityContainment
    {
        steps.push(RecoveryStep::RestoreCheckpoint);
    }
    if i.standby_available
        && matches!(
            a.primary_class,
            CatastropheClass::KernelCrash
                | CatastropheClass::StorageExhaustion
                | CatastropheClass::StorageCorruption
        )
    {
        steps.push(RecoveryStep::FailoverStandby);
    }
    if matches!(
        a.primary_class,
        CatastropheClass::ThermalRunaway
            | CatastropheClass::MemoryExhaustion
            | CatastropheClass::SecurityContainment
    ) {
        steps.push(RecoveryStep::RollbackLastChange);
    }
    if matches!(
        a.primary_class,
        CatastropheClass::WorkspaceLoss
            | CatastropheClass::StorageExhaustion
            | CatastropheClass::StorageCorruption
            | CatastropheClass::KernelCrash
    ) {
        steps.push(RecoveryStep::RebuildWorkspaceIndex);
    }
    if a.severity >= Severity::Degraded {
        steps.push(RecoveryStep::RestoreTelemetry);
    }
    if a.operator_ack_required {
        steps.push(RecoveryStep::ConfirmOperator);
    }
    steps.push(RecoveryStep::SealEvidence);
    if !a.fail_closed {
        steps.push(RecoveryStep::ReopenGates);
    }
    if steps.len() > MAX_RECOVERY_STEPS {
        steps.truncate(MAX_RECOVERY_STEPS);
    }
    steps
}

fn deterministic_incident_id(i: &CdrInputs, a: &CdrAssessment) -> String {
    // FNV-1a 64-bit over the decision inputs; deterministic across runs.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100_0000_01b3);
        }
    };
    feed(a.primary_class.as_str().as_bytes());
    feed(a.severity.as_str().as_bytes());
    feed(&i.thermal_c_milli.to_be_bytes());
    feed(&i.thermal_slope_milli_per_s.to_be_bytes());
    feed(&[i.memory_avail_pct, i.storage_free_pct, i.kernel_restarts]);
    feed(&i.rto_budget_seconds.to_be_bytes());
    feed(&i.rpo_budget_seconds.to_be_bytes());
    feed(&i.checkpoint_age_seconds.to_be_bytes());
    feed(&[i.journal_integrity_ok as u8, i.workspace_accessible as u8]);
    feed(&[i.checkpoint_available as u8, i.standby_available as u8]);
    format!("cdr_{}_{:016x}", a.primary_class.as_str().to_ascii_lowercase(), h)
}

/// Build a deterministic recovery plan from the assessment.
pub fn plan(i: &CdrInputs) -> RecoveryPlan {
    let a = evaluate(i);
    plan_from_assessment(i, &a)
}

pub fn plan_from_assessment(i: &CdrInputs, a: &CdrAssessment) -> RecoveryPlan {
    let steps = build_steps(i, a);
    let step_count = steps.len();
    let summary = format!(
        "{} {} -> {} | steps={} | est_rto={}s/{}s | est_rpo={}s/{}s | Lane A PROTECTED",
        a.primary_class.as_str(),
        a.severity.as_str(),
        a.continuity_mode.as_str(),
        step_count,
        a.estimated_rto_seconds,
        i.rto_budget_seconds,
        a.estimated_rpo_seconds,
        i.rpo_budget_seconds
    );
    RecoveryPlan {
        incident_id: deterministic_incident_id(i, a),
        primary_class: a.primary_class,
        severity: a.severity,
        requires_operator_ack: a.operator_ack_required,
        fail_closed: a.fail_closed,
        steps,
        estimated_rto_seconds: a.estimated_rto_seconds,
        estimated_rpo_seconds: a.estimated_rpo_seconds,
        summary,
    }
}

// ============================================================================
// Sealed incident ledger (authenticated journal)
// ============================================================================

#[derive(Default)]
struct CdrLedger {
    records: Vec<SealedIncident>,
}

fn seal_incident(signer: &Signer, seq: u64, prev: &str, rec: &SealedIncident) -> String {
    let seq_b = seq.to_be_bytes();
    let epoch_b = rec.epoch_ms.to_be_bytes();
    let step_b = rec.step_mask.to_be_bytes();
    signer.mac(
        CDR_MAC_DOMAIN,
        &[
            &seq_b,
            prev.as_bytes(),
            rec.incident_id.as_bytes(),
            rec.kind.as_str().as_bytes(),
            rec.class.as_str().as_bytes(),
            rec.severity.as_str().as_bytes(),
            rec.status.as_str().as_bytes(),
            if rec.lane_a_protected { b"1" } else { b"0" },
            if rec.fail_closed { b"1" } else { b"0" },
            &step_b,
            rec.actor_id.as_bytes(),
            rec.detail.as_bytes(),
            &epoch_b,
        ],
    )
}

fn parse_step_mask(s: &str) -> Result<u32, Error> {
    let v = number(s)?;
    u32::try_from(v).map_err(|_| invalid("step mask out of range"))
}

fn clean_actor(actor: &str) -> bool {
    text(actor, MAX_ACTOR_BYTES)
}

fn clean_detail(detail: &str) -> bool {
    detail.len() <= MAX_DETAIL_BYTES && !detail.chars().any(char::is_control)
}

fn clean_incident_id(incident_id: &str) -> bool {
    id(incident_id) && incident_id.len() <= MAX_INCIDENT_ID_BYTES
}

impl Stream for CdrLedger {
    const NAME: &'static str = "frontier_cdr";
    const LIMIT: u64 = LEDGER_LIMIT;

    fn apply(
        &mut self,
        signer: &Signer,
        seq: u64,
        kind: &str,
        fields: &[&str],
    ) -> Result<(), Error> {
        let (
            incident_id,
            kind_s,
            class_s,
            severity_s,
            status_s,
            lane_a_s,
            fail_closed_s,
            step_mask_s,
            actor,
            detail,
            epoch_s,
        ) = match (kind, fields) {
            (
                "incident",
                [incident_id, kind_s, class_s, severity_s, status_s, lane_a_s, fail_closed_s, step_mask_s, actor, detail, epoch_s],
            ) => (
                *incident_id,
                *kind_s,
                *class_s,
                *severity_s,
                *status_s,
                *lane_a_s,
                *fail_closed_s,
                *step_mask_s,
                *actor,
                *detail,
                *epoch_s,
            ),
            _ => return Err(invalid("unknown frontier cdr journal event")),
        };
        if !clean_incident_id(incident_id) || !clean_actor(actor) || !clean_detail(detail) {
            return Err(invalid("invalid frontier cdr incident fields"));
        }
        let event_kind =
            IncidentKind::parse(kind_s).ok_or_else(|| invalid("unknown incident kind"))?;
        let class =
            CatastropheClass::parse(class_s).ok_or_else(|| invalid("unknown catastrophe class"))?;
        if class == CatastropheClass::Unknown && severity_s != Severity::Catastrophe.as_str() {
            return Err(invalid("unknown class must fail closed as catastrophe"));
        }
        let severity = Severity::parse(severity_s).ok_or_else(|| invalid("unknown severity"))?;
        let status =
            IncidentStatus::parse(status_s).ok_or_else(|| invalid("unknown incident status"))?;
        let lane_a_protected = flag(lane_a_s)?;
        let fail_closed = flag(fail_closed_s)?;
        if !lane_a_protected {
            return Err(invalid("Lane A must remain protected in every incident record"));
        }
        if class == CatastropheClass::Unknown && !fail_closed {
            return Err(invalid("unknown catastrophe class must fail closed"));
        }
        let step_mask = parse_step_mask(step_mask_s)?;
        if step_mask & !((1u32 << MAX_RECOVERY_STEPS) - 1) != 0 {
            return Err(invalid("step mask contains undefined recovery steps"));
        }
        let epoch_ms = number(epoch_s)?;
        if self
            .records
            .iter()
            .any(|r| r.seq == seq && r.incident_id == incident_id && r.epoch_ms == epoch_ms)
        {
            return Err(Error::integrity("duplicate frontier cdr record"));
        }
        let prev = self.records.last().map_or("", |r| r.entry_mac.as_str());
        let mut rec = SealedIncident {
            seq,
            kind: event_kind,
            class,
            severity,
            status,
            lane_a_protected,
            fail_closed,
            step_mask,
            incident_id: incident_id.to_string(),
            actor_id: actor.to_string(),
            detail: detail.to_string(),
            epoch_ms,
            entry_mac: String::new(),
        };
        rec.entry_mac = seal_incident(signer, seq, prev, &rec);
        self.records.push(rec);
        Ok(())
    }
}

/// Explicitly provision the sealed Frontier CDR journal store in
/// `<workspace>/.wright`. Runtime reads and writes fail closed until this is
/// invoked during workspace initialization or an explicit recovery command.
pub fn initialize_frontier_cdr_store(workspace_root: &Path) -> Result<(), CdrError> {
    crate::maia_ir::sealed::provision_journal_named(workspace_root, CdrLedger::NAME)
        .map_err(CdrError::from)
}

/// Record a sealed CDR incident/event. All fields are validated before and
/// during replay; Lane A protection is mandatory for every record.
#[allow(clippy::too_many_arguments)]
pub fn record_incident(
    workspace_root: &Path,
    incident_id: &str,
    kind: IncidentKind,
    class: CatastropheClass,
    severity: Severity,
    status: IncidentStatus,
    lane_a_protected: bool,
    fail_closed: bool,
    step_mask: u32,
    actor_id: &str,
    detail: &str,
) -> Result<SealedIncident, CdrError> {
    if !clean_incident_id(incident_id) {
        return Err(CdrError::new(
            "INVALID_ARGUMENT",
            "incident_id must be a bounded identifier",
        ));
    }
    if !clean_actor(actor_id) {
        return Err(CdrError::new(
            "INVALID_ARGUMENT",
            "actor_id must be non-empty bounded text",
        ));
    }
    if !clean_detail(detail) {
        return Err(CdrError::new(
            "INVALID_ARGUMENT",
            "detail must be bounded control-free text",
        ));
    }
    if !lane_a_protected {
        return Err(CdrError::new(
            "POLICY_BLOCKED",
            "Lane A must remain protected in every incident record",
        ));
    }
    if step_mask & !((1u32 << MAX_RECOVERY_STEPS) - 1) != 0 {
        return Err(CdrError::new(
            "INVALID_ARGUMENT",
            "step_mask contains undefined recovery steps",
        ));
    }
    if class == CatastropheClass::Unknown && (!fail_closed || severity != Severity::Catastrophe) {
        return Err(CdrError::new(
            "POLICY_BLOCKED",
            "unknown catastrophe class must fail closed",
        ));
    }

    Ok(journal::update::<CdrLedger, _>(workspace_root, |edit| {
        let epoch_ms = now()?;
        let epoch_s = epoch_ms.to_string();
        let step_s = step_mask.to_string();
        let (mut ledger, _) = edit.append(
            "incident",
            &[
                incident_id,
                kind.as_str(),
                class.as_str(),
                severity.as_str(),
                status.as_str(),
                if lane_a_protected { "true" } else { "false" },
                if fail_closed { "true" } else { "false" },
                &step_s,
                actor_id,
                detail,
                &epoch_s,
            ],
        )?;
        ledger
            .records
            .pop()
            .ok_or_else(|| Error::integrity("missing cdr record after append"))
    })?)
}

/// List at most `limit` sealed incident records, newest first.
pub fn list_incidents(
    workspace_root: &Path,
    limit: usize,
) -> Result<IncidentSnapshot, CdrError> {
    let (ledger, anchor_mac) = journal::read::<CdrLedger>(workspace_root)?;
    let total_records = ledger.records.len() as u64;
    let records = ledger
        .records
        .into_iter()
        .rev()
        .take(limit.min(MAX_LIST_RECORDS))
        .collect();
    Ok(IncidentSnapshot {
        anchor_mac,
        total_records,
        records,
    })
}

/// Verify the sealed CDR ledger can be replayed and its anchor validated.
pub fn verify_ledger(workspace_root: &Path) -> Result<bool, CdrError> {
    let snapshot = list_incidents(workspace_root, 1)?;
    Ok(snapshot.anchor_mac.len() == 64)
}

/// Record an assessment-driven incident (kind Assessment) and return the
/// assessment, plan and sealed record.
pub fn record_assessment(
    workspace_root: &Path,
    actor_id: &str,
    inputs: &CdrInputs,
    status: IncidentStatus,
    detail: &str,
) -> Result<(CdrAssessment, RecoveryPlan, SealedIncident), CdrError> {
    let assessment = evaluate(inputs);
    let plan = plan_from_assessment(inputs, &assessment);
    let rec = record_incident(
        workspace_root,
        &plan.incident_id,
        IncidentKind::Assessment,
        assessment.primary_class,
        assessment.severity,
        status,
        assessment.lane_a_protected,
        assessment.fail_closed,
        assessment.step_mask,
        actor_id,
        detail,
    )?;
    Ok((assessment, plan, rec))
}

/// Build a deterministic tabletop scenario by name. Unknown scenarios fail
/// closed as invalid/unknown catastrophe inputs.
pub fn tabletop_inputs(scenario: &str) -> CdrInputs {
    let mut i = CdrInputs::default();
    match scenario.to_ascii_lowercase().as_str() {
        "nominal" | "baseline" => {}
        "thermal" | "thermal_runaway" => {
            i.thermal_c_milli = 96_000;
            i.thermal_slope_milli_per_s = 6_000;
        }
        "memory" | "memory_exhaustion" => {
            i.memory_avail_pct = 4;
        }
        "storage" | "storage_exhaustion" => {
            i.storage_free_pct = 1;
        }
        "journal" | "journal_compromise" => {
            i.journal_integrity_ok = false;
        }
        "workspace" | "workspace_loss" => {
            i.workspace_accessible = false;
        }
        "security" | "kill_switch" => {
            i.kill_switch_active = true;
        }
        "kernel_crash" | "crash" => {
            i.kernel_restarts = 3;
        }
        _ => {
            i.valid = false;
        }
    }
    i
}

/// Execute a deterministic tabletop drill and seal the outcome in the ledger.
pub fn run_tabletop_drill(
    workspace_root: &Path,
    actor_id: &str,
    scenario: &str,
) -> Result<(CdrAssessment, RecoveryPlan, SealedIncident), CdrError> {
    let inputs = tabletop_inputs(scenario);
    let assessment = evaluate(&inputs);
    let plan = plan_from_assessment(&inputs, &assessment);
    let detail = format!(
        "tabletop drill scenario={} steps={} rto_est={}s rpo_est={}s",
        scenario,
        plan.steps.len(),
        plan.estimated_rto_seconds,
        plan.estimated_rpo_seconds
    );
    let status = if assessment.fail_closed {
        IncidentStatus::Blocked
    } else if assessment.severity >= Severity::Degraded {
        IncidentStatus::Recovered
    } else {
        IncidentStatus::Verified
    };
    let rec = record_incident(
        workspace_root,
        &plan.incident_id,
        IncidentKind::Drill,
        assessment.primary_class,
        assessment.severity,
        status,
        assessment.lane_a_protected,
        assessment.fail_closed,
        assessment.step_mask,
        actor_id,
        &detail,
    )?;
    Ok((assessment, plan, rec))
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maia_ir::sealed::scratch;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn provisioned_scratch() -> std::path::PathBuf {
        crate::vcs::ensure_test_machine_anchor_key();
        let root = scratch();
        initialize_frontier_cdr_store(&root).expect("provision frontier cdr sealed journal");
        root
    }

    #[test]
    fn nominal_inputs_produce_nominal_assessment_and_plan() {
        let i = CdrInputs::default();
        let a = evaluate(&i);
        assert_eq!(a.primary_class, CatastropheClass::None);
        assert_eq!(a.severity, Severity::Nominal);
        assert_eq!(a.continuity_mode, ContinuityMode::Nominal);
        assert_eq!(a.phase, IncidentPhase::Monitoring);
        assert!(a.lane_a_protected);
        assert!(!a.fail_closed);
        assert!(!a.operator_ack_required);
        assert_eq!(a.estimated_rto_seconds, 0);
        assert_eq!(a.estimated_rpo_seconds, 30);
        let p = plan(&i);
        assert_eq!(p.steps[0], RecoveryStep::FreezeBackground);
        assert_eq!(p.steps[1], RecoveryStep::ProtectInteractiveLane);
        assert_eq!(*p.steps.last().unwrap(), RecoveryStep::ReopenGates);
        assert!(!p.requires_operator_ack);
        assert!(p.summary.contains("Lane A PROTECTED"));
        assert!(p.incident_id.starts_with("cdr_none_"));
    }

    #[test]
    fn invalid_inputs_fail_closed_unknown() {
        let mut i = CdrInputs::default();
        i.valid = false;
        let a = evaluate(&i);
        assert_eq!(a.primary_class, CatastropheClass::Unknown);
        assert_eq!(a.severity, Severity::Catastrophe);
        assert_eq!(a.continuity_mode, ContinuityMode::FailClosed);
        assert!(a.fail_closed);
        assert!(a.operator_ack_required);
        assert!(a.lane_a_protected);
        let p = plan(&i);
        assert!(p.fail_closed);
        assert!(p.steps.contains(&RecoveryStep::VerifyJournalChain));
        assert!(!p.steps.contains(&RecoveryStep::ReopenGates));
        assert!(p.steps.contains(&RecoveryStep::ConfirmOperator));
    }

    #[test]
    fn out_of_range_fields_fail_closed() {
        for bad in [
            CdrInputs { memory_avail_pct: 101, ..CdrInputs::default() },
            CdrInputs { storage_free_pct: 200, ..CdrInputs::default() },
            CdrInputs { rto_budget_seconds: 0, ..CdrInputs::default() },
            CdrInputs { rpo_budget_seconds: 0, ..CdrInputs::default() },
            CdrInputs { thermal_c_milli: -1, ..CdrInputs::default() },
            CdrInputs { thermal_slope_milli_per_s: 999_999, ..CdrInputs::default() },
        ] {
            let a = evaluate(&bad);
            assert_eq!(a.primary_class, CatastropheClass::Unknown);
            assert_eq!(a.severity, Severity::Catastrophe);
            assert!(a.fail_closed);
        }
    }

    #[test]
    fn kill_switch_and_lockdown_dominate_with_security_containment() {
        for mut i in [
            CdrInputs { kill_switch_active: true, ..CdrInputs::default() },
            CdrInputs { lockdown_active: true, ..CdrInputs::default() },
        ] {
            // Even with an otherwise catastrophic thermal signal the
            // security containment class wins and stays fail-closed.
            i.thermal_c_milli = 100_000;
            let a = evaluate(&i);
            assert_eq!(a.primary_class, CatastropheClass::SecurityContainment);
            assert_eq!(a.severity, Severity::Catastrophe);
            assert_eq!(a.continuity_mode, ContinuityMode::FailClosed);
            assert!(a.fail_closed && a.operator_ack_required && a.lane_a_protected);
            let p = plan(&i);
            assert!(p.steps.contains(&RecoveryStep::RollbackLastChange));
            assert!(p.steps.contains(&RecoveryStep::ConfirmOperator));
            assert!(!p.steps.contains(&RecoveryStep::ReopenGates));
        }
    }

    #[test]
    fn journal_integrity_failure_fails_closed_and_verifies_chain() {
        let i = CdrInputs { journal_integrity_ok: false, ..CdrInputs::default() };
        let a = evaluate(&i);
        assert_eq!(a.primary_class, CatastropheClass::JournalCompromise);
        assert_eq!(a.severity, Severity::Catastrophe);
        assert_eq!(a.continuity_mode, ContinuityMode::FailClosed);
        assert!(a.fail_closed);
        let p = plan(&i);
        assert!(p.steps.contains(&RecoveryStep::VerifyJournalChain));
        assert!(p.steps.contains(&RecoveryStep::QuarantineState));
        assert!(!p.steps.contains(&RecoveryStep::ReopenGates));
    }

    #[test]
    fn thermodynamic_thresholds_map_to_watch_degraded_catastrophe() {
        let watch = evaluate(&CdrInputs { thermal_c_milli: 82_000, ..CdrInputs::default() });
        assert_eq!(watch.severity, Severity::Watch);
        assert_eq!(watch.primary_class, CatastropheClass::ThermalRunaway);
        assert_eq!(watch.continuity_mode, ContinuityMode::Nominal);

        let slope_watch = evaluate(&CdrInputs { thermal_c_milli: 70_000, thermal_slope_milli_per_s: 3_000, ..CdrInputs::default() });
        assert_eq!(slope_watch.severity, Severity::Watch);

        let degraded = evaluate(&CdrInputs { thermal_c_milli: 88_000, ..CdrInputs::default() });
        assert_eq!(degraded.severity, Severity::Degraded);
        assert_eq!(degraded.continuity_mode, ContinuityMode::Degraded);
        assert_eq!(degraded.primary_class, CatastropheClass::ThermalRunaway);

        let runaway_slope = evaluate(&CdrInputs { thermal_c_milli: 88_000, thermal_slope_milli_per_s: 5_000, ..CdrInputs::default() });
        assert_eq!(runaway_slope.severity, Severity::Catastrophe);
        assert_eq!(runaway_slope.continuity_mode, ContinuityMode::Recovery);

        let hot = evaluate(&CdrInputs { thermal_c_milli: 95_000, ..CdrInputs::default() });
        assert_eq!(hot.severity, Severity::Catastrophe);
        assert_eq!(hot.primary_class, CatastropheClass::ThermalRunaway);
        assert!(!hot.fail_closed);
        assert_eq!(hot.estimated_rto_seconds, 45);
    }

    #[test]
    fn memory_storage_restart_thresholds_map_to_severities() {
        let mem_watch = evaluate(&CdrInputs { memory_avail_pct: 20, ..CdrInputs::default() });
        assert_eq!(mem_watch.severity, Severity::Watch);
        assert_eq!(mem_watch.primary_class, CatastropheClass::MemoryExhaustion);
        let mem_deg = evaluate(&CdrInputs { memory_avail_pct: 10, ..CdrInputs::default() });
        assert_eq!(mem_deg.severity, Severity::Degraded);
        let mem_cat = evaluate(&CdrInputs { memory_avail_pct: 4, ..CdrInputs::default() });
        assert_eq!(mem_cat.severity, Severity::Catastrophe);
        assert_eq!(mem_cat.continuity_mode, ContinuityMode::Recovery);

        let stor_cat = evaluate(&CdrInputs { storage_free_pct: 1, ..CdrInputs::default() });
        assert_eq!(stor_cat.primary_class, CatastropheClass::StorageExhaustion);
        assert_eq!(stor_cat.severity, Severity::Catastrophe);
        let stor_watch = evaluate(&CdrInputs { storage_free_pct: 10, ..CdrInputs::default() });
        assert_eq!(stor_watch.severity, Severity::Watch);

        let crash = evaluate(&CdrInputs { kernel_restarts: 3, ..CdrInputs::default() });
        assert_eq!(crash.primary_class, CatastropheClass::KernelCrash);
        assert_eq!(crash.severity, Severity::Catastrophe);
        let crash_watch = evaluate(&CdrInputs { kernel_restarts: 1, ..CdrInputs::default() });
        assert_eq!(crash_watch.severity, Severity::Watch);
    }

    #[test]
    fn workspace_loss_enters_recovery_but_never_unprotects_lane_a() {
        let i = CdrInputs { workspace_accessible: false, ..CdrInputs::default() };
        let a = evaluate(&i);
        assert_eq!(a.primary_class, CatastropheClass::WorkspaceLoss);
        assert_eq!(a.severity, Severity::Catastrophe);
        assert_eq!(a.continuity_mode, ContinuityMode::Recovery);
        assert!(a.lane_a_protected);
        assert!(a.operator_ack_required);
        let p = plan(&i);
        assert!(p.steps.contains(&RecoveryStep::RebuildWorkspaceIndex));
        assert!(p.steps.contains(&RecoveryStep::ConfirmOperator));
    }

    #[test]
    fn rto_and_rpo_estimates_respect_budgets_and_resource_availability() {
        let i = CdrInputs {
            thermal_c_milli: 95_000,
            checkpoint_available: false,
            rto_budget_seconds: 100,
            rpo_budget_seconds: 30,
            checkpoint_age_seconds: 90,
            ..CdrInputs::default()
        };
        let a = evaluate(&i);
        assert_eq!(a.estimated_rto_seconds, 105);
        assert_eq!(a.recommended_rto_seconds, 100);
        assert_eq!(a.estimated_rpo_seconds, 30);
        assert_eq!(a.recommended_rpo_seconds, 30);
        assert!(a.estimated_rto_seconds >= 60);
        assert!(a.recommended_rto_seconds <= i.rto_budget_seconds);

        let stale = evaluate(&CdrInputs { checkpoint_age_seconds: 61, rpo_budget_seconds: 60, ..CdrInputs::default() });
        assert_eq!(stale.severity, Severity::Watch);
        assert!(stale.rationale.contains("RPO") || stale.rationale.contains("Checkpoint"));
        let fresh = evaluate(&CdrInputs { checkpoint_age_seconds: 60, rpo_budget_seconds: 60, ..CdrInputs::default() });
        assert_eq!(fresh.severity, Severity::Nominal);
    }

    #[test]
    fn plan_steps_are_bounded_ordered_and_deterministic() {
        for scenario in [
            "nominal", "thermal", "memory", "storage", "journal", "workspace", "security", "kernel_crash", "bogus",
        ] {
            let i = tabletop_inputs(scenario);
            let a = evaluate(&i);
            let p1 = plan(&i);
            let p2 = plan(&i);
            assert_eq!(p1, p2, "plan must be deterministic");
            assert!(p1.steps.len() <= MAX_RECOVERY_STEPS);
            assert_eq!(p1.steps[0], RecoveryStep::FreezeBackground);
            assert_eq!(p1.steps[1], RecoveryStep::ProtectInteractiveLane);
            assert!(p1.steps.contains(&RecoveryStep::SealEvidence));
            assert_eq!(p1.primary_class, a.primary_class);
            assert_eq!(p1.severity, a.severity);
            assert!(a.step_mask != 0);
            let mask = p1.steps.iter().fold(0u32, |m, s| m | s.bit());
            assert_eq!(a.step_mask, mask);
            assert!(p1.summary.len() <= MAX_DETAIL_BYTES.max(256));
        }
    }

    #[test]
    fn sealed_ledger_records_lists_and_verifies() {
        let root = provisioned_scratch();
        let i = CdrInputs { thermal_c_milli: 96_000, ..CdrInputs::default() };
        let (a, p, rec) = record_assessment(&root, "operator-m", &i, IncidentStatus::Open, "thermal drill")
            .expect("record assessment");
        assert_eq!(rec.class, CatastropheClass::ThermalRunaway);
        assert_eq!(rec.kind, IncidentKind::Assessment);
        assert_eq!(rec.entry_mac.len(), 64);
        assert_eq!(a.step_mask, rec.step_mask);
        assert_eq!(rec.incident_id, p.incident_id);
        assert!(verify_ledger(&root).expect("verify ledger"));

        let (_, drill_plan, drill_rec) = run_tabletop_drill(&root, "operator-m", "journal")
            .expect("record drill");
        assert_eq!(drill_rec.kind, IncidentKind::Drill);
        assert_eq!(drill_rec.class, CatastropheClass::JournalCompromise);
        assert!(drill_rec.fail_closed);
        assert_eq!(drill_rec.status, IncidentStatus::Blocked);
        assert_eq!(drill_rec.incident_id, drill_plan.incident_id);

        let snap = list_incidents(&root, 10).expect("list incidents");
        assert_eq!(snap.total_records, 2);
        assert_eq!(snap.records.len(), 2);
        assert_eq!(snap.records[0].seq, 2, "newest first");
        assert_eq!(snap.records[0].incident_id, drill_rec.incident_id);
        assert_eq!(snap.records[1].incident_id, rec.incident_id);
        assert_eq!(snap.anchor_mac.len(), 64);
        let limited = list_incidents(&root, 1).expect("limited list");
        assert_eq!(limited.total_records, 2);
        assert_eq!(limited.records.len(), 1);
    }

    #[test]
    fn ledger_rejects_lane_a_unprotected_and_unknown_fail_open() {
        let root = provisioned_scratch();
        let err = record_incident(
            &root,
            "cdr_bad_lane",
            IncidentKind::Assessment,
            CatastropheClass::None,
            Severity::Nominal,
            IncidentStatus::Verified,
            false,
            false,
            1,
            "operator",
            "bad",
        )
        .expect_err("lane A must be protected");
        assert!(err.code() == "POLICY_BLOCKED");

        let err2 = record_incident(
            &root,
            "cdr_bad_unknown",
            IncidentKind::Assessment,
            CatastropheClass::Unknown,
            Severity::Degraded,
            IncidentStatus::Open,
            true,
            false,
            1,
            "operator",
            "bad",
        )
        .expect_err("unknown class must fail closed");
        assert!(err2.code() == "POLICY_BLOCKED");
    }

    #[test]
    fn ledger_tamper_and_transplant_fail_closed() {
        let root = provisioned_scratch();
        run_tabletop_drill(&root, "operator", "thermal").expect("drill");

        // Tamper with the MAC column: replay must fail closed.
        let db = rusqlite::Connection::open(root.join(".wright/frontier_cdr.db")).expect("open db");
        assert_eq!(
            db.execute("UPDATE events SET entry_mac='corrupt'", [])
                .expect("tamper row"),
            1
        );
        drop(db);
        let err = list_incidents(&root, 10).expect_err("tamper must fail");
        assert!(err.0.contains("INTEGRITY_ERROR"));

        // Cross-workspace transplant of db+anchor must fail closed.
        let a = provisioned_scratch();
        let b = provisioned_scratch();
        run_tabletop_drill(&a, "operator", "memory").expect("drill a");
        let dir = b.join(".wright");
        fs::create_dir_all(&dir).expect("dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("perm");
        for name in ["frontier_cdr.db", "frontier_cdr.anchor"] {
            let dst = dir.join(name);
            fs::copy(a.join(".wright").join(name), &dst).expect("copy");
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o600)).expect("perm");
        }
        let err = list_incidents(&b, 10).expect_err("transplant must fail");
        assert!(err.0.contains("INTEGRITY_ERROR"));
    }

    #[test]
    fn tabletop_unknown_scenario_fails_closed() {
        let root = provisioned_scratch();
        let inputs = tabletop_inputs("definitely-not-a-scenario");
        assert!(!inputs.valid);
        let a = evaluate(&inputs);
        assert_eq!(a.primary_class, CatastropheClass::Unknown);
        assert!(a.fail_closed);
        let (_, plan, rec) = run_tabletop_drill(&root, "operator", "definitely-not-a-scenario")
            .expect("unknown scenario records blocked drill");
        assert!(plan.fail_closed);
        assert_eq!(rec.status, IncidentStatus::Blocked);
    }

    #[test]
    fn invalid_identifiers_and_details_reject() {
        let root = provisioned_scratch();
        for (id, actor, detail) in [
            ("", "op", "detail"),
            ("bad id", "op", "detail"),
            ("cdr_ok", "", "detail"),
            ("cdr_ok", "op", "bad\ncontrol"),
            ("cdr_ok", "op", &"x".repeat(MAX_DETAIL_BYTES + 1)),
        ] {
            assert!(record_incident(
                &root,
                id,
                IncidentKind::Verification,
                CatastropheClass::None,
                Severity::Nominal,
                IncidentStatus::Verified,
                true,
                false,
                1,
                actor,
                detail,
            )
            .is_err());
        }
    }

}
