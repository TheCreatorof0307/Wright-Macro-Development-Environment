//! CDDRM - Catastrophe & Disaster Discovery, Recovery and Management.
//!
//! Canonical deterministic core draft for Wright MDE, **held unintegrated**
//! pending coordinator review and wiring (`pub mod frontier_cddrm;` in
//! `lib.rs`, kernel RPC `frontier_cddrm_diagnostics`, and build/runtime
//! integration are intentionally outside this file's ownership).
//!
//! This file supersedes the archived `frontier_cdr.rs` draft. It is written as
//! a standalone pure module (std only, no crate-internal imports, no I/O, no
//! timers, no background threads) so it can be compile-checked and unit-tested
//! with `rustc --test` before integration. The sealed-ledger boundary is
//! represented by explicit event/MAC-input types and constants for
//! `frontier_cddrm`; the later wired adapter must map them onto the crate's
//! `flight_recorder::journal` authenticated stream (stream name
//! `frontier_cddrm`, files `.wright/frontier_cddrm.db/.anchor/.lock`).
//!
//! Key invariants from `docs/swarm/catastrophe/SYNTHESIS.md`:
//! * Discovery is an external/on-demand feeder, never on the live hot path;
//!   findings feed Diagnostics/DETECTED as `DiagnosticItem`-compatible records.
//! * Live faults move `MONITORING -> DETECTED -> CONTAINMENT`; recovery or
//!   verification failure returns to `CONTAINMENT` with max 2 retries before
//!   latching absorbing `BREAK_GLASS` (operator-only exit).
//! * Severity is monotonic: higher severity preempts Recovery/Verification
//!   straight back to Containment and active containment is never downgraded.
//! * `SensorState::Unavailable` never fabricates temperatures or memory
//!   headroom; it sheds Tier 2 background/swarm concurrency and emits a CDDRM
//!   diagnostic. Full kill-switch latching is reserved for mid-session sensor
//!   dropout (`Dropped`) or explicit strict-hardware mode.
//! * Sealed journals/ledgers and trust-root policy stores have RPO=0 and fail
//!   closed; rebuildable indexes/caches/UI state allow RPO>0.
//! * Break-glass is zero-persistence: diagnostics live in bounded RAM only.

use std::fmt;

// ============================================================================
// ABI constants and bounds (mirrors contracts/frontier_cddrm.h)
// ============================================================================

pub const ABI_MAGIC: u32 = 0x5743_444D; // "WCDM"
pub const ABI_VERSION_MAJOR: u32 = 2;
pub const ABI_VERSION_MINOR: u32 = 0;
pub const ABI_VERSION_PATCH: u32 = 0;
pub const ABI_VERSION: u32 = 0x0002_0000;

pub const MAX_RECOVERY_STEPS: usize = 12;
pub const MAX_ID_BYTES: usize = 64;
pub const MAX_ACTOR_BYTES: usize = 128;
pub const MAX_LABEL_BYTES: usize = 96;
pub const MAX_DETAIL_BYTES: usize = 512;
pub const MAX_PATH_BYTES: usize = 512;
pub const MAX_MESSAGE_BYTES: usize = 512;
pub const MAX_TOOL_BYTES: usize = 64;
pub const MAX_CODE_BYTES: usize = 64;
pub const MAX_SEED_ID_BYTES: usize = 96;
pub const MAX_FINDINGS: usize = 128;
pub const MAX_LIST_RECORDS: usize = 64;
pub const MAX_BREAK_GLASS_RECORDS: usize = 32;
pub const LEDGER_LIMIT: u64 = 4096;
pub const MAX_RETRIES: u32 = 2;
pub const STORE_CLASS_COUNT: usize = 6;

pub const TOOL_DISCOVERY: &str = "CDDRM Discovery";
pub const TOOL_RECOVERY: &str = "CDDRM Recovery";

pub const LEDGER_STREAM_NAME: &str = "frontier_cddrm";
pub const LEDGER_DB_FILE: &str = "frontier_cddrm.db";
pub const LEDGER_ANCHOR_FILE: &str = "frontier_cddrm.anchor";
pub const LEDGER_LOCK_FILE: &str = "frontier_cddrm.lock";
pub const LEDGER_MAC_DOMAIN: &[u8] = b"wright-frontier-cddrm-v1";

pub const DEFAULT_RTO_BUDGET_SECONDS: u32 = 300;
pub const DEFAULT_RPO_BUDGET_SECONDS: u32 = 60;

/// Thermal threshold ladder (milli-degrees Celsius) from the draft contract.
/// Sensor values are consulted only when `SensorState::Available`.
pub const THERMAL_WATCH_MILLI: i32 = 82_000;
pub const THERMAL_DEGRADED_MILLI: i32 = 88_000;
pub const THERMAL_CATASTROPHE_MILLI: i32 = 95_000;
pub const THERMAL_SLOPE_WATCH_MILLI_PER_S: i32 = 3_000;
pub const THERMAL_SLOPE_CATASTROPHE_MILLI_PER_S: i32 = 5_000;

pub const MEMORY_WATCH_PCT: u8 = 20;
pub const MEMORY_DEGRADED_PCT: u8 = 12;
pub const MEMORY_CATASTROPHE_PCT: u8 = 5;
pub const STORAGE_WATCH_PCT: u8 = 10;
pub const STORAGE_DEGRADED_PCT: u8 = 5;
pub const STORAGE_CATASTROPHE_PCT: u8 = 2;
pub const RESTART_WATCH: u8 = 1;
pub const RESTART_DEGRADED: u8 = 2;
pub const RESTART_CATASTROPHE: u8 = 3;
pub const BACKGROUND_JOBS_WATCH: u8 = 8;

pub const TIER_UNKNOWN: u8 = 255;

// ============================================================================
// Fail-closed error type
// ============================================================================

/// Fail-closed CDDRM error carrying a stable `CODE: message` shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CddrmError(pub String);

impl CddrmError {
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

impl fmt::Display for CddrmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for CddrmError {}

// ============================================================================
// Public enums (string forms are the wire/UI contract)
// ============================================================================

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CatastropheClass {
    #[default]
    None,
    InvalidInput,
    ThermalRunaway,
    MemoryExhaustion,
    StorageExhaustion,
    StorageCorruption,
    KernelCrash,
    JournalCompromise,
    SecurityContainment,
    WorkspaceLoss,
    OperatorAbort,
    SensorUnavailable,
    Unknown,
}

impl CatastropheClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::InvalidInput => "INVALID_INPUT",
            Self::ThermalRunaway => "THERMAL_RUNAWAY",
            Self::MemoryExhaustion => "MEMORY_EXHAUSTION",
            Self::StorageExhaustion => "STORAGE_EXHAUSTION",
            Self::StorageCorruption => "STORAGE_CORRUPTION",
            Self::KernelCrash => "KERNEL_CRASH",
            Self::JournalCompromise => "JOURNAL_COMPROMISE",
            Self::SecurityContainment => "SECURITY_CONTAINMENT",
            Self::WorkspaceLoss => "WORKSPACE_LOSS",
            Self::OperatorAbort => "OPERATOR_ABORT",
            Self::SensorUnavailable => "SENSOR_UNAVAILABLE",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "NONE" => Self::None,
            "INVALID_INPUT" => Self::InvalidInput,
            "THERMAL_RUNAWAY" => Self::ThermalRunaway,
            "MEMORY_EXHAUSTION" => Self::MemoryExhaustion,
            "STORAGE_EXHAUSTION" => Self::StorageExhaustion,
            "STORAGE_CORRUPTION" => Self::StorageCorruption,
            "KERNEL_CRASH" => Self::KernelCrash,
            "JOURNAL_COMPROMISE" => Self::JournalCompromise,
            "SECURITY_CONTAINMENT" => Self::SecurityContainment,
            "WORKSPACE_LOSS" => Self::WorkspaceLoss,
            "OPERATOR_ABORT" => Self::OperatorAbort,
            "SENSOR_UNAVAILABLE" => Self::SensorUnavailable,
            "UNKNOWN" => Self::Unknown,
            _ => return None,
        })
    }

    pub fn finding_code(self) -> &'static str {
        match self {
            Self::None => "CDDRM-NONE",
            Self::InvalidInput => "CDDRM-INVALID-INPUT",
            Self::ThermalRunaway => "CDDRM-THERMAL-RUNAWAY",
            Self::MemoryExhaustion => "CDDRM-MEMORY-EXHAUSTION",
            Self::StorageExhaustion => "CDDRM-STORAGE-EXHAUSTION",
            Self::StorageCorruption => "CDDRM-STORAGE-CORRUPTION",
            Self::KernelCrash => "CDDRM-KERNEL-CRASH",
            Self::JournalCompromise => "CDDRM-JOURNAL-COMPROMISE",
            Self::SecurityContainment => "CDDRM-SECURITY-CONTAINMENT",
            Self::WorkspaceLoss => "CDDRM-WORKSPACE-LOSS",
            Self::OperatorAbort => "CDDRM-OPERATOR-ABORT",
            Self::SensorUnavailable => "CDDRM-SENSOR-UNAVAILABLE",
            Self::Unknown => "CDDRM-UNKNOWN-CLASS",
        }
    }

    /// Invariant-cluster tier mapping for UI grouping.
    pub fn tier(self) -> u8 {
        match self {
            Self::JournalCompromise
            | Self::SecurityContainment
            | Self::WorkspaceLoss
            | Self::StorageCorruption
            | Self::InvalidInput
            | Self::Unknown => 0,
            Self::KernelCrash => 1,
            Self::ThermalRunaway
            | Self::MemoryExhaustion
            | Self::StorageExhaustion
            | Self::SensorUnavailable => 2,
            Self::OperatorAbort => 3,
            Self::None => TIER_UNKNOWN,
        }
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
    BreakGlass,
}

impl ContinuityMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "NOMINAL",
            Self::Degraded => "DEGRADED",
            Self::Recovery => "RECOVERY",
            Self::FailClosed => "FAIL_CLOSED",
            Self::BreakGlass => "BREAK_GLASS",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SensorState {
    #[default]
    Available,
    Unavailable,
    /// Previously available this session, then vanished (mid-session dropout).
    Dropped,
}

impl SensorState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "AVAILABLE",
            Self::Unavailable => "UNAVAILABLE",
            Self::Dropped => "DROPPED",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "AVAILABLE" => Self::Available,
            "UNAVAILABLE" => Self::Unavailable,
            "DROPPED" => Self::Dropped,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IncidentPhase {
    /// External/on-demand feeder phase only; never entered by live faults.
    Discovery,
    #[default]
    Monitoring,
    Detected,
    Triage,
    Containment,
    Recovery,
    Verification,
    VerifiedFailback,
    Closed,
    BreakGlass,
}

impl IncidentPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Discovery => "DISCOVERY",
            Self::Monitoring => "MONITORING",
            Self::Detected => "DETECTED",
            Self::Triage => "TRIAGE",
            Self::Containment => "CONTAINMENT",
            Self::Recovery => "RECOVERY",
            Self::Verification => "VERIFICATION",
            Self::VerifiedFailback => "VERIFIED_FAILBACK",
            Self::Closed => "CLOSED",
            Self::BreakGlass => "BREAK_GLASS",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "DISCOVERY" => Self::Discovery,
            "MONITORING" => Self::Monitoring,
            "DETECTED" => Self::Detected,
            "TRIAGE" => Self::Triage,
            "CONTAINMENT" => Self::Containment,
            "RECOVERY" => Self::Recovery,
            "VERIFICATION" => Self::Verification,
            "VERIFIED_FAILBACK" => Self::VerifiedFailback,
            "CLOSED" => Self::Closed,
            "BREAK_GLASS" => Self::BreakGlass,
            _ => return None,
        })
    }

    pub fn is_absorbing(self) -> bool {
        self == Self::BreakGlass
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
    Discovery,
    Containment,
    OperatorAck,
    VerifiedFailback,
    Closure,
    BreakGlass,
}

impl IncidentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Assessment => "ASSESSMENT",
            Self::Recovery => "RECOVERY",
            Self::Drill => "DRILL",
            Self::Verification => "VERIFICATION",
            Self::Discovery => "DISCOVERY",
            Self::Containment => "CONTAINMENT",
            Self::OperatorAck => "OPERATOR_ACK",
            Self::VerifiedFailback => "VERIFIED_FAILBACK",
            Self::Closure => "CLOSURE",
            Self::BreakGlass => "BREAK_GLASS",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "ASSESSMENT" => Self::Assessment,
            "RECOVERY" => Self::Recovery,
            "DRILL" => Self::Drill,
            "VERIFICATION" => Self::Verification,
            "DISCOVERY" => Self::Discovery,
            "CONTAINMENT" => Self::Containment,
            "OPERATOR_ACK" => Self::OperatorAck,
            "VERIFIED_FAILBACK" => Self::VerifiedFailback,
            "CLOSURE" => Self::Closure,
            "BREAK_GLASS" => Self::BreakGlass,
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
    Failed,
    BreakGlass,
    Closed,
}

impl IncidentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::Recovering => "RECOVERING",
            Self::Recovered => "RECOVERED",
            Self::Blocked => "BLOCKED",
            Self::Verified => "VERIFIED",
            Self::Failed => "FAILED",
            Self::BreakGlass => "BREAK_GLASS",
            Self::Closed => "CLOSED",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "OPEN" => Self::Open,
            "RECOVERING" => Self::Recovering,
            "RECOVERED" => Self::Recovered,
            "BLOCKED" => Self::Blocked,
            "VERIFIED" => Self::Verified,
            "FAILED" => Self::Failed,
            "BREAK_GLASS" => Self::BreakGlass,
            "CLOSED" => Self::Closed,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StoreClass {
    #[default]
    SealedJournal,
    TrustRootPolicy,
    SealedIncidentLedger,
    RebuildableIndex,
    RebuildableCache,
    EphemeralUiState,
}

impl StoreClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SealedJournal => "SEALED_JOURNAL",
            Self::TrustRootPolicy => "TRUST_ROOT_POLICY",
            Self::SealedIncidentLedger => "SEALED_INCIDENT_LEDGER",
            Self::RebuildableIndex => "REBUILDABLE_INDEX",
            Self::RebuildableCache => "REBUILDABLE_CACHE",
            Self::EphemeralUiState => "EPHEMERAL_UI_STATE",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiagnosticSeverity {
    #[default]
    Info,
    Warning,
    Error,
}

impl DiagnosticSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "info" => Self::Info,
            "warning" | "warn" => Self::Warning,
            "error" => Self::Error,
            _ => return None,
        })
    }
}

// ============================================================================
// Validation helpers
// ============================================================================

fn clean_single_line(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

fn clean_incident_id(s: &str) -> bool {
    clean_single_line(s, MAX_ID_BYTES)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

fn clean_actor(s: &str) -> bool {
    clean_single_line(s, MAX_ACTOR_BYTES)
}

fn clean_detail(s: &str) -> bool {
    s.len() <= MAX_DETAIL_BYTES && !s.chars().any(char::is_control)
}

fn clean_path(s: &str) -> bool {
    clean_single_line(s, MAX_PATH_BYTES)
}

fn clean_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_step_mask(mask: u32) -> bool {
    mask & !((1u32 << MAX_RECOVERY_STEPS) - 1) == 0
}

// ============================================================================
// Inputs, assessment, diagnostics, plan
// ============================================================================

/// Deterministic catastrophe/recovery inputs. Mirrors `WrightCddrmInputs` in
/// `contracts/frontier_cddrm.h`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CddrmInputs {
    pub thermal_c_milli: i32,
    pub thermal_slope_milli_per_s: i32,
    pub memory_avail_pct: u8,
    pub storage_free_pct: u8,
    pub kernel_restarts: u8,
    pub active_background_jobs: u8,
    pub rto_budget_seconds: u32,
    pub rpo_budget_seconds: u32,
    pub checkpoint_age_seconds: u64,
    pub thermal_sensor_state: SensorState,
    pub memory_sensor_state: SensorState,
    pub strict_hardware_mode: bool,
    pub journal_integrity_ok: bool,
    pub storage_integrity_ok: bool,
    pub workspace_accessible: bool,
    pub checkpoint_available: bool,
    pub standby_available: bool,
    pub kill_switch_active: bool,
    pub lockdown_active: bool,
    pub valid: bool,
}

impl Default for CddrmInputs {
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
            thermal_sensor_state: SensorState::Available,
            memory_sensor_state: SensorState::Available,
            strict_hardware_mode: false,
            journal_integrity_ok: true,
            storage_integrity_ok: true,
            workspace_accessible: true,
            checkpoint_available: true,
            standby_available: false, // honest default: no standby claimed
            kill_switch_active: false,
            lockdown_active: false,
            valid: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub primary_class: CatastropheClass,
    pub severity: Severity,
    pub continuity_mode: ContinuityMode,
    pub phase: IncidentPhase,
    pub lane_a_protected: bool,
    pub fail_closed: bool,
    pub operator_ack_required: bool,
    pub sensor_unavailable: bool,
    pub shed_background: bool,
    pub kill_switch_latched: bool,
    pub recommended_rto_seconds: u32,
    pub recommended_rpo_seconds: u32,
    pub estimated_rto_seconds: u32,
    pub estimated_rpo_seconds: u32,
    pub step_mask: u32,
    pub retry_count: u32,
    pub flap_count: u32,
    pub incident_id: String,
    pub rationale: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPlan {
    pub incident_id: String,
    pub primary_class: CatastropheClass,
    pub severity: Severity,
    pub phase: IncidentPhase,
    pub requires_operator_ack: bool,
    pub fail_closed: bool,
    pub zero_persistence: bool,
    pub steps: Vec<RecoveryStep>,
    pub estimated_rto_seconds: u32,
    pub estimated_rpo_seconds: u32,
    pub summary: String,
}

/// Discovery finding compatible with mainline `ipc::DiagnosticItem` fields
/// plus CDDRM classification and deterministic seed/test identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryFinding {
    pub severity: DiagnosticSeverity,
    pub code: String,
    pub tool: String,
    pub file: String,
    pub line: u64,
    pub col: u64,
    pub message: String,
    pub seed_id: String,
    pub catastrophe_class: CatastropheClass,
    pub cddrm_severity: Severity,
    pub tier: u8,
    pub deterministic_seed: bool,
}

/// Mainline 7-field DiagnosticItem shape (`ui/src/kernel_client.hpp:479`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagnosticItem {
    pub file: String,
    pub line: u64,
    pub col: u64,
    pub severity: String,
    pub code: String,
    pub tool: String,
    pub message: String,
}

impl DiscoveryFinding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        severity: DiagnosticSeverity,
        code: &str,
        tool: &str,
        file: &str,
        line: u64,
        col: u64,
        message: &str,
        seed_id: &str,
        catastrophe_class: CatastropheClass,
        cddrm_severity: Severity,
        tier: u8,
        deterministic_seed: bool,
    ) -> Result<Self, CddrmError> {
        let finding = Self {
            severity,
            code: code.to_string(),
            tool: tool.to_string(),
            file: file.to_string(),
            line,
            col,
            message: message.to_string(),
            seed_id: seed_id.to_string(),
            catastrophe_class,
            cddrm_severity,
            tier,
            deterministic_seed,
        };
        finding.validate()?;
        Ok(finding)
    }

    pub fn validate(&self) -> Result<(), CddrmError> {
        if !clean_single_line(&self.code, MAX_CODE_BYTES) {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "finding code must be bounded single-line text",
            ));
        }
        if self.tool != TOOL_DISCOVERY && self.tool != TOOL_RECOVERY {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "finding tool must be CDDRM Discovery or CDDRM Recovery",
            ));
        }
        if !clean_path(&self.file) {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "finding file must be non-empty bounded single-line text",
            ));
        }
        if !clean_single_line(&self.message, MAX_MESSAGE_BYTES) {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "finding message must be bounded single-line text",
            ));
        }
        if !clean_single_line(&self.seed_id, MAX_SEED_ID_BYTES) {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "finding seed_id must be non-empty bounded single-line text",
            ));
        }
        if self.tier > 3 && self.tier != TIER_UNKNOWN {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "finding tier must be 0..=3 or TIER_UNKNOWN",
            ));
        }
        Ok(())
    }

    fn flattened_message(&self) -> String {
        let suffix = format!(" [seed_id={}]", self.seed_id);
        if self.message.len() + suffix.len() <= MAX_MESSAGE_BYTES {
            return format!("{}{}", self.message, suffix);
        }
        let avail = MAX_MESSAGE_BYTES.saturating_sub(suffix.len());
        let mut cut = avail;
        while cut > 0 && !self.message.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}{}", &self.message[..cut], suffix)
    }

    pub fn to_diagnostic_item(&self) -> DiagnosticItem {
        DiagnosticItem {
            file: self.file.clone(),
            line: self.line,
            col: self.col,
            severity: self.severity.as_str().to_string(),
            code: self.code.clone(),
            tool: self.tool.clone(),
            message: self.flattened_message(),
        }
    }
}

/// Bounded on-demand Discovery feed. It is intentionally not consulted by the
/// live assessment hot path; consumers merge it into Diagnostics/DETECTED.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveryFeed {
    findings: Vec<DiscoveryFinding>,
    dropped: u64,
}

impl DiscoveryFeed {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, finding: DiscoveryFinding) -> Result<(), CddrmError> {
        finding.validate()?;
        if self.findings.len() >= MAX_FINDINGS {
            self.dropped = self.dropped.saturating_add(1);
            return Err(CddrmError::new("LIMIT", "bounded discovery feed full"));
        }
        self.findings.push(finding);
        Ok(())
    }

    pub fn findings(&self) -> &[DiscoveryFinding] {
        &self.findings
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn diagnostic_items(&self) -> Vec<DiagnosticItem> {
        self.findings
            .iter()
            .map(DiscoveryFinding::to_diagnostic_item)
            .collect()
    }
}

fn invalid_inputs(i: &CddrmInputs) -> bool {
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
        CatastropheClass::InvalidInput => 15,
        CatastropheClass::ThermalRunaway => 45,
        CatastropheClass::MemoryExhaustion => 60,
        CatastropheClass::StorageExhaustion => 180,
        CatastropheClass::StorageCorruption => 180,
        CatastropheClass::KernelCrash => 90,
        CatastropheClass::JournalCompromise => 300,
        CatastropheClass::SecurityContainment => 120,
        CatastropheClass::WorkspaceLoss => 240,
        CatastropheClass::OperatorAbort => 15,
        CatastropheClass::SensorUnavailable => 30,
        CatastropheClass::Unknown => rto_budget.max(1),
    }
}

/// Deterministically evaluate catastrophe inputs. Never panics; malformed or
/// incomplete state fails closed as Unknown catastrophe. Sensor states that
/// are not `Available` never contribute fabricated temperatures or memory
/// headroom.
pub fn evaluate(i: &CddrmInputs) -> Assessment {
    let mut class = CatastropheClass::None;
    let mut severity = Severity::Nominal;
    let mut fail_closed = false;
    let mut sensor_unavailable = false;
    let mut shed_background = false;
    let mut kill_switch_latched = false;
    let mut rationale = String::from("Nominal continuity: all catastrophe inputs within budget.");

    let invalid = invalid_inputs(i);
    if invalid {
        severity = Severity::Catastrophe;
        class = CatastropheClass::InvalidInput;
        fail_closed = true;
        rationale = String::from("Invalid or incomplete catastrophe inputs; failing closed.");
    } else {
        let thermal_missing = i.thermal_sensor_state != SensorState::Available;
        let memory_missing = i.memory_sensor_state != SensorState::Available;
        if thermal_missing || memory_missing {
            sensor_unavailable = true;
            shed_background = true;
            let strict_latch = i.thermal_sensor_state == SensorState::Dropped
                || i.memory_sensor_state == SensorState::Dropped
                || i.strict_hardware_mode;
            if strict_latch {
                kill_switch_latched = true;
                fail_closed = true;
                severity = Severity::Catastrophe;
                class = CatastropheClass::SensorUnavailable;
                rationale = String::from(
                    "Sensor state unavailable (dropped/strict hardware); kill switch latched, Tier 2 background shed, fail closed without fabricated readings.",
                );
            } else {
                severity = Severity::Degraded;
                class = CatastropheClass::SensorUnavailable;
                rationale = String::from(
                    "Sensor state unavailable; Tier 2 background/swarm concurrency shed to 0 and CDDRM diagnostic emitted; no fabricated readings.",
                );
            }
        }

        if i.kill_switch_active || i.lockdown_active {
            if Severity::Catastrophe > severity {
                severity = Severity::Catastrophe;
                class = CatastropheClass::SecurityContainment;
                rationale = String::from(
                    "Kill switch or lockdown active; security containment required.",
                );
            }
            fail_closed = true;
        }
        if !i.journal_integrity_ok {
            if Severity::Catastrophe > severity {
                severity = Severity::Catastrophe;
                class = CatastropheClass::JournalCompromise;
                rationale = String::from(
                    "Journal integrity verification failed; fail closed and verify chain.",
                );
            }
            fail_closed = true;
        }
        if !i.storage_integrity_ok {
            if Severity::Catastrophe > severity {
                severity = Severity::Catastrophe;
                class = CatastropheClass::StorageCorruption;
                rationale = String::from(
                    "Storage integrity verification failed; fail closed and quarantine corrupt state.",
                );
            }
            fail_closed = true;
        }
        if !i.workspace_accessible {
            if Severity::Catastrophe > severity {
                severity = Severity::Catastrophe;
                class = CatastropheClass::WorkspaceLoss;
                rationale = String::from(
                    "Workspace root inaccessible; fail closed until explicit relocation/acknowledgement.",
                );
            }
            fail_closed = true;
        }

        if i.thermal_sensor_state == SensorState::Available {
            if i.thermal_c_milli >= THERMAL_CATASTROPHE_MILLI
                || (i.thermal_c_milli >= THERMAL_DEGRADED_MILLI
                    && i.thermal_slope_milli_per_s >= THERMAL_SLOPE_CATASTROPHE_MILLI_PER_S)
            {
                if Severity::Catastrophe > severity {
                    severity = Severity::Catastrophe;
                    class = CatastropheClass::ThermalRunaway;
                    rationale = String::from(
                        "Thermal runaway threshold reached; freeze background and recover.",
                    );
                }
            } else if i.thermal_c_milli >= THERMAL_DEGRADED_MILLI {
                if Severity::Degraded > severity {
                    severity = Severity::Degraded;
                    class = CatastropheClass::ThermalRunaway;
                    rationale = String::from(
                        "Thermal clamp band reached; degraded continuity mode.",
                    );
                }
            } else if i.thermal_c_milli >= THERMAL_WATCH_MILLI
                || i.thermal_slope_milli_per_s >= THERMAL_SLOPE_WATCH_MILLI_PER_S
            {
                if Severity::Watch > severity {
                    severity = Severity::Watch;
                    class = CatastropheClass::ThermalRunaway;
                    rationale = String::from(
                        "Thermal watch band; monitor and reduce background pressure.",
                    );
                }
            }
        }

        if i.memory_sensor_state == SensorState::Available {
            if i.memory_avail_pct <= MEMORY_CATASTROPHE_PCT {
                if Severity::Catastrophe > severity {
                    severity = Severity::Catastrophe;
                    class = CatastropheClass::MemoryExhaustion;
                    rationale = String::from(
                        "Memory exhaustion threshold reached; recovery mode.",
                    );
                }
            } else if i.memory_avail_pct <= MEMORY_DEGRADED_PCT {
                if Severity::Degraded > severity {
                    severity = Severity::Degraded;
                    class = CatastropheClass::MemoryExhaustion;
                    rationale = String::from(
                        "Low available memory; degraded continuity mode.",
                    );
                }
            } else if i.memory_avail_pct <= MEMORY_WATCH_PCT {
                if Severity::Watch > severity {
                    severity = Severity::Watch;
                    class = CatastropheClass::MemoryExhaustion;
                    rationale = String::from(
                        "Memory watch band; monitor reclamation.",
                    );
                }
            }
        }

        if i.storage_free_pct <= STORAGE_CATASTROPHE_PCT {
            if Severity::Catastrophe > severity {
                severity = Severity::Catastrophe;
                class = CatastropheClass::StorageExhaustion;
                rationale = String::from(
                    "Storage exhaustion threshold reached; recovery mode.",
                );
            }
        } else if i.storage_free_pct <= STORAGE_DEGRADED_PCT {
            if Severity::Degraded > severity {
                severity = Severity::Degraded;
                class = CatastropheClass::StorageExhaustion;
                rationale = String::from(
                    "Low storage headroom; degraded continuity mode.",
                );
            }
        } else if i.storage_free_pct <= STORAGE_WATCH_PCT {
            if Severity::Watch > severity {
                severity = Severity::Watch;
                class = CatastropheClass::StorageExhaustion;
                rationale = String::from(
                    "Storage watch band; monitor workspace growth.",
                );
            }
        }

        if i.kernel_restarts >= RESTART_CATASTROPHE {
            if Severity::Catastrophe > severity {
                severity = Severity::Catastrophe;
                class = CatastropheClass::KernelCrash;
                rationale = String::from(
                    "Repeated kernel restarts; enter crash recovery.",
                );
            }
        } else if i.kernel_restarts >= RESTART_DEGRADED {
            if Severity::Degraded > severity {
                severity = Severity::Degraded;
                class = CatastropheClass::KernelCrash;
                rationale = String::from(
                    "Repeated kernel restarts; degraded continuity mode.",
                );
            }
        } else if i.kernel_restarts >= RESTART_WATCH {
            if Severity::Watch > severity {
                severity = Severity::Watch;
                class = CatastropheClass::KernelCrash;
                rationale = String::from(
                    "Kernel restart observed; watch continuity.",
                );
            }
        }

        if i.active_background_jobs >= BACKGROUND_JOBS_WATCH {
            if Severity::Watch > severity {
                severity = Severity::Watch;
                class = CatastropheClass::None;
                rationale = String::from(
                    "Background job pressure elevated; watch admission.",
                );
            }
        }
        if i.checkpoint_age_seconds > u64::from(i.rpo_budget_seconds) {
            if Severity::Watch > severity {
                severity = Severity::Watch;
                class = CatastropheClass::None;
                rationale =
                    String::from("Checkpoint age exceeds RPO budget; refresh continuity point.");
            }
        }
    }

    // Security containment / kill switch / journal compromise / workspace loss
    // dominate tie ordering even when another signal has equal Catastrophe
    // severity.
    if !invalid {
        if i.kill_switch_active || i.lockdown_active {
            class = CatastropheClass::SecurityContainment;
            severity = Severity::Catastrophe;
            fail_closed = true;
        } else if !i.journal_integrity_ok {
            class = CatastropheClass::JournalCompromise;
            severity = Severity::Catastrophe;
            fail_closed = true;
        } else if !i.storage_integrity_ok {
            class = CatastropheClass::StorageCorruption;
            severity = Severity::Catastrophe;
            fail_closed = true;
        } else if !i.workspace_accessible {
            class = CatastropheClass::WorkspaceLoss;
            severity = Severity::Catastrophe;
            fail_closed = true;
        }
    }

    if severity >= Severity::Degraded {
        shed_background = true;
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

    let mut assessment = Assessment {
        primary_class: class,
        severity,
        continuity_mode,
        phase,
        lane_a_protected: true,
        fail_closed,
        operator_ack_required: severity == Severity::Catastrophe || fail_closed,
        sensor_unavailable,
        shed_background,
        kill_switch_latched,
        recommended_rto_seconds: recommended_rto,
        recommended_rpo_seconds: recommended_rpo,
        estimated_rto_seconds: estimated_rto,
        estimated_rpo_seconds: estimated_rpo,
        step_mask: 0,
        retry_count: 0,
        flap_count: 0,
        incident_id: String::new(),
        rationale,
    };
    let steps = build_steps(i, &assessment);
    assessment.step_mask = steps.iter().fold(0u32, |m, s| m | s.bit());
    assessment.incident_id = deterministic_incident_id(i, &assessment);
    assessment
}

fn build_steps(i: &CddrmInputs, a: &Assessment) -> Vec<RecoveryStep> {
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
            | CatastropheClass::InvalidInput
            | CatastropheClass::Unknown
    ) || (a.primary_class == CatastropheClass::SensorUnavailable && a.fail_closed)
    {
        steps.push(RecoveryStep::QuarantineState);
    }

    if matches!(
        a.primary_class,
        CatastropheClass::JournalCompromise
            | CatastropheClass::StorageExhaustion
            | CatastropheClass::StorageCorruption
            | CatastropheClass::KernelCrash
            | CatastropheClass::WorkspaceLoss
            | CatastropheClass::InvalidInput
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

fn deterministic_incident_id(i: &CddrmInputs, a: &Assessment) -> String {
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
    feed(&[
        i.journal_integrity_ok as u8,
        i.storage_integrity_ok as u8,
        i.workspace_accessible as u8,
        i.checkpoint_available as u8,
        i.standby_available as u8,
        i.kill_switch_active as u8,
        i.lockdown_active as u8,
        i.strict_hardware_mode as u8,
        sensor_code(i.thermal_sensor_state),
        sensor_code(i.memory_sensor_state),
    ]);
    format!(
        "cddrm_{}_{:016x}",
        a.primary_class.as_str().to_ascii_lowercase(),
        h
    )
}

fn sensor_code(s: SensorState) -> u8 {
    match s {
        SensorState::Available => 0,
        SensorState::Unavailable => 1,
        SensorState::Dropped => 2,
    }
}

/// Build deterministic CDDRM diagnostic findings from an assessment. Used by
/// both Discovery/external probes and live Recovery telemetry; findings are
/// rendered through the mainline Diagnostics/AST surfaces.
pub fn assessment_diagnostics(i: &CddrmInputs, a: &Assessment) -> Vec<DiscoveryFinding> {
    let mut out: Vec<DiscoveryFinding> = Vec::new();
    if a.severity == Severity::Nominal && !a.sensor_unavailable && !a.fail_closed {
        return out;
    }
    let diag_sev = if a.severity == Severity::Catastrophe || a.fail_closed {
        DiagnosticSeverity::Error
    } else {
        DiagnosticSeverity::Warning
    };
    let t = class_tier(a.primary_class);

    if i.thermal_sensor_state != SensorState::Available {
        let msg = format!(
            "thermal sensor {}; no fabricated temperature used; Tier 2 background shed",
            i.thermal_sensor_state.as_str()
        );
        if let Ok(f) = DiscoveryFinding::new(
            diag_sev,
            CatastropheClass::SensorUnavailable.finding_code(),
            TOOL_RECOVERY,
            "cddrm://sensor/thermal",
            0,
            0,
            &msg,
            &format!("{}-sensor-thermal", a.incident_id),
            CatastropheClass::SensorUnavailable,
            a.severity,
            2,
            true,
        ) {
            out.push(f);
        }
    }
    if i.memory_sensor_state != SensorState::Available {
        let msg = format!(
            "memory sensor {}; no fabricated available-memory percentage used; Tier 2 background shed",
            i.memory_sensor_state.as_str()
        );
        if let Ok(f) = DiscoveryFinding::new(
            diag_sev,
            CatastropheClass::SensorUnavailable.finding_code(),
            TOOL_RECOVERY,
            "cddrm://sensor/memory",
            0,
            0,
            &msg,
            &format!("{}-sensor-memory", a.incident_id),
            CatastropheClass::SensorUnavailable,
            a.severity,
            2,
            true,
        ) {
            out.push(f);
        }
    }

    if a.severity >= Severity::Degraded || a.fail_closed {
        let code = a.primary_class.finding_code();
        let file = format!(
            "cddrm://incident/{}",
            a.primary_class.as_str().to_ascii_lowercase()
        );
        let msg = if a.rationale.len() > MAX_MESSAGE_BYTES {
            a.incident_id.clone()
        } else {
            a.rationale.clone()
        };
        if let Ok(f) = DiscoveryFinding::new(
            diag_sev,
            code,
            TOOL_RECOVERY,
            &file,
            0,
            0,
            &msg,
            &format!("{}-class", a.incident_id),
            a.primary_class,
            a.severity,
            t,
            true,
        ) {
            out.push(f);
        }
    }
    out
}

fn class_tier(class: CatastropheClass) -> u8 {
    class.tier()
}

/// Build a deterministic recovery plan from the assessment.
pub fn plan(i: &CddrmInputs) -> RecoveryPlan {
    let a = evaluate(i);
    plan_from_assessment(i, &a)
}

pub fn plan_from_assessment(i: &CddrmInputs, a: &Assessment) -> RecoveryPlan {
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
        incident_id: a.incident_id.clone(),
        primary_class: a.primary_class,
        severity: a.severity,
        phase: a.phase,
        requires_operator_ack: a.operator_ack_required,
        fail_closed: a.fail_closed,
        zero_persistence: a.fail_closed || a.sensor_unavailable && a.kill_switch_latched,
        steps,
        estimated_rto_seconds: a.estimated_rto_seconds,
        estimated_rpo_seconds: a.estimated_rpo_seconds,
        summary,
    }
}

/// Deterministic tabletop scenarios. Unknown scenarios fail closed.
pub fn tabletop_inputs(scenario: &str) -> CddrmInputs {
    let mut i = CddrmInputs::default();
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
        "storage_corruption" => {
            i.storage_integrity_ok = false;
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
        "sensor_unavailable" => {
            i.thermal_sensor_state = SensorState::Unavailable;
            i.memory_sensor_state = SensorState::Unavailable;
            i.thermal_c_milli = 0;
        }
        "sensor_dropped" => {
            i.thermal_sensor_state = SensorState::Dropped;
            i.thermal_c_milli = 0;
        }
        _ => {
            i.valid = false;
        }
    }
    i
}

pub fn tabletop_plan(scenario: &str) -> (Assessment, RecoveryPlan) {
    let i = tabletop_inputs(scenario);
    let a = evaluate(&i);
    let p = plan_from_assessment(&i, &a);
    (a, p)
}

/// Build a sealed-drill incident record (without MAC; seal via the wired
/// `frontier_cddrm` ledger adapter).
pub fn tabletop_drill_event(
    scenario: &str,
    actor_id: &str,
    epoch_ms: u64,
) -> Result<SealedIncident, CddrmError> {
    let inputs = tabletop_inputs(scenario);
    let assessment = evaluate(&inputs);
    let plan = plan_from_assessment(&inputs, &assessment);
    let status = if assessment.fail_closed {
        IncidentStatus::Blocked
    } else if assessment.severity >= Severity::Degraded {
        IncidentStatus::Recovered
    } else {
        IncidentStatus::Verified
    };
    let detail = format!(
        "tabletop drill scenario={} steps={} rto_est={}s rpo_est={}s",
        scenario,
        plan.steps.len(),
        plan.estimated_rto_seconds,
        plan.estimated_rpo_seconds
    );
    let rec = SealedIncident {
        seq: 1,
        kind: IncidentKind::Drill,
        class: assessment.primary_class,
        severity: assessment.severity,
        phase: assessment.phase,
        status,
        lane_a_protected: assessment.lane_a_protected,
        fail_closed: assessment.fail_closed,
        break_glass: assessment.kill_switch_latched && assessment.fail_closed,
        operator_acked: false,
        retry_count: 0,
        flap_count: 0,
        step_mask: assessment.step_mask,
        incident_id: plan.incident_id,
        actor_id: actor_id.to_string(),
        detail,
        epoch_ms,
        entry_mac: String::new(),
    };
    validate_sealed_incident(&rec)?;
    Ok(rec)
}

// ============================================================================
// Per-store RTO/RPO contracts
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreBudgetStatus {
    pub within_rto: bool,
    pub within_rpo: bool,
}

impl StoreBudgetStatus {
    pub fn breached(self) -> bool {
        !self.within_rto || !self.within_rpo
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreContract {
    pub store_class: StoreClass,
    pub name: &'static str,
    pub rto_seconds: u32,
    pub rpo_seconds: u32,
    pub sealed: bool,
    pub fail_closed_on_loss: bool,
    pub allow_rebuild: bool,
    pub operator_ack_required: bool,
    pub notes: &'static str,
}

impl StoreContract {
    pub fn validate(&self) -> Result<(), CddrmError> {
        if self.rto_seconds == 0 {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "store RTO budget must be positive",
            ));
        }
        match self.store_class {
            StoreClass::SealedJournal
            | StoreClass::TrustRootPolicy
            | StoreClass::SealedIncidentLedger => {
                if self.rpo_seconds != 0 {
                    return Err(CddrmError::new(
                        "POLICY_BLOCKED",
                        "sealed journal/ledger/trust-root policy store requires RPO=0",
                    ));
                }
                if !self.sealed || !self.fail_closed_on_loss || self.allow_rebuild {
                    return Err(CddrmError::new(
                        "POLICY_BLOCKED",
                        "sealed store must fail closed on loss and must never reset or rebuild",
                    ));
                }
                if !self.operator_ack_required {
                    return Err(CddrmError::new(
                        "POLICY_BLOCKED",
                        "sealed store recovery requires operator acknowledgement",
                    ));
                }
            }
            StoreClass::RebuildableIndex
            | StoreClass::RebuildableCache
            | StoreClass::EphemeralUiState => {
                if self.rpo_seconds == 0 {
                    return Err(CddrmError::new(
                        "POLICY_BLOCKED",
                        "rebuildable store class requires RPO>0",
                    ));
                }
                if self.sealed || self.fail_closed_on_loss || !self.allow_rebuild {
                    return Err(CddrmError::new(
                        "POLICY_BLOCKED",
                        "rebuildable store must allow rebuild and must not claim sealed RPO=0",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn budget_status(
        &self,
        observed_rto_seconds: u32,
        observed_rpo_seconds: u32,
    ) -> StoreBudgetStatus {
        StoreBudgetStatus {
            within_rto: observed_rto_seconds <= self.rto_seconds,
            within_rpo: observed_rpo_seconds <= self.rpo_seconds,
        }
    }
}

pub const DEFAULT_STORE_CONTRACTS: [StoreContract; STORE_CLASS_COUNT] = [
    StoreContract {
        store_class: StoreClass::SealedJournal,
        name: "sealed-journal",
        rto_seconds: 30,
        rpo_seconds: 0,
        sealed: true,
        fail_closed_on_loss: true,
        allow_rebuild: false,
        operator_ack_required: true,
        notes: "sealed journals/ledgers require RPO=0; missing/tampered state never resets genesis",
    },
    StoreContract {
        store_class: StoreClass::TrustRootPolicy,
        name: "trust-root-policy",
        rto_seconds: 60,
        rpo_seconds: 0,
        sealed: true,
        fail_closed_on_loss: true,
        allow_rebuild: false,
        operator_ack_required: true,
        notes: "principals/capabilities/kill-switch/policy fail closed and are never reset",
    },
    StoreContract {
        store_class: StoreClass::SealedIncidentLedger,
        name: "sealed-incident-ledger",
        rto_seconds: 30,
        rpo_seconds: 0,
        sealed: true,
        fail_closed_on_loss: true,
        allow_rebuild: false,
        operator_ack_required: true,
        notes: "frontier_cddrm.db/.anchor/.lock MAC-chained incident evidence",
    },
    StoreContract {
        store_class: StoreClass::RebuildableIndex,
        name: "rebuildable-index",
        rto_seconds: 120,
        rpo_seconds: 60,
        sealed: false,
        fail_closed_on_loss: false,
        allow_rebuild: true,
        operator_ack_required: false,
        notes: "workspace search/graph index; RPO>0 permitted; rebuild on demand",
    },
    StoreContract {
        store_class: StoreClass::RebuildableCache,
        name: "rebuildable-cache",
        rto_seconds: 30,
        rpo_seconds: 60,
        sealed: false,
        fail_closed_on_loss: false,
        allow_rebuild: true,
        operator_ack_required: false,
        notes: "derived caches; RPO>0 permitted; stale entries discarded on rebuild",
    },
    StoreContract {
        store_class: StoreClass::EphemeralUiState,
        name: "ephemeral-ui-state",
        rto_seconds: 10,
        rpo_seconds: 30,
        sealed: false,
        fail_closed_on_loss: false,
        allow_rebuild: true,
        operator_ack_required: false,
        notes: "layout/theme/session UI state; corrupt files quarantined and defaults rebuilt",
    },
];

pub fn validate_store_contracts(contracts: &[StoreContract]) -> Result<(), CddrmError> {
    let mut seen = [false; STORE_CLASS_COUNT];
    for c in contracts {
        c.validate()?;
        let idx = match c.store_class {
            StoreClass::SealedJournal => 0,
            StoreClass::TrustRootPolicy => 1,
            StoreClass::SealedIncidentLedger => 2,
            StoreClass::RebuildableIndex => 3,
            StoreClass::RebuildableCache => 4,
            StoreClass::EphemeralUiState => 5,
        };
        if seen[idx] {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "duplicate store contract class",
            ));
        }
        seen[idx] = true;
    }
    if seen.iter().any(|s| !*s) {
        return Err(CddrmError::new(
            "INVALID_ARGUMENT",
            "store contract table must cover all six store classes",
        ));
    }
    Ok(())
}

// ============================================================================
// State machine: retry/flap guard, preemption, break-glass
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryGuard {
    pub retry_count: u32,
    pub max_retries: u32,
    pub flap_count: u32,
    pub retry_exhausted: bool,
    pub break_glass_latched: bool,
}

impl Default for RetryGuard {
    fn default() -> Self {
        Self {
            retry_count: 0,
            max_retries: MAX_RETRIES,
            flap_count: 0,
            retry_exhausted: false,
            break_glass_latched: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreemptionState {
    pub active: bool,
    pub prior_severity: Severity,
    pub peak_severity: Severity,
    pub preempting_class: CatastropheClass,
    pub preemption_count: u32,
    pub epoch_ms: u64,
}

impl Default for PreemptionState {
    fn default() -> Self {
        Self {
            active: false,
            prior_severity: Severity::Nominal,
            peak_severity: Severity::Nominal,
            preempting_class: CatastropheClass::None,
            preemption_count: 0,
            epoch_ms: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultSignal {
    pub class: CatastropheClass,
    pub severity: Severity,
    pub fail_closed: bool,
    pub sensor_unavailable: bool,
    pub shed_background: bool,
    pub kill_switch_latched: bool,
}

impl FaultSignal {
    pub fn from_assessment(a: &Assessment) -> Self {
        Self {
            class: a.primary_class,
            severity: a.severity,
            fail_closed: a.fail_closed,
            sensor_unavailable: a.sensor_unavailable,
            shed_background: a.shed_background,
            kill_switch_latched: a.kill_switch_latched,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorAck {
    pub incident_id: String,
    pub actor_id: String,
    pub epoch_ms: u64,
    pub acknowledged: bool,
    pub break_glass_exit_requested: bool,
    pub repair_requested: bool,
    pub reinit_requested: bool,
    pub note: String,
    pub ack_mac: String,
}

impl OperatorAck {
    pub fn validate(&self) -> Result<(), CddrmError> {
        if !clean_incident_id(&self.incident_id) {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "operator ack incident_id must be a bounded identifier",
            ));
        }
        if !clean_actor(&self.actor_id) {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "operator ack actor_id must be non-empty bounded text",
            ));
        }
        if !clean_detail(&self.note) {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "operator ack note must be bounded control-free text",
            ));
        }
        if !self.ack_mac.is_empty() && !clean_hex64(&self.ack_mac) {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "operator ack_mac must be empty or 64 lowercase hex characters",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentMachine {
    pub incident_id: String,
    pub primary_class: CatastropheClass,
    pub severity: Severity,
    pub phase: IncidentPhase,
    pub fail_closed: bool,
    pub operator_ack_required: bool,
    pub operator_acked: bool,
    pub retry_guard: RetryGuard,
    pub preemption: PreemptionState,
    pub sensor_unavailable: bool,
    pub shed_background: bool,
    pub kill_switch_latched: bool,
    pub opened_at_ms: u64,
    pub detected_at_ms: Option<u64>,
    pub containment_at_ms: Option<u64>,
    pub recovery_at_ms: Option<u64>,
    pub verification_at_ms: Option<u64>,
    pub verified_failback_at_ms: Option<u64>,
    pub closed_at_ms: Option<u64>,
    pub break_glass_at_ms: Option<u64>,
    pub updated_at_ms: u64,
    pub rto_budget_seconds: u32,
    pub rpo_budget_seconds: u32,
    pub rto_breached: bool,
    pub rpo_breached: bool,
}

impl IncidentMachine {
    pub fn monitoring(
        incident_id: &str,
        rto_budget_seconds: u32,
        rpo_budget_seconds: u32,
    ) -> Result<Self, CddrmError> {
        if !clean_incident_id(incident_id) {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "incident_id must be a bounded identifier",
            ));
        }
        if rto_budget_seconds == 0 || rpo_budget_seconds == 0 {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "RTO and RPO budgets must be positive",
            ));
        }
        Ok(Self {
            incident_id: incident_id.to_string(),
            primary_class: CatastropheClass::None,
            severity: Severity::Nominal,
            phase: IncidentPhase::Monitoring,
            fail_closed: false,
            operator_ack_required: false,
            operator_acked: false,
            retry_guard: RetryGuard::default(),
            preemption: PreemptionState::default(),
            sensor_unavailable: false,
            shed_background: false,
            kill_switch_latched: false,
            opened_at_ms: 0,
            detected_at_ms: None,
            containment_at_ms: None,
            recovery_at_ms: None,
            verification_at_ms: None,
            verified_failback_at_ms: None,
            closed_at_ms: None,
            break_glass_at_ms: None,
            updated_at_ms: 0,
            rto_budget_seconds,
            rpo_budget_seconds,
            rto_breached: false,
            rpo_breached: false,
        })
    }

    pub fn from_assessment(
        incident_id: &str,
        assessment: &Assessment,
        at_ms: u64,
        rto_budget_seconds: u32,
        rpo_budget_seconds: u32,
    ) -> Result<Self, CddrmError> {
        let mut m = Self::monitoring(incident_id, rto_budget_seconds, rpo_budget_seconds)?;
        m.primary_class = assessment.primary_class;
        m.severity = assessment.severity;
        m.preemption.peak_severity = assessment.severity;
        m.phase = assessment.phase;
        m.fail_closed = assessment.fail_closed;
        m.operator_ack_required = assessment.operator_ack_required;
        m.sensor_unavailable = assessment.sensor_unavailable;
        m.shed_background = assessment.shed_background;
        m.kill_switch_latched = assessment.kill_switch_latched;
        m.opened_at_ms = at_ms;
        m.updated_at_ms = at_ms;
        if assessment.phase != IncidentPhase::Monitoring {
            m.detected_at_ms = Some(at_ms);
        }
        if assessment.phase == IncidentPhase::Containment {
            m.containment_at_ms = Some(at_ms);
        }
        Ok(m)
    }

    /// Convert an on-demand Discovery finding into a DETECTED incident. This
    /// is the only Discovery intake path; Discovery is never on the hot path.
    pub fn from_discovery_finding(
        incident_id: &str,
        finding: &DiscoveryFinding,
        at_ms: u64,
        rto_budget_seconds: u32,
        rpo_budget_seconds: u32,
    ) -> Result<Self, CddrmError> {
        finding.validate()?;
        let mut m = Self::monitoring(incident_id, rto_budget_seconds, rpo_budget_seconds)?;
        m.primary_class = finding.catastrophe_class;
        m.severity = finding.cddrm_severity;
        m.preemption.peak_severity = finding.cddrm_severity;
        m.phase = IncidentPhase::Detected;
        m.fail_closed = finding.cddrm_severity == Severity::Catastrophe;
        m.operator_ack_required = m.fail_closed;
        m.sensor_unavailable = finding.catastrophe_class == CatastropheClass::SensorUnavailable;
        m.shed_background = finding.cddrm_severity >= Severity::Degraded;
        m.opened_at_ms = at_ms;
        m.detected_at_ms = Some(at_ms);
        m.updated_at_ms = at_ms;
        Ok(m)
    }

    fn ensure_transitionable(&self) -> Result<(), CddrmError> {
        if self.phase == IncidentPhase::BreakGlass {
            return Err(CddrmError::new(
                "BREAK_GLASS_ACTIVE",
                "break-glass is absorbing; explicit operator acknowledgement required",
            ));
        }
        if self.phase == IncidentPhase::Closed {
            return Err(CddrmError::new("INCIDENT_CLOSED", "incident is closed"));
        }
        Ok(())
    }

    fn fail_attempt(&mut self, at_ms: u64) {
        self.retry_guard.flap_count = self.retry_guard.flap_count.saturating_add(1);
        if self.retry_guard.retry_count >= self.retry_guard.max_retries {
            self.retry_guard.retry_exhausted = true;
            self.retry_guard.break_glass_latched = true;
            self.phase = IncidentPhase::BreakGlass;
            self.break_glass_at_ms = Some(at_ms);
            self.fail_closed = true;
            self.operator_ack_required = true;
        } else {
            self.retry_guard.retry_count = self.retry_guard.retry_count.saturating_add(1);
            self.phase = IncidentPhase::Containment;
            self.containment_at_ms = Some(at_ms);
        }
        self.updated_at_ms = at_ms;
    }

    pub fn record_live_fault(&mut self, signal: &FaultSignal, at_ms: u64) -> Result<(), CddrmError> {
        self.ensure_transitionable()?;
        if at_ms < self.updated_at_ms {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "virtual time must be monotonic",
            ));
        }
        let prior_phase = self.phase;
        let escalated = signal.severity > self.severity;
        if escalated {
            let prior_severity = self.severity;
            self.severity = signal.severity;
            self.primary_class = signal.class;
            self.preemption.prior_severity = prior_severity;
            self.preemption.peak_severity = signal.severity;
            self.preemption.preempting_class = signal.class;
            if matches!(
                prior_phase,
                IncidentPhase::Recovery
                    | IncidentPhase::Verification
                    | IncidentPhase::VerifiedFailback
            ) {
                self.preemption.active = true;
                self.preemption.preemption_count =
                    self.preemption.preemption_count.saturating_add(1);
                self.preemption.epoch_ms = at_ms;
                self.phase = IncidentPhase::Containment;
                self.containment_at_ms = Some(at_ms);
            }
        }
        self.fail_closed |= signal.fail_closed;
        self.sensor_unavailable |= signal.sensor_unavailable;
        self.shed_background |= signal.shed_background;
        self.kill_switch_latched |= signal.kill_switch_latched;
        if self.kill_switch_latched {
            self.fail_closed = true;
            self.operator_ack_required = true;
        }
        if self.severity == Severity::Catastrophe || self.fail_closed {
            self.operator_ack_required = true;
        }
        if self.severity >= Severity::Degraded {
            self.shed_background = true;
        }

        match prior_phase {
            IncidentPhase::Discovery | IncidentPhase::Monitoring => {
                self.detected_at_ms = Some(at_ms);
                if self.severity == Severity::Catastrophe || self.fail_closed {
                    self.phase = IncidentPhase::Containment;
                    self.containment_at_ms = Some(at_ms);
                } else if !escalated || self.severity != Severity::Nominal {
                    self.phase = IncidentPhase::Detected;
                }
            }
            IncidentPhase::Detected | IncidentPhase::Triage => {
                if self.severity == Severity::Catastrophe || self.fail_closed {
                    self.phase = IncidentPhase::Containment;
                    self.containment_at_ms = Some(at_ms);
                } else if prior_phase == IncidentPhase::Detected && escalated {
                    self.phase = IncidentPhase::Detected;
                }
            }
            IncidentPhase::Containment => {
                // Active containment is never downgraded.
                self.phase = IncidentPhase::Containment;
            }
            IncidentPhase::Recovery | IncidentPhase::Verification => {
                if escalated {
                    // Preemption already latched Containment above without
                    // consuming a retry; severity/class are monotonic.
                    self.phase = IncidentPhase::Containment;
                } else {
                    self.fail_attempt(at_ms);
                }
            }
            IncidentPhase::VerifiedFailback => {
                if escalated {
                    self.preemption.active = true;
                    self.preemption.preemption_count =
                        self.preemption.preemption_count.saturating_add(1);
                    self.preemption.epoch_ms = at_ms;
                    self.phase = IncidentPhase::Containment;
                    self.containment_at_ms = Some(at_ms);
                }
            }
            IncidentPhase::Closed | IncidentPhase::BreakGlass => {
                return Err(CddrmError::new(
                    "INVALID_TRANSITION",
                    "closed/break-glass phase cannot accept live faults",
                ));
            }
        }
        self.updated_at_ms = at_ms;
        Ok(())
    }

    pub fn triage(&mut self, at_ms: u64) -> Result<(), CddrmError> {
        self.ensure_transitionable()?;
        if self.phase != IncidentPhase::Detected {
            return Err(CddrmError::new(
                "INVALID_TRANSITION",
                "TRIAGE requires DETECTED",
            ));
        }
        self.phase = IncidentPhase::Triage;
        self.updated_at_ms = at_ms;
        Ok(())
    }

    pub fn begin_containment(&mut self, at_ms: u64) -> Result<(), CddrmError> {
        self.ensure_transitionable()?;
        if !matches!(self.phase, IncidentPhase::Detected | IncidentPhase::Triage) {
            return Err(CddrmError::new(
                "INVALID_TRANSITION",
                "CONTAINMENT requires DETECTED or TRIAGE",
            ));
        }
        self.phase = IncidentPhase::Containment;
        self.containment_at_ms = Some(at_ms);
        self.updated_at_ms = at_ms;
        if self.severity == Severity::Catastrophe || self.fail_closed {
            self.operator_ack_required = true;
        }
        Ok(())
    }

    pub fn begin_recovery(&mut self, at_ms: u64) -> Result<(), CddrmError> {
        self.ensure_transitionable()?;
        if self.phase != IncidentPhase::Containment {
            return Err(CddrmError::new(
                "INVALID_TRANSITION",
                "RECOVERY requires CONTAINMENT",
            ));
        }
        self.phase = IncidentPhase::Recovery;
        self.recovery_at_ms = Some(at_ms);
        self.updated_at_ms = at_ms;
        Ok(())
    }

    pub fn begin_verification(&mut self, at_ms: u64) -> Result<(), CddrmError> {
        self.ensure_transitionable()?;
        if self.phase != IncidentPhase::Recovery {
            return Err(CddrmError::new(
                "INVALID_TRANSITION",
                "VERIFICATION requires RECOVERY",
            ));
        }
        self.phase = IncidentPhase::Verification;
        self.verification_at_ms = Some(at_ms);
        self.updated_at_ms = at_ms;
        Ok(())
    }

    pub fn verification_passed(&mut self, at_ms: u64) -> Result<(), CddrmError> {
        self.ensure_transitionable()?;
        if self.phase != IncidentPhase::Verification {
            return Err(CddrmError::new(
                "INVALID_TRANSITION",
                "VERIFIED_FAILBACK requires VERIFICATION",
            ));
        }
        self.phase = IncidentPhase::VerifiedFailback;
        self.verified_failback_at_ms = Some(at_ms);
        self.updated_at_ms = at_ms;
        Ok(())
    }

    pub fn complete_failback(&mut self, at_ms: u64) -> Result<(), CddrmError> {
        self.ensure_transitionable()?;
        if self.phase != IncidentPhase::VerifiedFailback {
            return Err(CddrmError::new(
                "INVALID_TRANSITION",
                "CLOSED requires VERIFIED_FAILBACK",
            ));
        }
        self.phase = IncidentPhase::Closed;
        self.closed_at_ms = Some(at_ms);
        self.updated_at_ms = at_ms;
        Ok(())
    }

    pub fn record_recovery_fault(&mut self, at_ms: u64) -> Result<(), CddrmError> {
        self.ensure_transitionable()?;
        if self.phase != IncidentPhase::Recovery {
            return Err(CddrmError::new(
                "INVALID_TRANSITION",
                "recovery fault requires RECOVERY phase",
            ));
        }
        self.fail_attempt(at_ms);
        Ok(())
    }

    pub fn record_verification_failure(&mut self, at_ms: u64) -> Result<(), CddrmError> {
        self.ensure_transitionable()?;
        if self.phase != IncidentPhase::Verification {
            return Err(CddrmError::new(
                "INVALID_TRANSITION",
                "verification failure requires VERIFICATION phase",
            ));
        }
        self.fail_attempt(at_ms);
        Ok(())
    }

    pub fn observe_budgets(
        &mut self,
        observed_rto_seconds: u32,
        observed_rpo_seconds: u32,
        at_ms: u64,
    ) -> Result<(), CddrmError> {
        self.ensure_transitionable()?;
        if at_ms < self.updated_at_ms {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "virtual time must be monotonic",
            ));
        }
        let rto_breach = observed_rto_seconds > self.rto_budget_seconds;
        let rpo_breach = observed_rpo_seconds > self.rpo_budget_seconds;
        if rto_breach || rpo_breach {
            self.rto_breached |= rto_breach;
            self.rpo_breached |= rpo_breach;
            if Severity::Catastrophe > self.severity {
                let prior = self.severity;
                self.severity = Severity::Catastrophe;
                self.preemption.prior_severity = prior;
                self.preemption.peak_severity = Severity::Catastrophe;
                if matches!(
                    self.phase,
                    IncidentPhase::Recovery
                        | IncidentPhase::Verification
                        | IncidentPhase::VerifiedFailback
                ) {
                    self.preemption.active = true;
                    self.preemption.preemption_count =
                        self.preemption.preemption_count.saturating_add(1);
                    self.preemption.epoch_ms = at_ms;
                }
            } else {
                self.preemption.peak_severity = Severity::Catastrophe;
            }
            self.operator_ack_required = true;
            if matches!(
                self.phase,
                IncidentPhase::Monitoring
                    | IncidentPhase::Discovery
                    | IncidentPhase::Detected
                    | IncidentPhase::Triage
                    | IncidentPhase::Recovery
                    | IncidentPhase::Verification
                    | IncidentPhase::VerifiedFailback
            ) {
                self.phase = IncidentPhase::Containment;
                self.containment_at_ms = Some(at_ms);
            }
            self.updated_at_ms = at_ms;
        }
        Ok(())
    }

    /// Record explicit operator acknowledgement. Break-glass is absorbing and
    /// can only exit through an acknowledged break_glass_exit_requested with
    /// a valid actor and matching incident id.
    pub fn acknowledge_operator(&mut self, ack: &OperatorAck) -> Result<(), CddrmError> {
        ack.validate()?;
        if ack.incident_id != self.incident_id {
            return Err(CddrmError::new(
                "POLICY_BLOCKED",
                "operator ack incident id does not match",
            ));
        }
        if !ack.acknowledged {
            return Err(CddrmError::new(
                "OPERATOR_ACK_REQUIRED",
                "operator acknowledgement flag is false",
            ));
        }
        if self.phase == IncidentPhase::BreakGlass {
            if !ack.break_glass_exit_requested {
                return Err(CddrmError::new(
                    "OPERATOR_ACK_REQUIRED",
                    "break-glass exit requires explicit break_glass_exit_requested",
                ));
            }
            self.operator_acked = true;
            self.phase = IncidentPhase::Closed;
            self.closed_at_ms = Some(ack.epoch_ms);
            self.updated_at_ms = ack.epoch_ms;
            return Ok(());
        }
        if self.phase == IncidentPhase::Closed {
            return Err(CddrmError::new("INCIDENT_CLOSED", "incident is closed"));
        }
        self.operator_acked = true;
        self.updated_at_ms = ack.epoch_ms;
        Ok(())
    }
}

// ============================================================================
// Zero-persistence break-glass RAM diagnostics
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RamDiagnostic {
    pub seq: u64,
    pub epoch_ms: u64,
    pub finding: DiscoveryFinding,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakGlassState {
    pub active: bool,
    pub zero_persistence: bool,
    pub workspace_mutations_blocked: bool,
    pub operator_ack_required: bool,
    pub incident_id: String,
    pub reason: String,
    pub latching_seq: u64,
    pub records: Vec<RamDiagnostic>,
    pub next_seq: u64,
    pub dropped_records: u64,
}

impl BreakGlassState {
    pub fn enter(incident_id: &str, reason: &str) -> Result<Self, CddrmError> {
        if !clean_incident_id(incident_id) {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "break-glass incident_id must be a bounded identifier",
            ));
        }
        if reason.is_empty() || !clean_detail(reason) {
            return Err(CddrmError::new(
                "INVALID_ARGUMENT",
                "break-glass reason must be bounded control-free text",
            ));
        }
        Ok(Self {
            active: true,
            zero_persistence: true,
            workspace_mutations_blocked: true,
            operator_ack_required: true,
            incident_id: incident_id.to_string(),
            reason: reason.to_string(),
            latching_seq: 1,
            records: Vec::with_capacity(MAX_BREAK_GLASS_RECORDS),
            next_seq: 1,
            dropped_records: 0,
        })
    }

    pub fn push_diagnostic(
        &mut self,
        finding: &DiscoveryFinding,
        epoch_ms: u64,
    ) -> Result<u64, CddrmError> {
        if !self.active {
            return Err(CddrmError::new(
                "BREAK_GLASS_INACTIVE",
                "break-glass state is not active",
            ));
        }
        finding.validate()?;
        if self.records.len() >= MAX_BREAK_GLASS_RECORDS {
            self.dropped_records = self.dropped_records.saturating_add(1);
            return Err(CddrmError::new(
                "LIMIT",
                "bounded break-glass RAM diagnostics are full",
            ));
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.records.push(RamDiagnostic {
            seq,
            epoch_ms,
            finding: finding.clone(),
        });
        Ok(seq)
    }

    pub fn diagnostic_items(&self) -> Vec<DiagnosticItem> {
        self.records
            .iter()
            .map(|r| r.finding.to_diagnostic_item())
            .collect()
    }

    pub fn operator_ack_exit(&mut self, ack: &OperatorAck) -> Result<(), CddrmError> {
        if !self.active {
            return Err(CddrmError::new(
                "BREAK_GLASS_INACTIVE",
                "break-glass state is not active",
            ));
        }
        ack.validate()?;
        if ack.incident_id != self.incident_id {
            return Err(CddrmError::new(
                "POLICY_BLOCKED",
                "operator ack incident id does not match break-glass incident",
            ));
        }
        if !ack.acknowledged || !ack.break_glass_exit_requested {
            return Err(CddrmError::new(
                "OPERATOR_ACK_REQUIRED",
                "break-glass exit requires acknowledged break_glass_exit_requested",
            ));
        }
        self.active = false;
        Ok(())
    }
}

// ============================================================================
// Sealed incident ledger contract (frontier_cddrm)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedIncident {
    pub seq: u64,
    pub kind: IncidentKind,
    pub class: CatastropheClass,
    pub severity: Severity,
    pub phase: IncidentPhase,
    pub status: IncidentStatus,
    pub lane_a_protected: bool,
    pub fail_closed: bool,
    pub break_glass: bool,
    pub operator_acked: bool,
    pub retry_count: u32,
    pub flap_count: u32,
    pub step_mask: u32,
    pub incident_id: String,
    pub actor_id: String,
    pub detail: String,
    pub epoch_ms: u64,
    pub entry_mac: String,
}

pub fn validate_sealed_incident(rec: &SealedIncident) -> Result<(), CddrmError> {
    if rec.seq == 0 {
        return Err(CddrmError::new(
            "INVALID_ARGUMENT",
            "sealed incident seq must be positive",
        ));
    }
    if !clean_incident_id(&rec.incident_id) {
        return Err(CddrmError::new(
            "INVALID_ARGUMENT",
            "incident_id must be a bounded identifier",
        ));
    }
    if !clean_actor(&rec.actor_id) {
        return Err(CddrmError::new(
            "INVALID_ARGUMENT",
            "actor_id must be non-empty bounded text",
        ));
    }
    if !clean_detail(&rec.detail) {
        return Err(CddrmError::new(
            "INVALID_ARGUMENT",
            "detail must be bounded control-free text",
        ));
    }
    if !rec.lane_a_protected {
        return Err(CddrmError::new(
            "POLICY_BLOCKED",
            "Lane A must remain protected in every incident record",
        ));
    }
    if !validate_step_mask(rec.step_mask) {
        return Err(CddrmError::new(
            "INVALID_ARGUMENT",
            "step_mask contains undefined recovery steps",
        ));
    }
    if rec.class == CatastropheClass::Unknown
        && (!rec.fail_closed || rec.severity != Severity::Catastrophe)
    {
        return Err(CddrmError::new(
            "POLICY_BLOCKED",
            "unknown catastrophe class must fail closed",
        ));
    }
    if rec.break_glass && !rec.fail_closed {
        return Err(CddrmError::new(
            "POLICY_BLOCKED",
            "break-glass record must fail closed",
        ));
    }
    if !rec.entry_mac.is_empty() && !clean_hex64(&rec.entry_mac) {
        return Err(CddrmError::new(
            "INVALID_ARGUMENT",
            "entry_mac must be empty or 64 lowercase hex characters",
        ));
    }
    Ok(())
}

pub trait LedgerMac {
    fn mac(&self, domain: &[u8], parts: &[&[u8]]) -> String;
}

/// Build the canonical MAC input for an incident record. The wired adapter
/// must pass the crate `maia_ir::sealed::Signer` over `LEDGER_MAC_DOMAIN`.
pub fn seal_incident_record<M: LedgerMac>(
    signer: &M,
    seq: u64,
    prev_mac: &str,
    rec: &SealedIncident,
) -> Result<String, CddrmError> {
    validate_sealed_incident(rec)?;
    if !prev_mac.is_empty() && !clean_hex64(prev_mac) {
        return Err(CddrmError::new(
            "INVALID_ARGUMENT",
            "prev_mac must be empty or 64 lowercase hex characters",
        ));
    }
    let seq_b = seq.to_be_bytes();
    let epoch_b = rec.epoch_ms.to_be_bytes();
    let step_b = rec.step_mask.to_be_bytes();
    let retry_b = rec.retry_count.to_be_bytes();
    let flap_b = rec.flap_count.to_be_bytes();
    let lane_a: &[u8] = if rec.lane_a_protected { b"1" } else { b"0" };
    let fail_closed: &[u8] = if rec.fail_closed { b"1" } else { b"0" };
    let break_glass: &[u8] = if rec.break_glass { b"1" } else { b"0" };
    let operator_acked: &[u8] = if rec.operator_acked { b"1" } else { b"0" };
    let parts: [&[u8]; 18] = [
        &seq_b,
        prev_mac.as_bytes(),
        rec.incident_id.as_bytes(),
        rec.kind.as_str().as_bytes(),
        rec.class.as_str().as_bytes(),
        rec.severity.as_str().as_bytes(),
        rec.phase.as_str().as_bytes(),
        rec.status.as_str().as_bytes(),
        lane_a,
        fail_closed,
        break_glass,
        operator_acked,
        &retry_b,
        &flap_b,
        &step_b,
        rec.actor_id.as_bytes(),
        rec.detail.as_bytes(),
        &epoch_b,
    ];
    Ok(signer.mac(LEDGER_MAC_DOMAIN, &parts))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitReceipt {
    pub durable_ack: bool,
    pub seq: u64,
    pub epoch_ms: u64,
    pub incident_id: String,
    pub anchor_mac: String,
    pub entry_mac: String,
    pub detail: String,
}

impl CommitReceipt {
    pub fn new(
        seq: u64,
        epoch_ms: u64,
        incident_id: &str,
        anchor_mac: &str,
        entry_mac: &str,
        detail: &str,
    ) -> Result<Self, CddrmError> {
        if seq == 0 {
            return Err(CddrmError::new("INVALID_ARGUMENT", "receipt seq must be positive"));
        }
        if !clean_incident_id(incident_id) {
            return Err(CddrmError::new("INVALID_ARGUMENT", "invalid receipt incident_id"));
        }
        if !clean_hex64(anchor_mac) || !clean_hex64(entry_mac) {
            return Err(CddrmError::new(
                "INTEGRITY_ERROR",
                "receipt anchor/entry MACs must be 64 lowercase hex characters",
            ));
        }
        if !clean_detail(detail) {
            return Err(CddrmError::new("INVALID_ARGUMENT", "invalid receipt detail"));
        }
        Ok(Self {
            durable_ack: true,
            seq,
            epoch_ms,
            incident_id: incident_id.to_string(),
            anchor_mac: anchor_mac.to_string(),
            entry_mac: entry_mac.to_string(),
            detail: detail.to_string(),
        })
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn nominal_assessment() -> Assessment {
        evaluate(&CddrmInputs::default())
    }

    fn make_finding(code: &str, seed: &str) -> DiscoveryFinding {
        DiscoveryFinding::new(
            DiagnosticSeverity::Error,
            code,
            TOOL_DISCOVERY,
            "tests/catastrophe/seed.rs",
            12,
            4,
            "silent genesis detected",
            seed,
            CatastropheClass::JournalCompromise,
            Severity::Catastrophe,
            0,
            true,
        )
        .expect("finding")
    }

    #[test]
    fn nominal_inputs_produce_nominal_assessment_and_plan() {
        let i = CddrmInputs::default();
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
        assert!(a.incident_id.starts_with("cddrm_none_"));
        let p = plan(&i);
        assert_eq!(p.steps[0], RecoveryStep::FreezeBackground);
        assert_eq!(p.steps[1], RecoveryStep::ProtectInteractiveLane);
        assert_eq!(*p.steps.last().unwrap(), RecoveryStep::ReopenGates);
        assert!(!p.requires_operator_ack);
        assert!(p.summary.contains("Lane A PROTECTED"));
    }

    #[test]
    fn invalid_inputs_fail_closed_unknown() {
        let i = CddrmInputs {
            valid: false,
            ..CddrmInputs::default()
        };
        let a = evaluate(&i);
        assert_eq!(a.primary_class, CatastropheClass::InvalidInput);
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
            CddrmInputs { memory_avail_pct: 101, ..CddrmInputs::default() },
            CddrmInputs { storage_free_pct: 200, ..CddrmInputs::default() },
            CddrmInputs { rto_budget_seconds: 0, ..CddrmInputs::default() },
            CddrmInputs { rpo_budget_seconds: 0, ..CddrmInputs::default() },
            CddrmInputs { thermal_c_milli: -1, ..CddrmInputs::default() },
            CddrmInputs { thermal_slope_milli_per_s: 999_999, ..CddrmInputs::default() },
        ] {
            let a = evaluate(&bad);
            assert_eq!(a.primary_class, CatastropheClass::InvalidInput);
            assert_eq!(a.severity, Severity::Catastrophe);
            assert!(a.fail_closed);
        }
    }

    #[test]
    fn kill_switch_and_lockdown_dominate_with_security_containment() {
        for mut i in [
            CddrmInputs { kill_switch_active: true, ..CddrmInputs::default() },
            CddrmInputs { lockdown_active: true, ..CddrmInputs::default() },
        ] {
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
        let i = CddrmInputs {
            journal_integrity_ok: false,
            ..CddrmInputs::default()
        };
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
    fn storage_corruption_fails_closed() {
        let i = CddrmInputs {
            storage_integrity_ok: false,
            ..CddrmInputs::default()
        };
        let a = evaluate(&i);
        assert_eq!(a.primary_class, CatastropheClass::StorageCorruption);
        assert_eq!(a.severity, Severity::Catastrophe);
        assert!(a.fail_closed);
        let p = plan(&i);
        assert!(p.steps.contains(&RecoveryStep::QuarantineState));
        assert!(p.steps.contains(&RecoveryStep::VerifyJournalChain));
        assert!(!p.steps.contains(&RecoveryStep::ReopenGates));
    }

    #[test]
    fn thermal_thresholds_map_to_watch_degraded_catastrophe() {
        let watch = evaluate(&CddrmInputs { thermal_c_milli: 82_000, ..CddrmInputs::default() });
        assert_eq!(watch.severity, Severity::Watch);
        assert_eq!(watch.primary_class, CatastropheClass::ThermalRunaway);
        assert_eq!(watch.continuity_mode, ContinuityMode::Nominal);

        let slope_watch = evaluate(&CddrmInputs {
            thermal_c_milli: 70_000,
            thermal_slope_milli_per_s: 3_000,
            ..CddrmInputs::default()
        });
        assert_eq!(slope_watch.severity, Severity::Watch);

        let degraded = evaluate(&CddrmInputs { thermal_c_milli: 88_000, ..CddrmInputs::default() });
        assert_eq!(degraded.severity, Severity::Degraded);
        assert_eq!(degraded.continuity_mode, ContinuityMode::Degraded);
        assert_eq!(degraded.primary_class, CatastropheClass::ThermalRunaway);

        let runaway_slope = evaluate(&CddrmInputs {
            thermal_c_milli: 88_000,
            thermal_slope_milli_per_s: 5_000,
            ..CddrmInputs::default()
        });
        assert_eq!(runaway_slope.severity, Severity::Catastrophe);
        assert_eq!(runaway_slope.continuity_mode, ContinuityMode::Recovery);

        let hot = evaluate(&CddrmInputs { thermal_c_milli: 95_000, ..CddrmInputs::default() });
        assert_eq!(hot.severity, Severity::Catastrophe);
        assert_eq!(hot.primary_class, CatastropheClass::ThermalRunaway);
        assert!(!hot.fail_closed);
        assert_eq!(hot.estimated_rto_seconds, 45);
    }

    #[test]
    fn memory_storage_restart_thresholds_map_to_severities() {
        let mem_watch = evaluate(&CddrmInputs { memory_avail_pct: 20, ..CddrmInputs::default() });
        assert_eq!(mem_watch.severity, Severity::Watch);
        assert_eq!(mem_watch.primary_class, CatastropheClass::MemoryExhaustion);
        let mem_deg = evaluate(&CddrmInputs { memory_avail_pct: 10, ..CddrmInputs::default() });
        assert_eq!(mem_deg.severity, Severity::Degraded);
        let mem_cat = evaluate(&CddrmInputs { memory_avail_pct: 4, ..CddrmInputs::default() });
        assert_eq!(mem_cat.severity, Severity::Catastrophe);
        assert_eq!(mem_cat.continuity_mode, ContinuityMode::Recovery);

        let stor_cat = evaluate(&CddrmInputs { storage_free_pct: 1, ..CddrmInputs::default() });
        assert_eq!(stor_cat.primary_class, CatastropheClass::StorageExhaustion);
        assert_eq!(stor_cat.severity, Severity::Catastrophe);
        let stor_watch = evaluate(&CddrmInputs { storage_free_pct: 10, ..CddrmInputs::default() });
        assert_eq!(stor_watch.severity, Severity::Watch);

        let crash = evaluate(&CddrmInputs { kernel_restarts: 3, ..CddrmInputs::default() });
        assert_eq!(crash.primary_class, CatastropheClass::KernelCrash);
        assert_eq!(crash.severity, Severity::Catastrophe);
        let crash_watch = evaluate(&CddrmInputs { kernel_restarts: 1, ..CddrmInputs::default() });
        assert_eq!(crash_watch.severity, Severity::Watch);
    }

    #[test]
    fn workspace_loss_fails_closed_but_protects_lane_a() {
        let i = CddrmInputs {
            workspace_accessible: false,
            ..CddrmInputs::default()
        };
        let a = evaluate(&i);
        assert_eq!(a.primary_class, CatastropheClass::WorkspaceLoss);
        assert_eq!(a.severity, Severity::Catastrophe);
        assert_eq!(a.continuity_mode, ContinuityMode::FailClosed);
        assert!(a.fail_closed);
        assert!(a.lane_a_protected);
        assert!(a.operator_ack_required);
        let p = plan(&i);
        assert!(p.steps.contains(&RecoveryStep::RebuildWorkspaceIndex));
        assert!(p.steps.contains(&RecoveryStep::ConfirmOperator));
        assert!(!p.steps.contains(&RecoveryStep::ReopenGates));
    }

    #[test]
    fn rto_and_rpo_estimates_respect_budgets_and_resource_availability() {
        let i = CddrmInputs {
            thermal_c_milli: 95_000,
            checkpoint_available: false,
            rto_budget_seconds: 100,
            rpo_budget_seconds: 30,
            checkpoint_age_seconds: 90,
            ..CddrmInputs::default()
        };
        let a = evaluate(&i);
        assert_eq!(a.estimated_rto_seconds, 105);
        assert_eq!(a.recommended_rto_seconds, 100);
        assert_eq!(a.estimated_rpo_seconds, 30);
        assert_eq!(a.recommended_rpo_seconds, 30);
        assert!(a.estimated_rto_seconds >= 60);
        assert!(a.recommended_rto_seconds <= i.rto_budget_seconds);

        let stale = evaluate(&CddrmInputs {
            checkpoint_age_seconds: 61,
            rpo_budget_seconds: 60,
            ..CddrmInputs::default()
        });
        assert_eq!(stale.severity, Severity::Watch);
        assert!(stale.rationale.contains("RPO") || stale.rationale.contains("Checkpoint"));
        let fresh = evaluate(&CddrmInputs {
            checkpoint_age_seconds: 60,
            rpo_budget_seconds: 60,
            ..CddrmInputs::default()
        });
        assert_eq!(fresh.severity, Severity::Nominal);
    }

    #[test]
    fn plan_steps_are_bounded_ordered_and_deterministic() {
        for scenario in [
            "nominal",
            "thermal",
            "memory",
            "storage",
            "storage_corruption",
            "journal",
            "workspace",
            "security",
            "kernel_crash",
            "sensor_unavailable",
            "sensor_dropped",
            "bogus",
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
            assert!(p1.summary.len() <= MAX_DETAIL_BYTES);
        }
    }

    #[test]
    fn sensor_unavailable_sheds_background_without_fabricated_readings() {
        let i = CddrmInputs {
            thermal_c_milli: 0, // must not be interpreted as a measured 0 C
            thermal_sensor_state: SensorState::Unavailable,
            ..CddrmInputs::default()
        };
        let a = evaluate(&i);
        assert_eq!(a.primary_class, CatastropheClass::SensorUnavailable);
        assert_eq!(a.severity, Severity::Degraded);
        assert!(a.sensor_unavailable);
        assert!(a.shed_background);
        assert!(!a.kill_switch_latched);
        assert!(!a.fail_closed);
        assert!(a.operator_ack_required == false);
        let diags = assessment_diagnostics(&i, &a);
        assert!(diags.iter().any(|d| d.code == "CDDRM-SENSOR-UNAVAILABLE"));
        assert!(diags.iter().all(|d| d.deterministic_seed && !d.seed_id.is_empty()));

        let mem_missing = CddrmInputs {
            memory_avail_pct: 100,
            memory_sensor_state: SensorState::Unavailable,
            ..CddrmInputs::default()
        };
        let ma = evaluate(&mem_missing);
        assert_eq!(ma.primary_class, CatastropheClass::SensorUnavailable);
        assert!(ma.sensor_unavailable && ma.shed_background);
        assert!(!ma.fail_closed);

        let strict = CddrmInputs {
            thermal_sensor_state: SensorState::Unavailable,
            strict_hardware_mode: true,
            ..CddrmInputs::default()
        };
        let sa = evaluate(&strict);
        assert_eq!(sa.primary_class, CatastropheClass::SensorUnavailable);
        assert_eq!(sa.severity, Severity::Catastrophe);
        assert!(sa.fail_closed && sa.kill_switch_latched && sa.operator_ack_required);

        let dropped = CddrmInputs {
            thermal_sensor_state: SensorState::Dropped,
            ..CddrmInputs::default()
        };
        let da = evaluate(&dropped);
        assert_eq!(da.severity, Severity::Catastrophe);
        assert!(da.fail_closed && da.kill_switch_latched);

        let nominal = nominal_assessment();
        let nominal_i = CddrmInputs::default();
        assert!(assessment_diagnostics(&nominal_i, &nominal).is_empty());
    }

    #[test]
    fn discovery_finding_is_diagnostic_item_compatible() {
        let f = make_finding("CDDRM-SILENT-GENESIS", "seed-0001");
        assert_eq!(f.code, "CDDRM-SILENT-GENESIS");
        assert_eq!(f.tool, TOOL_DISCOVERY);
        assert_eq!(f.file, "tests/catastrophe/seed.rs");
        assert_eq!(f.line, 12);
        assert_eq!(f.col, 4);
        assert_eq!(f.seed_id, "seed-0001");
        assert!(f.deterministic_seed);

        let item = f.to_diagnostic_item();
        assert_eq!(item.file, f.file);
        assert_eq!(item.line, f.line);
        assert_eq!(item.col, f.col);
        assert_eq!(item.severity, "error");
        assert_eq!(item.code, f.code);
        assert_eq!(item.tool, TOOL_DISCOVERY);
        assert!(item.message.contains("silent genesis detected"));
        assert!(item.message.contains("seed_id=seed-0001"));
        assert!(item.message.len() <= MAX_MESSAGE_BYTES);

        let warn = DiscoveryFinding::new(
            DiagnosticSeverity::Warning,
            "CDDRM-SENSOR-UNAVAILABLE",
            TOOL_RECOVERY,
            "cddrm://sensor/thermal",
            0,
            0,
            "sensor unavailable; background shed",
            "seed-sensor",
            CatastropheClass::SensorUnavailable,
            Severity::Degraded,
            2,
            true,
        )
        .expect("warning finding");
        assert_eq!(warn.to_diagnostic_item().severity, "warning");

        let bad_tool = DiscoveryFinding::new(
            DiagnosticSeverity::Info,
            "CDDRM-X",
            "other",
            "a.rs",
            0,
            0,
            "msg",
            "seed",
            CatastropheClass::None,
            Severity::Nominal,
            3,
            true,
        );
        assert!(bad_tool.is_err());

        let bad_seed = DiscoveryFinding::new(
            DiagnosticSeverity::Info,
            "CDDRM-X",
            TOOL_DISCOVERY,
            "a.rs",
            0,
            0,
            "msg",
            "",
            CatastropheClass::None,
            Severity::Nominal,
            3,
            true,
        );
        assert!(bad_seed.is_err());
    }

    #[test]
    fn discovery_feed_is_bounded_and_off_hot_path() {
        let mut feed = DiscoveryFeed::new();
        for n in 0..MAX_FINDINGS {
            feed.push(make_finding("CDDRM-SEED", &format!("seed-{n:04}")))
                .expect("push within bound");
        }
        assert_eq!(feed.findings().len(), MAX_FINDINGS);
        let err = feed
            .push(make_finding("CDDRM-SEED", "seed-overflow"))
            .expect_err("feed bound");
        assert_eq!(err.code(), "LIMIT");
        assert_eq!(feed.dropped(), 1);
        assert_eq!(feed.diagnostic_items().len(), MAX_FINDINGS);

        let finding = make_finding("CDDRM-DISCOVERY", "seed-discovery");
        let m = IncidentMachine::from_discovery_finding(
            "cddrm_disc_1",
            &finding,
            100,
            DEFAULT_RTO_BUDGET_SECONDS,
            DEFAULT_RPO_BUDGET_SECONDS,
        )
        .expect("discovery machine");
        assert_eq!(m.phase, IncidentPhase::Detected);
        assert_ne!(m.phase, IncidentPhase::Discovery);
        assert_eq!(m.primary_class, CatastropheClass::JournalCompromise);
        assert_eq!(m.severity, Severity::Catastrophe);
        assert!(m.fail_closed);
    }

    #[test]
    fn state_machine_happy_path_transitions() {
        let inputs = CddrmInputs {
            thermal_c_milli: 88_000,
            ..CddrmInputs::default()
        };
        let a = evaluate(&inputs);
        assert_eq!(a.severity, Severity::Degraded);
        assert_eq!(a.phase, IncidentPhase::Triage);
        let mut m = IncidentMachine::from_assessment(
            &a.incident_id,
            &a,
            1_000,
            DEFAULT_RTO_BUDGET_SECONDS,
            DEFAULT_RPO_BUDGET_SECONDS,
        )
        .expect("machine");
        assert_eq!(m.phase, IncidentPhase::Triage);
        m.begin_containment(1_100).expect("containment");
        assert_eq!(m.phase, IncidentPhase::Containment);
        m.begin_recovery(1_200).expect("recovery");
        m.begin_verification(1_300).expect("verification");
        m.verification_passed(1_400).expect("verified failback");
        assert_eq!(m.phase, IncidentPhase::VerifiedFailback);
        m.complete_failback(1_500).expect("closed");
        assert_eq!(m.phase, IncidentPhase::Closed);
        assert_eq!(m.closed_at_ms, Some(1_500));

        let mut live = IncidentMachine::monitoring(
            "cddrm_live_1",
            DEFAULT_RTO_BUDGET_SECONDS,
            DEFAULT_RPO_BUDGET_SECONDS,
        )
        .expect("monitoring");
        let cat = FaultSignal {
            class: CatastropheClass::SecurityContainment,
            severity: Severity::Catastrophe,
            fail_closed: true,
            sensor_unavailable: false,
            shed_background: true,
            kill_switch_latched: true,
        };
        live.record_live_fault(&cat, 10).expect("live fault");
        assert_eq!(live.phase, IncidentPhase::Containment);
        assert!(live.fail_closed && live.operator_ack_required);
        assert_ne!(live.phase, IncidentPhase::Discovery);
    }

    #[test]
    fn recovery_and_verification_failures_retry_then_latch_break_glass() {
        let mut m = IncidentMachine::monitoring(
            "cddrm_retry_1",
            DEFAULT_RTO_BUDGET_SECONDS,
            DEFAULT_RPO_BUDGET_SECONDS,
        )
        .expect("machine");
        let signal = FaultSignal {
            class: CatastropheClass::ThermalRunaway,
            severity: Severity::Catastrophe,
            fail_closed: false,
            sensor_unavailable: false,
            shed_background: true,
            kill_switch_latched: false,
        };
        m.record_live_fault(&signal, 1).expect("fault");
        m.begin_recovery(2).expect("recovery");
        assert_eq!(m.phase, IncidentPhase::Recovery);

        // Failure 1: RECOVERY fault -> CONTAINMENT, retry 1.
        m.record_recovery_fault(3).expect("fail 1");
        assert_eq!(m.phase, IncidentPhase::Containment);
        assert_eq!(m.retry_guard.retry_count, 1);
        assert_eq!(m.retry_guard.flap_count, 1);
        assert!(!m.retry_guard.retry_exhausted);

        // Failure 2: VERIFICATION failure -> CONTAINMENT, retry 2.
        m.begin_recovery(4).expect("recovery 2");
        m.begin_verification(5).expect("verify");
        m.record_verification_failure(6).expect("fail 2");
        assert_eq!(m.phase, IncidentPhase::Containment);
        assert_eq!(m.retry_guard.retry_count, 2);
        assert_eq!(m.retry_guard.flap_count, 2);

        // Failure 3: retry ceiling exhausted -> absorbing BREAK_GLASS.
        m.begin_recovery(7).expect("recovery 3");
        m.begin_verification(8).expect("verify 2");
        m.record_verification_failure(9).expect("fail 3");
        assert_eq!(m.phase, IncidentPhase::BreakGlass);
        assert!(m.retry_guard.retry_exhausted);
        assert!(m.retry_guard.break_glass_latched);
        assert_eq!(m.retry_guard.flap_count, 3);
        assert!(m.fail_closed && m.operator_ack_required);

        // Absorbing: ordinary transitions and faults are rejected.
        assert_eq!(m.triage(10).expect_err("absorbing").code(), "BREAK_GLASS_ACTIVE");
        assert_eq!(
            m.record_live_fault(&signal, 10).expect_err("absorbing").code(),
            "BREAK_GLASS_ACTIVE"
        );
        assert_eq!(
            m.complete_failback(10).expect_err("absorbing").code(),
            "BREAK_GLASS_ACTIVE"
        );

        // Operator-only exit requires explicit ack + break_glass_exit_requested.
        let no_exit = OperatorAck {
            incident_id: "cddrm_retry_1".to_string(),
            actor_id: "operator-m".to_string(),
            epoch_ms: 11,
            acknowledged: true,
            break_glass_exit_requested: false,
            repair_requested: false,
            reinit_requested: false,
            note: "ack only".to_string(),
            ack_mac: String::new(),
        };
        assert_eq!(
            m.acknowledge_operator(&no_exit)
                .expect_err("exit flag required")
                .code(),
            "OPERATOR_ACK_REQUIRED"
        );
        assert_eq!(m.phase, IncidentPhase::BreakGlass);
        let exit = OperatorAck {
            break_glass_exit_requested: true,
            repair_requested: true,
            epoch_ms: 12,
            ..no_exit
        };
        m.acknowledge_operator(&exit).expect("operator exit");
        assert_eq!(m.phase, IncidentPhase::Closed);
        assert!(m.operator_acked);
    }

    #[test]
    fn monotonic_severity_preemption_never_downgrades() {
        let degraded = CddrmInputs {
            thermal_c_milli: 88_000,
            ..CddrmInputs::default()
        };
        let a = evaluate(&degraded);
        let mut m = IncidentMachine::from_assessment(
            "cddrm_preempt_1",
            &a,
            100,
            DEFAULT_RTO_BUDGET_SECONDS,
            DEFAULT_RPO_BUDGET_SECONDS,
        )
        .expect("machine");
        m.begin_containment(110).expect("containment");
        m.begin_recovery(120).expect("recovery");
        assert_eq!(m.phase, IncidentPhase::Recovery);
        assert_eq!(m.severity, Severity::Degraded);

        let tier0 = FaultSignal {
            class: CatastropheClass::JournalCompromise,
            severity: Severity::Catastrophe,
            fail_closed: true,
            sensor_unavailable: false,
            shed_background: true,
            kill_switch_latched: false,
        };
        m.record_live_fault(&tier0, 130).expect("preempt");
        assert_eq!(m.phase, IncidentPhase::Containment);
        assert_eq!(m.severity, Severity::Catastrophe);
        assert_eq!(m.primary_class, CatastropheClass::JournalCompromise);
        assert!(m.preemption.active);
        assert_eq!(m.preemption.preemption_count, 1);
        assert_eq!(m.preemption.prior_severity, Severity::Degraded);
        assert_eq!(m.preemption.peak_severity, Severity::Catastrophe);
        assert_eq!(m.retry_guard.retry_count, 0);

        // Lower severity during containment never downgrades severity/phase.
        let low = FaultSignal {
            class: CatastropheClass::ThermalRunaway,
            severity: Severity::Watch,
            fail_closed: false,
            sensor_unavailable: false,
            shed_background: false,
            kill_switch_latched: false,
        };
        m.record_live_fault(&low, 140).expect("low fault");
        assert_eq!(m.phase, IncidentPhase::Containment);
        assert_eq!(m.severity, Severity::Catastrophe);
        assert_eq!(m.primary_class, CatastropheClass::JournalCompromise);
        assert_eq!(m.preemption.preemption_count, 1);
    }

    #[test]
    fn budget_breach_escalates_to_catastrophe_and_requires_ack() {
        let mut m = IncidentMachine::monitoring(
            "cddrm_budget_1",
            10,
            5,
        )
        .expect("machine");
        let sig = FaultSignal {
            class: CatastropheClass::ThermalRunaway,
            severity: Severity::Watch,
            fail_closed: false,
            sensor_unavailable: false,
            shed_background: false,
            kill_switch_latched: false,
        };
        m.record_live_fault(&sig, 1).expect("watch");
        m.observe_budgets(11, 2, 2).expect("budget observation");
        assert!(m.rto_breached);
        assert!(!m.rpo_breached);
        assert_eq!(m.severity, Severity::Catastrophe);
        assert_eq!(m.phase, IncidentPhase::Containment);
        assert!(m.operator_ack_required);
        assert!(m.preemption.peak_severity == Severity::Catastrophe);
    }

    #[test]
    fn break_glass_ram_diagnostics_are_bounded_and_operator_ack_exits() {
        let mut bg = BreakGlassState::enter("cddrm_bg_1", "sealed store failed closed")
            .expect("break-glass");
        assert!(bg.active && bg.zero_persistence && bg.workspace_mutations_blocked);
        assert!(bg.operator_ack_required);
        let finding = make_finding("CDDRM-SILENT-GENESIS", "seed-bg");
        for n in 0..MAX_BREAK_GLASS_RECORDS {
            let seq = bg.push_diagnostic(&finding, n as u64).expect("push");
            assert_eq!(seq, (n as u64) + 1);
        }
        assert_eq!(bg.records.len(), MAX_BREAK_GLASS_RECORDS);
        let err = bg
            .push_diagnostic(&finding, 999)
            .expect_err("bounded RAM full");
        assert_eq!(err.code(), "LIMIT");
        assert_eq!(bg.dropped_records, 1);
        assert_eq!(bg.records.len(), MAX_BREAK_GLASS_RECORDS);
        assert_eq!(bg.diagnostic_items().len(), MAX_BREAK_GLASS_RECORDS);

        let ack = OperatorAck {
            incident_id: "cddrm_bg_1".to_string(),
            actor_id: "operator-m".to_string(),
            epoch_ms: 1000,
            acknowledged: true,
            break_glass_exit_requested: true,
            repair_requested: false,
            reinit_requested: true,
            note: "explicit break-glass repair/re-init acknowledgement".to_string(),
            ack_mac: String::new(),
        };
        bg.operator_ack_exit(&ack).expect("operator ack exit");
        assert!(!bg.active);
        assert!(bg.zero_persistence);
    }

    #[test]
    fn store_contracts_enforce_rpo_invariants() {
        validate_store_contracts(&DEFAULT_STORE_CONTRACTS).expect("default contracts valid");
        let sealed = DEFAULT_STORE_CONTRACTS
            .iter()
            .find(|c| c.store_class == StoreClass::SealedJournal)
            .expect("sealed journal");
        assert_eq!(sealed.rpo_seconds, 0);
        assert!(sealed.sealed && sealed.fail_closed_on_loss && !sealed.allow_rebuild);
        let ledger = DEFAULT_STORE_CONTRACTS
            .iter()
            .find(|c| c.store_class == StoreClass::SealedIncidentLedger)
            .expect("incident ledger");
        assert_eq!(ledger.rpo_seconds, 0);
        let policy = DEFAULT_STORE_CONTRACTS
            .iter()
            .find(|c| c.store_class == StoreClass::TrustRootPolicy)
            .expect("policy");
        assert_eq!(policy.rpo_seconds, 0);
        for c in &DEFAULT_STORE_CONTRACTS {
            if matches!(
                c.store_class,
                StoreClass::RebuildableIndex
                    | StoreClass::RebuildableCache
                    | StoreClass::EphemeralUiState
            ) {
                assert!(c.rpo_seconds > 0);
                assert!(c.allow_rebuild && !c.sealed);
            }
        }

        let mut bad_sealed = *sealed;
        bad_sealed.rpo_seconds = 5;
        assert_eq!(bad_sealed.validate().expect_err("sealed RPO").code(), "POLICY_BLOCKED");

        let cache = DEFAULT_STORE_CONTRACTS
            .iter()
            .find(|c| c.store_class == StoreClass::RebuildableCache)
            .expect("cache");
        let mut bad_cache = *cache;
        bad_cache.rpo_seconds = 0;
        assert_eq!(bad_cache.validate().expect_err("cache RPO").code(), "POLICY_BLOCKED");

        assert!(!sealed.budget_status(30, 0).breached());
        assert!(sealed.budget_status(31, 0).breached());
        assert!(cache.budget_status(10, 61).breached());
        assert!(!cache.budget_status(30, 60).breached());
    }

    #[test]
    fn sealed_ledger_names_and_chain_inputs_are_deterministic() {
        assert_eq!(LEDGER_STREAM_NAME, "frontier_cddrm");
        assert_eq!(LEDGER_DB_FILE, "frontier_cddrm.db");
        assert_eq!(LEDGER_ANCHOR_FILE, "frontier_cddrm.anchor");
        assert_eq!(LEDGER_LOCK_FILE, "frontier_cddrm.lock");
        assert_eq!(LEDGER_MAC_DOMAIN, b"wright-frontier-cddrm-v1");

        struct ToyMac;
        impl LedgerMac for ToyMac {
            fn mac(&self, domain: &[u8], parts: &[&[u8]]) -> String {
                let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                for &b in domain {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x100_0000_01b3);
                }
                for part in parts {
                    for &b in *part {
                        h ^= u64::from(b);
                        h = h.wrapping_mul(0x100_0000_01b3);
                    }
                }
                format!("{h:016x}{h:016x}{h:016x}{h:016x}")
            }
        }

        let rec = tabletop_drill_event("journal", "operator-m", 1_700_000_000_000)
            .expect("drill event");
        assert_eq!(rec.kind, IncidentKind::Drill);
        assert_eq!(rec.class, CatastropheClass::JournalCompromise);
        assert!(rec.fail_closed && rec.lane_a_protected);
        assert!(rec.entry_mac.is_empty());

        let mac1 = seal_incident_record(&ToyMac, 1, "", &rec).expect("mac1");
        let mac1_again = seal_incident_record(&ToyMac, 1, "", &rec).expect("mac1 again");
        assert_eq!(mac1, mac1_again);
        assert_eq!(mac1.len(), 64);
        let mac2 = seal_incident_record(&ToyMac, 2, &mac1, &rec).expect("mac2");
        assert_ne!(mac1, mac2);

        let mut tampered = rec.clone();
        tampered.detail.push('x');
        let mac3 = seal_incident_record(&ToyMac, 1, "", &tampered).expect("mac3");
        assert_ne!(mac1, mac3);

        let mut bad = rec.clone();
        bad.lane_a_protected = false;
        assert_eq!(validate_sealed_incident(&bad).expect_err("lane A").code(), "POLICY_BLOCKED");

        let mut unknown = rec.clone();
        unknown.class = CatastropheClass::Unknown;
        unknown.severity = Severity::Degraded;
        unknown.fail_closed = false;
        assert_eq!(validate_sealed_incident(&unknown).expect_err("unknown").code(), "POLICY_BLOCKED");

        let mut bad_mask = rec.clone();
        bad_mask.step_mask = 1 << 31;
        assert_eq!(validate_sealed_incident(&bad_mask).expect_err("mask").code(), "INVALID_ARGUMENT");

        let mut bad_id = rec.clone();
        bad_id.incident_id = "bad id".to_string();
        assert_eq!(validate_sealed_incident(&bad_id).expect_err("id").code(), "INVALID_ARGUMENT");

        let mut bad_detail = rec.clone();
        bad_detail.detail = "bad\ncontrol".to_string();
        assert_eq!(validate_sealed_incident(&bad_detail).expect_err("detail").code(), "INVALID_ARGUMENT");

        let receipt = CommitReceipt::new(1, 42, &rec.incident_id, &mac1, &mac1, "durable")
            .expect("receipt");
        assert!(receipt.durable_ack);
        assert!(CommitReceipt::new(1, 42, &rec.incident_id, "short", &mac1, "durable").is_err());
    }

    #[test]
    fn tabletop_unknown_scenario_fails_closed() {
        let inputs = tabletop_inputs("definitely-not-a-scenario");
        assert!(!inputs.valid);
        let a = evaluate(&inputs);
        assert_eq!(a.primary_class, CatastropheClass::InvalidInput);
        assert!(a.fail_closed);
        let (_, plan) = tabletop_plan("definitely-not-a-scenario");
        assert!(plan.fail_closed);
        let rec = tabletop_drill_event("definitely-not-a-scenario", "operator-m", 1)
            .expect("unknown scenario records blocked drill");
        assert_eq!(rec.status, IncidentStatus::Blocked);
    }

    #[test]
    fn invalid_identifiers_and_details_reject() {
        for (id, actor, detail) in [
            ("", "op", "detail"),
            ("bad id", "op", "detail"),
            ("cddrm_ok", "", "detail"),
            ("cddrm_ok", "op", "bad\ncontrol"),
            ("cddrm_ok", "op", &"x".repeat(MAX_DETAIL_BYTES + 1)),
        ] {
            let mut rec = SealedIncident {
                seq: 1,
                kind: IncidentKind::Verification,
                class: CatastropheClass::None,
                severity: Severity::Nominal,
                phase: IncidentPhase::Closed,
                status: IncidentStatus::Verified,
                lane_a_protected: true,
                fail_closed: false,
                break_glass: false,
                operator_acked: true,
                retry_count: 0,
                flap_count: 0,
                step_mask: 1,
                incident_id: id.to_string(),
                actor_id: actor.to_string(),
                detail: detail.to_string(),
                epoch_ms: 1,
                entry_mac: String::new(),
            };
            assert!(validate_sealed_incident(&rec).is_err());
            rec.incident_id = "cddrm_ok".to_string();
            rec.actor_id = "op".to_string();
            rec.detail = "ok".to_string();
            assert!(validate_sealed_incident(&rec).is_ok());
        }
    }
}
