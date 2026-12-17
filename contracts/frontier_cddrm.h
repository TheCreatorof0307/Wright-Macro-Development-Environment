#ifndef CONTRACTS_FRONTIER_CDDRM_H
#define CONTRACTS_FRONTIER_CDDRM_H

/*
 * frontier_cddrm.h - Canonical CDDRM ABI contract for Wright MDE.
 *
 * CDDRM = Catastrophe & Disaster Discovery, Recovery and Management System/s.
 * This header is the stable C11 ABI boundary between the Wright MDE kernel
 * (authoritative, MAC-sealed incident ledger) and UI / telemetry / discovery
 * consumers. It supersedes the legacy frontier_cdr.h header, which is kept as
 * a compile-clean compatibility shim.
 *
 * Contract contents:
 *   - Discovery findings shaped to map 1:1 onto the mainline MDE
 *     DiagnosticItem fields (severity, code, tool, file/line/col, message)
 *     with an explicit deterministic seed/test id.
 *   - Catastrophe classes, severity ladder, incident phases (DISCOVERY is an
 *     external/on-demand feeder, never the live hot path), fail-closed status.
 *   - Recovery/verification retry + flap guard counters and monotonic
 *     severity preemption metadata.
 *   - Per-store-class RTO/RPO contracts (sealed journals/ledgers and the
 *     trust-root policy store require RPO=0; rebuildable caches/indexes/UI
 *     state allow RPO>0).
 *   - Zero-persistence break-glass state and bounded-RAM diagnostic records.
 *   - Operator acknowledgement, sealed incident/evidence records and
 *     Result<CommitReceipt, HardError> semantics (no "ok:true" on failure).
 *
 * All numeric fields use fixed-width integer types. This header contains
 * declarations and fixed-width data only: no executable implementation, no
 * pointers, no dynamic allocation, and no I/O.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WRIGHT_CDDRM_ABI_MAGIC 0x5743444Du /* "WCDM" */
#define WRIGHT_CDDRM_ABI_VERSION_MAJOR 2u
#define WRIGHT_CDDRM_ABI_VERSION_MINOR 0u
#define WRIGHT_CDDRM_ABI_VERSION_PATCH 0u
#define WRIGHT_CDDRM_ABI_VERSION 0x00020000u
#define WRIGHT_CDDRM_ABI_MIN_COMPAT_VERSION 0x00020000u

#define WRIGHT_CDDRM_MAX_STEPS 12u
#define WRIGHT_CDDRM_MAX_ID 64u
#define WRIGHT_CDDRM_MAX_ACTOR 128u
#define WRIGHT_CDDRM_MAX_LABEL 96u
#define WRIGHT_CDDRM_MAX_DETAIL 512u
#define WRIGHT_CDDRM_MAX_PATH 512u
#define WRIGHT_CDDRM_MAX_MESSAGE 512u
#define WRIGHT_CDDRM_MAX_TOOL 64u
#define WRIGHT_CDDRM_MAX_CODE 64u
#define WRIGHT_CDDRM_MAX_SEED_ID 96u
#define WRIGHT_CDDRM_MAX_FINDINGS 128u
#define WRIGHT_CDDRM_MAX_RECORDS 64u
#define WRIGHT_CDDRM_MAX_BREAK_GLASS_RECORDS 32u
#define WRIGHT_CDDRM_LEDGER_LIMIT 4096u
#define WRIGHT_CDDRM_MAX_RETRIES 2u
#define WRIGHT_CDDRM_STORE_CLASS_COUNT 6u
#define WRIGHT_CDDRM_MAC_HEX_CHARS 64u
#define WRIGHT_CDDRM_MAC_BUF_BYTES 65u

#define WRIGHT_CDDRM_RPO_ZERO_SECONDS 0u
#define WRIGHT_CDDRM_RPO_REBUILDABLE_MIN_SECONDS 1u
#define WRIGHT_CDDRM_STEP_MASK_ALL ((1u << WRIGHT_CDDRM_MAX_STEPS) - 1u)

#define WRIGHT_CDDRM_TOOL_DISCOVERY "CDDRM Discovery"
#define WRIGHT_CDDRM_TOOL_RECOVERY "CDDRM Recovery"

#define WRIGHT_CDDRM_TIER_0 0u
#define WRIGHT_CDDRM_TIER_1 1u
#define WRIGHT_CDDRM_TIER_2 2u
#define WRIGHT_CDDRM_TIER_3 3u
#define WRIGHT_CDDRM_TIER_UNKNOWN 255u

/* Fail-closed status codes. Every non-zero code is a hard failure; OK is
 * reserved for a durable commit with a valid receipt and is never returned
 * alongside an advisory error. */
typedef enum WrightCddrmStatus {
    WRIGHT_CDDRM_OK = 0,
    WRIGHT_CDDRM_ERR_FAIL_CLOSED = -1,
    WRIGHT_CDDRM_ERR_INVALID_ARGUMENT = -2,
    WRIGHT_CDDRM_ERR_UNKNOWN_CLASS = -3,
    WRIGHT_CDDRM_ERR_INTEGRITY = -4,
    WRIGHT_CDDRM_ERR_LIMIT = -5,
    WRIGHT_CDDRM_ERR_NOT_AVAILABLE = -6,
    WRIGHT_CDDRM_ERR_POLICY_BLOCKED = -7,
    WRIGHT_CDDRM_ERR_UNSUPPORTED = -8,
    WRIGHT_CDDRM_ERR_BREAK_GLASS_ACTIVE = -9,
    WRIGHT_CDDRM_ERR_OPERATOR_ACK_REQUIRED = -10,
    WRIGHT_CDDRM_ERR_SENSOR_UNAVAILABLE = -11,
    WRIGHT_CDDRM_ERR_RETRY_EXHAUSTED = -12,
    WRIGHT_CDDRM_ERR_PERSISTENCE_FAILED = -13,
    WRIGHT_CDDRM_ERR_WORKSPACE_MUTATION_BLOCKED = -14
} WrightCddrmStatus;

/* Catastrophe classes. Unknown values are treated as fail-closed. */
typedef enum WrightCddrmCatastropheClass {
    WRIGHT_CDDRM_CLASS_NONE = 0,
    WRIGHT_CDDRM_CLASS_INVALID_INPUT = 1,
    WRIGHT_CDDRM_CLASS_THERMAL_RUNAWAY = 2,
    WRIGHT_CDDRM_CLASS_MEMORY_EXHAUSTION = 3,
    WRIGHT_CDDRM_CLASS_STORAGE_EXHAUSTION = 4,
    WRIGHT_CDDRM_CLASS_STORAGE_CORRUPTION = 5,
    WRIGHT_CDDRM_CLASS_KERNEL_CRASH = 6,
    WRIGHT_CDDRM_CLASS_JOURNAL_COMPROMISE = 7,
    WRIGHT_CDDRM_CLASS_SECURITY_CONTAINMENT = 8,
    WRIGHT_CDDRM_CLASS_WORKSPACE_LOSS = 9,
    WRIGHT_CDDRM_CLASS_OPERATOR_ABORT = 10,
    WRIGHT_CDDRM_CLASS_SENSOR_UNAVAILABLE = 11,
    WRIGHT_CDDRM_CLASS_UNKNOWN = 12
} WrightCddrmCatastropheClass;

/* Monotonic severity ladder; CATASTROPHE requires continuity handling. */
typedef enum WrightCddrmSeverity {
    WRIGHT_CDDRM_SEVERITY_NOMINAL = 0,
    WRIGHT_CDDRM_SEVERITY_WATCH = 1,
    WRIGHT_CDDRM_SEVERITY_DEGRADED = 2,
    WRIGHT_CDDRM_SEVERITY_CATASTROPHE = 3
} WrightCddrmSeverity;

typedef enum WrightCddrmContinuityMode {
    WRIGHT_CDDRM_CONTINUITY_NOMINAL = 0,
    WRIGHT_CDDRM_CONTINUITY_DEGRADED = 1,
    WRIGHT_CDDRM_CONTINUITY_RECOVERY = 2,
    WRIGHT_CDDRM_CONTINUITY_FAIL_CLOSED = 3,
    WRIGHT_CDDRM_CONTINUITY_BREAK_GLASS = 4
} WrightCddrmContinuityMode;

/* Explicit sensor availability. Missing/unreadable probes are never mapped to
 * a fabricated nominal temperature or memory headroom. */
typedef enum WrightCddrmSensorState {
    WRIGHT_CDDRM_SENSOR_AVAILABLE = 0,
    WRIGHT_CDDRM_SENSOR_UNAVAILABLE = 1,
    WRIGHT_CDDRM_SENSOR_DROPPED = 2 /* was available earlier this session */
} WrightCddrmSensorState;

/* Incident phases. DISCOVERY is an external/on-demand feeder (DST sweeps,
 * integrity probes, startup checks, seed corpus); it is never entered by the
 * live fault hot path. Live faults move MONITORING -> DETECTED -> CONTAINMENT;
 * RECOVERY/VERIFICATION failure returns to CONTAINMENT and exhausts retries
 * into absorbing BREAK_GLASS (operator-only exit). */
typedef enum WrightCddrmIncidentPhase {
    WRIGHT_CDDRM_PHASE_DISCOVERY = 0,
    WRIGHT_CDDRM_PHASE_MONITORING = 1,
    WRIGHT_CDDRM_PHASE_DETECTED = 2,
    WRIGHT_CDDRM_PHASE_TRIAGE = 3,
    WRIGHT_CDDRM_PHASE_CONTAINMENT = 4,
    WRIGHT_CDDRM_PHASE_RECOVERY = 5,
    WRIGHT_CDDRM_PHASE_VERIFICATION = 6,
    WRIGHT_CDDRM_PHASE_VERIFIED_FAILBACK = 7,
    WRIGHT_CDDRM_PHASE_CLOSED = 8,
    WRIGHT_CDDRM_PHASE_BREAK_GLASS = 9
} WrightCddrmIncidentPhase;

typedef enum WrightCddrmRecoveryStep {
    WRIGHT_CDDRM_STEP_FREEZE_BACKGROUND = 0,
    WRIGHT_CDDRM_STEP_PROTECT_INTERACTIVE_LANE = 1,
    WRIGHT_CDDRM_STEP_QUARANTINE_STATE = 2,
    WRIGHT_CDDRM_STEP_VERIFY_JOURNAL_CHAIN = 3,
    WRIGHT_CDDRM_STEP_RESTORE_CHECKPOINT = 4,
    WRIGHT_CDDRM_STEP_FAILOVER_STANDBY = 5,
    WRIGHT_CDDRM_STEP_ROLLBACK_LAST_CHANGE = 6,
    WRIGHT_CDDRM_STEP_REBUILD_WORKSPACE_INDEX = 7,
    WRIGHT_CDDRM_STEP_RESTORE_TELEMETRY = 8,
    WRIGHT_CDDRM_STEP_CONFIRM_OPERATOR = 9,
    WRIGHT_CDDRM_STEP_SEAL_EVIDENCE = 10,
    WRIGHT_CDDRM_STEP_REOPEN_GATES = 11
} WrightCddrmRecoveryStep;

typedef enum WrightCddrmIncidentKind {
    WRIGHT_CDDRM_KIND_ASSESSMENT = 0,
    WRIGHT_CDDRM_KIND_RECOVERY = 1,
    WRIGHT_CDDRM_KIND_DRILL = 2,
    WRIGHT_CDDRM_KIND_VERIFICATION = 3,
    WRIGHT_CDDRM_KIND_DISCOVERY = 4,
    WRIGHT_CDDRM_KIND_CONTAINMENT = 5,
    WRIGHT_CDDRM_KIND_OPERATOR_ACK = 6,
    WRIGHT_CDDRM_KIND_VERIFIED_FAILBACK = 7,
    WRIGHT_CDDRM_KIND_CLOSURE = 8,
    WRIGHT_CDDRM_KIND_BREAK_GLASS = 9
} WrightCddrmIncidentKind;

typedef enum WrightCddrmIncidentStatus {
    WRIGHT_CDDRM_INCIDENT_OPEN = 0,
    WRIGHT_CDDRM_INCIDENT_RECOVERING = 1,
    WRIGHT_CDDRM_INCIDENT_RECOVERED = 2,
    WRIGHT_CDDRM_INCIDENT_BLOCKED = 3,
    WRIGHT_CDDRM_INCIDENT_VERIFIED = 4,
    WRIGHT_CDDRM_INCIDENT_FAILED = 5,
    WRIGHT_CDDRM_INCIDENT_BREAK_GLASS = 6,
    WRIGHT_CDDRM_INCIDENT_CLOSED = 7
} WrightCddrmIncidentStatus;

/* Store classes used for explicit per-subsystem RTO/RPO budgets.
 * SealedJournal, TrustRootPolicy and SealedIncidentLedger must carry RPO=0 and
 * fail closed on loss/tamper (never reset). Rebuildable classes allow RPO>0
 * and may be rebuilt. */
typedef enum WrightCddrmStoreClass {
    WRIGHT_CDDRM_STORE_SEALED_JOURNAL = 0,
    WRIGHT_CDDRM_STORE_TRUST_ROOT_POLICY = 1,
    WRIGHT_CDDRM_STORE_SEALED_INCIDENT_LEDGER = 2,
    WRIGHT_CDDRM_STORE_REBUILDABLE_INDEX = 3,
    WRIGHT_CDDRM_STORE_REBUILDABLE_CACHE = 4,
    WRIGHT_CDDRM_STORE_EPHEMERAL_UI_STATE = 5
} WrightCddrmStoreClass;

/* Mainline DiagnosticItem severity strings are "info", "warning", "error". */
typedef enum WrightCddrmDiagnosticSeverity {
    WRIGHT_CDDRM_DIAG_SEVERITY_INFO = 0,
    WRIGHT_CDDRM_DIAG_SEVERITY_WARNING = 1,
    WRIGHT_CDDRM_DIAG_SEVERITY_ERROR = 2
} WrightCddrmDiagnosticSeverity;

/* Deterministic catastrophe/continuity inputs. */
typedef struct WrightCddrmInputs {
    int32_t thermal_c_milli;
    int32_t thermal_slope_milli_per_s;
    uint8_t memory_avail_pct;
    uint8_t storage_free_pct;
    uint8_t kernel_restarts;
    uint8_t active_background_jobs;
    uint32_t rto_budget_seconds;
    uint32_t rpo_budget_seconds;
    uint64_t checkpoint_age_seconds;
    WrightCddrmSensorState thermal_sensor_state;
    WrightCddrmSensorState memory_sensor_state;
    bool strict_hardware_mode;
    bool journal_integrity_ok;
    bool storage_integrity_ok;
    bool workspace_accessible;
    bool checkpoint_available;
    bool standby_available;
    bool kill_switch_active;
    bool lockdown_active;
    bool valid;
} WrightCddrmInputs;

typedef struct WrightCddrmAssessment {
    uint32_t abi_version;
    WrightCddrmCatastropheClass primary_class;
    WrightCddrmSeverity severity;
    WrightCddrmContinuityMode mode;
    WrightCddrmIncidentPhase phase;
    bool lane_a_protected;
    bool fail_closed;
    bool operator_ack_required;
    bool sensor_unavailable;
    bool shed_background;
    bool kill_switch_latched;
    uint32_t recommended_rto_seconds;
    uint32_t recommended_rpo_seconds;
    uint32_t estimated_rto_seconds;
    uint32_t estimated_rpo_seconds;
    uint32_t step_mask;
    uint32_t retry_count;
    uint32_t flap_count;
    char incident_id[WRIGHT_CDDRM_MAX_ID];
    char rationale[WRIGHT_CDDRM_MAX_DETAIL];
} WrightCddrmAssessment;

typedef struct WrightCddrmRecoveryPlan {
    uint32_t abi_version;
    char incident_id[WRIGHT_CDDRM_MAX_ID];
    WrightCddrmCatastropheClass primary_class;
    WrightCddrmSeverity severity;
    WrightCddrmIncidentPhase phase;
    bool requires_operator_ack;
    bool fail_closed;
    bool zero_persistence;
    uint32_t step_count;
    WrightCddrmRecoveryStep steps[WRIGHT_CDDRM_MAX_STEPS];
    uint32_t estimated_rto_seconds;
    uint32_t estimated_rpo_seconds;
    char summary[WRIGHT_CDDRM_MAX_DETAIL];
} WrightCddrmRecoveryPlan;

/* Discovery finding compatible with the mainline MDE DiagnosticItem:
 *   severity -> severity ("info" | "warning" | "error")
 *   code     -> finding/invariant code
 *   tool     -> "CDDRM Discovery" | "CDDRM Recovery"
 *   file/line/col -> location
 *   message  -> human-readable detail
 *   seed_id  -> deterministic seed/test identifier
 * RPC frontier_cddrm_diagnostics returns these records; UI runWorkspaceCheck()
 * merges to_diagnostic_item() into ipc::DiagnosticItem. When flattened into
 * the 7-field mainline DiagnosticItem, seed_id is appended to message as
 * " [seed_id=<id>]" so the deterministic reproducer remains visible. */
typedef struct WrightCddrmDiscoveryFinding {
    uint32_t abi_version;
    WrightCddrmDiagnosticSeverity severity;
    WrightCddrmSeverity cddrm_severity;
    WrightCddrmCatastropheClass catastrophe_class;
    uint8_t tier;
    bool deterministic_seed;
    char code[WRIGHT_CDDRM_MAX_CODE];
    char tool[WRIGHT_CDDRM_MAX_TOOL];
    char file[WRIGHT_CDDRM_MAX_PATH];
    uint64_t line;
    uint64_t col;
    char message[WRIGHT_CDDRM_MAX_MESSAGE];
    char seed_id[WRIGHT_CDDRM_MAX_SEED_ID];
} WrightCddrmDiscoveryFinding;

typedef struct WrightCddrmDiagnosticsRequest {
    uint32_t abi_version;
    uint32_t max_findings;
    bool include_discovery;
    bool include_recovery;
    bool include_resolved;
} WrightCddrmDiagnosticsRequest;

typedef struct WrightCddrmDiagnosticList {
    uint32_t abi_version;
    uint32_t total_findings;
    uint32_t returned_findings;
    bool truncated;
    bool break_glass_active;
    bool zero_persistence;
    WrightCddrmDiscoveryFinding findings[WRIGHT_CDDRM_MAX_FINDINGS];
} WrightCddrmDiagnosticList;

typedef struct WrightCddrmRetryGuard {
    uint32_t retry_count;
    uint32_t max_retries; /* WRIGHT_CDDRM_MAX_RETRIES (= 2) */
    uint32_t flap_count;
    bool retry_exhausted;
    bool break_glass_latched;
} WrightCddrmRetryGuard;

typedef struct WrightCddrmPreemption {
    bool active;
    WrightCddrmSeverity prior_severity;
    WrightCddrmSeverity peak_severity;
    WrightCddrmCatastropheClass preempting_class;
    uint32_t preemption_count;
    uint64_t epoch_ms;
} WrightCddrmPreemption;

typedef struct WrightCddrmStoreContract {
    WrightCddrmStoreClass store_class;
    uint32_t rto_seconds;
    uint32_t rpo_seconds;
    bool sealed;
    bool fail_closed_on_loss;
    bool allow_rebuild;
    bool operator_ack_required;
    char store_name[WRIGHT_CDDRM_MAX_LABEL];
    char notes[WRIGHT_CDDRM_MAX_DETAIL];
} WrightCddrmStoreContract;

typedef struct WrightCddrmStoreContractTable {
    uint32_t abi_version;
    uint32_t count;
    WrightCddrmStoreContract contracts[WRIGHT_CDDRM_STORE_CLASS_COUNT];
} WrightCddrmStoreContractTable;

typedef struct WrightCddrmPosture {
    uint32_t abi_version;
    char incident_id[WRIGHT_CDDRM_MAX_ID];
    WrightCddrmCatastropheClass primary_class;
    WrightCddrmSeverity severity;
    WrightCddrmIncidentPhase phase;
    WrightCddrmContinuityMode continuity_mode;
    bool lane_a_protected;
    bool fail_closed;
    bool operator_ack_required;
    bool operator_acked;
    bool break_glass_active;
    bool zero_persistence;
    bool sensor_unavailable;
    bool shed_background;
    bool kill_switch_latched;
    uint32_t retry_count;
    uint32_t max_retries;
    uint32_t flap_count;
    uint32_t preemption_count;
    uint32_t recommended_rto_seconds;
    uint32_t recommended_rpo_seconds;
    char rationale[WRIGHT_CDDRM_MAX_DETAIL];
} WrightCddrmPosture;

/* Sealed incident ledger record returned over the kernel RPC boundary. */
typedef struct WrightCddrmIncidentRecord {
    uint64_t seq;
    WrightCddrmIncidentKind kind;
    WrightCddrmCatastropheClass primary_class;
    WrightCddrmSeverity severity;
    WrightCddrmIncidentPhase phase;
    WrightCddrmIncidentStatus status;
    bool lane_a_protected;
    bool fail_closed;
    bool break_glass;
    bool operator_acked;
    uint32_t retry_count;
    uint32_t flap_count;
    uint32_t step_mask;
    uint64_t epoch_ms;
    char incident_id[WRIGHT_CDDRM_MAX_ID];
    char actor_id[WRIGHT_CDDRM_MAX_ACTOR];
    char detail[WRIGHT_CDDRM_MAX_DETAIL];
    char entry_mac[WRIGHT_CDDRM_MAC_BUF_BYTES];
} WrightCddrmIncidentRecord;

typedef struct WrightCddrmEvidenceRecord {
    uint32_t abi_version;
    uint64_t seq;
    WrightCddrmIncidentKind kind;
    WrightCddrmCatastropheClass primary_class;
    WrightCddrmSeverity severity;
    WrightCddrmIncidentPhase phase;
    bool lane_a_protected;
    bool fail_closed;
    bool break_glass;
    uint32_t retry_count;
    uint32_t flap_count;
    uint32_t step_mask;
    uint64_t epoch_ms;
    char incident_id[WRIGHT_CDDRM_MAX_ID];
    char actor_id[WRIGHT_CDDRM_MAX_ACTOR];
    char finding_code[WRIGHT_CDDRM_MAX_CODE];
    char seed_id[WRIGHT_CDDRM_MAX_SEED_ID];
    char detail[WRIGHT_CDDRM_MAX_DETAIL];
    char prev_mac[WRIGHT_CDDRM_MAC_BUF_BYTES];
    char entry_mac[WRIGHT_CDDRM_MAC_BUF_BYTES];
} WrightCddrmEvidenceRecord;

typedef struct WrightCddrmIncidentList {
    uint32_t abi_version;
    uint32_t total_records;
    uint32_t returned_records;
    bool truncated;
    char anchor_mac[WRIGHT_CDDRM_MAC_BUF_BYTES];
    WrightCddrmIncidentRecord records[WRIGHT_CDDRM_MAX_RECORDS];
} WrightCddrmIncidentList;

/* CommitReceipt is returned only when status == WRIGHT_CDDRM_OK and
 * durable_ack == true. Persistence failures return WrightCddrmHardError
 * instead; there is no ok:true plus advisory ledger_error response shape. */
typedef struct WrightCddrmCommitReceipt {
    uint32_t abi_version;
    WrightCddrmStatus status;
    bool durable_ack;
    uint64_t seq;
    uint64_t epoch_ms;
    char incident_id[WRIGHT_CDDRM_MAX_ID];
    char anchor_mac[WRIGHT_CDDRM_MAC_BUF_BYTES];
    char entry_mac[WRIGHT_CDDRM_MAC_BUF_BYTES];
    char detail[WRIGHT_CDDRM_MAX_DETAIL];
} WrightCddrmCommitReceipt;

typedef struct WrightCddrmHardError {
    WrightCddrmStatus status;
    char code[WRIGHT_CDDRM_MAX_CODE];
    char detail[WRIGHT_CDDRM_MAX_DETAIL];
} WrightCddrmHardError;

typedef struct WrightCddrmOperatorAck {
    uint32_t abi_version;
    char incident_id[WRIGHT_CDDRM_MAX_ID];
    char actor_id[WRIGHT_CDDRM_MAX_ACTOR];
    uint64_t epoch_ms;
    bool acknowledged;
    bool break_glass_exit_requested;
    bool repair_requested;
    bool reinit_requested;
    char note[WRIGHT_CDDRM_MAX_DETAIL];
    char ack_mac[WRIGHT_CDDRM_MAC_BUF_BYTES];
} WrightCddrmOperatorAck;

/* Zero-persistence break-glass diagnostic record held strictly in bounded
 * RAM. No frontier_cddrm.db, principals.db, capabilities.db, settings.json or
 * last_session.json read/write is permitted while break-glass is active. */
typedef struct WrightCddrmRamDiagnostic {
    uint64_t seq;
    uint64_t epoch_ms;
    WrightCddrmDiscoveryFinding finding;
} WrightCddrmRamDiagnostic;

typedef struct WrightCddrmBreakGlassState {
    uint32_t abi_version;
    bool active;
    bool zero_persistence;
    bool workspace_mutations_blocked;
    bool operator_ack_required;
    uint32_t stored_records;
    uint32_t dropped_records;
    uint64_t latching_seq;
    char incident_id[WRIGHT_CDDRM_MAX_ID];
    char reason[WRIGHT_CDDRM_MAX_DETAIL];
    WrightCddrmRamDiagnostic records[WRIGHT_CDDRM_MAX_BREAK_GLASS_RECORDS];
} WrightCddrmBreakGlassState;

typedef struct WrightCddrmPolicyGate {
    uint32_t abi_version;
    uint32_t min_rto_seconds;
    uint32_t max_rpo_seconds;
    bool require_operator_ack_for_catastrophe;
    bool require_standby_for_failover;
    bool forbid_recovery_without_verified_journal;
    bool protect_interactive_lane;
    bool zero_persistence_break_glass;
    bool allow_rebuildable_rpo_greater_than_zero;
    uint32_t max_retries;
} WrightCddrmPolicyGate;

typedef struct WrightCddrmVerificationResult {
    WrightCddrmStatus status;
    bool ledger_chain_valid;
    bool recovery_complete;
    bool verified_failback;
    bool lane_a_protected;
    bool fail_closed;
    bool break_glass;
    uint32_t retry_count;
    uint32_t flap_count;
    uint64_t verified_records;
    char detail[WRIGHT_CDDRM_MAX_DETAIL];
} WrightCddrmVerificationResult;

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* CONTRACTS_FRONTIER_CDDRM_H */
