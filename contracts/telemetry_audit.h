/*
 * telemetry_audit.h - Self-contained C11 ABI contract for append-only
 * continuous telemetry evidence and verification records.
 *
 * Contract contents:
 *   - append-only, Merkle-chained continuous evidence record
 *   - PMU and RAPL hardware metrics snapshot
 *   - Lyapunov state-vector sample
 *   - governance decision and plan record
 *   - hardware-gated attestation fields (TPM PCR, DRTM, IOMMU)
 *   - verification result/status enums and result record
 *
 * All timeline fields use Unix epoch nanoseconds unless named *_ms or *_s.
 * Hardware-gated fields describe observations and gate masks only; a status
 * other than PASS is mandatory whenever required hardware evidence is absent.
 * No pointers, dynamic allocation, or implementation is included.
 */

#ifndef CONTRACTS_TELEMETRY_AUDIT_H
#define CONTRACTS_TELEMETRY_AUDIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WRIGHT_TELEMETRY_AUDIT_ABI_VERSION 1u
#define WRIGHT_EVIDENCE_DIGEST_BYTES 32u
#define WRIGHT_LYAPUNOV_MAX_DIM 32u
#define WRIGHT_TPM_MAX_PCR_ENTRIES 8u
#define WRIGHT_TPM_PCR_DIGEST_MAX_BYTES 64u

/* 32-byte canonical digest used by evidence records. */
typedef struct WrightEvidenceDigest {
    uint8_t bytes[WRIGHT_EVIDENCE_DIGEST_BYTES];
} WrightEvidenceDigest;

/* -------------------------------------------------------------------------- */
/* Enumerations                                                               */
/* -------------------------------------------------------------------------- */

typedef enum WrightEvidenceRecordKind {
    WRIGHT_EVIDENCE_KIND_GENESIS = 0,
    WRIGHT_EVIDENCE_KIND_PMU_RAPL = 1,
    WRIGHT_EVIDENCE_KIND_LYAPUNOV = 2,
    WRIGHT_EVIDENCE_KIND_GOVERNANCE = 3,
    WRIGHT_EVIDENCE_KIND_HARDWARE_ATTESTATION = 4,
    WRIGHT_EVIDENCE_KIND_VERIFICATION = 5,
    WRIGHT_EVIDENCE_KIND_CHECKPOINT = 6,
    WRIGHT_EVIDENCE_KIND_CUSTOM = 255
} WrightEvidenceRecordKind;

typedef enum WrightEvidenceHashAlgorithm {
    WRIGHT_HASH_NONE = 0,
    WRIGHT_HASH_SHA256 = 1,
    WRIGHT_HASH_SHA3_256 = 2,
    WRIGHT_HASH_BLAKE3 = 3,
    WRIGHT_HASH_SHA512_256 = 4
} WrightEvidenceHashAlgorithm;

typedef enum WrightVerificationStatus {
    WRIGHT_VERIFY_UNSPECIFIED = 0,
    WRIGHT_VERIFY_PASS = 1,
    WRIGHT_VERIFY_FAIL = 2,
    WRIGHT_VERIFY_INCONCLUSIVE = 3,
    WRIGHT_VERIFY_HARDWARE_UNAVAILABLE = 4,
    WRIGHT_VERIFY_HARDWARE_GATED = 5,
    WRIGHT_VERIFY_STALE = 6,
    WRIGHT_VERIFY_REVOKED = 7,
    WRIGHT_VERIFY_ERROR = 8
} WrightVerificationStatus;

typedef enum WrightEvidenceChainStatus {
    WRIGHT_CHAIN_INTACT = 0,
    WRIGHT_CHAIN_EMPTY = 1,
    WRIGHT_CHAIN_GAP = 2,
    WRIGHT_CHAIN_SEQUENCE_VIOLATION = 3,
    WRIGHT_CHAIN_HASH_MISMATCH = 4,
    WRIGHT_CHAIN_ROOT_MISMATCH = 5,
    WRIGHT_CHAIN_UNANCHORED = 6,
    WRIGHT_CHAIN_TAMPERED = 7
} WrightEvidenceChainStatus;

typedef enum WrightGovernanceDecision {
    WRIGHT_GOVERNANCE_DECISION_UNSPECIFIED = 0,
    WRIGHT_GOVERNANCE_DECISION_ALLOW = 1,
    WRIGHT_GOVERNANCE_DECISION_DENY = 2,
    WRIGHT_GOVERNANCE_DECISION_DEFER = 3,
    WRIGHT_GOVERNANCE_DECISION_ESCALATE = 4,
    WRIGHT_GOVERNANCE_DECISION_THROTTLE = 5
} WrightGovernanceDecision;

typedef enum WrightGovernanceLane {
    WRIGHT_GOVERNANCE_LANE_UNSPECIFIED = 0,
    WRIGHT_GOVERNANCE_LANE_A_INTERACTIVE = 1,
    WRIGHT_GOVERNANCE_LANE_B_BACKGROUND = 2,
    WRIGHT_GOVERNANCE_LANE_C_BATCH = 3
} WrightGovernanceLane;

typedef enum WrightGovernanceReasonCode {
    WRIGHT_GOV_REASON_NONE = 0,
    WRIGHT_GOV_REASON_BUDGET_AVAILABLE = 1,
    WRIGHT_GOV_REASON_THERMAL_PRESSURE = 2,
    WRIGHT_GOV_REASON_MEMORY_PRESSURE = 3,
    WRIGHT_GOV_REASON_QUEUE_PRESSURE = 4,
    WRIGHT_GOV_REASON_POLICY_DENIED = 5,
    WRIGHT_GOV_REASON_ATTESTATION_MISSING = 6,
    WRIGHT_GOV_REASON_REVOCATION_ACTIVE = 7,
    WRIGHT_GOV_REASON_OPERATOR_OVERRIDE = 8,
    WRIGHT_GOV_REASON_CIRCUIT_BREAKER = 9,
    WRIGHT_GOV_REASON_HARDWARE_GATE_UNAVAILABLE = 10
} WrightGovernanceReasonCode;

typedef enum WrightTpmFamily {
    WRIGHT_TPM_UNKNOWN = 0,
    WRIGHT_TPM_1_2 = 1,
    WRIGHT_TPM_2_0 = 2
} WrightTpmFamily;

typedef enum WrightPcrBankAlgorithm {
    WRIGHT_PCR_ALG_UNSPECIFIED = 0,
    WRIGHT_PCR_ALG_SHA1 = 1,
    WRIGHT_PCR_ALG_SHA256 = 2,
    WRIGHT_PCR_ALG_SHA384 = 3,
    WRIGHT_PCR_ALG_SHA512 = 4,
    WRIGHT_PCR_ALG_SM3_256 = 5
} WrightPcrBankAlgorithm;

typedef enum WrightDrtmState {
    WRIGHT_DRTM_UNSPECIFIED = 0,
    WRIGHT_DRTM_NOT_SUPPORTED = 1,
    WRIGHT_DRTM_INACTIVE = 2,
    WRIGHT_DRTM_ACTIVE = 3,
    WRIGHT_DRTM_VERIFIED = 4,
    WRIGHT_DRTM_FAILED = 5
} WrightDrtmState;

/* -------------------------------------------------------------------------- */
/* Flag masks (stored in fixed-width uint32_t fields)                         */
/* -------------------------------------------------------------------------- */

typedef enum WrightEvidenceFlags {
    WRIGHT_EVIDENCE_FLAG_NONE = 0,
    WRIGHT_EVIDENCE_FLAG_APPEND_ONLY = 1u << 0,
    WRIGHT_EVIDENCE_FLAG_MERKLE_CHAINED = 1u << 1,
    WRIGHT_EVIDENCE_FLAG_WITNESS_SIGNED = 1u << 2,
    WRIGHT_EVIDENCE_FLAG_HARDWARE_GATED = 1u << 3,
    WRIGHT_EVIDENCE_FLAG_CONTINUOUS = 1u << 4,
    WRIGHT_EVIDENCE_FLAG_CHECKPOINT = 1u << 5,
    WRIGHT_EVIDENCE_FLAG_PAYLOAD_INLINE = 1u << 6
} WrightEvidenceFlags;

typedef enum WrightPmuRaplFlags {
    WRIGHT_PMU_RAPL_FLAG_NONE = 0,
    WRIGHT_PMU_RAPL_FLAG_PMU_PRESENT = 1u << 0,
    WRIGHT_PMU_RAPL_FLAG_RAPL_PRESENT = 1u << 1,
    WRIGHT_PMU_RAPL_FLAG_HARDWARE_GATED = 1u << 2,
    WRIGHT_PMU_RAPL_FLAG_PRIVILEGED_MSR_READ = 1u << 3,
    WRIGHT_PMU_RAPL_FLAG_THERMAL_THROTTLED = 1u << 4,
    WRIGHT_PMU_RAPL_FLAG_COUNTERS_ROLLED = 1u << 5,
    WRIGHT_PMU_RAPL_FLAG_SAMPLING_OVERFLOW = 1u << 6
} WrightPmuRaplFlags;

typedef enum WrightLyapunovFlags {
    WRIGHT_LYAPUNOV_FLAG_NONE = 0,
    WRIGHT_LYAPUNOV_FLAG_CONVERGED = 1u << 0,
    WRIGHT_LYAPUNOV_FLAG_SATURATED = 1u << 1,
    WRIGHT_LYAPUNOV_FLAG_SINGULAR = 1u << 2,
    WRIGHT_LYAPUNOV_FLAG_RENORMALIZED = 1u << 3,
    WRIGHT_LYAPUNOV_FLAG_CONSERVATIVE_FLOW = 1u << 4,
    WRIGHT_LYAPUNOV_FLAG_TIME_REVERSIBLE = 1u << 5
} WrightLyapunovFlags;

typedef enum WrightGovernanceFlags {
    WRIGHT_GOVERNANCE_FLAG_NONE = 0,
    WRIGHT_GOVERNANCE_FLAG_FAIL_CLOSED = 1u << 0,
    WRIGHT_GOVERNANCE_FLAG_OPERATOR_OVERRIDE = 1u << 1,
    WRIGHT_GOVERNANCE_FLAG_HARDWARE_GATED = 1u << 2,
    WRIGHT_GOVERNANCE_FLAG_PERMIT_OFFLINE = 1u << 3,
    WRIGHT_GOVERNANCE_FLAG_BUDGET_RENEWED = 1u << 4,
    WRIGHT_GOVERNANCE_FLAG_CIRCUIT_BREAKER_OPEN = 1u << 5
} WrightGovernanceFlags;

typedef enum WrightHardwareAttestationFlags {
    WRIGHT_HW_ATTEST_FLAG_NONE = 0,
    WRIGHT_HW_ATTEST_FLAG_HARDWARE_GATED = 1u << 0,
    WRIGHT_HW_ATTEST_FLAG_TPM_QUOTE_PRESENT = 1u << 1,
    WRIGHT_HW_ATTEST_FLAG_DRTM_QUOTE_PRESENT = 1u << 2,
    WRIGHT_HW_ATTEST_FLAG_IOMMU_ENFORCED = 1u << 3,
    WRIGHT_HW_ATTEST_FLAG_PCR_VALUES_COMPLETE = 1u << 4,
    WRIGHT_HW_ATTEST_FLAG_QUOTE_VERIFIED = 1u << 5,
    WRIGHT_HW_ATTEST_FLAG_ENDORSEMENT_CHAIN_PRESENT = 1u << 6,
    WRIGHT_HW_ATTEST_FLAG_OFFLINE_VERIFIED = 1u << 7
} WrightHardwareAttestationFlags;

/* Required and satisfied hardware gate bits. */
typedef enum WrightHardwareGateFlags {
    WRIGHT_HW_GATE_NONE = 0,
    WRIGHT_HW_GATE_TPM = 1u << 0,
    WRIGHT_HW_GATE_TPM_2_0 = 1u << 1,
    WRIGHT_HW_GATE_PCR = 1u << 2,
    WRIGHT_HW_GATE_DRTM = 1u << 3,
    WRIGHT_HW_GATE_IOMMU = 1u << 4,
    WRIGHT_HW_GATE_IOMMU_DMA_REMAPPING = 1u << 5,
    WRIGHT_HW_GATE_IOMMU_INTERRUPT_REMAPPING = 1u << 6,
    WRIGHT_HW_GATE_OFFLINE_REVOCATION_CHECKED = 1u << 7,
    WRIGHT_HW_GATE_FAIL_CLOSED = 1u << 8
} WrightHardwareGateFlags;

typedef enum WrightIommuFeatureFlags {
    WRIGHT_IOMMU_FEATURE_NONE = 0,
    WRIGHT_IOMMU_FEATURE_DMA_REMAPPING = 1u << 0,
    WRIGHT_IOMMU_FEATURE_INTERRUPT_REMAPPING = 1u << 1,
    WRIGHT_IOMMU_FEATURE_POSTED_INTERRUPTS = 1u << 2,
    WRIGHT_IOMMU_FEATURE_ACS_ENFORCED = 1u << 3,
    WRIGHT_IOMMU_FEATURE_DEFAULT_DOMAIN_DENY = 1u << 4,
    WRIGHT_IOMMU_FEATURE_IOMMU_ENFORCED = 1u << 5
} WrightIommuFeatureFlags;

/* -------------------------------------------------------------------------- */
/* Append-only Merkle-chained continuous evidence record                      */
/* -------------------------------------------------------------------------- */

/*
 * Each record commits to its predecessor through prev_record_hash and to its
 * payload through payload_hash. record_hash covers the canonical record
 * header and both hashes. merkle_root and merkle_tree_size are the continuous
 * accumulator state after this record is appended; sequence starts at zero
 * for the genesis record whose prev_record_hash is all zero bytes.
 */
typedef struct WrightEvidenceRecord {
    uint32_t                   abi_version;
    WrightEvidenceRecordKind   record_kind;
    WrightEvidenceHashAlgorithm hash_algorithm;
    uint32_t                   flags;          /* WrightEvidenceFlags */
    uint64_t                   chain_id;
    uint64_t                   sequence;
    uint64_t                   timestamp_unix_ns;
    uint64_t                   monotonic_ns;
    uint64_t                   payload_offset_bytes;
    uint64_t                   payload_length_bytes;
    uint64_t                   merkle_tree_size;
    WrightEvidenceDigest       prev_record_hash;
    WrightEvidenceDigest       payload_hash;
    WrightEvidenceDigest       record_hash;
    WrightEvidenceDigest       merkle_root;
    WrightEvidenceDigest       checkpoint_signature_hash;
} WrightEvidenceRecord;

/* -------------------------------------------------------------------------- */
/* PMU / RAPL metrics snapshot                                                */
/* -------------------------------------------------------------------------- */

typedef struct WrightPmuCounters {
    uint64_t cycles;
    uint64_t instructions;
    uint64_t cache_references;
    uint64_t cache_misses;
    uint64_t branch_instructions;
    uint64_t branch_misses;
    uint64_t stalled_cycles_frontend;
    uint64_t stalled_cycles_backend;
    uint64_t context_switches;
    uint64_t cpu_migrations;
    uint64_t page_faults;
    uint32_t cpu_id;
    uint32_t numa_node;
    uint32_t threads_running;
    uint32_t flags;
} WrightPmuCounters;

/* RAPL energy values are microjoules; power limits are microwatts. */
typedef struct WrightRaplSnapshot {
    uint64_t package_energy_uj;
    uint64_t core_energy_uj;
    uint64_t uncore_energy_uj;
    uint64_t dram_energy_uj;
    uint64_t max_energy_range_uj;
    uint64_t timestamp_unix_ns;
    uint64_t package_power_limit_uw;
    uint64_t constraint0_max_power_uw;
    uint64_t constraint0_min_window_us;
    uint32_t domain_mask;
    uint32_t flags;
} WrightRaplSnapshot;

typedef struct WrightPmuRaplSnapshot {
    uint32_t abi_version;
    uint32_t flags;                            /* WrightPmuRaplFlags */
    uint64_t timestamp_unix_ns;
    uint64_t monotonic_ns;
    uint64_t sampling_period_ns;
    int64_t  package_temp_millideg_c;
    int64_t  thermal_headroom_millideg_c;
    uint32_t thermal_zone_count;
    uint32_t throttle_event_count;
    WrightPmuCounters pmu;
    WrightRaplSnapshot rapl;
    WrightEvidenceDigest source_digest;
} WrightPmuRaplSnapshot;

/* -------------------------------------------------------------------------- */
/* Lyapunov state-vector sample                                               */
/* -------------------------------------------------------------------------- */

/*
 * dimension is in [1, WRIGHT_LYAPUNOV_MAX_DIM]; entries beyond dimension are
 * zero. state[] stores binary64 components of the sampled state vector.
 * residual_norm and flow_energy are diagnostics for continuity checks.
 */
typedef struct WrightLyapunovSample {
    uint32_t abi_version;
    uint32_t dimension;
    uint32_t precision_kind;                   /* 0 = binary64 stored sample */
    uint32_t flags;                            /* WrightLyapunovFlags */
    uint64_t timestamp_unix_ns;
    uint64_t monotonic_ns;
    uint64_t sample_index;
    uint64_t divergence_horizon_steps;
    uint64_t renormalization_count;
    double   state[WRIGHT_LYAPUNOV_MAX_DIM];
    double   maximal_exponent;
    double   sum_exponents;
    double   flow_energy;
    double   residual_norm;
    double   dominance_ratio;
    WrightEvidenceDigest state_digest;
} WrightLyapunovSample;

/* -------------------------------------------------------------------------- */
/* Governance decision / plan record                                          */
/* -------------------------------------------------------------------------- */

/*
 * Pressure and scaling fields are integer permille values (1000 = nominal).
 * A DENY/DEFER decision with FAIL_CLOSED set must not release budget.
 */
typedef struct WrightGovernanceDecisionPlanRecord {
    uint32_t                    abi_version;
    WrightGovernanceDecision    decision;
    WrightGovernanceLane        lane;
    WrightGovernanceReasonCode  reason_code;
    uint32_t                    flags;         /* WrightGovernanceFlags */
    uint32_t                    priority;
    uint32_t                    quorum_required;
    uint32_t                    quorum_achieved;
    uint64_t                    decision_id;
    uint64_t                    plan_id;
    uint64_t                    timestamp_unix_ns;
    uint64_t                    monotonic_ns;
    uint64_t                    expires_unix_ns;
    uint64_t                    plan_horizon_ms;
    uint64_t                    operation_budget_granted;
    uint64_t                    operation_budget_remaining;
    uint64_t                    target_frame_budget;
    uint64_t                    wallclock_budget_ms;
    uint64_t                    pressure_permille;
    int64_t                     thermal_millideg_c;
    uint64_t                    rss_bytes;
    uint64_t                    queued_operations;
    uint64_t                    scale_factor_permille;
    int64_t                     hysteresis_permille;
    WrightEvidenceDigest        policy_digest;
    WrightEvidenceDigest        evidence_digest;
    WrightEvidenceDigest        decision_digest;
} WrightGovernanceDecisionPlanRecord;

/* -------------------------------------------------------------------------- */
/* Hardware-gated attestation fields (TPM PCR, DRTM, IOMMU)                   */
/* -------------------------------------------------------------------------- */

typedef struct WrightTpmPcrEntry {
    WrightPcrBankAlgorithm bank_algorithm;
    uint32_t               pcr_index;          /* 0..23 for TPM 2.0 */
    uint32_t               digest_length;      /* 20, 32, 48, or 64 bytes */
    uint32_t               flags;
    uint8_t                digest[WRIGHT_TPM_PCR_DIGEST_MAX_BYTES];
} WrightTpmPcrEntry;

/*
 * Hardware-gated attestation snapshot. satisfied_hw_gates and
 * WRIGHT_HW_ATTEST_FLAG_* satisfaction bits MUST only be set from live
 * hardware-backed evidence; if required gates cannot be observed the
 * verification_status is WRIGHT_VERIFY_HARDWARE_UNAVAILABLE or
 * WRIGHT_VERIFY_HARDWARE_GATED. No claim of hardware verification is implied
 * by the presence of these fields alone.
 */
typedef struct WrightHardwareAttestation {
    uint32_t                    abi_version;
    uint32_t                    flags;         /* WrightHardwareAttestationFlags */
    uint32_t                    required_hw_gates; /* WrightHardwareGateFlags */
    uint32_t                    satisfied_hw_gates;
    WrightTpmFamily             tpm_family;
    WrightDrtmState             drtm_state;
    uint32_t                    iommu_features; /* WrightIommuFeatureFlags */
    uint32_t                    pcr_entry_count;
    WrightVerificationStatus    verification_status;
    uint32_t                    reserved0;
    uint64_t                    timestamp_unix_ns;
    uint64_t                    drtm_launch_unix_ns;
    uint64_t                    iommu_domain_id;
    uint64_t                    iommu_fault_count;
    WrightEvidenceDigest        pcr_digest;
    WrightEvidenceDigest        drtm_mle_digest;
    WrightEvidenceDigest        drtm_manifest_digest;
    WrightEvidenceDigest        iommu_root_table_digest;
    WrightEvidenceDigest        quote_digest;
    WrightEvidenceDigest        ak_cert_digest;
    WrightTpmPcrEntry           pcr_entries[WRIGHT_TPM_MAX_PCR_ENTRIES];
} WrightHardwareAttestation;

/* -------------------------------------------------------------------------- */
/* Verification result record                                                 */
/* -------------------------------------------------------------------------- */

typedef struct WrightVerificationResult {
    uint32_t                     abi_version;
    WrightVerificationStatus     status;
    WrightEvidenceChainStatus    chain_status;
    uint32_t                     checks_run;
    uint32_t                     checks_failed;
    uint32_t                     hardware_gates_required;
    uint32_t                     hardware_gates_satisfied;
    uint32_t                     reserved0;
    uint64_t                     verified_unix_ns;
    uint64_t                     monotonic_ns;
    uint64_t                     evidence_sequence;
    uint64_t                     evidence_merkle_size;
    WrightEvidenceDigest         subject_digest;
    WrightEvidenceDigest         verifier_digest;
    WrightEvidenceDigest         evidence_root;
    WrightEvidenceDigest         expected_root;
    WrightEvidenceDigest         result_digest;
} WrightVerificationResult;

#ifdef __cplusplus
}
#endif

#endif /* CONTRACTS_TELEMETRY_AUDIT_H */
