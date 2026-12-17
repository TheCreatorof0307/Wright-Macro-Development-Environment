#ifndef WRIGHT_CONTRACTS_MILS_POLICY_H
#define WRIGHT_CONTRACTS_MILS_POLICY_H

/*
 * Wright SDE Wave 0 military-grade policy ABI contract.
 *
 * Scope: Bell-LaPadula/Biba lattice labels and MAC decisions, IEC 62443 SL-4
 * zone/conduit identifiers, scoped SCM_RIGHTS capability tokens, ARINC 653
 * partition/window schedules, covert-channel barrier requirements,
 * unidirectional data diode descriptors, and RTB cross-domain guard
 * verdict/error plus fail-closed state.
 *
 * This header is a pure C11 ABI contract. It contains no implementation,
 * performs no allocation, and makes no hardware-verified claims. All
 * hardware-dependent protections (for example TPM/TXT/SEV, cache
 * partitioning, or physical data diodes) remain explicitly hardware-gated
 * until independently verified.
 *
 * ABI rules:
 *   - All numeric struct fields have fixed-width integer types.
 *   - Reserved fields must be zeroed by callers and preserved by providers.
 *   - Every denial or internal error is fail-closed; unknown labels, zones,
 *     conduits, barriers, directions, or suites are denied.
 *   - Version 1.0.0 layout is frozen. Additive changes require a new minor
 *     version and struct_size; breaking changes require a new major version.
 */

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * ABI identity and versioning
 * ------------------------------------------------------------------------- */

#define WRIGHT_MILS_POLICY_ABI_MAGIC UINT32_C(0x574D494C) /* "WMIL" */

#define WRIGHT_MILS_POLICY_ABI_VERSION_MAJOR UINT32_C(1)
#define WRIGHT_MILS_POLICY_ABI_VERSION_MINOR UINT32_C(0)
#define WRIGHT_MILS_POLICY_ABI_VERSION_PATCH UINT32_C(0)

#define WRIGHT_MILS_POLICY_ABI_VERSION \
    ((WRIGHT_MILS_POLICY_ABI_VERSION_MAJOR << 16) | \
     (WRIGHT_MILS_POLICY_ABI_VERSION_MINOR << 8) | \
     WRIGHT_MILS_POLICY_ABI_VERSION_PATCH)

#define WRIGHT_MILS_POLICY_ABI_MIN_COMPAT_VERSION UINT32_C(0x00010000)

/* -------------------------------------------------------------------------
 * Bell-LaPadula + Biba lattice labels and MAC decisions
 * ------------------------------------------------------------------------- */

typedef uint32_t WrightConfidentialityLevel;

enum {
    WRIGHT_CONF_LEVEL_UNCLASSIFIED = 0u,
    WRIGHT_CONF_LEVEL_CUI          = 1u,
    WRIGHT_CONF_LEVEL_SECRET       = 2u,
    WRIGHT_CONF_LEVEL_TOP_SECRET   = 3u,
    WRIGHT_CONF_LEVEL_MAX_VALID    = 3u
};

typedef uint32_t WrightIntegrityLevel;

enum {
    WRIGHT_INTEGRITY_UNTRUSTED    = 0u,
    WRIGHT_INTEGRITY_LOW          = 1u,
    WRIGHT_INTEGRITY_MEDIUM       = 2u,
    WRIGHT_INTEGRITY_HIGH         = 3u,
    WRIGHT_INTEGRITY_SYSTEM       = 4u,
    WRIGHT_INTEGRITY_MAX_VALID    = 4u
};

/* Compartments are a 64-bit category set; bit positions are policy-defined. */
#define WRIGHT_MAC_COMPARTMENT_NONE UINT64_C(0)
#define WRIGHT_MAC_COMPARTMENT_ALL  UINT64_MAX
#define WRIGHT_MAC_COMPARTMENT_BIT(index) \
    (UINT64_C(1) << (uint32_t)(index))

#define WRIGHT_MAC_LABEL_FLAG_VALID        (UINT32_C(1) << 0)
#define WRIGHT_MAC_LABEL_FLAG_SL4_ELIGIBLE (UINT32_C(1) << 1)
#define WRIGHT_MAC_LABEL_FLAG_DECLASSIFIED (UINT32_C(1) << 2)

typedef struct WrightLatticeLabel {
    uint32_t confidentiality_level;
    uint32_t integrity_level;
    uint64_t compartments;
    uint32_t flags;
    uint32_t label_generation;
} WrightLatticeLabel;

/* MAC access modes. */
#define WRIGHT_MAC_ACCESS_READ   (UINT32_C(1) << 0)
#define WRIGHT_MAC_ACCESS_WRITE  (UINT32_C(1) << 1)
#define WRIGHT_MAC_ACCESS_EXECUTE (UINT32_C(1) << 2)
#define WRIGHT_MAC_ACCESS_APPEND (UINT32_C(1) << 3)
#define WRIGHT_MAC_ACCESS_DELETE (UINT32_C(1) << 4)

/*
 * Property evaluation bits:
 *   BLP_SIMPLE  - no read up: subject confidentiality dominates object.
 *   BLP_STAR    - no write down: object confidentiality dominates subject.
 *   BIBA_SIMPLE - no read down: object integrity >= subject integrity.
 *   BIBA_STAR   - no write up: subject integrity >= object integrity.
 *   COMPARTMENTS - category containment for the requested access mode.
 *   EXECUTE is evaluated on the read side; APPEND and DELETE on the write
 *   side. Any unknown access bit is denied fail-closed.
 */
#define WRIGHT_MAC_PROP_BLP_SIMPLE      (UINT32_C(1) << 0)
#define WRIGHT_MAC_PROP_BLP_STAR        (UINT32_C(1) << 1)
#define WRIGHT_MAC_PROP_BIBA_SIMPLE     (UINT32_C(1) << 2)
#define WRIGHT_MAC_PROP_BIBA_STAR       (UINT32_C(1) << 3)
#define WRIGHT_MAC_PROP_COMPARTMENTS    (UINT32_C(1) << 4)
#define WRIGHT_MAC_PROP_LABEL_VALID     (UINT32_C(1) << 5)
#define WRIGHT_MAC_PROP_ALL             (UINT32_C(0x0000003F))

typedef int32_t WrightMacVerdict;

enum {
    WRIGHT_MAC_ALLOW                         = 0,
    WRIGHT_MAC_DENY_FAIL_CLOSED              = -1,
    WRIGHT_MAC_DENY_INVALID_LABEL            = -2,
    WRIGHT_MAC_DENY_BLP_NO_READ_UP           = -3,
    WRIGHT_MAC_DENY_BLP_NO_WRITE_DOWN        = -4,
    WRIGHT_MAC_DENY_BIBA_NO_READ_DOWN        = -5,
    WRIGHT_MAC_DENY_BIBA_NO_WRITE_UP         = -6,
    WRIGHT_MAC_DENY_COMPARTMENT              = -7,
    WRIGHT_MAC_DENY_ACCESS_MODE              = -8,
    WRIGHT_MAC_DENY_SL4_REQUIRED             = -9,
    WRIGHT_MAC_DENY_DOWNGRADE_REQUIRED       = -10
};

#define WRIGHT_MAC_REQ_FLAG_REQUIRE_SL4     (UINT32_C(1) << 0)
#define WRIGHT_MAC_REQ_FLAG_FAIL_CLOSED     (UINT32_C(1) << 1)
#define WRIGHT_MAC_REQ_FLAG_DENY_DOWNGRADE  (UINT32_C(1) << 2)
#define WRIGHT_MAC_REQ_FLAG_STRICT_BIBA     (UINT32_C(1) << 3)

typedef struct WrightMacRequest {
    uint32_t abi_version;
    uint32_t struct_size;
    WrightLatticeLabel subject;
    WrightLatticeLabel object;
    uint32_t access_mask;
    uint32_t zone_id;
    uint32_t conduit_id;
    uint32_t flags;
    uint64_t request_sequence;
    uint8_t  subject_capability_id[16];
    uint8_t  request_digest_sha384[48];
} WrightMacRequest;

typedef struct WrightMacDecision {
    uint32_t abi_version;
    uint32_t struct_size;
    int32_t  verdict;
    uint32_t fail_closed;
    uint32_t properties_evaluated;
    uint32_t properties_failed;
    uint32_t downgrade_required;
    uint32_t reserved0;
    uint64_t evaluated_unix_ns;
    uint8_t  request_digest_sha384[48];
    uint8_t  policy_digest_sha384[48];
} WrightMacDecision;

/* -------------------------------------------------------------------------
 * IEC 62443 SL-4 zone/conduit identifiers and descriptors
 * ------------------------------------------------------------------------- */

#define WRIGHT_IEC62443_SL_1 UINT32_C(1)
#define WRIGHT_IEC62443_SL_2 UINT32_C(2)
#define WRIGHT_IEC62443_SL_3 UINT32_C(3)
#define WRIGHT_IEC62443_SL_4 UINT32_C(4)

#define WRIGHT_IEC62443_ZONE_NAME_BYTES 64u

typedef uint32_t WrightZoneId;
typedef uint32_t WrightConduitId;

enum {
    WRIGHT_ZONE_ID_INVALID           = 0u,
    WRIGHT_ZONE_ID_LOW_SIDE_SL4      = 1u,
    WRIGHT_ZONE_ID_RTB_GUARD_SL4     = 2u,
    WRIGHT_ZONE_ID_HIGH_SIDE_SL4     = 3u,
    WRIGHT_ZONE_ID_SAFETY_SL4        = 4u,
    WRIGHT_ZONE_ID_PLATFORM_SL4      = 5u,
    WRIGHT_ZONE_ID_MAINTENANCE_SL4   = 6u,
    WRIGHT_ZONE_ID_POLICY_BASE       = 1024u
};

enum {
    WRIGHT_CONDUIT_ID_INVALID             = 0u,
    WRIGHT_CONDUIT_ID_LOW_TO_GUARD        = 1u,
    WRIGHT_CONDUIT_ID_GUARD_TO_HIGH       = 2u,
    WRIGHT_CONDUIT_ID_HIGH_TO_GUARD       = 3u,
    WRIGHT_CONDUIT_ID_GUARD_TO_LOW        = 4u,
    WRIGHT_CONDUIT_ID_PLATFORM_CONTROL    = 5u,
    WRIGHT_CONDUIT_ID_SAFETY_CHANNEL      = 6u,
    WRIGHT_CONDUIT_ID_POLICY_BASE         = 1024u
};

typedef uint32_t WrightIec62443ZoneType;

enum {
    WRIGHT_ZONE_TYPE_UNSPECIFIED = 0u,
    WRIGHT_ZONE_TYPE_LOW_SIDE    = 1u,
    WRIGHT_ZONE_TYPE_HIGH_SIDE   = 2u,
    WRIGHT_ZONE_TYPE_GUARD       = 3u,
    WRIGHT_ZONE_TYPE_SAFETY      = 4u,
    WRIGHT_ZONE_TYPE_CONTROL     = 5u,
    WRIGHT_ZONE_TYPE_MAINTENANCE = 6u
};

#define WRIGHT_ZONE_FLAG_SL4_TARGET       (UINT32_C(1) << 0)
#define WRIGHT_ZONE_FLAG_FAIL_CLOSED      (UINT32_C(1) << 1)
#define WRIGHT_ZONE_FLAG_HARDWARE_GATED   (UINT32_C(1) << 2)
#define WRIGHT_ZONE_FLAG_GUARD_BOUNDARY   (UINT32_C(1) << 3)

typedef struct WrightIec62443Zone {
    uint32_t abi_version;
    uint32_t struct_size;
    WrightZoneId zone_id;
    uint32_t zone_type;
    uint32_t target_security_level;
    uint32_t achieved_security_level;
    uint32_t flags;
    uint32_t reserved0;
    uint64_t conduit_mask;
    char     name[WRIGHT_IEC62443_ZONE_NAME_BYTES];
    uint8_t  policy_digest_sha384[48];
} WrightIec62443Zone;

typedef uint32_t WrightConduitDirection;

enum {
    WRIGHT_CONDUIT_DIRECTION_NONE            = 0u,
    WRIGHT_CONDUIT_DIRECTION_BIDIRECTIONAL   = 1u,
    WRIGHT_CONDUIT_DIRECTION_LOW_TO_HIGH     = 2u,
    WRIGHT_CONDUIT_DIRECTION_HIGH_TO_LOW     = 3u
};

typedef uint32_t WrightConduitProtocol;

enum {
    WRIGHT_CONDUIT_PROTOCOL_NONE          = 0u,
    WRIGHT_CONDUIT_PROTOCOL_LOCAL_IPC     = 1u,
    WRIGHT_CONDUIT_PROTOCOL_UNIX_SEQPACKET = 2u,
    WRIGHT_CONDUIT_PROTOCOL_SHARED_MEMORY = 3u,
    WRIGHT_CONDUIT_PROTOCOL_DATA_DIODE    = 4u
};

#define WRIGHT_CONDUIT_FLAG_SCM_RIGHTS_REQUIRED      (UINT32_C(1) << 0)
#define WRIGHT_CONDUIT_FLAG_UNIDIRECTIONAL_ONLY      (UINT32_C(1) << 1)
#define WRIGHT_CONDUIT_FLAG_COVERT_BARRIER_REQUIRED  (UINT32_C(1) << 2)
#define WRIGHT_CONDUIT_FLAG_FAIL_CLOSED              (UINT32_C(1) << 3)
#define WRIGHT_CONDUIT_FLAG_DIODE_REQUIRED           (UINT32_C(1) << 4)
#define WRIGHT_CONDUIT_FLAG_NO_NETWORK               (UINT32_C(1) << 5)

typedef struct WrightIec62443Conduit {
    uint32_t abi_version;
    uint32_t struct_size;
    WrightConduitId conduit_id;
    WrightZoneId source_zone_id;
    WrightZoneId destination_zone_id;
    uint32_t required_security_level;
    uint32_t direction;
    uint32_t protocol;
    uint32_t flags;
    uint32_t max_payload_bytes;
    uint32_t allowed_scm_rights;
    uint64_t rate_limit_bytes_per_second;
    uint64_t conduit_generation;
    uint8_t  policy_digest_sha384[48];
} WrightIec62443Conduit;

/* -------------------------------------------------------------------------
 * Scoped SCM_RIGHTS capability token
 * ------------------------------------------------------------------------- */

#define WRIGHT_SCM_RIGHTS_READ   (UINT32_C(1) << 0)
#define WRIGHT_SCM_RIGHTS_WRITE  (UINT32_C(1) << 1)
#define WRIGHT_SCM_RIGHTS_SEEK   (UINT32_C(1) << 2)
#define WRIGHT_SCM_RIGHTS_IOCTL  (UINT32_C(1) << 3)
#define WRIGHT_SCM_RIGHTS_MMAP   (UINT32_C(1) << 4)
#define WRIGHT_SCM_RIGHTS_FCNTL  (UINT32_C(1) << 5)
#define WRIGHT_SCM_RIGHTS_ALL    (UINT32_C(0x0000003F))

#define WRIGHT_SCM_TOKEN_FLAG_NO_INHERIT        (UINT32_C(1) << 0)
#define WRIGHT_SCM_TOKEN_FLAG_CLOSE_ON_EXEC     (UINT32_C(1) << 1)
#define WRIGHT_SCM_TOKEN_FLAG_FAIL_CLOSED       (UINT32_C(1) << 2)
#define WRIGHT_SCM_TOKEN_FLAG_VERIFIED_PEER     (UINT32_C(1) << 3)

/*
 * The descriptor is received via SCM_RIGHTS on the named zone/conduit.
 * fd is valid only for the receiving process; peer credentials and the
 * monotonic expiry bound its scope. A token with fd < 0, expired timestamps,
 * mismatched policy generation, or unrecognized rights is denied.
 */
typedef struct WrightScopedScmRightsToken {
    uint32_t abi_version;
    uint32_t struct_size;
    WrightZoneId zone_id;
    WrightConduitId conduit_id;
    uint32_t rights_mask;
    uint32_t capability_flags;
    int32_t  fd;
    uint32_t peer_pid;
    uint32_t peer_uid;
    uint32_t peer_gid;
    uint32_t token_generation;
    uint32_t policy_generation;
    uint32_t reserved0;
    uint64_t peer_pid_start_time;
    uint64_t issued_monotonic_ns;
    uint64_t expires_monotonic_ns;
    uint64_t max_bytes;
    uint8_t  capability_id[16];
    uint8_t  object_digest_sha384[48];
    uint8_t  policy_digest_sha384[48];
    uint8_t  token_binding_sha384[48];
} WrightScopedScmRightsToken;

/* -------------------------------------------------------------------------
 * ARINC 653 partition and time-window schedule
 * ------------------------------------------------------------------------- */

#define WRIGHT_ARINC653_MAX_PARTITIONS 16u
#define WRIGHT_ARINC653_MAX_WINDOWS    64u
#define WRIGHT_ARINC653_NAME_BYTES     32u

typedef uint32_t WrightArinc653Criticality;

enum {
    WRIGHT_ARINC653_CRITICALITY_UNSPECIFIED = 0u,
    WRIGHT_ARINC653_CRITICALITY_A           = 1u,
    WRIGHT_ARINC653_CRITICALITY_B           = 2u,
    WRIGHT_ARINC653_CRITICALITY_C           = 3u,
    WRIGHT_ARINC653_CRITICALITY_D           = 4u,
    WRIGHT_ARINC653_CRITICALITY_E           = 5u
};

#define WRIGHT_ARINC653_PARTITION_FLAG_SYSTEM_PARTITION  (UINT32_C(1) << 0)
#define WRIGHT_ARINC653_PARTITION_FLAG_HEALTH_MONITORED  (UINT32_C(1) << 1)
#define WRIGHT_ARINC653_PARTITION_FLAG_FAIL_CLOSED       (UINT32_C(1) << 2)
#define WRIGHT_ARINC653_PARTITION_FLAG_SL4_ISOLATED      (UINT32_C(1) << 3)

#define WRIGHT_ARINC653_WINDOW_FLAG_COVERT_BARRIER (UINT32_C(1) << 0)
#define WRIGHT_ARINC653_WINDOW_FLAG_DMA_BOUNDARY   (UINT32_C(1) << 1)
#define WRIGHT_ARINC653_WINDOW_FLAG_NO_PREEMPT     (UINT32_C(1) << 2)
#define WRIGHT_ARINC653_WINDOW_FLAG_FAIL_CLOSED    (UINT32_C(1) << 3)

#define WRIGHT_ARINC653_SCHEDULE_FLAG_MAJOR_FRAME_LOCKED       (UINT32_C(1) << 0)
#define WRIGHT_ARINC653_SCHEDULE_FLAG_COVERT_BARRIERS_REQUIRED (UINT32_C(1) << 1)
#define WRIGHT_ARINC653_SCHEDULE_FLAG_FAIL_CLOSED              (UINT32_C(1) << 2)

typedef struct WrightArinc653Partition {
    uint32_t partition_id;
    uint32_t criticality_level;
    uint32_t period_ms;
    uint32_t execution_budget_us;
    uint32_t flags;
    uint32_t reserved0;
    char     name[WRIGHT_ARINC653_NAME_BYTES];
} WrightArinc653Partition;

/*
 * Windows are non-overlapping [offset_us, offset_us + duration_us) intervals
 * inside the major frame. Partition IDs must reference a partition in the
 * same schedule. Invalid or incomplete schedules fail closed.
 */
typedef struct WrightArinc653Window {
    uint32_t window_id;
    uint32_t partition_id;
    uint32_t flags;
    uint32_t reserved0;
    uint64_t offset_us;
    uint64_t duration_us;
} WrightArinc653Window;

typedef struct WrightArinc653Schedule {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t schedule_id;
    uint32_t schedule_generation;
    uint32_t flags;
    uint32_t partition_count;
    uint32_t window_count;
    uint32_t reserved0;
    uint64_t major_frame_us;
    uint64_t epoch_unix_ns;
    uint8_t  schedule_digest_sha384[48];
    WrightArinc653Partition partitions[WRIGHT_ARINC653_MAX_PARTITIONS];
    WrightArinc653Window    windows[WRIGHT_ARINC653_MAX_WINDOWS];
} WrightArinc653Schedule;

/* -------------------------------------------------------------------------
 * Covert-channel barrier requirements
 * ------------------------------------------------------------------------- */

typedef uint32_t WrightCovertBarrierKind;

enum {
    WRIGHT_COVERT_BARRIER_KIND_NONE      = 0u,
    WRIGHT_COVERT_BARRIER_KIND_IBPB      = 1u,
    WRIGHT_COVERT_BARRIER_KIND_STIBP     = 2u,
    WRIGHT_COVERT_BARRIER_KIND_VERW      = 3u,
    WRIGHT_COVERT_BARRIER_KIND_L1D_FLUSH = 4u
};

#define WRIGHT_COVERT_BARRIER_FLAG_IBPB      (UINT32_C(1) << 0)
#define WRIGHT_COVERT_BARRIER_FLAG_STIBP     (UINT32_C(1) << 1)
#define WRIGHT_COVERT_BARRIER_FLAG_VERW      (UINT32_C(1) << 2)
#define WRIGHT_COVERT_BARRIER_FLAG_L1D_FLUSH (UINT32_C(1) << 3)
#define WRIGHT_COVERT_BARRIER_FLAG_ALL \
    (WRIGHT_COVERT_BARRIER_FLAG_IBPB | \
     WRIGHT_COVERT_BARRIER_FLAG_STIBP | \
     WRIGHT_COVERT_BARRIER_FLAG_VERW | \
     WRIGHT_COVERT_BARRIER_FLAG_L1D_FLUSH)

typedef uint32_t WrightCovertEnforcementPoint;

enum {
    WRIGHT_COVERT_ENFORCE_NONE             = 0u,
    WRIGHT_COVERT_ENFORCE_CONTEXT_SWITCH   = 1u,
    WRIGHT_COVERT_ENFORCE_DOMAIN_TRANSITION = 2u,
    WRIGHT_COVERT_ENFORCE_ARINC_WINDOW     = 3u,
    WRIGHT_COVERT_ENFORCE_SYSCALL_RETURN   = 4u,
    WRIGHT_COVERT_ENFORCE_CRYPTO_BOUNDARY  = 5u,
    WRIGHT_COVERT_ENFORCE_IPC_TRANSFER     = 6u,
    WRIGHT_COVERT_ENFORCE_SIGNAL_RETURN    = 7u
};

#define WRIGHT_COVERT_REQ_FLAG_FAIL_CLOSED                 (UINT32_C(1) << 0)
#define WRIGHT_COVERT_REQ_FLAG_ALL_CPUS                    (UINT32_C(1) << 1)
#define WRIGHT_COVERT_REQ_FLAG_APPLY_ON_SWITCH             (UINT32_C(1) << 2)
#define WRIGHT_COVERT_REQ_FLAG_HARDWARE_CONFIRMATION_REQUIRED (UINT32_C(1) << 3)

typedef struct WrightCovertChannelRequirement {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t required_barriers;
    uint32_t optional_barriers;
    uint32_t enforcement_point;
    uint32_t flags;
    uint32_t max_mitigation_us;
    uint32_t reserved0;
    uint64_t policy_generation;
    uint8_t  policy_digest_sha384[48];
} WrightCovertChannelRequirement;

typedef struct WrightCovertBarrierResult {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t requested_barriers;
    uint32_t applied_barriers;
    uint32_t unsupported_barriers;
    uint32_t failed_barriers;
    uint32_t enforcement_point;
    uint32_t fail_closed;
    uint64_t observed_unix_ns;
    uint8_t  result_digest_sha384[48];
} WrightCovertBarrierResult;

/* -------------------------------------------------------------------------
 * Unidirectional data diode descriptor
 * ------------------------------------------------------------------------- */

#define WRIGHT_DIODE_PATH_BYTES 128u

typedef uint32_t WrightDiodeDirection;

enum {
    WRIGHT_DIODE_DIR_NONE        = 0u,
    WRIGHT_DIODE_DIR_LOW_TO_HIGH = 1u,
    WRIGHT_DIODE_DIR_HIGH_TO_LOW = 2u
};

typedef uint32_t WrightDiodeDeploymentState;

enum {
    WRIGHT_DIODE_STATE_UNVERIFIED     = 0u,
    WRIGHT_DIODE_STATE_HARDWARE_GATED = 1u,
    WRIGHT_DIODE_STATE_VERIFIED       = 2u,
    WRIGHT_DIODE_STATE_REVOKED        = 3u
};

#define WRIGHT_DIODE_FLAG_HARDWARE_ENFORCED (UINT32_C(1) << 0)
#define WRIGHT_DIODE_FLAG_NO_REVERSE_PATH   (UINT32_C(1) << 1)
#define WRIGHT_DIODE_FLAG_NO_ACK_CHANNEL    (UINT32_C(1) << 2)
#define WRIGHT_DIODE_FLAG_DROP_ON_OVERFLOW  (UINT32_C(1) << 3)
#define WRIGHT_DIODE_FLAG_NO_ROUTING        (UINT32_C(1) << 4)
#define WRIGHT_DIODE_FLAG_FAIL_CLOSED       (UINT32_C(1) << 5)

/*
 * A diode is one-way only. source/destination zone and conduit pairs must be
 * distinct and approved for the declared direction. No reverse path, ACK
 * channel, or routing is permitted. deployment_state records the actual gate
 * status; UNVERIFIED or HARDWARE_GATED must not be presented as verified.
 */
typedef struct WrightDataDiodeDescriptor {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t diode_id;
    uint32_t direction;
    WrightZoneId source_zone_id;
    WrightZoneId destination_zone_id;
    WrightConduitId source_conduit_id;
    WrightConduitId destination_conduit_id;
    uint32_t flags;
    uint32_t deployment_state;
    uint32_t max_message_bytes;
    uint32_t max_rate_pps;
    uint32_t required_barriers;
    uint32_t reserved0;
    uint64_t sequence_start;
    uint64_t max_latency_us;
    uint64_t generation;
    uint64_t allowed_suite_mask;
    char     device_path[WRIGHT_DIODE_PATH_BYTES];
    uint8_t  diode_digest_sha384[48];
} WrightDataDiodeDescriptor;

/* -------------------------------------------------------------------------
 * RTB cross-domain guard verdict/error codes and fail-closed structures
 * ------------------------------------------------------------------------- */

typedef uint32_t WrightRtbGuardVerdict;

enum {
    WRIGHT_RTB_VERDICT_ALLOW       = 0u,
    WRIGHT_RTB_VERDICT_DENY        = 1u,
    WRIGHT_RTB_VERDICT_QUARANTINE  = 2u,
    WRIGHT_RTB_VERDICT_FAIL_CLOSED = 3u
};

typedef int32_t WrightRtbGuardError;

enum {
    WRIGHT_RTB_OK                          = 0,
    WRIGHT_RTB_ERR_FAIL_CLOSED             = -1,
    WRIGHT_RTB_ERR_ABI_MISMATCH            = -2,
    WRIGHT_RTB_ERR_INVALID_REQUEST         = -3,
    WRIGHT_RTB_ERR_UNKNOWN_ZONE            = -4,
    WRIGHT_RTB_ERR_UNKNOWN_CONDUIT         = -5,
    WRIGHT_RTB_ERR_DIRECTION_VIOLATION     = -6,
    WRIGHT_RTB_ERR_MAC_BLP_DENIED          = -7,
    WRIGHT_RTB_ERR_MAC_BIBA_DENIED         = -8,
    WRIGHT_RTB_ERR_SL4_INSUFFICIENT        = -9,
    WRIGHT_RTB_ERR_SCM_RIGHTS_INVALID      = -10,
    WRIGHT_RTB_ERR_SCM_RIGHTS_SCOPE        = -11,
    WRIGHT_RTB_ERR_SCM_RIGHTS_EXPIRED      = -12,
    WRIGHT_RTB_ERR_COVERT_BARRIER_MISSING  = -13,
    WRIGHT_RTB_ERR_DIODE_INVALID           = -14,
    WRIGHT_RTB_ERR_DIODE_DIRECTION         = -15,
    WRIGHT_RTB_ERR_ARINC_WINDOW_CLOSED     = -16,
    WRIGHT_RTB_ERR_ARINC_SCHEDULE_MISMATCH = -17,
    WRIGHT_RTB_ERR_CRYPTO_SUITE_DENIED     = -18,
    WRIGHT_RTB_ERR_CRYPTO_FAIL_CLOSED      = -19,
    WRIGHT_RTB_ERR_DUAL_LAYER_REQUIRED     = -20,
    WRIGHT_RTB_ERR_CBOM_MISSING            = -21,
    WRIGHT_RTB_ERR_CAPABILITY_INVALID      = -22,
    WRIGHT_RTB_ERR_ATTESTATION_MISSING     = -23,
    WRIGHT_RTB_ERR_RATE_LIMIT              = -24,
    WRIGHT_RTB_ERR_POLICY_DIGEST_MISMATCH  = -25,
    WRIGHT_RTB_ERR_INTERNAL                = -26
};

#define WRIGHT_RTB_CHECK_MAC             (UINT32_C(1) << 0)
#define WRIGHT_RTB_CHECK_SL4             (UINT32_C(1) << 1)
#define WRIGHT_RTB_CHECK_CONDUIT         (UINT32_C(1) << 2)
#define WRIGHT_RTB_CHECK_DIRECTION       (UINT32_C(1) << 3)
#define WRIGHT_RTB_CHECK_SCM_RIGHTS      (UINT32_C(1) << 4)
#define WRIGHT_RTB_CHECK_COVERT_BARRIER  (UINT32_C(1) << 5)
#define WRIGHT_RTB_CHECK_DIODE           (UINT32_C(1) << 6)
#define WRIGHT_RTB_CHECK_ARINC653        (UINT32_C(1) << 7)
#define WRIGHT_RTB_CHECK_CRYPTO          (UINT32_C(1) << 8)
#define WRIGHT_RTB_CHECK_DUAL_LAYER      (UINT32_C(1) << 9)
#define WRIGHT_RTB_CHECK_CBOM            (UINT32_C(1) << 10)
#define WRIGHT_RTB_CHECK_ATTESTATION     (UINT32_C(1) << 11)
#define WRIGHT_RTB_CHECK_REPLAY          (UINT32_C(1) << 12)
#define WRIGHT_RTB_CHECK_ALL             (UINT32_C(0x00001FFF))

#define WRIGHT_RTB_REQ_FLAG_REQUIRE_DUAL_LAYER      (UINT32_C(1) << 0)
#define WRIGHT_RTB_REQ_FLAG_REQUIRE_CBOM            (UINT32_C(1) << 1)
#define WRIGHT_RTB_REQ_FLAG_REQUIRE_COVERT_BARRIERS (UINT32_C(1) << 2)
#define WRIGHT_RTB_REQ_FLAG_ENFORCE_ARINC653        (UINT32_C(1) << 3)
#define WRIGHT_RTB_REQ_FLAG_REQUIRE_HARDWARE_DIODE  (UINT32_C(1) << 4)
#define WRIGHT_RTB_REQ_FLAG_FAIL_CLOSED             (UINT32_C(1) << 5)

typedef struct WrightRtbCrossDomainRequest {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t request_flags;
    uint32_t required_security_level;
    WrightZoneId source_zone_id;
    WrightZoneId destination_zone_id;
    WrightConduitId source_conduit_id;
    WrightConduitId destination_conduit_id;
    uint32_t diode_id;
    uint32_t direction;
    uint32_t access_mask;
    uint32_t partition_id;
    uint32_t window_id;
    uint32_t arinc_schedule_id;
    uint32_t outer_suite_id;
    uint32_t inner_suite_id;
    uint64_t request_sequence;
    uint64_t issued_monotonic_ns;
    uint64_t payload_length;
    WrightLatticeLabel subject_label;
    WrightLatticeLabel object_label;
    WrightScopedScmRightsToken capability;
    WrightCovertChannelRequirement covert_channel;
    uint8_t  cbom_digest_sha384[48];
    uint8_t  request_nonce[16];
    uint8_t  request_digest_sha384[48];
} WrightRtbCrossDomainRequest;

typedef struct WrightRtbGuardDecision {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t verdict;
    int32_t  error;
    uint32_t fail_closed;
    uint32_t checks_evaluated;
    uint32_t checks_failed;
    uint32_t policy_generation;
    uint32_t source_zone_id;
    uint32_t destination_zone_id;
    uint32_t conduit_id;
    uint32_t reserved0;
    uint64_t request_sequence;
    uint64_t decided_unix_ns;
    uint8_t  request_digest_sha384[48];
    uint8_t  decision_digest_sha384[48];
    uint8_t  audit_digest_sha384[48];
    char     reason[96];
} WrightRtbGuardDecision;

#define WRIGHT_RTB_FC_FLAG_DENY_UNKNOWN_ZONE       (UINT32_C(1) << 0)
#define WRIGHT_RTB_FC_FLAG_DENY_UNKNOWN_CONDUIT    (UINT32_C(1) << 1)
#define WRIGHT_RTB_FC_FLAG_DENY_CLOCK_ANOMALY      (UINT32_C(1) << 2)
#define WRIGHT_RTB_FC_FLAG_DENY_UNTIL_REATTESTED   (UINT32_C(1) << 3)
#define WRIGHT_RTB_FC_FLAG_DENY_ON_AUDIT_FAILURE   (UINT32_C(1) << 4)
#define WRIGHT_RTB_FC_FLAG_REQUIRE_CBOM            (UINT32_C(1) << 5)
#define WRIGHT_RTB_FC_FLAG_REQUIRE_SL4             (UINT32_C(1) << 6)
#define WRIGHT_RTB_FC_FLAG_DENY_DOWNGRADE          (UINT32_C(1) << 7)

/*
 * Fail-closed configuration. default_verdict and every on_* disposition must
 * be WRIGHT_RTB_VERDICT_DENY or WRIGHT_RTB_VERDICT_FAIL_CLOSED. Any other
 * value is to be treated as an invalid policy and denies all requests.
 */
typedef struct WrightRtbFailClosedConfig {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t default_verdict;
    uint32_t on_internal_error;
    uint32_t on_missing_attestation;
    uint32_t on_barrier_unavailable;
    uint32_t on_crypto_failure;
    uint32_t on_unknown_zone;
    uint32_t lockout_threshold;
    uint32_t lockout_duration_ms;
    uint32_t flags;
    uint32_t reserved0;
    uint8_t  policy_digest_sha384[48];
} WrightRtbFailClosedConfig;

/*
 * Runtime fail-closed latch. engaged == 1 means the guard is currently locked
 * closed and must deny every request until an explicit, audited recovery.
 */
typedef struct WrightRtbFailClosedState {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t engaged;
    uint32_t failure_count;
    int32_t  last_error;
    uint32_t reserved0;
    uint64_t last_failure_unix_ns;
    uint64_t last_recovery_unix_ns;
    uint8_t  state_digest_sha384[48];
} WrightRtbFailClosedState;

/* -------------------------------------------------------------------------
 * Compile-time ABI invariants
 * ------------------------------------------------------------------------- */

#if defined(__cplusplus) && __cplusplus >= 201103L
static_assert(WRIGHT_MAC_ALLOW == 0, "allow verdict must be zero");
static_assert(WRIGHT_RTB_ERR_FAIL_CLOSED < 0, "RTB fail-closed error must be negative");
static_assert(WRIGHT_IEC62443_SL_4 == 4u, "SL-4 identifier mismatch");
static_assert(WRIGHT_ARINC653_MAX_WINDOWS >= WRIGHT_ARINC653_MAX_PARTITIONS, "window table must hold at least one window per partition");
static_assert(WRIGHT_COVERT_BARRIER_FLAG_ALL == UINT32_C(0x0000000F), "barrier flag mask mismatch");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(WRIGHT_MAC_ALLOW == 0, "allow verdict must be zero");
_Static_assert(WRIGHT_RTB_ERR_FAIL_CLOSED < 0, "RTB fail-closed error must be negative");
_Static_assert(WRIGHT_IEC62443_SL_4 == 4u, "SL-4 identifier mismatch");
_Static_assert(WRIGHT_ARINC653_MAX_WINDOWS >= WRIGHT_ARINC653_MAX_PARTITIONS, "window table must hold at least one window per partition");
_Static_assert(WRIGHT_COVERT_BARRIER_FLAG_ALL == UINT32_C(0x0000000F), "barrier flag mask mismatch");
#endif

#ifdef __cplusplus
}
#endif

#endif /* WRIGHT_CONTRACTS_MILS_POLICY_H */
