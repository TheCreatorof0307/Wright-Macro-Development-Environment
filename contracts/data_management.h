#ifndef CONTRACTS_DATA_MANAGEMENT_H
#define CONTRACTS_DATA_MANAGEMENT_H

/*
 * data_management.h - Self-contained C11/C++20 ABI contract for the Wright
 * MDE Bespoke Data Management Infrastructure (DMI).
 *
 * Scope: dataset catalog, schema/version registry, classification labels,
 * integrity modes (sealed RPO=0 versus rebuildable RPO>0), engine kinds and
 * capabilities, backend endpoint policy, dry-run migration plans, receipts
 * and rollback status, retention/cold-offload policy, exact fixed-point
 * decimal invariants for financial/compliance columns, RBAC hooks and
 * secret-denylist/telemetry redaction hooks.
 *
 * Design source: docs/swarm/DATA_MANAGEMENT_INFRASTRUCTURE.md.
 *
 * This header is a pure ABI contract. It contains no implementation, performs
 * no allocation and no I/O, and opens no connections. It depends only on the C
 * standard headers <stdint.h>, <stddef.h>, and <stdbool.h>.
 *
 * Guardrails encoded by the validators below:
 *   - Unknown engine kinds, schema versions, column types, classification
 *     labels, integrity modes, or migration statuses are rejected
 *     (fail-closed).
 *   - External server engines require an operator-provisioned loopback
 *     endpoint with explicit approval. No auto-connect is permitted, and the
 *     decoy/honeypot ports and the SaaS.Dex production PostgreSQL port are
 *     rejected unconditionally.
 *   - Sealed/anchored datasets require RPO=0 and a non-zero integrity anchor;
 *     rebuildable datasets require RPO>0.
 *   - MongoDB is document/archive-only and can never hold sealed data.
 *   - Financial/compliance columns use exact fixed-point decimal arithmetic
 *     with explicit scale and magnitude bounds; lossy rescaling is rejected.
 *   - Telemetry carries an allowlisted set of scalar fields and digests only.
 *     Secret values, raw DSNs, query text, column values, and env values are
 *     never permitted.
 *
 * All numeric struct fields use fixed-width integer types. Reserved fields
 * must be zeroed by callers and preserved by providers. The version 1.0.0
 * layout is frozen; additive changes require a new minor version and
 * struct_size, and breaking changes require a new major version.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * 1. ABI identity and versioning
 * ------------------------------------------------------------------------- */

#define WRIGHT_DMI_ABI_MAGIC UINT32_C(0x57444D49) /* "WDMI" */

#define WRIGHT_DMI_ABI_VERSION_MAJOR UINT32_C(1)
#define WRIGHT_DMI_ABI_VERSION_MINOR UINT32_C(0)
#define WRIGHT_DMI_ABI_VERSION_PATCH UINT32_C(0)

#define WRIGHT_DMI_ABI_VERSION \
    ((WRIGHT_DMI_ABI_VERSION_MAJOR << 16) | \
     (WRIGHT_DMI_ABI_VERSION_MINOR << 8) | \
     WRIGHT_DMI_ABI_VERSION_PATCH)

#define WRIGHT_DMI_ABI_MIN_COMPAT_VERSION UINT32_C(0x00010000)

#define WRIGHT_DMI_DIGEST_BYTES 32u
#define WRIGHT_DMI_DATASET_NAME_BYTES 64u
#define WRIGHT_DMI_OWNER_BYTES 96u
#define WRIGHT_DMI_COLUMN_NAME_BYTES 64u
#define WRIGHT_DMI_MAX_COLUMNS 64u
#define WRIGHT_DMI_MAX_CATALOG_ENTRIES 4096u
#define WRIGHT_DMI_HOST_BYTES 64u
#define WRIGHT_DMI_DSN_REFERENCE_BYTES 128u
#define WRIGHT_DMI_MAX_POOL_CONNECTIONS 16u
#define WRIGHT_DMI_MAX_CONNECT_TIMEOUT_MS 60000u
#define WRIGHT_DMI_DENYLIST_MAX_PATTERNS 32u
#define WRIGHT_DMI_DENYLIST_MAX_SCAN_BYTES (1024u * 1024u)
#define WRIGHT_DMI_MIGRATION_MAX_CHUNK_ROWS 1048576u
#define WRIGHT_DMI_CATALOG_FORMAT_VERSION 1u
#define WRIGHT_DMI_RPO_REBUILDABLE_MIN_SECONDS 1u
#define WRIGHT_DMI_UI_RSS_BUDGET_BYTES (160u * 1024u * 1024u)
#define WRIGHT_DMI_MILS_CONF_MAX_VALID 3u
#define WRIGHT_DMI_MILS_INTEGRITY_MAX_VALID 4u

/* 32-byte canonical digest used by catalog, schema, anchor and receipt records. */
typedef struct WrightDmiDigest {
    uint8_t bytes[WRIGHT_DMI_DIGEST_BYTES];
} WrightDmiDigest;

/* -------------------------------------------------------------------------
 * 2. Status codes
 *
 * OK is zero and is the only success code. Every non-zero code is a hard
 * failure and is treated as fail-closed. Helpers never return OK alongside an
 * advisory error, and never claim a durable commit without a verified
 * receipt.
 * ------------------------------------------------------------------------- */

typedef enum WrightDmiStatus {
    WRIGHT_DMI_OK = 0,
    WRIGHT_DMI_ERR_FAIL_CLOSED = -1,
    WRIGHT_DMI_ERR_INVALID_ARGUMENT = -2,
    WRIGHT_DMI_ERR_ABI_MISMATCH = -3,
    WRIGHT_DMI_ERR_UNKNOWN_ENGINE = -4,
    WRIGHT_DMI_ERR_UNKNOWN_SCHEMA = -5,
    WRIGHT_DMI_ERR_SCHEMA_VERSION_MISMATCH = -6,
    WRIGHT_DMI_ERR_CLASSIFICATION_DENIED = -7,
    WRIGHT_DMI_ERR_RBAC_DENIED = -8,
    WRIGHT_DMI_ERR_SECRET_DENYLISTED = -9,
    WRIGHT_DMI_ERR_FORBIDDEN_ENDPOINT = -10,
    WRIGHT_DMI_ERR_INTEGRITY_MODE_INVALID = -11,
    WRIGHT_DMI_ERR_RPO_VIOLATION = -12,
    WRIGHT_DMI_ERR_DECIMAL_INVALID = -13,
    WRIGHT_DMI_ERR_DECIMAL_OVERFLOW = -14,
    WRIGHT_DMI_ERR_DRY_RUN_REQUIRED = -15,
    WRIGHT_DMI_ERR_OPERATOR_APPROVAL_REQUIRED = -16,
    WRIGHT_DMI_ERR_ROLLBACK_UNAVAILABLE = -17,
    WRIGHT_DMI_ERR_RETENTION_POLICY_INVALID = -18,
    WRIGHT_DMI_ERR_TELEMETRY_REDACTION_REQUIRED = -19,
    WRIGHT_DMI_ERR_INVARIANT_VIOLATION = -20,
    WRIGHT_DMI_ERR_NOT_AVAILABLE = -21,
    WRIGHT_DMI_ERR_INTERNAL = -22
} WrightDmiStatus;

/* -------------------------------------------------------------------------
 * 3. Engine kinds and capabilities
 *
 * Only the engines listed here are recognized. Anything else is unknown and
 * must be denied. External server engines are optional, operator-configured,
 * loopback-only tiers; embedded engines are the functional default.
 * ------------------------------------------------------------------------- */

typedef enum WrightDmiEngineKind {
    WRIGHT_DMI_ENGINE_INVALID = 0,
    /* Embedded default: sealed relational journals/ledgers (WAL, FULL sync). */
    WRIGHT_DMI_ENGINE_SEALED_SQLITE = 1,
    /* Embedded KV: catalog index, cache, low-latency local KV. */
    WRIGHT_DMI_ENGINE_LMDB_KV = 2,
    /* Optional feature-gated high-ingest KV/LSM stream tier. */
    WRIGHT_DMI_ENGINE_ROCKSDB_KV = 3,
    /* Embedded analytics/OLAP adapter (read-mostly). */
    WRIGHT_DMI_ENGINE_DUCKDB_ANALYTICS = 4,
    /* Optional operator-configured server relational tier. */
    WRIGHT_DMI_ENGINE_POSTGRESQL = 5,
    /* Optional MariaDB/MySQL compatibility adapter. */
    WRIGHT_DMI_ENGINE_MARIADB_MYSQL = 6,
    /* Document/archive only; never a sealed system of record. */
    WRIGHT_DMI_ENGINE_MONGODB_DOCUMENT = 7,
    /* Content-addressed blob/archive store (manifests on cold media). */
    WRIGHT_DMI_ENGINE_CONTENT_ADDRESSED_BLOB = 8
} WrightDmiEngineKind;

#define WRIGHT_DMI_ENGINE_VALID_COUNT 8u

#define WRIGHT_DMI_ENGINE_CAP_EMBEDDED \
    (UINT32_C(1) << 0)
#define WRIGHT_DMI_ENGINE_CAP_SERVER \
    (UINT32_C(1) << 1)
#define WRIGHT_DMI_ENGINE_CAP_RELATIONAL \
    (UINT32_C(1) << 2)
#define WRIGHT_DMI_ENGINE_CAP_KV \
    (UINT32_C(1) << 3)
#define WRIGHT_DMI_ENGINE_CAP_SEALED_SOURCE \
    (UINT32_C(1) << 4)
#define WRIGHT_DMI_ENGINE_CAP_REBUILDABLE \
    (UINT32_C(1) << 5)
#define WRIGHT_DMI_ENGINE_CAP_ANALYTICS \
    (UINT32_C(1) << 6)
#define WRIGHT_DMI_ENGINE_CAP_DOCUMENT \
    (UINT32_C(1) << 7)
#define WRIGHT_DMI_ENGINE_CAP_ARCHIVE \
    (UINT32_C(1) << 8)
#define WRIGHT_DMI_ENGINE_CAP_HIGH_INGEST \
    (UINT32_C(1) << 9)
#define WRIGHT_DMI_ENGINE_CAP_REQUIRES_OPERATOR \
    (UINT32_C(1) << 10)
#define WRIGHT_DMI_ENGINE_CAP_FEATURE_GATED \
    (UINT32_C(1) << 11)

/* -------------------------------------------------------------------------
 * 4. Integrity modes
 *
 * SEALED and ANCHORED carry RPO=0: loss of the latest durable record is a
 * hard, fail-closed incident and the store is never silently reset.
 * REBUILDABLE allows RPO>0 because the data can be regenerated from an
 * authoritative source.
 * ------------------------------------------------------------------------- */

typedef enum WrightDmiIntegrityMode {
    WRIGHT_DMI_INTEGRITY_INVALID = 0,
    WRIGHT_DMI_INTEGRITY_SEALED_RPO_ZERO = 1,
    WRIGHT_DMI_INTEGRITY_ANCHORED_RPO_ZERO = 2,
    WRIGHT_DMI_INTEGRITY_REBUILDABLE_RPO_POSITIVE = 3
} WrightDmiIntegrityMode;

/* -------------------------------------------------------------------------
 * 5. Classification labels
 *
 * Classification deliberately starts at 1 (PUBLIC) so that a zeroed record is
 * INVALID and fails closed. The ladder maps onto the MILS Bell-LaPadula
 * confidentiality levels used by contracts/mils_policy.h:
 *
 *   PUBLIC (1)       -> UNCLASSIFIED (0)
 *   INTERNAL (2)     -> CUI          (1)
 *   CONFIDENTIAL (3) -> SECRET       (2)
 *   RESTRICTED (4)   -> TOP_SECRET   (3)
 *
 * This header stays standalone; the mapping is re-declared here as plain
 * integers rather than by including mils_policy.h.
 * ------------------------------------------------------------------------- */

typedef enum WrightDmiClassification {
    WRIGHT_DMI_CLASS_INVALID = 0,
    WRIGHT_DMI_CLASS_PUBLIC = 1,
    WRIGHT_DMI_CLASS_INTERNAL = 2,
    WRIGHT_DMI_CLASS_CONFIDENTIAL = 3,
    WRIGHT_DMI_CLASS_RESTRICTED = 4
} WrightDmiClassification;

typedef enum WrightDmiPrivacyTier {
    WRIGHT_DMI_PRIVACY_INVALID = 0,
    WRIGHT_DMI_PRIVACY_NONE = 1,
    WRIGHT_DMI_PRIVACY_PSEUDONYMOUS = 2,
    WRIGHT_DMI_PRIVACY_PII = 3,
    WRIGHT_DMI_PRIVACY_SENSITIVE = 4,
    WRIGHT_DMI_PRIVACY_REGULATED = 5
} WrightDmiPrivacyTier;

#define WRIGHT_DMI_LABEL_FLAG_DECLASSIFIED (UINT32_C(1) << 0)
#define WRIGHT_DMI_LABEL_FLAG_SL4_ELIGIBLE (UINT32_C(1) << 1)
#define WRIGHT_DMI_LABEL_FLAG_KNOWN_MASK \
    (WRIGHT_DMI_LABEL_FLAG_DECLASSIFIED | WRIGHT_DMI_LABEL_FLAG_SL4_ELIGIBLE)

typedef struct WrightDmiClassificationLabel {
    uint32_t classification;             /* WrightDmiClassification */
    uint32_t privacy_tier;               /* WrightDmiPrivacyTier */
    uint32_t mils_confidentiality_level; /* mirrors WrightConfidentialityLevel */
    uint32_t mils_integrity_level;       /* mirrors WrightIntegrityLevel */
    uint64_t compartments;
    uint32_t flags;
    uint32_t reserved0;
} WrightDmiClassificationLabel;

/* -------------------------------------------------------------------------
 * 6. Schema and column descriptors
 * ------------------------------------------------------------------------- */

typedef enum WrightDmiColumnType {
    WRIGHT_DMI_COLUMN_TYPE_INVALID = 0,
    WRIGHT_DMI_COLUMN_TYPE_BOOL = 1,
    WRIGHT_DMI_COLUMN_TYPE_INT64 = 2,
    WRIGHT_DMI_COLUMN_TYPE_UINT64 = 3,
    WRIGHT_DMI_COLUMN_TYPE_DECIMAL_FIXED = 4,
    WRIGHT_DMI_COLUMN_TYPE_TEXT_UTF8 = 5,
    WRIGHT_DMI_COLUMN_TYPE_BLOB = 6,
    WRIGHT_DMI_COLUMN_TYPE_TIMESTAMP_UNIX_NS = 7,
    WRIGHT_DMI_COLUMN_TYPE_JSON_CANONICAL = 8,
    WRIGHT_DMI_COLUMN_TYPE_UUID128 = 9,
    WRIGHT_DMI_COLUMN_TYPE_DIGEST32 = 10
} WrightDmiColumnType;

#define WRIGHT_DMI_COLUMN_FLAG_NOT_NULL           (UINT32_C(1) << 0)
#define WRIGHT_DMI_COLUMN_FLAG_PRIMARY_KEY        (UINT32_C(1) << 1)
#define WRIGHT_DMI_COLUMN_FLAG_UNIQUE             (UINT32_C(1) << 2)
#define WRIGHT_DMI_COLUMN_FLAG_INDEXED            (UINT32_C(1) << 3)
#define WRIGHT_DMI_COLUMN_FLAG_IMMUTABLE          (UINT32_C(1) << 4)
#define WRIGHT_DMI_COLUMN_FLAG_FINANCIAL_AMOUNT   (UINT32_C(1) << 5)
#define WRIGHT_DMI_COLUMN_FLAG_COMPLIANCE_EVIDENCE (UINT32_C(1) << 6)
#define WRIGHT_DMI_COLUMN_FLAG_SECRET_REDACTED    (UINT32_C(1) << 7)
#define WRIGHT_DMI_COLUMN_FLAG_KNOWN_MASK \
    (WRIGHT_DMI_COLUMN_FLAG_NOT_NULL | \
     WRIGHT_DMI_COLUMN_FLAG_PRIMARY_KEY | \
     WRIGHT_DMI_COLUMN_FLAG_UNIQUE | \
     WRIGHT_DMI_COLUMN_FLAG_INDEXED | \
     WRIGHT_DMI_COLUMN_FLAG_IMMUTABLE | \
     WRIGHT_DMI_COLUMN_FLAG_FINANCIAL_AMOUNT | \
     WRIGHT_DMI_COLUMN_FLAG_COMPLIANCE_EVIDENCE | \
     WRIGHT_DMI_COLUMN_FLAG_SECRET_REDACTED)

/*
 * fixed_scale is the number of decimal digits after the point for
 * DECIMAL_FIXED columns and must be zero for every other type. max_length is a
 * byte cap for TEXT_UTF8/BLOB (zero means bounded by policy) and must be zero
 * for all other types. max_abs_unscaled bounds the absolute unscaled value of
 * a DECIMAL_FIXED column (zero means no explicit column bound; the int64
 * representable range still applies).
 */
typedef struct WrightDmiColumnDescriptor {
    uint32_t column_id;       /* non-zero, unique within a schema */
    uint32_t logical_type;    /* WrightDmiColumnType */
    uint32_t flags;
    uint32_t fixed_scale;
    uint32_t max_length;
    uint32_t classification;  /* WrightDmiClassification */
    uint64_t max_abs_unscaled;
    char     name[WRIGHT_DMI_COLUMN_NAME_BYTES];
    uint8_t  type_digest[WRIGHT_DMI_DIGEST_BYTES];
} WrightDmiColumnDescriptor;

#define WRIGHT_DMI_SCHEMA_FLAG_STRICT_TYPES          (UINT32_C(1) << 0)
#define WRIGHT_DMI_SCHEMA_FLAG_REJECT_LOSSY_CASTS    (UINT32_C(1) << 1)
#define WRIGHT_DMI_SCHEMA_FLAG_EXPLICIT_NULL_RULES   (UINT32_C(1) << 2)
#define WRIGHT_DMI_SCHEMA_FLAG_HASH_CHAINED          (UINT32_C(1) << 3)
#define WRIGHT_DMI_SCHEMA_FLAG_FINANCIAL_INVARIANTS  (UINT32_C(1) << 4)
#define WRIGHT_DMI_SCHEMA_FLAG_KNOWN_MASK \
    (WRIGHT_DMI_SCHEMA_FLAG_STRICT_TYPES | \
     WRIGHT_DMI_SCHEMA_FLAG_REJECT_LOSSY_CASTS | \
     WRIGHT_DMI_SCHEMA_FLAG_EXPLICIT_NULL_RULES | \
     WRIGHT_DMI_SCHEMA_FLAG_HASH_CHAINED | \
     WRIGHT_DMI_SCHEMA_FLAG_FINANCIAL_INVARIANTS)
#define WRIGHT_DMI_SCHEMA_REQUIRED_FLAGS \
    (WRIGHT_DMI_SCHEMA_FLAG_STRICT_TYPES | \
     WRIGHT_DMI_SCHEMA_FLAG_REJECT_LOSSY_CASTS | \
     WRIGHT_DMI_SCHEMA_FLAG_EXPLICIT_NULL_RULES | \
     WRIGHT_DMI_SCHEMA_FLAG_HASH_CHAINED)

typedef struct WrightDmiSchemaDescriptor {
    uint32_t abi_version;
    uint32_t struct_size;
    uint64_t dataset_id;
    uint64_t migration_chain_id;
    uint32_t schema_version;
    uint32_t min_reader_version;
    uint32_t column_count;
    uint32_t primary_key_count;
    uint32_t flags;
    uint32_t reserved0;
    uint8_t  schema_digest[WRIGHT_DMI_DIGEST_BYTES];
    WrightDmiColumnDescriptor columns[WRIGHT_DMI_MAX_COLUMNS];
} WrightDmiSchemaDescriptor;

/* -------------------------------------------------------------------------
 * 7. Dataset catalog descriptors
 * ------------------------------------------------------------------------- */

#define WRIGHT_DMI_DATASET_FLAG_SECRET_DENYLIST_REQUIRED (UINT32_C(1) << 0)
#define WRIGHT_DMI_DATASET_FLAG_CONTAINS_FINANCIAL      (UINT32_C(1) << 1)
#define WRIGHT_DMI_DATASET_FLAG_CONTAINS_COMPLIANCE     (UINT32_C(1) << 2)
#define WRIGHT_DMI_DATASET_FLAG_OPERATOR_APPROVED       (UINT32_C(1) << 3)
#define WRIGHT_DMI_DATASET_FLAG_EXTERNAL_BACKEND        (UINT32_C(1) << 4)
#define WRIGHT_DMI_DATASET_FLAG_READ_ONLY               (UINT32_C(1) << 5)
#define WRIGHT_DMI_DATASET_FLAG_MIGRATION_ALLOWED       (UINT32_C(1) << 6)
#define WRIGHT_DMI_DATASET_FLAG_COLD_OFFLOAD_ALLOWED    (UINT32_C(1) << 7)
#define WRIGHT_DMI_DATASET_FLAG_MAC_ANCHORED            (UINT32_C(1) << 8)
#define WRIGHT_DMI_DATASET_FLAG_BREAK_GLASS_CAPABLE     (UINT32_C(1) << 9)
#define WRIGHT_DMI_DATASET_FLAG_KNOWN_MASK \
    (WRIGHT_DMI_DATASET_FLAG_SECRET_DENYLIST_REQUIRED | \
     WRIGHT_DMI_DATASET_FLAG_CONTAINS_FINANCIAL | \
     WRIGHT_DMI_DATASET_FLAG_CONTAINS_COMPLIANCE | \
     WRIGHT_DMI_DATASET_FLAG_OPERATOR_APPROVED | \
     WRIGHT_DMI_DATASET_FLAG_EXTERNAL_BACKEND | \
     WRIGHT_DMI_DATASET_FLAG_READ_ONLY | \
     WRIGHT_DMI_DATASET_FLAG_MIGRATION_ALLOWED | \
     WRIGHT_DMI_DATASET_FLAG_COLD_OFFLOAD_ALLOWED | \
     WRIGHT_DMI_DATASET_FLAG_MAC_ANCHORED | \
     WRIGHT_DMI_DATASET_FLAG_BREAK_GLASS_CAPABLE)

/*
 * A catalog entry. workspace_binding 0 means system-global. rpo_seconds must be
 * zero for SEALED/ANCHORED integrity and at least
 * WRIGHT_DMI_RPO_REBUILDABLE_MIN_SECONDS for REBUILDABLE. rto_seconds is
 * always positive. External engines additionally require an approved backend
 * endpoint (see WrightDmiBackendEndpoint).
 */
typedef struct WrightDmiDatasetDescriptor {
    uint32_t abi_version;
    uint32_t struct_size;
    uint64_t dataset_id;              /* stable non-zero identity */
    uint64_t owner_subsystem;
    uint64_t workspace_binding;       /* 0 = system-global */
    uint64_t catalog_epoch;
    uint64_t size_bytes_estimate;
    uint64_t row_count_estimate;
    uint32_t schema_version;
    uint32_t schema_min_reader_version;
    uint32_t engine;                  /* WrightDmiEngineKind */
    uint32_t classification;          /* WrightDmiClassification */
    uint32_t privacy_tier;            /* WrightDmiPrivacyTier */
    uint32_t integrity_mode;          /* WrightDmiIntegrityMode */
    uint32_t rpo_seconds;
    uint32_t rto_seconds;
    uint32_t retention_policy_id;
    uint32_t flags;
    uint32_t reserved0;
    char     dataset_name[WRIGHT_DMI_DATASET_NAME_BYTES];
    char     owner[WRIGHT_DMI_OWNER_BYTES];
    uint8_t  schema_digest[WRIGHT_DMI_DIGEST_BYTES];
    uint8_t  integrity_anchor_digest[WRIGHT_DMI_DIGEST_BYTES];
    uint8_t  catalog_entry_digest[WRIGHT_DMI_DIGEST_BYTES];
} WrightDmiDatasetDescriptor;

#define WRIGHT_DMI_CATALOG_FLAG_SEALED            (UINT32_C(1) << 0)
#define WRIGHT_DMI_CATALOG_FLAG_LOCAL_ONLY        (UINT32_C(1) << 1)
#define WRIGHT_DMI_CATALOG_FLAG_AUDITED           (UINT32_C(1) << 2)
#define WRIGHT_DMI_CATALOG_FLAG_SECRET_DENYLIST   (UINT32_C(1) << 3)
#define WRIGHT_DMI_CATALOG_FLAG_KNOWN_MASK \
    (WRIGHT_DMI_CATALOG_FLAG_SEALED | \
     WRIGHT_DMI_CATALOG_FLAG_LOCAL_ONLY | \
     WRIGHT_DMI_CATALOG_FLAG_AUDITED | \
     WRIGHT_DMI_CATALOG_FLAG_SECRET_DENYLIST)
#define WRIGHT_DMI_CATALOG_REQUIRED_FLAGS \
    (WRIGHT_DMI_CATALOG_FLAG_SEALED | \
     WRIGHT_DMI_CATALOG_FLAG_LOCAL_ONLY | \
     WRIGHT_DMI_CATALOG_FLAG_AUDITED | \
     WRIGHT_DMI_CATALOG_FLAG_SECRET_DENYLIST)

typedef struct WrightDmiCatalogHeader {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t catalog_format_version;
    uint32_t min_reader_version;
    uint32_t entry_count;
    uint32_t flags;
    uint32_t reserved0;
    uint32_t reserved1;
    uint64_t catalog_epoch;
    uint64_t generation_unix_ns;
    uint8_t  catalog_digest[WRIGHT_DMI_DIGEST_BYTES];
} WrightDmiCatalogHeader;

/* -------------------------------------------------------------------------
 * 8. Backend endpoints (external server engines only)
 *
 * dsn_reference is an environment-variable name or a symbolic sealed-store
 * key, never a credential value. The validator accepts only [A-Z0-9_], so a
 * literal DSN such as "postgres://user:pass@host" can never be embedded here.
 * ------------------------------------------------------------------------- */

#define WRIGHT_DMI_ENDPOINT_FLAG_OPERATOR_PROVISIONED (UINT32_C(1) << 0)
#define WRIGHT_DMI_ENDPOINT_FLAG_LOOPBACK_ONLY        (UINT32_C(1) << 1)
#define WRIGHT_DMI_ENDPOINT_FLAG_NO_AUTO_CONNECT      (UINT32_C(1) << 2)
#define WRIGHT_DMI_ENDPOINT_FLAG_DEDICATED_DATABASE   (UINT32_C(1) << 3)
#define WRIGHT_DMI_ENDPOINT_FLAG_KNOWN_MASK \
    (WRIGHT_DMI_ENDPOINT_FLAG_OPERATOR_PROVISIONED | \
     WRIGHT_DMI_ENDPOINT_FLAG_LOOPBACK_ONLY | \
     WRIGHT_DMI_ENDPOINT_FLAG_NO_AUTO_CONNECT | \
     WRIGHT_DMI_ENDPOINT_FLAG_DEDICATED_DATABASE)
#define WRIGHT_DMI_ENDPOINT_REQUIRED_FLAGS \
    (WRIGHT_DMI_ENDPOINT_FLAG_OPERATOR_PROVISIONED | \
     WRIGHT_DMI_ENDPOINT_FLAG_LOOPBACK_ONLY | \
     WRIGHT_DMI_ENDPOINT_FLAG_NO_AUTO_CONNECT | \
     WRIGHT_DMI_ENDPOINT_FLAG_DEDICATED_DATABASE)

/*
 * Ports that must never be used for automatic or implicit connections:
 *   - 2222, 3307, 5433, 6380: tensa-decoy honeypots on PolyARCH.
 *   - 5432: SaaS.Dex production PostgreSQL. MDE must use a dedicated
 *     operator-provisioned database and port, never the production service.
 */
#define WRIGHT_DMI_PORT_SSH_DECOY UINT32_C(2222)
#define WRIGHT_DMI_PORT_MARIADB_DECOY UINT32_C(3307)
#define WRIGHT_DMI_PORT_POSTGRES_DECOY UINT32_C(5433)
#define WRIGHT_DMI_PORT_REDIS_DECOY UINT32_C(6380)
#define WRIGHT_DMI_PORT_SAASDEX_POSTGRES_PRODUCTION UINT32_C(5432)

typedef struct WrightDmiBackendEndpoint {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t engine;              /* WrightDmiEngineKind (server engine only) */
    uint32_t flags;
    uint16_t port;
    uint16_t address_family;      /* 4 or 6; must match the literal host */
    uint32_t connect_timeout_ms;
    uint32_t max_pool_connections;
    uint32_t operator_approval_id;
    uint32_t reserved0;
    char     host[WRIGHT_DMI_HOST_BYTES];
    char     dsn_reference[WRIGHT_DMI_DSN_REFERENCE_BYTES];
    uint8_t  approval_digest[WRIGHT_DMI_DIGEST_BYTES];
} WrightDmiBackendEndpoint;

/* -------------------------------------------------------------------------
 * 9. Retention and cold-offload policy
 *
 * Archive-before-delete, hash verification on restore, no irreversible
 * deletion, event-driven compaction, and content-addressed archiving are
 * mandatory. A zero day count means "retain at this tier indefinitely".
 * ------------------------------------------------------------------------- */

#define WRIGHT_DMI_RETENTION_FLAG_ARCHIVE_BEFORE_DELETE   (UINT32_C(1) << 0)
#define WRIGHT_DMI_RETENTION_FLAG_VERIFY_HASH_ON_RESTORE  (UINT32_C(1) << 1)
#define WRIGHT_DMI_RETENTION_FLAG_NO_IRREVERSIBLE_DELETE  (UINT32_C(1) << 2)
#define WRIGHT_DMI_RETENTION_FLAG_EVENT_DRIVEN_COMPACTION (UINT32_C(1) << 3)
#define WRIGHT_DMI_RETENTION_FLAG_CONTENT_ADDRESSED_ARCHIVE (UINT32_C(1) << 4)
#define WRIGHT_DMI_RETENTION_FLAG_COLD_OFFLOAD_ENABLED    (UINT32_C(1) << 5)
#define WRIGHT_DMI_RETENTION_FLAG_KNOWN_MASK \
    (WRIGHT_DMI_RETENTION_FLAG_ARCHIVE_BEFORE_DELETE | \
     WRIGHT_DMI_RETENTION_FLAG_VERIFY_HASH_ON_RESTORE | \
     WRIGHT_DMI_RETENTION_FLAG_NO_IRREVERSIBLE_DELETE | \
     WRIGHT_DMI_RETENTION_FLAG_EVENT_DRIVEN_COMPACTION | \
     WRIGHT_DMI_RETENTION_FLAG_CONTENT_ADDRESSED_ARCHIVE | \
     WRIGHT_DMI_RETENTION_FLAG_COLD_OFFLOAD_ENABLED)
#define WRIGHT_DMI_RETENTION_REQUIRED_FLAGS \
    (WRIGHT_DMI_RETENTION_FLAG_ARCHIVE_BEFORE_DELETE | \
     WRIGHT_DMI_RETENTION_FLAG_VERIFY_HASH_ON_RESTORE | \
     WRIGHT_DMI_RETENTION_FLAG_NO_IRREVERSIBLE_DELETE | \
     WRIGHT_DMI_RETENTION_FLAG_EVENT_DRIVEN_COMPACTION | \
     WRIGHT_DMI_RETENTION_FLAG_CONTENT_ADDRESSED_ARCHIVE)

typedef struct WrightDmiRetentionPolicy {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t hot_retention_days;
    uint32_t warm_retention_days;
    uint32_t cold_retention_days;
    uint32_t flags;
    uint32_t archive_engine;      /* must be CONTENT_ADDRESSED_BLOB */
    uint32_t reserved0;
    uint64_t hot_max_bytes;
    uint64_t warm_max_bytes;
    uint64_t cold_max_bytes;
    uint8_t  policy_digest[WRIGHT_DMI_DIGEST_BYTES];
} WrightDmiRetentionPolicy;

/* -------------------------------------------------------------------------
 * 10. Migration plans, receipts and rollback
 *
 * The only legal path to execution is:
 *   dry-run request -> dry-run OK -> operator approval -> staged -> running
 *   -> verified -> committed
 * Any failure moves toward ROLLBACK_REQUESTED/FAILED_CLOSED and never toward
 * COMMITTED. A commit is valid only with a receipt whose pre/post invariant
 * counts are consistent and whose catalog epoch advanced by exactly one.
 * ------------------------------------------------------------------------- */

typedef enum WrightDmiMigrationStatus {
    WRIGHT_DMI_MIGRATION_NONE = 0,
    WRIGHT_DMI_MIGRATION_DRY_RUN_REQUESTED = 1,
    WRIGHT_DMI_MIGRATION_DRY_RUN_OK = 2,
    WRIGHT_DMI_MIGRATION_DRY_RUN_REJECTED = 3,
    WRIGHT_DMI_MIGRATION_OPERATOR_APPROVED = 4,
    WRIGHT_DMI_MIGRATION_STAGED = 5,
    WRIGHT_DMI_MIGRATION_RUNNING = 6,
    WRIGHT_DMI_MIGRATION_CHECKPOINTED = 7,
    WRIGHT_DMI_MIGRATION_VERIFIED = 8,
    WRIGHT_DMI_MIGRATION_COMMITTED = 9,
    WRIGHT_DMI_MIGRATION_ROLLBACK_REQUESTED = 10,
    WRIGHT_DMI_MIGRATION_ROLLED_BACK = 11,
    WRIGHT_DMI_MIGRATION_ROLLBACK_FAILED_CLOSED = 12,
    WRIGHT_DMI_MIGRATION_FAILED_CLOSED = 13,
    WRIGHT_DMI_MIGRATION_ABORTED = 14
} WrightDmiMigrationStatus;

#define WRIGHT_DMI_MIGRATION_FLAG_DRY_RUN_ONLY        (UINT32_C(1) << 0)
#define WRIGHT_DMI_MIGRATION_FLAG_CHUNKED_STREAMING   (UINT32_C(1) << 1)
#define WRIGHT_DMI_MIGRATION_FLAG_CHECKPOINTING       (UINT32_C(1) << 2)
#define WRIGHT_DMI_MIGRATION_FLAG_KEEP_SOURCE_INTACT  (UINT32_C(1) << 3)
#define WRIGHT_DMI_MIGRATION_FLAG_VERIFY_INVARIANTS   (UINT32_C(1) << 4)
#define WRIGHT_DMI_MIGRATION_FLAG_REVERSIBLE          (UINT32_C(1) << 5)
#define WRIGHT_DMI_MIGRATION_FLAG_ALLOW_EXTERNAL_TARGET (UINT32_C(1) << 6)
#define WRIGHT_DMI_MIGRATION_FLAG_KNOWN_MASK \
    (WRIGHT_DMI_MIGRATION_FLAG_DRY_RUN_ONLY | \
     WRIGHT_DMI_MIGRATION_FLAG_CHUNKED_STREAMING | \
     WRIGHT_DMI_MIGRATION_FLAG_CHECKPOINTING | \
     WRIGHT_DMI_MIGRATION_FLAG_KEEP_SOURCE_INTACT | \
     WRIGHT_DMI_MIGRATION_FLAG_VERIFY_INVARIANTS | \
     WRIGHT_DMI_MIGRATION_FLAG_REVERSIBLE | \
     WRIGHT_DMI_MIGRATION_FLAG_ALLOW_EXTERNAL_TARGET)
#define WRIGHT_DMI_MIGRATION_REQUIRED_FLAGS \
    (WRIGHT_DMI_MIGRATION_FLAG_CHUNKED_STREAMING | \
     WRIGHT_DMI_MIGRATION_FLAG_CHECKPOINTING | \
     WRIGHT_DMI_MIGRATION_FLAG_KEEP_SOURCE_INTACT | \
     WRIGHT_DMI_MIGRATION_FLAG_VERIFY_INVARIANTS | \
     WRIGHT_DMI_MIGRATION_FLAG_REVERSIBLE)

typedef struct WrightDmiMigrationPlan {
    uint32_t abi_version;
    uint32_t struct_size;
    uint64_t dataset_id;
    uint64_t plan_id;
    uint32_t source_engine;
    uint32_t target_engine;
    uint32_t source_schema_version;
    uint32_t target_schema_version;
    uint32_t flags;
    uint32_t chunk_rows;
    uint64_t max_memory_bytes;
    uint32_t operator_approval_id;
    uint32_t reserved0;
    uint8_t  plan_digest[WRIGHT_DMI_DIGEST_BYTES];
    uint8_t  approval_digest[WRIGHT_DMI_DIGEST_BYTES];
} WrightDmiMigrationPlan;

typedef struct WrightDmiMigrationReceipt {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t status;              /* WrightDmiMigrationStatus */
    int32_t  error;               /* WrightDmiStatus */
    uint32_t fail_closed;
    uint32_t dry_run;
    uint32_t source_engine;
    uint32_t target_engine;
    uint32_t source_schema_version;
    uint32_t target_schema_version;
    uint32_t invariants_run;
    uint32_t invariants_failed;
    uint64_t dataset_id;
    uint64_t rows_read;
    uint64_t rows_written;
    uint64_t bytes_streamed;
    uint64_t catalog_epoch_before;
    uint64_t catalog_epoch_after;
    uint64_t started_unix_ns;
    uint64_t finished_unix_ns;
    uint8_t  source_digest[WRIGHT_DMI_DIGEST_BYTES];
    uint8_t  target_digest[WRIGHT_DMI_DIGEST_BYTES];
    uint8_t  rollback_token_digest[WRIGHT_DMI_DIGEST_BYTES];
    uint8_t  receipt_mac[WRIGHT_DMI_DIGEST_BYTES];
} WrightDmiMigrationReceipt;

typedef struct WrightDmiRollbackToken {
    uint32_t abi_version;
    uint32_t struct_size;
    uint64_t dataset_id;
    uint64_t catalog_epoch;
    uint32_t source_engine;
    uint32_t target_engine;
    uint32_t status;              /* WrightDmiMigrationStatus */
    uint32_t reserved0;
    uint8_t  token_digest[WRIGHT_DMI_DIGEST_BYTES];
    uint8_t  source_anchor_digest[WRIGHT_DMI_DIGEST_BYTES];
} WrightDmiRollbackToken;

/* -------------------------------------------------------------------------
 * 11. RBAC and secret-denylist / telemetry hooks
 * ------------------------------------------------------------------------- */

#define WRIGHT_DMI_ACCESS_READ      (UINT32_C(1) << 0)
#define WRIGHT_DMI_ACCESS_WRITE     (UINT32_C(1) << 1)
#define WRIGHT_DMI_ACCESS_MIGRATE   (UINT32_C(1) << 2)
#define WRIGHT_DMI_ACCESS_RETENTION (UINT32_C(1) << 3)
#define WRIGHT_DMI_ACCESS_EXPORT    (UINT32_C(1) << 4)
#define WRIGHT_DMI_ACCESS_AUDIT     (UINT32_C(1) << 5)
#define WRIGHT_DMI_ACCESS_ADMIN     (UINT32_C(1) << 6)
#define WRIGHT_DMI_ACCESS_ALL \
    (WRIGHT_DMI_ACCESS_READ | \
     WRIGHT_DMI_ACCESS_WRITE | \
     WRIGHT_DMI_ACCESS_MIGRATE | \
     WRIGHT_DMI_ACCESS_RETENTION | \
     WRIGHT_DMI_ACCESS_EXPORT | \
     WRIGHT_DMI_ACCESS_AUDIT | \
     WRIGHT_DMI_ACCESS_ADMIN)

typedef enum WrightDmiRole {
    WRIGHT_DMI_ROLE_INVALID = 0,
    WRIGHT_DMI_ROLE_READER = 1,
    WRIGHT_DMI_ROLE_WRITER = 2,
    WRIGHT_DMI_ROLE_MIGRATOR = 3,
    WRIGHT_DMI_ROLE_AUDITOR = 4,
    WRIGHT_DMI_ROLE_OPERATOR = 5,
    WRIGHT_DMI_ROLE_ADMIN = 6
} WrightDmiRole;

typedef struct WrightDmiRbacRequest {
    uint32_t abi_version;
    uint32_t struct_size;
    uint64_t dataset_id;
    uint32_t principal_id;
    uint32_t role_id;                 /* WrightDmiRole */
    uint32_t clearance_classification; /* WrightDmiClassification */
    uint32_t requested_access;        /* WRIGHT_DMI_ACCESS_* mask */
    uint8_t  principal_digest[WRIGHT_DMI_DIGEST_BYTES];
} WrightDmiRbacRequest;

typedef enum WrightDmiRedactionMode {
    WRIGHT_DMI_REDACTION_NONE = 0,        /* never valid for telemetry */
    WRIGHT_DMI_REDACTION_PRESENCE_BIT = 1,
    WRIGHT_DMI_REDACTION_DIGEST_ONLY = 2,
    WRIGHT_DMI_REDACTION_DROP_FIELD = 3
} WrightDmiRedactionMode;

#define WRIGHT_DMI_DENYLIST_FLAG_MANDATORY          (UINT32_C(1) << 0)
#define WRIGHT_DMI_DENYLIST_FLAG_COLUMN_LEVEL       (UINT32_C(1) << 1)
#define WRIGHT_DMI_DENYLIST_FLAG_TELEMETRY_REDACTION (UINT32_C(1) << 2)
#define WRIGHT_DMI_DENYLIST_FLAG_INGEST_BLOCK        (UINT32_C(1) << 3)
#define WRIGHT_DMI_DENYLIST_FLAG_KNOWN_MASK \
    (WRIGHT_DMI_DENYLIST_FLAG_MANDATORY | \
     WRIGHT_DMI_DENYLIST_FLAG_COLUMN_LEVEL | \
     WRIGHT_DMI_DENYLIST_FLAG_TELEMETRY_REDACTION | \
     WRIGHT_DMI_DENYLIST_FLAG_INGEST_BLOCK)
#define WRIGHT_DMI_DENYLIST_REQUIRED_FLAGS \
    (WRIGHT_DMI_DENYLIST_FLAG_MANDATORY | \
     WRIGHT_DMI_DENYLIST_FLAG_COLUMN_LEVEL | \
     WRIGHT_DMI_DENYLIST_FLAG_TELEMETRY_REDACTION | \
     WRIGHT_DMI_DENYLIST_FLAG_INGEST_BLOCK)

typedef struct WrightDmiSecretDenylistHook {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t flags;
    uint32_t redaction_mode;      /* WrightDmiRedactionMode */
    uint32_t pattern_count;
    uint32_t max_scan_bytes;
    uint32_t reserved0;
    uint32_t reserved1;
    uint8_t  denylist_digest[WRIGHT_DMI_DIGEST_BYTES];
} WrightDmiSecretDenylistHook;

/*
 * Telemetry field allowlist. Fields below WRIGHT_DMI_TELEMETRY_RAW_DSN are
 * permitted scalar metadata; the RAW_DSN-and-later range names categories that
 * must never appear in telemetry in any form.
 */
typedef enum WrightDmiTelemetryField {
    WRIGHT_DMI_TELEMETRY_DATASET_ID = 0,
    WRIGHT_DMI_TELEMETRY_SCHEMA_VERSION = 1,
    WRIGHT_DMI_TELEMETRY_ENGINE_KIND = 2,
    WRIGHT_DMI_TELEMETRY_STATUS_CODE = 3,
    WRIGHT_DMI_TELEMETRY_ERROR_CODE = 4,
    WRIGHT_DMI_TELEMETRY_ROW_COUNT = 5,
    WRIGHT_DMI_TELEMETRY_BYTE_COUNT = 6,
    WRIGHT_DMI_TELEMETRY_DIGEST = 7,
    WRIGHT_DMI_TELEMETRY_DURATION_NS = 8,
    WRIGHT_DMI_TELEMETRY_PORT = 9,
    WRIGHT_DMI_TELEMETRY_CLASSIFICATION = 10,
    WRIGHT_DMI_TELEMETRY_INTEGRITY_MODE = 11,
    WRIGHT_DMI_TELEMETRY_PRINCIPAL_DIGEST = 12,
    /* Never permitted in telemetry. */
    WRIGHT_DMI_TELEMETRY_RAW_DSN = 64,
    WRIGHT_DMI_TELEMETRY_PASSWORD = 65,
    WRIGHT_DMI_TELEMETRY_TOKEN = 66,
    WRIGHT_DMI_TELEMETRY_KEY_MATERIAL = 67,
    WRIGHT_DMI_TELEMETRY_QUERY_TEXT = 68,
    WRIGHT_DMI_TELEMETRY_COLUMN_VALUE = 69,
    WRIGHT_DMI_TELEMETRY_FILE_CONTENT = 70,
    WRIGHT_DMI_TELEMETRY_ENV_VALUE = 71,
    WRIGHT_DMI_TELEMETRY_CONNECTION_STRING = 72
} WrightDmiTelemetryField;

typedef struct WrightDmiTelemetryRecord {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t field_id;           /* WrightDmiTelemetryField */
    int32_t  status;             /* WrightDmiStatus */
    uint64_t dataset_id;
    int64_t  scalar_value;       /* counts, bytes, durations, ports, versions,
                                 * or a signed status code; never raw data */
    uint64_t timestamp_unix_ns;
    uint8_t  digest[WRIGHT_DMI_DIGEST_BYTES];
} WrightDmiTelemetryRecord;

/* -------------------------------------------------------------------------
 * 12. Exact fixed-point decimal representation
 *
 * The value is unscaled * 10^-scale with 0 <= scale <= 9. All arithmetic is
 * exact integer arithmetic on int64_t; any operation that would overflow or
 * lose digits fails instead of rounding. This is the in-process check helper
 * for financial/compliance columns. Wider server-side NUMERIC(28,4) values
 * must be range-checked at the adapter boundary and rejected, not truncated,
 * before narrowing into this representation.
 * ------------------------------------------------------------------------- */

#define WRIGHT_DMI_DECIMAL_MAX_SCALE 9u

typedef struct WrightDmiDecimal {
    int64_t  unscaled;
    uint32_t scale;
    uint32_t reserved0;  /* must be zero */
} WrightDmiDecimal;

/* =========================================================================
 * 13. Header-only validation helpers
 *
 * Every helper is static inline, allocation-free and dependency-free. A
 * false return is always the fail-closed answer for malformed or unknown
 * input.
 * ========================================================================= */

/* ---- 13.1 Common ABI, string and byte helpers ---- */

static inline bool wright_dmi_abi_header_is_valid(uint32_t abi_version,
                                                 uint32_t struct_size,
                                                 uint32_t expected_struct_size)
{
    return abi_version == WRIGHT_DMI_ABI_VERSION &&
           struct_size == expected_struct_size;
}

static inline bool wright_dmi_bytes_all_zero(const uint8_t *bytes, size_t length)
{
    size_t i;
    if (bytes == NULL) {
        return false;
    }
    for (i = 0u; i < length; ++i) {
        if (bytes[i] != 0u) {
            return false;
        }
    }
    return true;
}

static inline bool wright_dmi_bytes_equal(const uint8_t *a,
                                          const uint8_t *b,
                                          size_t length)
{
    size_t i;
    if (a == NULL || b == NULL) {
        return false;
    }
    for (i = 0u; i < length; ++i) {
        if (a[i] != b[i]) {
            return false;
        }
    }
    return true;
}

static inline bool wright_dmi_cstr_terminated(const char *text, size_t capacity)
{
    size_t i;
    if (text == NULL || capacity == 0u) {
        return false;
    }
    for (i = 0u; i < capacity; ++i) {
        if (text[i] == '\0') {
            return true;
        }
    }
    return false;
}

static inline bool wright_dmi_cstr_nonempty(const char *text, size_t capacity)
{
    return wright_dmi_cstr_terminated(text, capacity) && text[0] != '\0';
}

static inline bool wright_dmi_cstr_equal(const char *text,
                                         size_t capacity,
                                         const char *literal)
{
    size_t i;
    if (text == NULL || literal == NULL || capacity == 0u) {
        return false;
    }
    for (i = 0u; i < capacity; ++i) {
        if (text[i] != literal[i]) {
            return false;
        }
        if (text[i] == '\0') {
            return true;
        }
    }
    return false;
}

static inline bool wright_dmi_cstr_same(const char *a,
                                        const char *b,
                                        size_t capacity)
{
    size_t i;
    if (a == NULL || b == NULL || capacity == 0u) {
        return false;
    }
    for (i = 0u; i < capacity; ++i) {
        if (a[i] != b[i]) {
            return false;
        }
        if (a[i] == '\0') {
            return true;
        }
    }
    return false;
}

/* Accepts only uppercase env-var/symbolic-key syntax: [A-Z0-9_]+. */
static inline bool wright_dmi_env_reference_is_valid(const char *text,
                                                     size_t capacity)
{
    size_t i;
    if (text == NULL || capacity == 0u || text[0] == '\0') {
        return false;
    }
    for (i = 0u; i < capacity; ++i) {
        const char c = text[i];
        if (c == '\0') {
            return i > 0u;
        }
        if (!((c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') ||
              c == '_')) {
            return false;
        }
    }
    return false;
}

/* ---- 13.2 Engine and integrity helpers ---- */

static inline uint32_t wright_dmi_engine_capabilities(uint32_t engine)
{
    switch (engine) {
    case WRIGHT_DMI_ENGINE_SEALED_SQLITE:
        return WRIGHT_DMI_ENGINE_CAP_EMBEDDED |
               WRIGHT_DMI_ENGINE_CAP_RELATIONAL |
               WRIGHT_DMI_ENGINE_CAP_SEALED_SOURCE |
               WRIGHT_DMI_ENGINE_CAP_REBUILDABLE;
    case WRIGHT_DMI_ENGINE_LMDB_KV:
        return WRIGHT_DMI_ENGINE_CAP_EMBEDDED |
               WRIGHT_DMI_ENGINE_CAP_KV |
               WRIGHT_DMI_ENGINE_CAP_REBUILDABLE;
    case WRIGHT_DMI_ENGINE_ROCKSDB_KV:
        return WRIGHT_DMI_ENGINE_CAP_EMBEDDED |
               WRIGHT_DMI_ENGINE_CAP_KV |
               WRIGHT_DMI_ENGINE_CAP_REBUILDABLE |
               WRIGHT_DMI_ENGINE_CAP_HIGH_INGEST |
               WRIGHT_DMI_ENGINE_CAP_FEATURE_GATED;
    case WRIGHT_DMI_ENGINE_DUCKDB_ANALYTICS:
        return WRIGHT_DMI_ENGINE_CAP_EMBEDDED |
               WRIGHT_DMI_ENGINE_CAP_ANALYTICS |
               WRIGHT_DMI_ENGINE_CAP_REBUILDABLE;
    case WRIGHT_DMI_ENGINE_POSTGRESQL:
        return WRIGHT_DMI_ENGINE_CAP_SERVER |
               WRIGHT_DMI_ENGINE_CAP_RELATIONAL |
               WRIGHT_DMI_ENGINE_CAP_SEALED_SOURCE |
               WRIGHT_DMI_ENGINE_CAP_REBUILDABLE |
               WRIGHT_DMI_ENGINE_CAP_ANALYTICS |
               WRIGHT_DMI_ENGINE_CAP_REQUIRES_OPERATOR;
    case WRIGHT_DMI_ENGINE_MARIADB_MYSQL:
        return WRIGHT_DMI_ENGINE_CAP_SERVER |
               WRIGHT_DMI_ENGINE_CAP_RELATIONAL |
               WRIGHT_DMI_ENGINE_CAP_REBUILDABLE |
               WRIGHT_DMI_ENGINE_CAP_ANALYTICS |
               WRIGHT_DMI_ENGINE_CAP_REQUIRES_OPERATOR;
    case WRIGHT_DMI_ENGINE_MONGODB_DOCUMENT:
        return WRIGHT_DMI_ENGINE_CAP_SERVER |
               WRIGHT_DMI_ENGINE_CAP_DOCUMENT |
               WRIGHT_DMI_ENGINE_CAP_ARCHIVE |
               WRIGHT_DMI_ENGINE_CAP_REBUILDABLE |
               WRIGHT_DMI_ENGINE_CAP_REQUIRES_OPERATOR;
    case WRIGHT_DMI_ENGINE_CONTENT_ADDRESSED_BLOB:
        return WRIGHT_DMI_ENGINE_CAP_EMBEDDED |
               WRIGHT_DMI_ENGINE_CAP_ARCHIVE |
               WRIGHT_DMI_ENGINE_CAP_REBUILDABLE;
    default:
        return 0u;
    }
}

static inline bool wright_dmi_engine_is_known(uint32_t engine)
{
    return wright_dmi_engine_capabilities(engine) != 0u;
}

static inline bool wright_dmi_engine_is_external(uint32_t engine)
{
    return (wright_dmi_engine_capabilities(engine) &
            WRIGHT_DMI_ENGINE_CAP_SERVER) != 0u;
}

static inline bool wright_dmi_engine_requires_operator_config(uint32_t engine)
{
    return (wright_dmi_engine_capabilities(engine) &
            WRIGHT_DMI_ENGINE_CAP_REQUIRES_OPERATOR) != 0u;
}

static inline bool wright_dmi_engine_is_feature_gated(uint32_t engine)
{
    return (wright_dmi_engine_capabilities(engine) &
            WRIGHT_DMI_ENGINE_CAP_FEATURE_GATED) != 0u;
}

static inline bool wright_dmi_engine_supports_integrity_mode(
    uint32_t engine,
    uint32_t integrity_mode)
{
    const uint32_t caps = wright_dmi_engine_capabilities(engine);
    switch (integrity_mode) {
    case WRIGHT_DMI_INTEGRITY_SEALED_RPO_ZERO:
    case WRIGHT_DMI_INTEGRITY_ANCHORED_RPO_ZERO:
        return (caps & WRIGHT_DMI_ENGINE_CAP_SEALED_SOURCE) != 0u;
    case WRIGHT_DMI_INTEGRITY_REBUILDABLE_RPO_POSITIVE:
        return (caps & WRIGHT_DMI_ENGINE_CAP_REBUILDABLE) != 0u;
    default:
        return false;
    }
}

static inline bool wright_dmi_integrity_mode_is_known(uint32_t integrity_mode)
{
    switch (integrity_mode) {
    case WRIGHT_DMI_INTEGRITY_SEALED_RPO_ZERO:
    case WRIGHT_DMI_INTEGRITY_ANCHORED_RPO_ZERO:
    case WRIGHT_DMI_INTEGRITY_REBUILDABLE_RPO_POSITIVE:
        return true;
    default:
        return false;
    }
}

static inline bool wright_dmi_integrity_mode_requires_rpo_zero(
    uint32_t integrity_mode)
{
    switch (integrity_mode) {
    case WRIGHT_DMI_INTEGRITY_SEALED_RPO_ZERO:
    case WRIGHT_DMI_INTEGRITY_ANCHORED_RPO_ZERO:
        return true;
    default:
        return false;
    }
}

/* ---- 13.3 Classification helpers ---- */

static inline bool wright_dmi_classification_to_mils(
    uint32_t classification,
    uint32_t *out_confidentiality_level)
{
    if (out_confidentiality_level == NULL) {
        return false;
    }
    switch (classification) {
    case WRIGHT_DMI_CLASS_PUBLIC:
        *out_confidentiality_level = 0u; /* UNCLASSIFIED */
        return true;
    case WRIGHT_DMI_CLASS_INTERNAL:
        *out_confidentiality_level = 1u; /* CUI */
        return true;
    case WRIGHT_DMI_CLASS_CONFIDENTIAL:
        *out_confidentiality_level = 2u; /* SECRET */
        return true;
    case WRIGHT_DMI_CLASS_RESTRICTED:
        *out_confidentiality_level = 3u; /* TOP_SECRET */
        return true;
    default:
        return false;
    }
}

static inline bool wright_dmi_classification_is_known(uint32_t classification)
{
    uint32_t level;
    return wright_dmi_classification_to_mils(classification, &level);
}

static inline bool wright_dmi_privacy_tier_is_known(uint32_t privacy_tier)
{
    switch (privacy_tier) {
    case WRIGHT_DMI_PRIVACY_NONE:
    case WRIGHT_DMI_PRIVACY_PSEUDONYMOUS:
    case WRIGHT_DMI_PRIVACY_PII:
    case WRIGHT_DMI_PRIVACY_SENSITIVE:
    case WRIGHT_DMI_PRIVACY_REGULATED:
        return true;
    default:
        return false;
    }
}

/* True only when subject clearance dominates the object classification. */
static inline bool wright_dmi_classification_dominates(uint32_t subject,
                                                      uint32_t object)
{
    uint32_t subject_level;
    uint32_t object_level;
    if (!wright_dmi_classification_to_mils(subject, &subject_level)) {
        return false;
    }
    if (!wright_dmi_classification_to_mils(object, &object_level)) {
        return false;
    }
    return subject_level >= object_level;
}

static inline bool wright_dmi_classification_label_is_valid(
    const WrightDmiClassificationLabel *label)
{
    uint32_t expected_level;
    if (label == NULL) {
        return false;
    }
    if (!wright_dmi_classification_to_mils(label->classification,
                                           &expected_level)) {
        return false;
    }
    if (!wright_dmi_privacy_tier_is_known(label->privacy_tier)) {
        return false;
    }
    if (label->mils_confidentiality_level != expected_level) {
        return false;
    }
    if (label->mils_integrity_level > WRIGHT_DMI_MILS_INTEGRITY_MAX_VALID) {
        return false;
    }
    if ((label->flags & ~WRIGHT_DMI_LABEL_FLAG_KNOWN_MASK) != 0u) {
        return false;
    }
    return true;
}

/* ---- 13.4 Endpoint policy helpers ---- */

static inline bool wright_dmi_port_is_forbidden(uint16_t port)
{
    switch ((uint32_t)port) {
    case WRIGHT_DMI_PORT_SSH_DECOY:
    case WRIGHT_DMI_PORT_MARIADB_DECOY:
    case WRIGHT_DMI_PORT_POSTGRES_DECOY:
    case WRIGHT_DMI_PORT_REDIS_DECOY:
    case WRIGHT_DMI_PORT_SAASDEX_POSTGRES_PRODUCTION:
        return true;
    default:
        return false;
    }
}

/*
 * A server endpoint is permitted only when it is operator-provisioned,
 * loopback-literal, dedicated, explicitly approved, and not on a forbidden
 * port. Embedded engines never use this structure.
 */
static inline bool wright_dmi_endpoint_is_permitted(
    const WrightDmiBackendEndpoint *endpoint)
{
    if (endpoint == NULL) {
        return false;
    }
    if (!wright_dmi_abi_header_is_valid(
            endpoint->abi_version,
            endpoint->struct_size,
            (uint32_t)sizeof(WrightDmiBackendEndpoint))) {
        return false;
    }
    if (!wright_dmi_engine_is_external(endpoint->engine)) {
        return false;
    }
    if ((endpoint->flags & WRIGHT_DMI_ENDPOINT_REQUIRED_FLAGS) !=
        WRIGHT_DMI_ENDPOINT_REQUIRED_FLAGS) {
        return false;
    }
    if ((endpoint->flags & ~WRIGHT_DMI_ENDPOINT_FLAG_KNOWN_MASK) != 0u) {
        return false;
    }
    if (!wright_dmi_cstr_equal(endpoint->host,
                               WRIGHT_DMI_HOST_BYTES,
                               "127.0.0.1") &&
        !wright_dmi_cstr_equal(endpoint->host,
                               WRIGHT_DMI_HOST_BYTES,
                               "::1")) {
        return false;
    }
    if (endpoint->address_family == 4u) {
        if (!wright_dmi_cstr_equal(endpoint->host,
                                   WRIGHT_DMI_HOST_BYTES,
                                   "127.0.0.1")) {
            return false;
        }
    } else if (endpoint->address_family == 6u) {
        if (!wright_dmi_cstr_equal(endpoint->host,
                                   WRIGHT_DMI_HOST_BYTES,
                                   "::1")) {
            return false;
        }
    } else {
        return false;
    }
    if (endpoint->port == 0u) {
        return false;
    }
    if (wright_dmi_port_is_forbidden(endpoint->port)) {
        return false;
    }
    if (endpoint->connect_timeout_ms == 0u ||
        endpoint->connect_timeout_ms > WRIGHT_DMI_MAX_CONNECT_TIMEOUT_MS) {
        return false;
    }
    if (endpoint->max_pool_connections == 0u ||
        endpoint->max_pool_connections > WRIGHT_DMI_MAX_POOL_CONNECTIONS) {
        return false;
    }
    if (endpoint->operator_approval_id == 0u) {
        return false;
    }
    if (wright_dmi_bytes_all_zero(endpoint->approval_digest,
                                  WRIGHT_DMI_DIGEST_BYTES)) {
        return false;
    }
    if (!wright_dmi_env_reference_is_valid(endpoint->dsn_reference,
                                           WRIGHT_DMI_DSN_REFERENCE_BYTES)) {
        return false;
    }
    return true;
}

/* ---- 13.5 Column and schema helpers ---- */

static inline bool wright_dmi_column_type_is_known(uint32_t logical_type)
{
    switch (logical_type) {
    case WRIGHT_DMI_COLUMN_TYPE_BOOL:
    case WRIGHT_DMI_COLUMN_TYPE_INT64:
    case WRIGHT_DMI_COLUMN_TYPE_UINT64:
    case WRIGHT_DMI_COLUMN_TYPE_DECIMAL_FIXED:
    case WRIGHT_DMI_COLUMN_TYPE_TEXT_UTF8:
    case WRIGHT_DMI_COLUMN_TYPE_BLOB:
    case WRIGHT_DMI_COLUMN_TYPE_TIMESTAMP_UNIX_NS:
    case WRIGHT_DMI_COLUMN_TYPE_JSON_CANONICAL:
    case WRIGHT_DMI_COLUMN_TYPE_UUID128:
    case WRIGHT_DMI_COLUMN_TYPE_DIGEST32:
        return true;
    default:
        return false;
    }
}

static inline bool wright_dmi_column_descriptor_is_valid(
    const WrightDmiColumnDescriptor *column)
{
    if (column == NULL) {
        return false;
    }
    if (column->column_id == 0u) {
        return false;
    }
    if (!wright_dmi_cstr_nonempty(column->name,
                                  WRIGHT_DMI_COLUMN_NAME_BYTES)) {
        return false;
    }
    if (!wright_dmi_column_type_is_known(column->logical_type)) {
        return false;
    }
    if (!wright_dmi_classification_is_known(column->classification)) {
        return false;
    }
    if ((column->flags & ~WRIGHT_DMI_COLUMN_FLAG_KNOWN_MASK) != 0u) {
        return false;
    }
    if (column->fixed_scale > WRIGHT_DMI_DECIMAL_MAX_SCALE) {
        return false;
    }
    if (column->logical_type == WRIGHT_DMI_COLUMN_TYPE_DECIMAL_FIXED) {
        if (column->max_abs_unscaled > (uint64_t)INT64_MAX) {
            return false;
        }
    } else if (column->fixed_scale != 0u) {
        return false;
    }
    if (column->logical_type == WRIGHT_DMI_COLUMN_TYPE_TEXT_UTF8 ||
        column->logical_type == WRIGHT_DMI_COLUMN_TYPE_BLOB) {
        /* max_length is a byte cap; zero means bounded by policy. */
    } else if (column->max_length != 0u) {
        return false;
    }
    if ((column->flags & WRIGHT_DMI_COLUMN_FLAG_PRIMARY_KEY) != 0u &&
        (column->flags & WRIGHT_DMI_COLUMN_FLAG_NOT_NULL) == 0u) {
        return false;
    }
    if ((column->flags & WRIGHT_DMI_COLUMN_FLAG_FINANCIAL_AMOUNT) != 0u) {
        if (column->logical_type != WRIGHT_DMI_COLUMN_TYPE_DECIMAL_FIXED) {
            return false;
        }
        if (column->fixed_scale == 0u ||
            column->fixed_scale > WRIGHT_DMI_DECIMAL_MAX_SCALE) {
            return false;
        }
        if (column->max_abs_unscaled == 0u) {
            return false;
        }
    }
    if ((column->flags & WRIGHT_DMI_COLUMN_FLAG_COMPLIANCE_EVIDENCE) != 0u &&
        (column->flags & WRIGHT_DMI_COLUMN_FLAG_NOT_NULL) == 0u) {
        return false;
    }
    return true;
}

static inline bool wright_dmi_schema_descriptor_is_valid(
    const WrightDmiSchemaDescriptor *schema)
{
    uint32_t i;
    uint32_t j;
    uint32_t primary_keys = 0u;
    if (schema == NULL) {
        return false;
    }
    if (!wright_dmi_abi_header_is_valid(
            schema->abi_version,
            schema->struct_size,
            (uint32_t)sizeof(WrightDmiSchemaDescriptor))) {
        return false;
    }
    if (schema->dataset_id == 0u || schema->migration_chain_id == 0u) {
        return false;
    }
    if (schema->schema_version == 0u || schema->min_reader_version == 0u) {
        return false;
    }
    if (schema->min_reader_version > schema->schema_version) {
        return false;
    }
    if (schema->column_count == 0u ||
        schema->column_count > WRIGHT_DMI_MAX_COLUMNS) {
        return false;
    }
    if ((schema->flags & ~WRIGHT_DMI_SCHEMA_FLAG_KNOWN_MASK) != 0u) {
        return false;
    }
    if ((schema->flags & WRIGHT_DMI_SCHEMA_REQUIRED_FLAGS) !=
        WRIGHT_DMI_SCHEMA_REQUIRED_FLAGS) {
        return false;
    }
    if (wright_dmi_bytes_all_zero(schema->schema_digest,
                                  WRIGHT_DMI_DIGEST_BYTES)) {
        return false;
    }
    for (i = 0u; i < schema->column_count; ++i) {
        if (!wright_dmi_column_descriptor_is_valid(&schema->columns[i])) {
            return false;
        }
        if ((schema->columns[i].flags &
             WRIGHT_DMI_COLUMN_FLAG_PRIMARY_KEY) != 0u) {
            ++primary_keys;
        }
        for (j = i + 1u; j < schema->column_count; ++j) {
            if (schema->columns[i].column_id ==
                schema->columns[j].column_id) {
                return false;
            }
            if (wright_dmi_cstr_same(schema->columns[i].name,
                                     schema->columns[j].name,
                                     WRIGHT_DMI_COLUMN_NAME_BYTES)) {
                return false;
            }
        }
    }
    if (primary_keys != schema->primary_key_count) {
        return false;
    }
    if ((schema->flags & WRIGHT_DMI_SCHEMA_FLAG_FINANCIAL_INVARIANTS) != 0u &&
        primary_keys == 0u) {
        return false;
    }
    for (i = schema->column_count; i < WRIGHT_DMI_MAX_COLUMNS; ++i) {
        if (schema->columns[i].column_id != 0u ||
            schema->columns[i].logical_type != 0u ||
            schema->columns[i].flags != 0u ||
            schema->columns[i].name[0] != '\0') {
            return false;
        }
    }
    return true;
}

/* A reader at reader_version can read writer_version only when it knows at
 * least min_reader_version and is not newer than the writer. */
static inline bool wright_dmi_schema_reader_compatible(
    uint32_t reader_version,
    uint32_t writer_version,
    uint32_t min_reader_version)
{
    if (reader_version == 0u || writer_version == 0u ||
        min_reader_version == 0u) {
        return false;
    }
    if (min_reader_version > writer_version) {
        return false;
    }
    return reader_version >= min_reader_version &&
           reader_version <= writer_version;
}

/* ---- 13.6 Dataset and catalog helpers ---- */

static inline bool wright_dmi_dataset_descriptor_is_valid(
    const WrightDmiDatasetDescriptor *dataset)
{
    if (dataset == NULL) {
        return false;
    }
    if (!wright_dmi_abi_header_is_valid(
            dataset->abi_version,
            dataset->struct_size,
            (uint32_t)sizeof(WrightDmiDatasetDescriptor))) {
        return false;
    }
    if (dataset->dataset_id == 0u || dataset->owner_subsystem == 0u) {
        return false;
    }
    if (!wright_dmi_cstr_nonempty(dataset->dataset_name,
                                  WRIGHT_DMI_DATASET_NAME_BYTES)) {
        return false;
    }
    if (!wright_dmi_cstr_nonempty(dataset->owner,
                                  WRIGHT_DMI_OWNER_BYTES)) {
        return false;
    }
    if (!wright_dmi_engine_is_known(dataset->engine)) {
        return false;
    }
    if (!wright_dmi_classification_is_known(dataset->classification)) {
        return false;
    }
    if (!wright_dmi_privacy_tier_is_known(dataset->privacy_tier)) {
        return false;
    }
    if (!wright_dmi_integrity_mode_is_known(dataset->integrity_mode)) {
        return false;
    }
    if (!wright_dmi_engine_supports_integrity_mode(dataset->engine,
                                                  dataset->integrity_mode)) {
        return false;
    }
    if ((dataset->flags & ~WRIGHT_DMI_DATASET_FLAG_KNOWN_MASK) != 0u) {
        return false;
    }
    if ((dataset->flags &
         WRIGHT_DMI_DATASET_FLAG_SECRET_DENYLIST_REQUIRED) == 0u) {
        return false;
    }
    if (dataset->schema_version == 0u ||
        dataset->schema_min_reader_version == 0u) {
        return false;
    }
    if (dataset->schema_min_reader_version > dataset->schema_version) {
        return false;
    }
    if (dataset->catalog_epoch == 0u || dataset->retention_policy_id == 0u) {
        return false;
    }
    if (dataset->rto_seconds == 0u) {
        return false;
    }
    if (wright_dmi_integrity_mode_requires_rpo_zero(
            dataset->integrity_mode)) {
        if (dataset->rpo_seconds != 0u) {
            return false;
        }
        if ((dataset->flags & WRIGHT_DMI_DATASET_FLAG_MAC_ANCHORED) == 0u) {
            return false;
        }
        if (wright_dmi_bytes_all_zero(dataset->integrity_anchor_digest,
                                      WRIGHT_DMI_DIGEST_BYTES)) {
            return false;
        }
    } else {
        if (dataset->rpo_seconds <
            WRIGHT_DMI_RPO_REBUILDABLE_MIN_SECONDS) {
            return false;
        }
    }
    if (wright_dmi_engine_is_external(dataset->engine)) {
        if ((dataset->flags & WRIGHT_DMI_DATASET_FLAG_EXTERNAL_BACKEND) ==
            0u) {
            return false;
        }
        if ((dataset->flags & WRIGHT_DMI_DATASET_FLAG_OPERATOR_APPROVED) ==
            0u) {
            return false;
        }
    } else if ((dataset->flags &
                WRIGHT_DMI_DATASET_FLAG_EXTERNAL_BACKEND) != 0u) {
        return false;
    }
    if (wright_dmi_bytes_all_zero(dataset->schema_digest,
                                  WRIGHT_DMI_DIGEST_BYTES)) {
        return false;
    }
    if (wright_dmi_bytes_all_zero(dataset->catalog_entry_digest,
                                  WRIGHT_DMI_DIGEST_BYTES)) {
        return false;
    }
    return true;
}

static inline bool wright_dmi_dataset_matches_schema(
    const WrightDmiDatasetDescriptor *dataset,
    const WrightDmiSchemaDescriptor *schema)
{
    if (dataset == NULL || schema == NULL) {
        return false;
    }
    if (!wright_dmi_dataset_descriptor_is_valid(dataset)) {
        return false;
    }
    if (!wright_dmi_schema_descriptor_is_valid(schema)) {
        return false;
    }
    return dataset->dataset_id == schema->dataset_id &&
           dataset->schema_version == schema->schema_version &&
           dataset->schema_min_reader_version == schema->min_reader_version &&
           wright_dmi_bytes_equal(dataset->schema_digest,
                                  schema->schema_digest,
                                  WRIGHT_DMI_DIGEST_BYTES);
}

static inline bool wright_dmi_catalog_header_is_valid(
    const WrightDmiCatalogHeader *header)
{
    if (header == NULL) {
        return false;
    }
    if (!wright_dmi_abi_header_is_valid(
            header->abi_version,
            header->struct_size,
            (uint32_t)sizeof(WrightDmiCatalogHeader))) {
        return false;
    }
    if (header->catalog_format_version != WRIGHT_DMI_CATALOG_FORMAT_VERSION) {
        return false;
    }
    if (header->min_reader_version == 0u ||
        header->min_reader_version > header->catalog_format_version) {
        return false;
    }
    if (header->entry_count > WRIGHT_DMI_MAX_CATALOG_ENTRIES) {
        return false;
    }
    if ((header->flags & ~WRIGHT_DMI_CATALOG_FLAG_KNOWN_MASK) != 0u) {
        return false;
    }
    if ((header->flags & WRIGHT_DMI_CATALOG_REQUIRED_FLAGS) !=
        WRIGHT_DMI_CATALOG_REQUIRED_FLAGS) {
        return false;
    }
    if (header->catalog_epoch == 0u || header->generation_unix_ns == 0u) {
        return false;
    }
    if (wright_dmi_bytes_all_zero(header->catalog_digest,
                                  WRIGHT_DMI_DIGEST_BYTES)) {
        return false;
    }
    return true;
}

/* Embedded datasets must not carry a server endpoint; external datasets must
 * carry exactly their own permitted endpoint. */
static inline bool wright_dmi_dataset_endpoint_is_compatible(
    const WrightDmiDatasetDescriptor *dataset,
    const WrightDmiBackendEndpoint *endpoint)
{
    if (dataset == NULL || !wright_dmi_dataset_descriptor_is_valid(dataset)) {
        return false;
    }
    if (wright_dmi_engine_is_external(dataset->engine)) {
        if (endpoint == NULL) {
            return false;
        }
        if (endpoint->engine != dataset->engine) {
            return false;
        }
        return wright_dmi_endpoint_is_permitted(endpoint);
    }
    return endpoint == NULL;
}

/* ---- 13.7 Retention helpers ---- */

static inline bool wright_dmi_retention_policy_is_valid(
    const WrightDmiRetentionPolicy *policy)
{
    if (policy == NULL) {
        return false;
    }
    if (!wright_dmi_abi_header_is_valid(
            policy->abi_version,
            policy->struct_size,
            (uint32_t)sizeof(WrightDmiRetentionPolicy))) {
        return false;
    }
    if ((policy->flags & ~WRIGHT_DMI_RETENTION_FLAG_KNOWN_MASK) != 0u) {
        return false;
    }
    if ((policy->flags & WRIGHT_DMI_RETENTION_REQUIRED_FLAGS) !=
        WRIGHT_DMI_RETENTION_REQUIRED_FLAGS) {
        return false;
    }
    if (policy->archive_engine !=
        WRIGHT_DMI_ENGINE_CONTENT_ADDRESSED_BLOB) {
        return false;
    }
    if (policy->hot_max_bytes == 0u) {
        return false;
    }
    if (policy->warm_retention_days != 0u) {
        if (policy->hot_retention_days == 0u) {
            return false;
        }
        if (policy->warm_retention_days < policy->hot_retention_days) {
            return false;
        }
    }
    if (policy->cold_retention_days != 0u) {
        if (policy->warm_retention_days == 0u) {
            return false;
        }
        if (policy->cold_retention_days < policy->warm_retention_days) {
            return false;
        }
    }
    if ((policy->flags &
         WRIGHT_DMI_RETENTION_FLAG_COLD_OFFLOAD_ENABLED) != 0u) {
        if (policy->cold_retention_days == 0u) {
            return false;
        }
    }
    if (wright_dmi_bytes_all_zero(policy->policy_digest,
                                  WRIGHT_DMI_DIGEST_BYTES)) {
        return false;
    }
    return true;
}

static inline bool wright_dmi_within_ui_rss_budget(uint64_t projected_rss_bytes)
{
    return projected_rss_bytes <= (uint64_t)WRIGHT_DMI_UI_RSS_BUDGET_BYTES;
}

/* ---- 13.8 Migration, receipt and rollback helpers ---- */

static inline bool wright_dmi_migration_status_is_known(uint32_t status)
{
    switch (status) {
    case WRIGHT_DMI_MIGRATION_NONE:
    case WRIGHT_DMI_MIGRATION_DRY_RUN_REQUESTED:
    case WRIGHT_DMI_MIGRATION_DRY_RUN_OK:
    case WRIGHT_DMI_MIGRATION_DRY_RUN_REJECTED:
    case WRIGHT_DMI_MIGRATION_OPERATOR_APPROVED:
    case WRIGHT_DMI_MIGRATION_STAGED:
    case WRIGHT_DMI_MIGRATION_RUNNING:
    case WRIGHT_DMI_MIGRATION_CHECKPOINTED:
    case WRIGHT_DMI_MIGRATION_VERIFIED:
    case WRIGHT_DMI_MIGRATION_COMMITTED:
    case WRIGHT_DMI_MIGRATION_ROLLBACK_REQUESTED:
    case WRIGHT_DMI_MIGRATION_ROLLED_BACK:
    case WRIGHT_DMI_MIGRATION_ROLLBACK_FAILED_CLOSED:
    case WRIGHT_DMI_MIGRATION_FAILED_CLOSED:
    case WRIGHT_DMI_MIGRATION_ABORTED:
        return true;
    default:
        return false;
    }
}

static inline bool wright_dmi_migration_is_terminal(uint32_t status)
{
    switch (status) {
    case WRIGHT_DMI_MIGRATION_COMMITTED:
    case WRIGHT_DMI_MIGRATION_ROLLED_BACK:
    case WRIGHT_DMI_MIGRATION_ROLLBACK_FAILED_CLOSED:
    case WRIGHT_DMI_MIGRATION_FAILED_CLOSED:
    case WRIGHT_DMI_MIGRATION_ABORTED:
        return true;
    default:
        return false;
    }
}

/*
 * Deterministic migration state machine. Unknown states and every
 * unlisted transition are rejected. A COMMITTED state is terminal here;
 * post-commit rollback is a separately audited operation bound to a rollback
 * token.
 */
static inline bool wright_dmi_migration_transition_is_valid(uint32_t from,
                                                            uint32_t to)
{
    switch (from) {
    case WRIGHT_DMI_MIGRATION_NONE:
        return to == WRIGHT_DMI_MIGRATION_DRY_RUN_REQUESTED;
    case WRIGHT_DMI_MIGRATION_DRY_RUN_REQUESTED:
        return to == WRIGHT_DMI_MIGRATION_DRY_RUN_OK ||
               to == WRIGHT_DMI_MIGRATION_DRY_RUN_REJECTED;
    case WRIGHT_DMI_MIGRATION_DRY_RUN_OK:
        return to == WRIGHT_DMI_MIGRATION_OPERATOR_APPROVED ||
               to == WRIGHT_DMI_MIGRATION_ABORTED;
    case WRIGHT_DMI_MIGRATION_DRY_RUN_REJECTED:
        return to == WRIGHT_DMI_MIGRATION_ABORTED;
    case WRIGHT_DMI_MIGRATION_OPERATOR_APPROVED:
        return to == WRIGHT_DMI_MIGRATION_STAGED ||
               to == WRIGHT_DMI_MIGRATION_ABORTED;
    case WRIGHT_DMI_MIGRATION_STAGED:
        return to == WRIGHT_DMI_MIGRATION_RUNNING ||
               to == WRIGHT_DMI_MIGRATION_ROLLBACK_REQUESTED ||
               to == WRIGHT_DMI_MIGRATION_ABORTED;
    case WRIGHT_DMI_MIGRATION_RUNNING:
        return to == WRIGHT_DMI_MIGRATION_CHECKPOINTED ||
               to == WRIGHT_DMI_MIGRATION_VERIFIED ||
               to == WRIGHT_DMI_MIGRATION_ROLLBACK_REQUESTED ||
               to == WRIGHT_DMI_MIGRATION_FAILED_CLOSED;
    case WRIGHT_DMI_MIGRATION_CHECKPOINTED:
        return to == WRIGHT_DMI_MIGRATION_RUNNING ||
               to == WRIGHT_DMI_MIGRATION_VERIFIED ||
               to == WRIGHT_DMI_MIGRATION_ROLLBACK_REQUESTED ||
               to == WRIGHT_DMI_MIGRATION_FAILED_CLOSED;
    case WRIGHT_DMI_MIGRATION_VERIFIED:
        return to == WRIGHT_DMI_MIGRATION_COMMITTED ||
               to == WRIGHT_DMI_MIGRATION_ROLLBACK_REQUESTED;
    case WRIGHT_DMI_MIGRATION_FAILED_CLOSED:
        return to == WRIGHT_DMI_MIGRATION_ROLLBACK_REQUESTED ||
               to == WRIGHT_DMI_MIGRATION_ABORTED;
    case WRIGHT_DMI_MIGRATION_ROLLBACK_REQUESTED:
        return to == WRIGHT_DMI_MIGRATION_ROLLED_BACK ||
               to == WRIGHT_DMI_MIGRATION_ROLLBACK_FAILED_CLOSED;
    default:
        return false;
    }
}

static inline bool wright_dmi_migration_plan_is_executable(
    const WrightDmiMigrationPlan *plan,
    const WrightDmiDatasetDescriptor *dataset)
{
    if (plan == NULL || dataset == NULL) {
        return false;
    }
    if (!wright_dmi_abi_header_is_valid(
            plan->abi_version,
            plan->struct_size,
            (uint32_t)sizeof(WrightDmiMigrationPlan))) {
        return false;
    }
    if (!wright_dmi_dataset_descriptor_is_valid(dataset)) {
        return false;
    }
    if (plan->dataset_id != dataset->dataset_id) {
        return false;
    }
    if (!wright_dmi_engine_is_known(plan->source_engine) ||
        !wright_dmi_engine_is_known(plan->target_engine)) {
        return false;
    }
    if (plan->source_engine != dataset->engine) {
        return false;
    }
    if (plan->source_schema_version != dataset->schema_version) {
        return false;
    }
    if (plan->target_schema_version < plan->source_schema_version) {
        return false;
    }
    if (!wright_dmi_engine_supports_integrity_mode(plan->target_engine,
                                                  dataset->integrity_mode)) {
        return false;
    }
    if ((plan->flags & ~WRIGHT_DMI_MIGRATION_FLAG_KNOWN_MASK) != 0u) {
        return false;
    }
    if ((plan->flags & WRIGHT_DMI_MIGRATION_REQUIRED_FLAGS) !=
        WRIGHT_DMI_MIGRATION_REQUIRED_FLAGS) {
        return false;
    }
    if (wright_dmi_engine_is_external(plan->target_engine) &&
        (plan->flags & WRIGHT_DMI_MIGRATION_FLAG_ALLOW_EXTERNAL_TARGET) ==
            0u) {
        return false;
    }
    if (plan->chunk_rows == 0u ||
        plan->chunk_rows > WRIGHT_DMI_MIGRATION_MAX_CHUNK_ROWS) {
        return false;
    }
    if (plan->max_memory_bytes == 0u) {
        return false;
    }
    if (wright_dmi_bytes_all_zero(plan->plan_digest,
                                  WRIGHT_DMI_DIGEST_BYTES)) {
        return false;
    }
    return true;
}

/*
 * Full target gate: the plan must be executable and, for an external target,
 * the endpoint must be permitted and carry the exact same operator approval
 * as the plan. An embedded target must not carry a server endpoint.
 */
static inline bool wright_dmi_migration_target_is_permitted(
    const WrightDmiMigrationPlan *plan,
    const WrightDmiDatasetDescriptor *dataset,
    const WrightDmiBackendEndpoint *endpoint)
{
    if (!wright_dmi_migration_plan_is_executable(plan, dataset)) {
        return false;
    }
    if (wright_dmi_engine_is_external(plan->target_engine)) {
        if (endpoint == NULL) {
            return false;
        }
        if (endpoint->engine != plan->target_engine) {
            return false;
        }
        if (!wright_dmi_endpoint_is_permitted(endpoint)) {
            return false;
        }
        if (plan->operator_approval_id != endpoint->operator_approval_id) {
            return false;
        }
        if (!wright_dmi_bytes_equal(plan->approval_digest,
                                    endpoint->approval_digest,
                                    WRIGHT_DMI_DIGEST_BYTES)) {
            return false;
        }
    } else if (endpoint != NULL) {
        return false;
    }
    return true;
}

static inline bool wright_dmi_migration_receipt_is_commit_safe(
    const WrightDmiMigrationReceipt *receipt)
{
    if (receipt == NULL) {
        return false;
    }
    if (!wright_dmi_abi_header_is_valid(
            receipt->abi_version,
            receipt->struct_size,
            (uint32_t)sizeof(WrightDmiMigrationReceipt))) {
        return false;
    }
    if (receipt->status != WRIGHT_DMI_MIGRATION_COMMITTED) {
        return false;
    }
    if (receipt->error != (int32_t)WRIGHT_DMI_OK) {
        return false;
    }
    if (receipt->fail_closed != 0u || receipt->dry_run != 0u) {
        return false;
    }
    if (receipt->invariants_run == 0u || receipt->invariants_failed != 0u) {
        return false;
    }
    if (receipt->catalog_epoch_before == UINT64_MAX) {
        return false;
    }
    if (receipt->catalog_epoch_after !=
        receipt->catalog_epoch_before + 1u) {
        return false;
    }
    if (receipt->finished_unix_ns < receipt->started_unix_ns) {
        return false;
    }
    if (!wright_dmi_engine_is_known(receipt->source_engine) ||
        !wright_dmi_engine_is_known(receipt->target_engine)) {
        return false;
    }
    if (wright_dmi_bytes_all_zero(receipt->source_digest,
                                  WRIGHT_DMI_DIGEST_BYTES) ||
        wright_dmi_bytes_all_zero(receipt->target_digest,
                                  WRIGHT_DMI_DIGEST_BYTES) ||
        wright_dmi_bytes_all_zero(receipt->rollback_token_digest,
                                  WRIGHT_DMI_DIGEST_BYTES) ||
        wright_dmi_bytes_all_zero(receipt->receipt_mac,
                                  WRIGHT_DMI_DIGEST_BYTES)) {
        return false;
    }
    return true;
}

static inline bool wright_dmi_rollback_token_is_usable(
    const WrightDmiRollbackToken *token)
{
    if (token == NULL) {
        return false;
    }
    if (!wright_dmi_abi_header_is_valid(
            token->abi_version,
            token->struct_size,
            (uint32_t)sizeof(WrightDmiRollbackToken))) {
        return false;
    }
    if (token->dataset_id == 0u) {
        return false;
    }
    if (!wright_dmi_engine_is_known(token->source_engine) ||
        !wright_dmi_engine_is_known(token->target_engine)) {
        return false;
    }
    if (token->status != WRIGHT_DMI_MIGRATION_ROLLBACK_REQUESTED &&
        token->status != WRIGHT_DMI_MIGRATION_COMMITTED) {
        return false;
    }
    if (token->catalog_epoch == 0u) {
        return false;
    }
    if (wright_dmi_bytes_all_zero(token->token_digest,
                                  WRIGHT_DMI_DIGEST_BYTES) ||
        wright_dmi_bytes_all_zero(token->source_anchor_digest,
                                  WRIGHT_DMI_DIGEST_BYTES)) {
        return false;
    }
    return true;
}

/* ---- 13.9 RBAC helpers ---- */

static inline bool wright_dmi_access_mask_is_valid(uint32_t access_mask)
{
    return access_mask != 0u &&
           (access_mask & ~WRIGHT_DMI_ACCESS_ALL) == 0u;
}

static inline uint32_t wright_dmi_role_access_mask(uint32_t role)
{
    switch (role) {
    case WRIGHT_DMI_ROLE_READER:
        return WRIGHT_DMI_ACCESS_READ;
    case WRIGHT_DMI_ROLE_WRITER:
        return WRIGHT_DMI_ACCESS_READ | WRIGHT_DMI_ACCESS_WRITE;
    case WRIGHT_DMI_ROLE_MIGRATOR:
        return WRIGHT_DMI_ACCESS_READ |
               WRIGHT_DMI_ACCESS_WRITE |
               WRIGHT_DMI_ACCESS_MIGRATE;
    case WRIGHT_DMI_ROLE_AUDITOR:
        return WRIGHT_DMI_ACCESS_READ | WRIGHT_DMI_ACCESS_AUDIT;
    case WRIGHT_DMI_ROLE_OPERATOR:
        return WRIGHT_DMI_ACCESS_READ |
               WRIGHT_DMI_ACCESS_WRITE |
               WRIGHT_DMI_ACCESS_MIGRATE |
               WRIGHT_DMI_ACCESS_RETENTION |
               WRIGHT_DMI_ACCESS_AUDIT;
    case WRIGHT_DMI_ROLE_ADMIN:
        return WRIGHT_DMI_ACCESS_ALL;
    default:
        return 0u;
    }
}

static inline bool wright_dmi_role_is_known(uint32_t role)
{
    return wright_dmi_role_access_mask(role) != 0u;
}

/*
 * Access is granted only when: the request ABI is valid, the dataset is
 * valid, the dataset id matches, the principal digest is present, clearance
 * dominates the dataset classification, the role is known, the requested
 * access is a known non-empty mask fully covered by the role, and sensitive
 * operations carry the required dataset approvals/flags.
 */
static inline bool wright_dmi_rbac_permits(
    const WrightDmiRbacRequest *request,
    const WrightDmiDatasetDescriptor *dataset)
{
    uint32_t role_mask;
    if (request == NULL || dataset == NULL) {
        return false;
    }
    if (!wright_dmi_abi_header_is_valid(
            request->abi_version,
            request->struct_size,
            (uint32_t)sizeof(WrightDmiRbacRequest))) {
        return false;
    }
    if (!wright_dmi_dataset_descriptor_is_valid(dataset)) {
        return false;
    }
    if (request->dataset_id != dataset->dataset_id) {
        return false;
    }
    if (wright_dmi_bytes_all_zero(request->principal_digest,
                                  WRIGHT_DMI_DIGEST_BYTES)) {
        return false;
    }
    if (!wright_dmi_classification_dominates(
            request->clearance_classification,
            dataset->classification)) {
        return false;
    }
    role_mask = wright_dmi_role_access_mask(request->role_id);
    if (role_mask == 0u) {
        return false;
    }
    if (!wright_dmi_access_mask_is_valid(request->requested_access)) {
        return false;
    }
    if ((request->requested_access & role_mask) !=
        request->requested_access) {
        return false;
    }
    if ((request->requested_access &
         (WRIGHT_DMI_ACCESS_RETENTION | WRIGHT_DMI_ACCESS_ADMIN)) != 0u &&
        (dataset->flags & WRIGHT_DMI_DATASET_FLAG_OPERATOR_APPROVED) == 0u) {
        return false;
    }
    if ((request->requested_access & WRIGHT_DMI_ACCESS_MIGRATE) != 0u) {
        if ((dataset->flags & WRIGHT_DMI_DATASET_FLAG_MIGRATION_ALLOWED) ==
            0u) {
            return false;
        }
        if (wright_dmi_engine_is_external(dataset->engine) &&
            (dataset->flags & WRIGHT_DMI_DATASET_FLAG_OPERATOR_APPROVED) ==
                0u) {
            return false;
        }
    }
    if ((request->requested_access &
         (WRIGHT_DMI_ACCESS_WRITE | WRIGHT_DMI_ACCESS_MIGRATE |
          WRIGHT_DMI_ACCESS_RETENTION)) != 0u &&
        (dataset->flags & WRIGHT_DMI_DATASET_FLAG_READ_ONLY) != 0u) {
        return false;
    }
    return true;
}

/* ---- 13.10 Telemetry and secret-denylist helpers ---- */

static inline bool wright_dmi_telemetry_field_is_permitted(uint32_t field_id)
{
    switch (field_id) {
    case WRIGHT_DMI_TELEMETRY_DATASET_ID:
    case WRIGHT_DMI_TELEMETRY_SCHEMA_VERSION:
    case WRIGHT_DMI_TELEMETRY_ENGINE_KIND:
    case WRIGHT_DMI_TELEMETRY_STATUS_CODE:
    case WRIGHT_DMI_TELEMETRY_ERROR_CODE:
    case WRIGHT_DMI_TELEMETRY_ROW_COUNT:
    case WRIGHT_DMI_TELEMETRY_BYTE_COUNT:
    case WRIGHT_DMI_TELEMETRY_DIGEST:
    case WRIGHT_DMI_TELEMETRY_DURATION_NS:
    case WRIGHT_DMI_TELEMETRY_PORT:
    case WRIGHT_DMI_TELEMETRY_CLASSIFICATION:
    case WRIGHT_DMI_TELEMETRY_INTEGRITY_MODE:
    case WRIGHT_DMI_TELEMETRY_PRINCIPAL_DIGEST:
        return true;
    default:
        return false;
    }
}

static inline bool wright_dmi_status_code_is_known(int32_t status)
{
    return status == (int32_t)WRIGHT_DMI_OK ||
           (status >= (int32_t)WRIGHT_DMI_ERR_INTERNAL && status < 0);
}

/*
 * A telemetry record is permitted only for allowlisted field ids. The digest
 * member may carry data only for the DIGEST and PRINCIPAL_DIGEST fields; for
 * every other field it must be zero so that secret bytes cannot be smuggled
 * through an otherwise harmless field. Port, engine, classification,
 * integrity and status values are cross-checked against their validators.
 */
static inline bool wright_dmi_telemetry_record_is_permitted(
    const WrightDmiTelemetryRecord *record)
{
    if (record == NULL) {
        return false;
    }
    if (!wright_dmi_abi_header_is_valid(
            record->abi_version,
            record->struct_size,
            (uint32_t)sizeof(WrightDmiTelemetryRecord))) {
        return false;
    }
    if (!wright_dmi_telemetry_field_is_permitted(record->field_id)) {
        return false;
    }
    switch (record->field_id) {
    case WRIGHT_DMI_TELEMETRY_ENGINE_KIND:
        if (record->scalar_value < 0 ||
            record->scalar_value > (int64_t)UINT32_MAX) {
            return false;
        }
        if (!wright_dmi_engine_is_known((uint32_t)record->scalar_value)) {
            return false;
        }
        break;
    case WRIGHT_DMI_TELEMETRY_PORT:
        if (record->scalar_value < 0 ||
            record->scalar_value > (int64_t)UINT16_MAX) {
            return false;
        }
        if (wright_dmi_port_is_forbidden((uint16_t)record->scalar_value)) {
            return false;
        }
        break;
    case WRIGHT_DMI_TELEMETRY_CLASSIFICATION:
        if (record->scalar_value < 0 ||
            record->scalar_value > (int64_t)UINT32_MAX) {
            return false;
        }
        if (!wright_dmi_classification_is_known(
                (uint32_t)record->scalar_value)) {
            return false;
        }
        break;
    case WRIGHT_DMI_TELEMETRY_INTEGRITY_MODE:
        if (record->scalar_value < 0 ||
            record->scalar_value > (int64_t)UINT32_MAX) {
            return false;
        }
        if (!wright_dmi_integrity_mode_is_known(
                (uint32_t)record->scalar_value)) {
            return false;
        }
        break;
    case WRIGHT_DMI_TELEMETRY_STATUS_CODE:
    case WRIGHT_DMI_TELEMETRY_ERROR_CODE:
        if (record->scalar_value > 0 ||
            record->scalar_value < (int64_t)WRIGHT_DMI_ERR_INTERNAL) {
            return false;
        }
        if (!wright_dmi_status_code_is_known(
                (int32_t)record->scalar_value)) {
            return false;
        }
        break;
    case WRIGHT_DMI_TELEMETRY_DATASET_ID:
    case WRIGHT_DMI_TELEMETRY_SCHEMA_VERSION:
    case WRIGHT_DMI_TELEMETRY_ROW_COUNT:
    case WRIGHT_DMI_TELEMETRY_BYTE_COUNT:
    case WRIGHT_DMI_TELEMETRY_DURATION_NS:
        if (record->scalar_value < 0) {
            return false;
        }
        break;
    default:
        break;
    }
    if (record->field_id == WRIGHT_DMI_TELEMETRY_DIGEST ||
        record->field_id == WRIGHT_DMI_TELEMETRY_PRINCIPAL_DIGEST) {
        if (wright_dmi_bytes_all_zero(record->digest,
                                      WRIGHT_DMI_DIGEST_BYTES)) {
            return false;
        }
    } else if (!wright_dmi_bytes_all_zero(record->digest,
                                         WRIGHT_DMI_DIGEST_BYTES)) {
        return false;
    }
    return true;
}

static inline bool wright_dmi_secret_denylist_hook_is_valid(
    const WrightDmiSecretDenylistHook *hook)
{
    if (hook == NULL) {
        return false;
    }
    if (!wright_dmi_abi_header_is_valid(
            hook->abi_version,
            hook->struct_size,
            (uint32_t)sizeof(WrightDmiSecretDenylistHook))) {
        return false;
    }
    if ((hook->flags & ~WRIGHT_DMI_DENYLIST_FLAG_KNOWN_MASK) != 0u) {
        return false;
    }
    if ((hook->flags & WRIGHT_DMI_DENYLIST_REQUIRED_FLAGS) !=
        WRIGHT_DMI_DENYLIST_REQUIRED_FLAGS) {
        return false;
    }
    switch (hook->redaction_mode) {
    case WRIGHT_DMI_REDACTION_PRESENCE_BIT:
    case WRIGHT_DMI_REDACTION_DIGEST_ONLY:
    case WRIGHT_DMI_REDACTION_DROP_FIELD:
        break;
    default:
        return false;
    }
    if (hook->pattern_count > WRIGHT_DMI_DENYLIST_MAX_PATTERNS) {
        return false;
    }
    if (hook->max_scan_bytes == 0u ||
        hook->max_scan_bytes > WRIGHT_DMI_DENYLIST_MAX_SCAN_BYTES) {
        return false;
    }
    if (wright_dmi_bytes_all_zero(hook->denylist_digest,
                                  WRIGHT_DMI_DIGEST_BYTES)) {
        return false;
    }
    return true;
}

/* ---- 13.11 Exact fixed-point decimal helpers ---- */

static inline bool wright_dmi_decimal_is_valid(const WrightDmiDecimal *value)
{
    if (value == NULL) {
        return false;
    }
    return value->scale <= WRIGHT_DMI_DECIMAL_MAX_SCALE &&
           value->reserved0 == 0u;
}

static inline bool wright_dmi_pow10_u64(uint32_t exponent, uint64_t *out)
{
    uint64_t value = 1u;
    uint32_t i;
    if (out == NULL || exponent > 19u) {
        return false;
    }
    for (i = 0u; i < exponent; ++i) {
        value *= 10u;
    }
    *out = value;
    return true;
}

/* Exact multiplication by 10^exponent; fails instead of overflowing. */
static inline bool wright_dmi_i64_mul_pow10(int64_t value,
                                            uint32_t exponent,
                                            int64_t *out)
{
    int64_t result = value;
    uint32_t i;
    if (out == NULL || exponent > WRIGHT_DMI_DECIMAL_MAX_SCALE) {
        return false;
    }
    for (i = 0u; i < exponent; ++i) {
        if (result > INT64_MAX / INT64_C(10) ||
            result < INT64_MIN / INT64_C(10)) {
            return false;
        }
        result *= INT64_C(10);
    }
    *out = result;
    return true;
}

/*
 * Rescales exactly: scale increases multiply; scale decreases divide only
 * when the discarded digits are exactly zero (no rounding, ever).
 */
static inline bool wright_dmi_decimal_rescale(const WrightDmiDecimal *value,
                                              uint32_t target_scale,
                                              int64_t *out_unscaled)
{
    if (!wright_dmi_decimal_is_valid(value) || out_unscaled == NULL) {
        return false;
    }
    if (target_scale > WRIGHT_DMI_DECIMAL_MAX_SCALE) {
        return false;
    }
    if (target_scale >= value->scale) {
        return wright_dmi_i64_mul_pow10(value->unscaled,
                                        target_scale - value->scale,
                                        out_unscaled);
    } else {
        uint64_t divisor_u64;
        int64_t divisor;
        if (!wright_dmi_pow10_u64(value->scale - target_scale,
                                  &divisor_u64)) {
            return false;
        }
        if (divisor_u64 > (uint64_t)INT64_MAX) {
            return false;
        }
        divisor = (int64_t)divisor_u64;
        if ((value->unscaled % divisor) != 0) {
            return false;
        }
        *out_unscaled = value->unscaled / divisor;
        return true;
    }
}

static inline bool wright_dmi_decimal_compare(const WrightDmiDecimal *a,
                                              const WrightDmiDecimal *b,
                                              int32_t *out_cmp)
{
    uint32_t scale;
    int64_t a_unscaled;
    int64_t b_unscaled;
    if (!wright_dmi_decimal_is_valid(a) ||
        !wright_dmi_decimal_is_valid(b) ||
        out_cmp == NULL) {
        return false;
    }
    scale = a->scale > b->scale ? a->scale : b->scale;
    if (!wright_dmi_decimal_rescale(a, scale, &a_unscaled)) {
        return false;
    }
    if (!wright_dmi_decimal_rescale(b, scale, &b_unscaled)) {
        return false;
    }
    if (a_unscaled < b_unscaled) {
        *out_cmp = -1;
    } else if (a_unscaled > b_unscaled) {
        *out_cmp = 1;
    } else {
        *out_cmp = 0;
    }
    return true;
}

/* Exact addition; out is written only on success. */
static inline bool wright_dmi_decimal_add(const WrightDmiDecimal *a,
                                          const WrightDmiDecimal *b,
                                          WrightDmiDecimal *out)
{
    uint32_t scale;
    int64_t a_unscaled;
    int64_t b_unscaled;
    int64_t sum;
    if (!wright_dmi_decimal_is_valid(a) ||
        !wright_dmi_decimal_is_valid(b) ||
        out == NULL) {
        return false;
    }
    scale = a->scale > b->scale ? a->scale : b->scale;
    if (!wright_dmi_decimal_rescale(a, scale, &a_unscaled)) {
        return false;
    }
    if (!wright_dmi_decimal_rescale(b, scale, &b_unscaled)) {
        return false;
    }
    if ((b_unscaled > 0 && a_unscaled > INT64_MAX - b_unscaled) ||
        (b_unscaled < 0 && a_unscaled < INT64_MIN - b_unscaled)) {
        return false;
    }
    sum = a_unscaled + b_unscaled;
    out->unscaled = sum;
    out->scale = scale;
    out->reserved0 = 0u;
    return true;
}

static inline bool wright_dmi_decimal_negate(const WrightDmiDecimal *value,
                                             WrightDmiDecimal *out)
{
    if (!wright_dmi_decimal_is_valid(value) || out == NULL) {
        return false;
    }
    if (value->unscaled == INT64_MIN) {
        return false;
    }
    out->unscaled = -value->unscaled;
    out->scale = value->scale;
    out->reserved0 = 0u;
    return true;
}

/* Debit/credit equilibrium check at a common scale. */
static inline bool wright_dmi_decimal_sum_is_zero(
    const WrightDmiDecimal *debit,
    const WrightDmiDecimal *credit,
    bool *out_balanced)
{
    WrightDmiDecimal sum;
    if (out_balanced == NULL) {
        return false;
    }
    *out_balanced = false;
    if (!wright_dmi_decimal_add(debit, credit, &sum)) {
        return false;
    }
    *out_balanced = sum.unscaled == 0;
    return true;
}

/* Safe |value| <= bound test that handles INT64_MIN without overflow. */
static inline bool wright_dmi_i64_abs_within(int64_t value, uint64_t bound)
{
    if (value < 0) {
        return ((uint64_t)(-(value + 1)) + 1u) <= bound;
    }
    return (uint64_t)value <= bound;
}

/*
 * Financial/compliance column invariant: the value must be a valid decimal,
 * the column must be a bounded DECIMAL_FIXED column tagged FINANCIAL_AMOUNT
 * or COMPLIANCE_EVIDENCE, the scales must match exactly, and the magnitude
 * must respect the declared column bound.
 */
static inline bool wright_dmi_decimal_column_invariant(
    const WrightDmiColumnDescriptor *column,
    const WrightDmiDecimal *value)
{
    if (column == NULL || !wright_dmi_decimal_is_valid(value)) {
        return false;
    }
    if (column->logical_type != WRIGHT_DMI_COLUMN_TYPE_DECIMAL_FIXED) {
        return false;
    }
    if ((column->flags &
         (WRIGHT_DMI_COLUMN_FLAG_FINANCIAL_AMOUNT |
          WRIGHT_DMI_COLUMN_FLAG_COMPLIANCE_EVIDENCE)) == 0u) {
        return false;
    }
    if (column->fixed_scale > WRIGHT_DMI_DECIMAL_MAX_SCALE) {
        return false;
    }
    if ((column->flags & WRIGHT_DMI_COLUMN_FLAG_FINANCIAL_AMOUNT) != 0u &&
        column->fixed_scale == 0u) {
        return false;
    }
    if (value->scale != column->fixed_scale) {
        return false;
    }
    if (column->max_abs_unscaled != 0u &&
        !wright_dmi_i64_abs_within(value->unscaled,
                                   column->max_abs_unscaled)) {
        return false;
    }
    return true;
}

/* Exact conversion to cents (scale 2); fails if digits would be lost. */
static inline bool wright_dmi_decimal_to_cents_exact(
    const WrightDmiDecimal *value,
    int64_t *out_cents)
{
    if (!wright_dmi_decimal_is_valid(value) || out_cents == NULL) {
        return false;
    }
    return wright_dmi_decimal_rescale(value, 2u, out_cents);
}

/* Post-migration ledger invariant: SUM(debit) == SUM(credit), same scale. */
static inline bool wright_dmi_ledger_equilibrium(int64_t debit_sum_unscaled,
                                                 int64_t credit_sum_unscaled,
                                                 uint32_t scale,
                                                 bool *out_balanced)
{
    if (out_balanced == NULL || scale > WRIGHT_DMI_DECIMAL_MAX_SCALE) {
        return false;
    }
    *out_balanced = debit_sum_unscaled == credit_sum_unscaled;
    return true;
}

/* =========================================================================
 * 14. Compile-time ABI invariants
 * ========================================================================= */

#if defined(__cplusplus) && __cplusplus >= 201103L
static_assert(WRIGHT_DMI_OK == 0, "OK status must be zero");
static_assert(WRIGHT_DMI_ERR_INTERNAL < 0, "error statuses must be negative");
static_assert(WRIGHT_DMI_ENGINE_INVALID == 0u, "engine zero must be invalid");
static_assert(WRIGHT_DMI_ENGINE_VALID_COUNT == 8u, "engine count mismatch");
static_assert(WRIGHT_DMI_CLASS_PUBLIC == 1u && WRIGHT_DMI_CLASS_RESTRICTED == 4u, "classification ladder mismatch");
static_assert(WRIGHT_DMI_DECIMAL_MAX_SCALE <= 9u, "decimal scale exceeds exact int64 table");
static_assert(WRIGHT_DMI_ACCESS_ALL == UINT32_C(0x7F), "access mask mismatch");
static_assert(WRIGHT_DMI_TELEMETRY_RAW_DSN > WRIGHT_DMI_TELEMETRY_PRINCIPAL_DIGEST, "telemetry allowlist boundary");
static_assert(sizeof(WrightDmiDigest) == WRIGHT_DMI_DIGEST_BYTES, "digest size mismatch");
static_assert(WRIGHT_DMI_RPO_REBUILDABLE_MIN_SECONDS == 1u, "rebuildable RPO must be positive");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(WRIGHT_DMI_OK == 0, "OK status must be zero");
_Static_assert(WRIGHT_DMI_ERR_INTERNAL < 0, "error statuses must be negative");
_Static_assert(WRIGHT_DMI_ENGINE_INVALID == 0u, "engine zero must be invalid");
_Static_assert(WRIGHT_DMI_ENGINE_VALID_COUNT == 8u, "engine count mismatch");
_Static_assert(WRIGHT_DMI_CLASS_PUBLIC == 1u && WRIGHT_DMI_CLASS_RESTRICTED == 4u, "classification ladder mismatch");
_Static_assert(WRIGHT_DMI_DECIMAL_MAX_SCALE <= 9u, "decimal scale exceeds exact int64 table");
_Static_assert(WRIGHT_DMI_ACCESS_ALL == UINT32_C(0x7F), "access mask mismatch");
_Static_assert(WRIGHT_DMI_TELEMETRY_RAW_DSN > WRIGHT_DMI_TELEMETRY_PRINCIPAL_DIGEST, "telemetry allowlist boundary");
_Static_assert(sizeof(WrightDmiDigest) == WRIGHT_DMI_DIGEST_BYTES, "digest size mismatch");
_Static_assert(WRIGHT_DMI_RPO_REBUILDABLE_MIN_SECONDS == 1u, "rebuildable RPO must be positive");
#endif

#ifdef __cplusplus
}
#endif

#endif /* CONTRACTS_DATA_MANAGEMENT_H */
