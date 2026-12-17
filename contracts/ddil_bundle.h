/*
 * ddil_bundle.h - Self-contained C11 ABI contract for Disconnected, Degraded,
 * Intermittent, and Limited (DDIL) bundle transport, security, attestation,
 * revocation, custody, and CRDT state-sync records.
 *
 * Protocol field layouts and constants follow:
 *   - RFC 9171 (BPv7): block types, CRC types, control flags, primary and
 *     canonical block fields, EID scheme codes, DTN time.
 *   - RFC 9172 (BPSec): Abstract Security Block (ASB) headers for BIB and BCB,
 *     security context ids/flags, targets.
 *   - RFC 9173 (BPSec default contexts): BIB-HMAC-SHA2 and BCB-AES-GCM
 *     parameter and result ids, SHA/AES variants.
 *   - RFC 9711 (EAT) and RFC 9334 (RATS): claims-set field keys, debug status,
 *     measurement result codes, intended use values, detached EAT bundle tag.
 *   - CoRIM/CoMID (draft-ietf-rats-corim-08): CBOR tags and map/triple keys
 *     for reference manifests.
 *   - DP/DDIL extension contracts: custody transfer, offline revocation
 *     epochs, and CRDT delta envelopes.
 *
 * All offsets refer to the canonical byte buffer carrying the bundle or
 * payload. No pointers, dynamic allocation, or implementation is included.
 */

#ifndef CONTRACTS_DDIL_BUNDLE_H
#define CONTRACTS_DDIL_BUNDLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DDIL_BUNDLE_ABI_VERSION 1u
#define DDIL_DIGEST_BYTES 32u
#define DDIL_BPV7_VERSION 7u

#define DDIL_BPSEC_MAX_TARGETS 16u
#define DDIL_EAT_MAX_NONCE_BYTES 64u
#define DDIL_EAT_MAX_UEID_BYTES 33u

/* CBOR tags used by CWT/EAT and CoRIM/CoMID envelopes. */
#define DDIL_CBOR_TAG_CWT 61u
#define DDIL_CBOR_TAG_COSE_SIGN1 18u
#define DDIL_CBOR_TAG_CORIM_UNSIGNED 501u
#define DDIL_CBOR_TAG_COSWID 505u
#define DDIL_CBOR_TAG_COMID 506u
#define DDIL_CBOR_TAG_COTL 508u
#define DDIL_CBOR_TAG_EAT_DETACHED_BUNDLE 602u

/* -------------------------------------------------------------------------- */
/* BPv7 (RFC 9171) constants and block structures                             */
/* -------------------------------------------------------------------------- */

typedef enum DdilBpBlockType {
    DDIL_BLOCK_TYPE_RESERVED = 0,
    DDIL_BLOCK_TYPE_PAYLOAD = 1,
    DDIL_BLOCK_TYPE_PREVIOUS_NODE = 6,
    DDIL_BLOCK_TYPE_BUNDLE_AGE = 7,
    DDIL_BLOCK_TYPE_HOP_COUNT = 10,
    DDIL_BLOCK_TYPE_BIB = 11,               /* BPSec Block Integrity Block */
    DDIL_BLOCK_TYPE_BCB = 12,               /* BPSec Block Confidentiality Block */
    DDIL_BLOCK_TYPE_PRIVATE_MIN = 192,
    DDIL_BLOCK_TYPE_PRIVATE_MAX = 255
} DdilBpBlockType;

typedef enum DdilCrcType {
    DDIL_CRC_NONE = 0,
    DDIL_CRC_CRC16_X25 = 1,
    DDIL_CRC_CRC32C = 2
} DdilCrcType;

typedef enum DdilEidScheme {
    DDIL_EID_SCHEME_RESERVED = 0,
    DDIL_EID_SCHEME_DTN = 1,
    DDIL_EID_SCHEME_IPN = 2
} DdilEidScheme;

/* Bundle processing control flags (RFC 9171 Section 4.2.3). */
#define DDIL_BP_CTRL_IS_FRAGMENT UINT64_C(0x0000000000000001)
#define DDIL_BP_CTRL_ADMIN_RECORD UINT64_C(0x0000000000000002)
#define DDIL_BP_CTRL_MUST_NOT_FRAGMENT UINT64_C(0x0000000000000004)
#define DDIL_BP_CTRL_APP_ACK_REQUESTED UINT64_C(0x0000000000000020)
#define DDIL_BP_CTRL_STATUS_TIME_REQUESTED UINT64_C(0x0000000000000040)
#define DDIL_BP_CTRL_REPORT_RECEPTION UINT64_C(0x0000000000004000)
#define DDIL_BP_CTRL_REPORT_FORWARDING UINT64_C(0x0000000000010000)
#define DDIL_BP_CTRL_REPORT_DELIVERY UINT64_C(0x0000000000020000)
#define DDIL_BP_CTRL_REPORT_DELETION UINT64_C(0x0000000000040000)

/* Block processing control flags (RFC 9171 Section 4.2.4). */
#define DDIL_BLOCK_CTRL_REPLICATE_IN_FRAGMENTS UINT64_C(0x01)
#define DDIL_BLOCK_CTRL_REPORT_IF_UNPROCESSABLE UINT64_C(0x02)
#define DDIL_BLOCK_CTRL_DELETE_BUNDLE_IF_UNPROCESSABLE UINT64_C(0x04)
#define DDIL_BLOCK_CTRL_DISCARD_BLOCK_IF_UNPROCESSABLE UINT64_C(0x10)

/* EID flags. */
#define DDIL_EID_FLAG_NULL_ENDPOINT UINT32_C(0x00000001)
#define DDIL_EID_FLAG_SINGLETON UINT32_C(0x00000002)
#define DDIL_EID_FLAG_NODE_ID_FORM UINT32_C(0x00000004)

/*
 * BPv7 endpoint identifier view.
 * For DDIL_EID_SCHEME_IPN, node_number and service_number hold the pair
 * encoded as a CBOR array. For DDIL_EID_SCHEME_DTN, ssp_offset_bytes and
 * ssp_length_bytes locate the CBOR text string (or integer zero for
 * "dtn:none") inside the canonical bundle buffer.
 */
typedef struct DdilBpv7Eid {
    DdilEidScheme scheme;
    uint32_t      flags;
    uint64_t      node_number;
    uint64_t      service_number;
    uint64_t      ssp_offset_bytes;
    uint64_t      ssp_length_bytes;
} DdilBpv7Eid;

/* Top-level bundle envelope view; block numbers are unique within a bundle. */
typedef struct DdilBpv7BundleHeader {
    uint32_t    abi_version;
    uint32_t    bp_version;                    /* DDIL_BPV7_VERSION */
    DdilCrcType crc_type;
    uint32_t    block_count;
    uint64_t    total_length_bytes;
    uint64_t    primary_offset_bytes;
    uint64_t    primary_length_bytes;
    uint64_t    canonical_table_offset_bytes;
    uint64_t    canonical_table_length_bytes;
    uint64_t    payload_block_number;          /* always 1 in BPv7 */
    uint8_t     bundle_digest[DDIL_DIGEST_BYTES];
} DdilBpv7BundleHeader;

/*
 * BPv7 primary block (RFC 9171 Section 4.3.1). creation_time_ms is DTN time:
 * milliseconds since 2000-01-01T00:00:00Z, unaffected by leap seconds.
 * fragment_offset and total_adu_length are meaningful only when the
 * IS_FRAGMENT control flag is set. The primary block number is implicitly 0.
 */
typedef struct DdilBpv7PrimaryBlock {
    uint32_t       version;                    /* DDIL_BPV7_VERSION */
    DdilCrcType    crc_type;
    uint64_t       bundle_processing_flags;    /* DDIL_BP_CTRL_* bits */
    uint64_t       creation_time_ms;
    uint64_t       sequence_number;
    uint64_t       lifetime_ms;
    uint64_t       fragment_offset;
    uint64_t       total_adu_length;
    DdilBpv7Eid    destination;
    DdilBpv7Eid    source;
    DdilBpv7Eid    report_to;
    uint32_t       crc_value;
    uint32_t       flags;
    uint64_t       canonical_offset_bytes;
    uint64_t       canonical_length_bytes;
} DdilBpv7PrimaryBlock;

/*
 * BPv7 canonical block (RFC 9171 Section 4.3.2), used for all non-primary
 * blocks including payload, extension, BIB, and BCB blocks.
 */
typedef struct DdilBpv7CanonicalBlock {
    uint32_t block_type;                       /* DdilBpBlockType */
    DdilCrcType crc_type;
    uint64_t block_number;
    uint64_t block_processing_flags;           /* DDIL_BLOCK_CTRL_* bits */
    uint64_t data_offset_bytes;
    uint64_t data_length_bytes;
    uint64_t canonical_offset_bytes;
    uint64_t canonical_length_bytes;
    uint32_t crc_value;
    uint32_t flags;
    uint8_t  payload_digest[DDIL_DIGEST_BYTES];
} DdilBpv7CanonicalBlock;

/* -------------------------------------------------------------------------- */
/* BPSec (RFC 9172 / RFC 9173) security block headers                         */
/* -------------------------------------------------------------------------- */

typedef enum DdilBpsecSecurityContextId {
    DDIL_BPSEC_CONTEXT_RESERVED = 0,
    DDIL_BPSEC_CONTEXT_BIB_HMAC_SHA2 = 1,
    DDIL_BPSEC_CONTEXT_BCB_AES_GCM = 2
} DdilBpsecSecurityContextId;

/* Abstract Security Block security context flags (RFC 9172 Section 3.6). */
#define DDIL_BPSEC_CTX_FLAG_PARAMS_PRESENT UINT64_C(0x01)

/* BIB-HMAC-SHA2 parameter ids and result ids (RFC 9173 Section 3). */
typedef enum DdilBibHmacSha2Param {
    DDIL_BIB_PARAM_SHA_VARIANT = 1,
    DDIL_BIB_PARAM_WRAPPED_KEY = 2,
    DDIL_BIB_PARAM_INTEGRITY_SCOPE_FLAGS = 3
} DdilBibHmacSha2Param;

typedef enum DdilBibHmacSha2Result {
    DDIL_BIB_RESULT_EXPECTED_HMAC = 1
} DdilBibHmacSha2Result;

typedef enum DdilBibShaVariant {
    DDIL_BIB_SHA_HMAC_256 = 5,
    DDIL_BIB_SHA_HMAC_384 = 6,
    DDIL_BIB_SHA_HMAC_512 = 7
} DdilBibShaVariant;

/* BCB-AES-GCM parameter ids and result ids (RFC 9173 Section 4). */
typedef enum DdilBcbAesGcmParam {
    DDIL_BCB_PARAM_INITIALIZATION_VECTOR = 1,
    DDIL_BCB_PARAM_AES_VARIANT = 2,
    DDIL_BCB_PARAM_WRAPPED_KEY = 3,
    DDIL_BCB_PARAM_AAD_SCOPE_FLAGS = 4
} DdilBcbAesGcmParam;

typedef enum DdilBcbAesGcmResult {
    DDIL_BCB_RESULT_AUTH_TAG = 1
} DdilBcbAesGcmResult;

typedef enum DdilBcbAesVariant {
    DDIL_BCB_AES_128_GCM = 1,
    DDIL_BCB_AES_256_GCM = 3
} DdilBcbAesVariant;

/* Integrity scope flags for BIB-HMAC-SHA2 (RFC 9173 Section 5.2). */
#define DDIL_BIB_SCOPE_INCLUDE_PRIMARY_BLOCK UINT64_C(0x01)
#define DDIL_BIB_SCOPE_INCLUDE_TARGET_HEADER UINT64_C(0x02)
#define DDIL_BIB_SCOPE_INCLUDE_SECURITY_HEADER UINT64_C(0x04)

/* AAD scope flags for BCB-AES-GCM (RFC 9173 Section 5.3). */
#define DDIL_BCB_AAD_INCLUDE_PRIMARY_BLOCK UINT64_C(0x01)
#define DDIL_BCB_AAD_INCLUDE_TARGET_HEADER UINT64_C(0x02)
#define DDIL_BCB_AAD_INCLUDE_SECURITY_HEADER UINT64_C(0x04)

/*
 * Abstract Security Block header shared by BIB (block type 11) and BCB
 * (block type 12). Targets are block numbers; 0 denotes the primary block.
 * security_context_id uses the signed 16-bit BPSec registry range.
 */
typedef struct DdilBpsecSecurityBlockHeader {
    uint32_t     block_type;                   /* BIB=11 or BCB=12 */
    int32_t      security_context_id;
    uint64_t     security_context_flags;
    uint64_t     block_number;
    uint32_t     target_count;
    uint32_t     parameter_count;
    uint32_t     result_count;
    uint32_t     flags;
    uint64_t     targets[DDIL_BPSEC_MAX_TARGETS];
    DdilBpv7Eid  security_source;
    uint64_t     block_data_offset_bytes;
    uint64_t     block_data_length_bytes;
    uint64_t     parameters_offset_bytes;
    uint64_t     results_offset_bytes;
    uint64_t     canonical_offset_bytes;
    uint64_t     canonical_length_bytes;
    uint8_t      security_block_digest[DDIL_DIGEST_BYTES];
} DdilBpsecSecurityBlockHeader;

/* -------------------------------------------------------------------------- */
/* RFC 9711 EAT / RFC 9334 RATS attestation token schema                      */
/* -------------------------------------------------------------------------- */

/* CWT/EAT claims-set keys (RFC 8392 base keys and RFC 9711 assigned keys). */
#define DDIL_EAT_CLAIM_ISS 1u
#define DDIL_EAT_CLAIM_SUB 2u
#define DDIL_EAT_CLAIM_AUD 3u
#define DDIL_EAT_CLAIM_EXP 4u
#define DDIL_EAT_CLAIM_NBF 5u
#define DDIL_EAT_CLAIM_IAT 6u
#define DDIL_EAT_CLAIM_CTI 7u
#define DDIL_EAT_CLAIM_EAT_NONCE 10u
#define DDIL_EAT_CLAIM_UEID 256u
#define DDIL_EAT_CLAIM_SUEIDS 257u
#define DDIL_EAT_CLAIM_OEMID 258u
#define DDIL_EAT_CLAIM_HWMODEL 259u
#define DDIL_EAT_CLAIM_HWVERSION 260u
#define DDIL_EAT_CLAIM_UPTIME 261u
#define DDIL_EAT_CLAIM_OEMBOOT 262u
#define DDIL_EAT_CLAIM_DBGSTAT 263u
#define DDIL_EAT_CLAIM_LOCATION 264u
#define DDIL_EAT_CLAIM_EAT_PROFILE 265u
#define DDIL_EAT_CLAIM_SUBMODS 266u
#define DDIL_EAT_CLAIM_BOOTCOUNT 267u
#define DDIL_EAT_CLAIM_BOOTSEED 268u
#define DDIL_EAT_CLAIM_DLOAS 269u
#define DDIL_EAT_CLAIM_SWNAME 270u
#define DDIL_EAT_CLAIM_SWVERSION 271u
#define DDIL_EAT_CLAIM_MANIFESTS 272u
#define DDIL_EAT_CLAIM_MEASUREMENTS 273u
#define DDIL_EAT_CLAIM_MEASRES 274u
#define DDIL_EAT_CLAIM_INTUSE 275u

typedef enum DdilEatEnvelopeKind {
    DDIL_EAT_ENVELOPE_UNTAGGED_CWT = 0,
    DDIL_EAT_ENVELOPE_TAGGED_CWT = 1,
    DDIL_EAT_ENVELOPE_JWT = 2,
    DDIL_EAT_ENVELOPE_DETACHED_BUNDLE = 3,
    DDIL_EAT_ENVELOPE_UNSIGNED_CLAIMS_SET = 4
} DdilEatEnvelopeKind;

typedef enum DdilEatDebugStatus {
    DDIL_EAT_DBGSTAT_ENABLED = 0,
    DDIL_EAT_DBGSTAT_DISABLED = 1,
    DDIL_EAT_DBGSTAT_DISABLED_SINCE_BOOT = 2,
    DDIL_EAT_DBGSTAT_DISABLED_PERMANENTLY = 3,
    DDIL_EAT_DBGSTAT_DISABLED_FULLY_AND_PERMANENTLY = 4
} DdilEatDebugStatus;

typedef enum DdilEatMeasurementResult {
    DDIL_EAT_MEASRES_SUCCESS = 1,
    DDIL_EAT_MEASRES_FAIL = 2,
    DDIL_EAT_MEASRES_NOT_RUN = 3,
    DDIL_EAT_MEASRES_ABSENT = 4
} DdilEatMeasurementResult;

typedef enum DdilEatIntendedUse {
    DDIL_EAT_INTUSE_RESERVED = 0,
    DDIL_EAT_INTUSE_GENERIC = 1,
    DDIL_EAT_INTUSE_REGISTRATION = 2,
    DDIL_EAT_INTUSE_PROVISIONING = 3,
    DDIL_EAT_INTUSE_CERTIFICATE_ISSUANCE = 4,
    DDIL_EAT_INTUSE_PROOF_OF_POSSESSION = 5
} DdilEatIntendedUse;

typedef enum DdilEatOemIdKind {
    DDIL_EAT_OEMID_NONE = 0,
    DDIL_EAT_OEMID_PEN = 1,
    DDIL_EAT_OEMID_IEEE_OUI = 2,
    DDIL_EAT_OEMID_RANDOM = 3
} DdilEatOemIdKind;

/*
 * Decoded EAT claims-set schema fields. issued_at, expires_at and not_before
 * are seconds since the Unix epoch. The digest fields bind claims that are
 * variable-length in CBOR/JSON form (issuer, subject, audience, manifests,
 * measurements, submodules, profile).
 */
typedef struct DdilEatAttestationToken {
    uint32_t abi_version;
    DdilEatEnvelopeKind envelope_kind;
    uint32_t cbor_tag;                          /* 61, 602, or 0 */
    DdilEatDebugStatus debug_status;
    DdilEatIntendedUse intended_use;
    uint32_t measurement_count;
    uint32_t manifest_count;
    uint32_t measurement_result_count;
    uint32_t nonce_length;                      /* 8..64 when present */
    uint32_t ueid_length;                       /* 7..33 when present */
    uint32_t boot_seed_length;
    uint32_t flags;
    DdilEatOemIdKind oemid_kind;
    uint32_t oemid_pen;
    uint32_t reserved0;
    uint32_t reserved1;
    uint64_t issued_at;
    uint64_t expires_at;
    uint64_t not_before;
    uint64_t uptime_seconds;
    uint64_t boot_count;
    uint8_t  nonce[DDIL_EAT_MAX_NONCE_BYTES];
    uint8_t  ueid[DDIL_EAT_MAX_UEID_BYTES];
    uint8_t  reserved2[7];
    uint8_t  boot_seed[32];
    uint8_t  claims_digest[DDIL_DIGEST_BYTES];
    uint8_t  token_digest[DDIL_DIGEST_BYTES];
    uint8_t  issuer_digest[DDIL_DIGEST_BYTES];
    uint8_t  subject_digest[DDIL_DIGEST_BYTES];
    uint8_t  audience_digest[DDIL_DIGEST_BYTES];
    uint8_t  profile_digest[DDIL_DIGEST_BYTES];
    uint8_t  measurements_digest[DDIL_DIGEST_BYTES];
    uint8_t  manifests_digest[DDIL_DIGEST_BYTES];
    uint8_t  submods_digest[DDIL_DIGEST_BYTES];
} DdilEatAttestationToken;

/* -------------------------------------------------------------------------- */
/* CoRIM / CoMID reference manifest tags                                      */
/* -------------------------------------------------------------------------- */

/* CoRIM map keys (draft-ietf-rats-corim-08 Section 4.1). */
typedef enum DdilCorimMapKey {
    DDIL_CORIM_MAP_ID = 0,
    DDIL_CORIM_MAP_TAGS = 1,
    DDIL_CORIM_MAP_DEPENDENT_RIMS = 2,
    DDIL_CORIM_MAP_PROFILE = 3,
    DDIL_CORIM_MAP_RIM_VALIDITY = 4,
    DDIL_CORIM_MAP_ENTITIES = 5
} DdilCorimMapKey;

/* CoMID map keys and tag-identity keys (Section 5.1). */
typedef enum DdilComidMapKey {
    DDIL_COMID_LANGUAGE = 0,
    DDIL_COMID_TAG_IDENTITY = 1,
    DDIL_COMID_ENTITIES = 2,
    DDIL_COMID_LINKED_TAGS = 3,
    DDIL_COMID_TRIPLES = 4
} DdilComidMapKey;

typedef enum DdilComidTagIdentityKey {
    DDIL_COMID_TAG_ID = 0,
    DDIL_COMID_TAG_VERSION = 1
} DdilComidTagIdentityKey;

/* CoMID triples-map keys (Section 5.1.4). */
typedef enum DdilComidTripleKey {
    DDIL_COMID_TRIPLE_REFERENCE = 0,
    DDIL_COMID_TRIPLE_ENDORSED = 1,
    DDIL_COMID_TRIPLE_IDENTITY = 2,
    DDIL_COMID_TRIPLE_ATTEST_KEY = 3,
    DDIL_COMID_TRIPLE_DEPENDENCY = 4,
    DDIL_COMID_TRIPLE_MEMBERSHIP = 5,
    DDIL_COMID_TRIPLE_COSWID = 6,
    DDIL_COMID_TRIPLE_CONDITIONAL_ENDORSEMENT_SERIES = 8,
    DDIL_COMID_TRIPLE_CONDITIONAL_ENDORSEMENT = 10
} DdilComidTripleKey;

typedef enum DdilCorimTagIdKind {
    DDIL_CORIM_TAG_ID_NONE = 0,
    DDIL_CORIM_TAG_ID_TEXT = 1,
    DDIL_CORIM_TAG_ID_UUID = 2
} DdilCorimTagIdKind;

/* Reference to a CoRIM, CoMID, CoSWID, or CoTL tag in a manifest. */
typedef struct DdilCorimManifestRef {
    uint32_t abi_version;
    uint32_t tag_number;                       /* 501, 505, 506, or 508 */
    DdilCorimTagIdKind tag_id_kind;
    uint32_t tag_version;
    uint32_t triple_count;
    uint32_t measurement_count;
    uint32_t entity_count;
    uint32_t flags;
    uint64_t valid_not_before_unix_s;
    uint64_t valid_not_after_unix_s;
    uint64_t tag_offset_bytes;
    uint64_t tag_length_bytes;
    uint8_t  tag_id[16];                       /* UUID form when kind is UUID */
    uint8_t  tag_digest[DDIL_DIGEST_BYTES];
    uint8_t  profile_digest[DDIL_DIGEST_BYTES];
    uint8_t  signer_digest[DDIL_DIGEST_BYTES];
    uint8_t  reference_values_digest[DDIL_DIGEST_BYTES];
} DdilCorimManifestRef;

/* -------------------------------------------------------------------------- */
/* Custody transfer and offline revocation epoch fields                       */
/* -------------------------------------------------------------------------- */

typedef enum DdilCustodyStatus {
    DDIL_CUSTODY_STATUS_NONE = 0,
    DDIL_CUSTODY_STATUS_REQUESTED = 1,
    DDIL_CUSTODY_STATUS_ACCEPTED = 2,
    DDIL_CUSTODY_STATUS_REJECTED = 3,
    DDIL_CUSTODY_STATUS_RELEASED = 4,
    DDIL_CUSTODY_STATUS_EXPIRED = 5
} DdilCustodyStatus;

typedef enum DdilCustodyFlags {
    DDIL_CUSTODY_FLAG_NONE = 0,
    DDIL_CUSTODY_FLAG_OFFLINE = 1u << 0,
    DDIL_CUSTODY_FLAG_SIGNED_RECEIPT = 1u << 1,
    DDIL_CUSTODY_FLAG_HARDWARE_ROOTED = 1u << 2,
    DDIL_CUSTODY_FLAG_FAIL_CLOSED = 1u << 3,
    DDIL_CUSTODY_FLAG_EPOCH_BOUND = 1u << 4,
    DDIL_CUSTODY_FLAG_REVOCATION_CHECKED = 1u << 5
} DdilCustodyFlags;

/* Custody transfer record extension (not part of BPv7 core processing). */
typedef struct DdilCustodyTransferRecord {
    uint32_t abi_version;
    DdilCustodyStatus status;
    uint32_t reason_code;
    uint32_t flags;                            /* DdilCustodyFlags */
    uint64_t bundle_sequence;
    uint64_t custody_epoch;
    uint64_t transfer_timestamp_unix_ms;
    uint64_t acceptance_deadline_unix_ms;
    DdilBpv7Eid transferor;
    DdilBpv7Eid transferee;
    uint8_t  bundle_id_digest[DDIL_DIGEST_BYTES];
    uint8_t  custody_receipt_digest[DDIL_DIGEST_BYTES];
    uint8_t  signature_digest[DDIL_DIGEST_BYTES];
} DdilCustodyTransferRecord;

typedef enum DdilRevocationKind {
    DDIL_REVOCATION_KIND_UNSPECIFIED = 0,
    DDIL_REVOCATION_KIND_CAPABILITY = 1,
    DDIL_REVOCATION_KIND_KEY = 2,
    DDIL_REVOCATION_KIND_CERTIFICATE = 3,
    DDIL_REVOCATION_KIND_NODE = 4
} DdilRevocationKind;

typedef enum DdilRevocationFlags {
    DDIL_REVOCATION_FLAG_NONE = 0,
    DDIL_REVOCATION_FLAG_DELTA = 1u << 0,
    DDIL_REVOCATION_FLAG_FULL_SNAPSHOT = 1u << 1,
    DDIL_REVOCATION_FLAG_SIGNED = 1u << 2,
    DDIL_REVOCATION_FLAG_HARDWARE_ROOTED = 1u << 3,
    DDIL_REVOCATION_FLAG_FAIL_CLOSED = 1u << 4,
    DDIL_REVOCATION_FLAG_OFFLINE_VERIFIABLE = 1u << 5
} DdilRevocationFlags;

/*
 * Offline revocation epoch. previous_epoch_number is zero for a genesis
 * epoch; the chain is bound by previous_root and epoch_root. Revoked item
 * bytes are located at revoked_list_offset_bytes/length_bytes in the
 * envelope buffer and are committed by revoked_set_digest.
 */
typedef struct DdilOfflineRevocationEpoch {
    uint32_t abi_version;
    DdilRevocationKind revocation_kind;
    uint32_t revocation_count;
    uint32_t flags;                            /* DdilRevocationFlags */
    uint64_t epoch_number;
    uint64_t issued_unix_s;
    uint64_t not_before_unix_s;
    uint64_t expires_unix_s;
    uint64_t previous_epoch_number;
    uint64_t revoked_list_offset_bytes;
    uint64_t revoked_list_length_bytes;
    uint8_t  epoch_root[DDIL_DIGEST_BYTES];
    uint8_t  previous_root[DDIL_DIGEST_BYTES];
    uint8_t  revoked_set_digest[DDIL_DIGEST_BYTES];
    uint8_t  issuer_digest[DDIL_DIGEST_BYTES];
    uint8_t  signature_digest[DDIL_DIGEST_BYTES];
} DdilOfflineRevocationEpoch;

/* -------------------------------------------------------------------------- */
/* CRDT delta envelope                                                        */
/* -------------------------------------------------------------------------- */

typedef enum DdilCrdtKind {
    DDIL_CRDT_KIND_UNSPECIFIED = 0,
    DDIL_CRDT_KIND_LWW_REGISTER = 1,
    DDIL_CRDT_KIND_MV_REGISTER = 2,
    DDIL_CRDT_KIND_OR_SET = 3,
    DDIL_CRDT_KIND_2P_SET = 4,
    DDIL_CRDT_KIND_GROW_ONLY_COUNTER = 5,
    DDIL_CRDT_KIND_PN_COUNTER = 6,
    DDIL_CRDT_KIND_MAP = 7
} DdilCrdtKind;

typedef enum DdilCrdtOperation {
    DDIL_CRDT_OP_UNSPECIFIED = 0,
    DDIL_CRDT_OP_UPDATE = 1,
    DDIL_CRDT_OP_ADD = 2,
    DDIL_CRDT_OP_REMOVE = 3,
    DDIL_CRDT_OP_INCREMENT = 4,
    DDIL_CRDT_OP_DECREMENT = 5,
    DDIL_CRDT_OP_MERGE = 6
} DdilCrdtOperation;

typedef enum DdilCrdtFlags {
    DDIL_CRDT_FLAG_NONE = 0,
    DDIL_CRDT_FLAG_CAUSAL_READY = 1u << 0,
    DDIL_CRDT_FLAG_REQUIRES_SYNC = 1u << 1,
    DDIL_CRDT_FLAG_OFFLINE_ORIGIN = 1u << 2,
    DDIL_CRDT_FLAG_TOMBSTONE = 1u << 3,
    DDIL_CRDT_FLAG_ENCRYPTED = 1u << 4,
    DDIL_CRDT_FLAG_SIGNED = 1u << 5,
    DDIL_CRDT_FLAG_IDEMPOTENT = 1u << 6
} DdilCrdtFlags;

/*
 * CRDT delta envelope. Vector-clock entries and payload bytes are addressed
 * by offset/length into the envelope buffer. Lamport clock plus causal
 * context digest establish a stable total order for merge.
 */
typedef struct DdilCrdtDeltaEnvelope {
    uint32_t abi_version;
    DdilCrdtKind crdt_kind;
    DdilCrdtOperation operation;
    uint32_t flags;                            /* DdilCrdtFlags */
    uint64_t delta_id;
    uint64_t lamport_clock;
    uint64_t wall_time_unix_ms;
    uint64_t epoch_number;
    uint64_t vector_clock_offset_bytes;
    uint64_t vector_clock_entry_count;
    uint64_t payload_offset_bytes;
    uint64_t payload_length_bytes;
    uint64_t dependency_count;
    uint8_t  replica_id[16];
    uint8_t  actor_id[16];
    uint8_t  payload_digest[DDIL_DIGEST_BYTES];
    uint8_t  causal_context_digest[DDIL_DIGEST_BYTES];
    uint8_t  signature_digest[DDIL_DIGEST_BYTES];
} DdilCrdtDeltaEnvelope;

#ifdef __cplusplus
}
#endif

#endif /* CONTRACTS_DDIL_BUNDLE_H */
