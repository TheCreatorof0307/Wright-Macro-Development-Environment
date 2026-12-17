#ifndef WRIGHT_CONTRACTS_CRYPTO_ABI_H
#define WRIGHT_CONTRACTS_CRYPTO_ABI_H

/*
 * Wright SDE Wave 0 crypto ABI contract.
 *
 * Scope: crypto-agile provider interface for CNSA 2.0 suites and CSfC
 * dual-layer envelopes. This header is a pure ABI contract: it declares
 * fixed-width data structures, constants, error codes, and provider entry
 * points. It contains no cryptographic implementation and performs no
 * allocation.
 *
 * ABI rules:
 *   - All multi-byte numeric fields have fixed-width integer types.
 *   - All caller buffers are caller-owned; providers must not allocate,
 *     retain, or free caller memory.
 *   - All output lengths use WrightMutableBytes.capacity/.length.
 *   - Every error is fail-closed. Any status other than WRIGHT_CRYPTO_OK
 *     must be treated as denial and must not produce usable output.
 *   - Reserved fields must be zeroed by callers and preserved by providers.
 *   - Version 1.0.0 layout is frozen. Additive changes require a new
 *     minor version and a new struct_size; breaking changes require a new
 *     major version.
 */

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * ABI identity and versioning
 * ------------------------------------------------------------------------- */

#define WRIGHT_CRYPTO_ABI_MAGIC UINT32_C(0x57435259) /* "WCRY" */

#define WRIGHT_CRYPTO_ABI_VERSION_MAJOR UINT32_C(1)
#define WRIGHT_CRYPTO_ABI_VERSION_MINOR UINT32_C(0)
#define WRIGHT_CRYPTO_ABI_VERSION_PATCH UINT32_C(0)

#define WRIGHT_CRYPTO_ABI_VERSION \
    ((WRIGHT_CRYPTO_ABI_VERSION_MAJOR << 16) | \
     (WRIGHT_CRYPTO_ABI_VERSION_MINOR << 8) | \
     WRIGHT_CRYPTO_ABI_VERSION_PATCH)

#define WRIGHT_CRYPTO_ABI_MIN_COMPAT_VERSION UINT32_C(0x00010000)

/* -------------------------------------------------------------------------
 * Fixed-width status/error codes (fail-closed)
 * ------------------------------------------------------------------------- */

typedef int32_t WrightCryptoStatus;

enum {
    WRIGHT_CRYPTO_OK                              = 0,
    WRIGHT_CRYPTO_ERR_FAIL_CLOSED                 = -1,
    WRIGHT_CRYPTO_ERR_ABI_MISMATCH                = -2,
    WRIGHT_CRYPTO_ERR_INVALID_ARGUMENT            = -3,
    WRIGHT_CRYPTO_ERR_BUFFER_TOO_SMALL            = -4,
    WRIGHT_CRYPTO_ERR_UNSUPPORTED_SUITE           = -5,
    WRIGHT_CRYPTO_ERR_UNSUPPORTED_OPERATION       = -6,
    WRIGHT_CRYPTO_ERR_SELF_TEST_FAILED            = -7,
    WRIGHT_CRYPTO_ERR_INTEGRITY_TEST_FAILED       = -8,
    WRIGHT_CRYPTO_ERR_PCT_FAILED                  = -9,
    WRIGHT_CRYPTO_ERR_ENTROPY_FAILED              = -10,
    WRIGHT_CRYPTO_ERR_KEY_REJECTED                = -11,
    WRIGHT_CRYPTO_ERR_KEY_HIERARCHY_VIOLATION     = -12,
    WRIGHT_CRYPTO_ERR_DECAPS_FAILED               = -13,
    WRIGHT_CRYPTO_ERR_SIGN_FAILED                 = -14,
    WRIGHT_CRYPTO_ERR_VERIFY_FAILED               = -15,
    WRIGHT_CRYPTO_ERR_AEAD_AUTH_FAILED            = -16,
    WRIGHT_CRYPTO_ERR_XTS_FAILED                  = -17,
    WRIGHT_CRYPTO_ERR_STATE_EXHAUSTED             = -18,
    WRIGHT_CRYPTO_ERR_STATE_ROLLBACK              = -19,
    WRIGHT_CRYPTO_ERR_DUAL_LAYER_INVALID          = -20,
    WRIGHT_CRYPTO_ERR_DUAL_LAYER_REQUIRED         = -21,
    WRIGHT_CRYPTO_ERR_POLICY_DENIED               = -22,
    WRIGHT_CRYPTO_ERR_KEY_REVOKED                 = -23,
    WRIGHT_CRYPTO_ERR_OPERATION_FAILED            = -24
};

/* -------------------------------------------------------------------------
 * Algorithm suite identifiers (CNSA 2.0 + CSfC dual-layer)
 * ------------------------------------------------------------------------- */

typedef uint32_t WrightCryptoSuiteId;

enum {
    WRIGHT_CRYPTO_SUITE_NONE = 0u,

    /* FIPS 203 ML-KEM */
    WRIGHT_CRYPTO_SUITE_ML_KEM_1024 = 1u,

    /* FIPS 204 ML-DSA */
    WRIGHT_CRYPTO_SUITE_ML_DSA_87 = 2u,

    /* FIPS 205 SLH-DSA, security category 5 parameter sets */
    WRIGHT_CRYPTO_SUITE_SLH_DSA_SHA2_256S   = 3u,
    WRIGHT_CRYPTO_SUITE_SLH_DSA_SHA2_256F   = 4u,
    WRIGHT_CRYPTO_SUITE_SLH_DSA_SHAKE_256S  = 5u,
    WRIGHT_CRYPTO_SUITE_SLH_DSA_SHAKE_256F  = 6u,

    /* NIST SP 800-208 LMS with SHA-256/256 (n=32, W8) */
    WRIGHT_CRYPTO_SUITE_LMS_SHA256_M32_H5  = 7u,
    WRIGHT_CRYPTO_SUITE_LMS_SHA256_M32_H10 = 8u,
    WRIGHT_CRYPTO_SUITE_LMS_SHA256_M32_H15 = 9u,
    WRIGHT_CRYPTO_SUITE_LMS_SHA256_M32_H20 = 10u,
    WRIGHT_CRYPTO_SUITE_LMS_SHA256_M32_H25 = 11u,

    /* NIST SP 800-208 LMS with SHA-256/192 (n=24, W8) */
    WRIGHT_CRYPTO_SUITE_LMS_SHA256_M24_H5  = 12u,
    WRIGHT_CRYPTO_SUITE_LMS_SHA256_M24_H10 = 13u,
    WRIGHT_CRYPTO_SUITE_LMS_SHA256_M24_H15 = 14u,
    WRIGHT_CRYPTO_SUITE_LMS_SHA256_M24_H20 = 15u,
    WRIGHT_CRYPTO_SUITE_LMS_SHA256_M24_H25 = 16u,

    /* NIST SP 800-208 XMSS with SHA-256/256 (n=32) */
    WRIGHT_CRYPTO_SUITE_XMSS_SHA256_256_H10 = 17u,
    WRIGHT_CRYPTO_SUITE_XMSS_SHA256_256_H16 = 18u,
    WRIGHT_CRYPTO_SUITE_XMSS_SHA256_256_H20 = 19u,

    /* NIST SP 800-208 XMSS with SHA-256/192 (n=24) */
    WRIGHT_CRYPTO_SUITE_XMSS_SHA256_192_H10 = 20u,
    WRIGHT_CRYPTO_SUITE_XMSS_SHA256_192_H16 = 21u,
    WRIGHT_CRYPTO_SUITE_XMSS_SHA256_192_H20 = 22u,

    /* Symmetric AEAD and tweakable block cipher */
    WRIGHT_CRYPTO_SUITE_AES_256_GCM = 23u,
    WRIGHT_CRYPTO_SUITE_AES_256_XTS = 24u,

    /* Hash functions */
    WRIGHT_CRYPTO_SUITE_SHA_384 = 25u,
    WRIGHT_CRYPTO_SUITE_SHA_512 = 26u,

    WRIGHT_CRYPTO_SUITE_COUNT = 27u
};

#define WRIGHT_CRYPTO_SUITE_BIT(suite_id) \
    (UINT64_C(1) << (uint32_t)(suite_id))

/* Suite classes. */
typedef uint32_t WrightCryptoSuiteClass;

enum {
    WRIGHT_CRYPTO_CLASS_NONE                = 0u,
    WRIGHT_CRYPTO_CLASS_KEM                 = 1u,
    WRIGHT_CRYPTO_CLASS_SIGNATURE_STATELESS = 2u,
    WRIGHT_CRYPTO_CLASS_SIGNATURE_STATEFUL  = 3u,
    WRIGHT_CRYPTO_CLASS_AEAD                = 4u,
    WRIGHT_CRYPTO_CLASS_BLOCK_TWEAKABLE     = 5u,
    WRIGHT_CRYPTO_CLASS_HASH                = 6u
};

/* Standard/order references carried by suite descriptors. */
typedef uint32_t WrightCryptoStandardId;

enum {
    WRIGHT_CRYPTO_STD_NONE        = 0u,
    WRIGHT_CRYPTO_STD_FIPS_203    = 1u,
    WRIGHT_CRYPTO_STD_FIPS_204    = 2u,
    WRIGHT_CRYPTO_STD_FIPS_205    = 3u,
    WRIGHT_CRYPTO_STD_SP_800_208  = 4u,
    WRIGHT_CRYPTO_STD_SP_800_38D  = 5u,
    WRIGHT_CRYPTO_STD_SP_800_38E  = 6u,
    WRIGHT_CRYPTO_STD_FIPS_180_4  = 7u
};

/* -------------------------------------------------------------------------
 * Algorithm size constants (fixed-width contract limits)
 * ------------------------------------------------------------------------- */

#define WRIGHT_CRYPTO_SHA384_BYTES             48u
#define WRIGHT_CRYPTO_SHA512_BYTES             64u
#define WRIGHT_CRYPTO_SHA384_BLOCK_BYTES       128u
#define WRIGHT_CRYPTO_SHA512_BLOCK_BYTES       128u

#define WRIGHT_CRYPTO_AES256_KEY_BYTES         32u
#define WRIGHT_CRYPTO_AES256_XTS_KEY_BYTES     64u
#define WRIGHT_CRYPTO_AES_GCM_NONCE_BYTES      12u
#define WRIGHT_CRYPTO_AES_GCM_TAG_BYTES        16u
#define WRIGHT_CRYPTO_AES_XTS_TWEAK_BYTES      16u

#define WRIGHT_CRYPTO_ML_KEM_1024_ENCAPS_KEY_BYTES  1568u
#define WRIGHT_CRYPTO_ML_KEM_1024_DECAPS_KEY_BYTES  3168u
#define WRIGHT_CRYPTO_ML_KEM_1024_CIPHERTEXT_BYTES  1568u
#define WRIGHT_CRYPTO_ML_KEM_1024_SHARED_SECRET_BYTES 32u

#define WRIGHT_CRYPTO_ML_DSA_87_PUBLIC_KEY_BYTES 2592u
#define WRIGHT_CRYPTO_ML_DSA_87_SECRET_KEY_BYTES 4896u
#define WRIGHT_CRYPTO_ML_DSA_87_SIGNATURE_BYTES  4627u
#define WRIGHT_CRYPTO_ML_DSA_SEED_BYTES          32u

#define WRIGHT_CRYPTO_SLH_DSA_256_PUBLIC_KEY_BYTES 64u
#define WRIGHT_CRYPTO_SLH_DSA_256_SECRET_KEY_BYTES 128u
#define WRIGHT_CRYPTO_SLH_DSA_256S_SIGNATURE_BYTES 29792u
#define WRIGHT_CRYPTO_SLH_DSA_256F_SIGNATURE_BYTES 49856u
#define WRIGHT_CRYPTO_SLH_DSA_MAX_SIGNATURE_BYTES  49856u

/* Contract maximum for stateful HBS signatures accepted by this ABI.
 * Exact sizes are reported by WrightCryptoSuiteDescriptor.signature_bytes. */
#define WRIGHT_CRYPTO_STATEFUL_SIGNATURE_MAX_BYTES 8192u

#define WRIGHT_CRYPTO_ENVELOPE_MAX_SIGNATURE_BYTES WRIGHT_CRYPTO_SLH_DSA_MAX_SIGNATURE_BYTES

/* -------------------------------------------------------------------------
 * Key references and caller-owned spans
 * ------------------------------------------------------------------------- */

#define WRIGHT_CRYPTO_KEY_ID_BYTES 32u

/* Independent key hierarchy identifiers for dual-layer isolation. */
typedef uint32_t WrightCryptoKeyHierarchy;

enum {
    WRIGHT_CRYPTO_HIERARCHY_NONE             = 0u,
    WRIGHT_CRYPTO_HIERARCHY_PLATFORM_ROOT    = 1u,
    WRIGHT_CRYPTO_HIERARCHY_DEVICE_IDENTITY  = 2u,
    WRIGHT_CRYPTO_HIERARCHY_FIRMWARE_SIGNING = 3u,
    WRIGHT_CRYPTO_HIERARCHY_WORKLOAD         = 4u,
    WRIGHT_CRYPTO_HIERARCHY_CSFC_LAYER_1     = 5u,
    WRIGHT_CRYPTO_HIERARCHY_CSFC_LAYER_2     = 6u,
    WRIGHT_CRYPTO_HIERARCHY_EPHEMERAL        = 7u
};

/* Identifies key material stored in a provider/HSM/TPM boundary. */
typedef struct WrightCryptoKeyRef {
    uint32_t key_hierarchy;
    uint32_t key_generation;
    uint8_t  key_id[WRIGHT_CRYPTO_KEY_ID_BYTES];
} WrightCryptoKeyRef;

/* Read-only caller-owned byte span. */
typedef struct WrightConstBytes {
    const uint8_t *data;
    uint64_t       length;
} WrightConstBytes;

/* Writable caller-owned span. On input, data/capacity describe the buffer.
 * On output, length is the number of bytes written. */
typedef struct WrightMutableBytes {
    uint8_t *data;
    uint64_t capacity;
    uint64_t length;
} WrightMutableBytes;

/* -------------------------------------------------------------------------
 * POST (power-on self-test) and PCT (pairwise consistency test) results
 * ------------------------------------------------------------------------- */

#define WRIGHT_CRYPTO_POST_MAX_SUITES 32u

typedef uint32_t WrightCryptoPostScope;

enum {
    WRIGHT_CRYPTO_POST_SCOPE_NONE        = 0u,
    WRIGHT_CRYPTO_POST_SCOPE_KAT         = 1u,
    WRIGHT_CRYPTO_POST_SCOPE_INTEGRITY   = 2u,
    WRIGHT_CRYPTO_POST_SCOPE_FULL        = 3u,
    WRIGHT_CRYPTO_POST_SCOPE_CONDITIONAL = 4u
};

typedef struct WrightCryptoPostSuiteResult {
    uint32_t suite_id;
    uint32_t vectors_run;
    uint32_t vectors_passed;
    uint32_t vectors_failed;
    uint32_t first_failed_vector_id;
    int32_t  status;
    uint32_t flags;
    uint32_t reserved0;
    uint8_t  kat_digest_sha384[WRIGHT_CRYPTO_SHA384_BYTES];
} WrightCryptoPostSuiteResult;

typedef struct WrightCryptoPostResult {
    uint32_t abi_version;
    uint32_t struct_size;
    int32_t  overall_status;
    uint32_t fail_closed;
    uint32_t post_scope;
    int32_t  integrity_test_status;
    uint32_t suite_result_count;
    uint32_t flags;
    uint64_t started_unix_ns;
    uint64_t completed_unix_ns;
    uint8_t  module_digest_sha512[WRIGHT_CRYPTO_SHA512_BYTES];
    WrightCryptoPostSuiteResult suite_results[WRIGHT_CRYPTO_POST_MAX_SUITES];
} WrightCryptoPostResult;

typedef struct WrightCryptoPctResult {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t suite_id;
    int32_t  overall_status;
    uint32_t fail_closed;
    uint32_t tests_run;
    uint32_t tests_failed;
    uint32_t flags;
    uint64_t completed_unix_ns;
    WrightCryptoKeyRef key_ref;
    uint8_t  challenge_digest_sha384[WRIGHT_CRYPTO_SHA384_BYTES];
} WrightCryptoPctResult;

/* -------------------------------------------------------------------------
 * Suite descriptor
 * ------------------------------------------------------------------------- */

#define WRIGHT_CRYPTO_SUITE_NAME_BYTES 64u

typedef struct WrightCryptoSuiteDescriptor {
    uint32_t suite_id;
    uint32_t suite_class;
    uint32_t standard_id;
    uint32_t nist_security_category;
    uint32_t quantum_resistant;
    uint32_t stateful;
    uint32_t approved_for_cnsa2;
    uint32_t public_key_bytes;
    uint32_t secret_key_bytes;
    uint32_t ciphertext_bytes;
    uint32_t signature_bytes;
    uint32_t shared_secret_bytes;
    uint32_t key_bytes;
    uint32_t nonce_bytes;
    uint32_t tag_bytes;
    uint32_t digest_bytes;
    uint32_t block_bytes;
    uint32_t flags;
    uint32_t reserved0;
    char     name[WRIGHT_CRYPTO_SUITE_NAME_BYTES];
} WrightCryptoSuiteDescriptor;

/* -------------------------------------------------------------------------
 * Dual-layer (CSfC) envelope
 *
 * Layer 0 is the outer layer; layer 1 is the inner layer. Each layer carries
 * its own suite IDs, key references, and key hierarchy. An envelope is valid
 * only when both layers are present and the two layers use distinct key
 * hierarchies; violation returns WRIGHT_CRYPTO_ERR_KEY_HIERARCHY_VIOLATION.
 *
 * All offsets are relative to the start of the serialized sealed_wire buffer.
 * The serialized wire representation is little-endian. Offsets and lengths
 * are byte counts and must fit within WrightDualLayerEnvelope.total_length.
 * ------------------------------------------------------------------------- */

#define WRIGHT_CRYPTO_ENVELOPE_VERSION UINT32_C(1)
#define WRIGHT_CRYPTO_ENVELOPE_LAYER_COUNT 2u
#define WRIGHT_CRYPTO_ENVELOPE_OUTER_LAYER_INDEX 0u
#define WRIGHT_CRYPTO_ENVELOPE_INNER_LAYER_INDEX 1u
#define WRIGHT_CRYPTO_CSFC_DUAL_LAYER_PROFILE_ID UINT32_C(1)
#define WRIGHT_CRYPTO_ENVELOPE_ID_BYTES 16u

/* Envelope header flags. */
#define WRIGHT_CRYPTO_ENVELOPE_FLAG_DUAL_LAYER_REQUIRED        (UINT32_C(1) << 0)
#define WRIGHT_CRYPTO_ENVELOPE_FLAG_INDEPENDENT_KEY_HIERARCHIES (UINT32_C(1) << 1)
#define WRIGHT_CRYPTO_ENVELOPE_FLAG_CSFC_PROFILE               (UINT32_C(1) << 2)
#define WRIGHT_CRYPTO_ENVELOPE_FLAG_STATEFUL_SIGNED            (UINT32_C(1) << 3)
#define WRIGHT_CRYPTO_ENVELOPE_FLAG_BOUND_TO_PLATFORM          (UINT32_C(1) << 4)

/* Per-layer flags. */
#define WRIGHT_CRYPTO_ENVELOPE_LAYER_FLAG_KEM_REQUIRED     (UINT32_C(1) << 0)
#define WRIGHT_CRYPTO_ENVELOPE_LAYER_FLAG_SIGNATURE_REQUIRED (UINT32_C(1) << 1)
#define WRIGHT_CRYPTO_ENVELOPE_LAYER_FLAG_HARDWARE_KEY     (UINT32_C(1) << 2)
#define WRIGHT_CRYPTO_ENVELOPE_LAYER_FLAG_INDEPENDENT      (UINT32_C(1) << 3)

/* Verification-result bits returned by envelope_open. */
#define WRIGHT_CRYPTO_ENVELOPE_VERIFY_OUTER_AEAD          (UINT32_C(1) << 0)
#define WRIGHT_CRYPTO_ENVELOPE_VERIFY_INNER_AEAD          (UINT32_C(1) << 1)
#define WRIGHT_CRYPTO_ENVELOPE_VERIFY_OUTER_KEM           (UINT32_C(1) << 2)
#define WRIGHT_CRYPTO_ENVELOPE_VERIFY_INNER_KEM           (UINT32_C(1) << 3)
#define WRIGHT_CRYPTO_ENVELOPE_VERIFY_OUTER_SIGNATURE     (UINT32_C(1) << 4)
#define WRIGHT_CRYPTO_ENVELOPE_VERIFY_INNER_SIGNATURE     (UINT32_C(1) << 5)
#define WRIGHT_CRYPTO_ENVELOPE_VERIFY_INDEPENDENT_HIERARCHIES (UINT32_C(1) << 6)
#define WRIGHT_CRYPTO_ENVELOPE_VERIFY_CONTENT_DIGEST      (UINT32_C(1) << 7)
#define WRIGHT_CRYPTO_ENVELOPE_VERIFY_ALL                 (UINT32_C(0x000000FF))

typedef struct WrightCryptoEnvelopeLayer {
    uint32_t role;
    uint32_t aead_suite_id;
    uint32_t kem_suite_id;
    uint32_t signature_suite_id;
    uint32_t flags;
    uint32_t reserved0;
    WrightCryptoKeyRef aead_key_ref;
    WrightCryptoKeyRef kem_key_ref;
    WrightCryptoKeyRef signing_key_ref;
    uint8_t  nonce[WRIGHT_CRYPTO_AES_GCM_NONCE_BYTES];
    uint8_t  tag[WRIGHT_CRYPTO_AES_GCM_TAG_BYTES];
    uint8_t  aad_digest_sha384[WRIGHT_CRYPTO_SHA384_BYTES];
    uint8_t  transcript_digest_sha384[WRIGHT_CRYPTO_SHA384_BYTES];
    uint64_t kem_ciphertext_offset;
    uint64_t kem_ciphertext_length;
    uint64_t signature_offset;
    uint64_t signature_length;
    uint64_t ciphertext_offset;
    uint64_t ciphertext_length;
    uint64_t aad_offset;
    uint64_t aad_length;
} WrightCryptoEnvelopeLayer;

typedef struct WrightDualLayerEnvelope {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t envelope_version;
    uint32_t profile_id;
    uint32_t flags;
    uint32_t layer_count;
    uint32_t reserved0;
    uint32_t reserved1;
    uint64_t total_length;
    uint64_t created_unix_ns;
    uint64_t expires_unix_ns;
    uint64_t plaintext_length;
    uint8_t  envelope_id[WRIGHT_CRYPTO_ENVELOPE_ID_BYTES];
    uint8_t  content_digest_sha512[WRIGHT_CRYPTO_SHA512_BYTES];
    uint8_t  policy_digest_sha384[WRIGHT_CRYPTO_SHA384_BYTES];
    WrightCryptoEnvelopeLayer layers[WRIGHT_CRYPTO_ENVELOPE_LAYER_COUNT];
} WrightDualLayerEnvelope;

/* Per-layer inputs for sealing. Each layer has its own key refs/hierarchy. */
typedef struct WrightEnvelopeLayerSpec {
    uint32_t aead_suite_id;
    uint32_t kem_suite_id;
    uint32_t signature_suite_id;
    uint32_t flags;
    WrightCryptoKeyRef aead_key_ref;
    WrightCryptoKeyRef kem_key_ref;
    WrightCryptoKeyRef signing_key_ref;
    WrightConstBytes   aad;
} WrightEnvelopeLayerSpec;

typedef struct WrightDualLayerSealParams {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t flags;
    uint32_t profile_id;
    uint64_t created_unix_ns;
    uint64_t expires_unix_ns;
    WrightConstBytes plaintext;
    WrightEnvelopeLayerSpec layers[WRIGHT_CRYPTO_ENVELOPE_LAYER_COUNT];
} WrightDualLayerSealParams;

/* -------------------------------------------------------------------------
 * Provider info, flags, and trait/vtable
 * ------------------------------------------------------------------------- */

#define WRIGHT_CRYPTO_PROVIDER_NAME_BYTES    64u
#define WRIGHT_CRYPTO_PROVIDER_VERSION_BYTES 32u
#define WRIGHT_CRYPTO_MODULE_VERSION_BYTES   32u

#define WRIGHT_CRYPTO_PROVIDER_FLAG_FIPS_MODE          (UINT32_C(1) << 0)
#define WRIGHT_CRYPTO_PROVIDER_FLAG_FAIL_CLOSED        (UINT32_C(1) << 1)
#define WRIGHT_CRYPTO_PROVIDER_FLAG_POST_PASSED        (UINT32_C(1) << 2)
#define WRIGHT_CRYPTO_PROVIDER_FLAG_STATEFUL_SIGNING   (UINT32_C(1) << 3)
#define WRIGHT_CRYPTO_PROVIDER_FLAG_HARDWARE_BACKED    (UINT32_C(1) << 4)
#define WRIGHT_CRYPTO_PROVIDER_FLAG_DUAL_LAYER_CAPABLE (UINT32_C(1) << 5)

typedef struct WrightCryptoProviderInfo {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t abi_magic;
    uint32_t flags;
    uint64_t suite_mask;
    uint32_t reserved0;
    uint32_t reserved1;
    char     provider_name[WRIGHT_CRYPTO_PROVIDER_NAME_BYTES];
    char     provider_version[WRIGHT_CRYPTO_PROVIDER_VERSION_BYTES];
    char     fips_module_version[WRIGHT_CRYPTO_MODULE_VERSION_BYTES];
    uint8_t  module_digest_sha512[WRIGHT_CRYPTO_SHA512_BYTES];
} WrightCryptoProviderInfo;

/*
 * Crypto-agile provider vtable.
 *
 * All function pointers are mandatory in ABI version 1.0.0. A provider that
 * cannot perform an operation for a suite returns
 * WRIGHT_CRYPTO_ERR_UNSUPPORTED_OPERATION or WRIGHT_CRYPTO_ERR_UNSUPPORTED_SUITE
 * and writes no usable output.
 *
 * Stateful hash-based signature operations (LMS/XMSS) require monotonic
 * provider-side state; exhaustion or rollback must return
 * WRIGHT_CRYPTO_ERR_STATE_EXHAUSTED or WRIGHT_CRYPTO_ERR_STATE_ROLLBACK.
 */
typedef struct WrightCryptoProviderOps {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t abi_magic;
    uint32_t flags;
    uint64_t suite_mask;
    uint64_t reserved0;

    WrightCryptoStatus (*get_info)(
        void *provider_ctx,
        WrightCryptoProviderInfo *out_info);

    WrightCryptoStatus (*describe_suite)(
        void *provider_ctx,
        uint32_t suite_id,
        WrightCryptoSuiteDescriptor *out_desc);

    WrightCryptoStatus (*run_post)(
        void *provider_ctx,
        uint32_t post_scope,
        WrightCryptoPostResult *out_result);

    WrightCryptoStatus (*run_pct)(
        void *provider_ctx,
        uint32_t suite_id,
        const WrightCryptoKeyRef *key_ref,
        WrightCryptoPctResult *out_result);

    WrightCryptoStatus (*random_bytes)(
        void *provider_ctx,
        WrightMutableBytes out);

    WrightCryptoStatus (*key_generate)(
        void *provider_ctx,
        uint32_t suite_id,
        const WrightCryptoKeyRef *key_ref,
        WrightMutableBytes out_public_key,
        WrightMutableBytes out_secret_key,
        WrightCryptoPctResult *out_pct);

    WrightCryptoStatus (*kem_encaps)(
        void *provider_ctx,
        uint32_t suite_id,
        const WrightCryptoKeyRef *recipient_key,
        const WrightConstBytes *recipient_encaps_key,
        WrightMutableBytes out_ciphertext,
        WrightMutableBytes out_shared_secret);

    WrightCryptoStatus (*kem_decaps)(
        void *provider_ctx,
        uint32_t suite_id,
        const WrightCryptoKeyRef *recipient_key,
        const WrightConstBytes *recipient_decaps_key,
        const WrightConstBytes *ciphertext,
        WrightMutableBytes out_shared_secret);

    WrightCryptoStatus (*sig_sign)(
        void *provider_ctx,
        uint32_t suite_id,
        const WrightCryptoKeyRef *key_ref,
        const WrightConstBytes *message,
        WrightMutableBytes out_signature);

    WrightCryptoStatus (*sig_verify)(
        void *provider_ctx,
        uint32_t suite_id,
        const WrightCryptoKeyRef *key_ref,
        const WrightConstBytes *public_key,
        const WrightConstBytes *message,
        const WrightConstBytes *signature);

    WrightCryptoStatus (*aead_seal)(
        void *provider_ctx,
        uint32_t suite_id,
        const WrightCryptoKeyRef *key_ref,
        const WrightConstBytes *nonce,
        const WrightConstBytes *aad,
        const WrightConstBytes *plaintext,
        WrightMutableBytes out_ciphertext,
        WrightMutableBytes out_tag);

    WrightCryptoStatus (*aead_open)(
        void *provider_ctx,
        uint32_t suite_id,
        const WrightCryptoKeyRef *key_ref,
        const WrightConstBytes *nonce,
        const WrightConstBytes *aad,
        const WrightConstBytes *ciphertext,
        const WrightConstBytes *tag,
        WrightMutableBytes out_plaintext);

    WrightCryptoStatus (*xts_encrypt)(
        void *provider_ctx,
        uint32_t suite_id,
        const WrightCryptoKeyRef *key_ref,
        const WrightConstBytes *tweak,
        const WrightConstBytes *in_data,
        WrightMutableBytes out_data);

    WrightCryptoStatus (*xts_decrypt)(
        void *provider_ctx,
        uint32_t suite_id,
        const WrightCryptoKeyRef *key_ref,
        const WrightConstBytes *tweak,
        const WrightConstBytes *in_data,
        WrightMutableBytes out_data);

    WrightCryptoStatus (*hash)(
        void *provider_ctx,
        uint32_t suite_id,
        const WrightConstBytes *message,
        WrightMutableBytes out_digest);

    WrightCryptoStatus (*envelope_seal)(
        void *provider_ctx,
        const WrightDualLayerSealParams *params,
        WrightDualLayerEnvelope *out_envelope,
        WrightMutableBytes out_wire);

    WrightCryptoStatus (*envelope_open)(
        void *provider_ctx,
        const WrightConstBytes *sealed_wire,
        WrightDualLayerEnvelope *out_envelope,
        WrightMutableBytes out_plaintext,
        uint32_t *out_verified_flags);
} WrightCryptoProviderOps;

/* Exported provider entry point symbol type. */
typedef const WrightCryptoProviderOps *(*WrightCryptoProviderEntryFn)(
    uint32_t requested_abi_version);

/* -------------------------------------------------------------------------
 * CBOM (Cryptography Bill of Materials) entry schema
 * ------------------------------------------------------------------------- */

#define WRIGHT_CBOM_SCHEMA_VERSION UINT32_C(1)
#define WRIGHT_CBOM_ENTRY_ID_BYTES       64u
#define WRIGHT_CBOM_ASSET_ID_BYTES       64u
#define WRIGHT_CBOM_NAME_BYTES           96u
#define WRIGHT_CBOM_VERSION_BYTES        32u
#define WRIGHT_CBOM_PARAMETER_SET_BYTES  48u
#define WRIGHT_CBOM_PROTOCOL_BYTES       48u
#define WRIGHT_CBOM_LOCATION_BYTES       160u
#define WRIGHT_CBOM_OID_BYTES            32u
#define WRIGHT_CBOM_SUBJECT_KEY_ID_BYTES 32u

typedef uint32_t WrightCbomEntryKind;

enum {
    WRIGHT_CBOM_KIND_UNSPECIFIED = 0u,
    WRIGHT_CBOM_KIND_ALGORITHM   = 1u,
    WRIGHT_CBOM_KIND_KEY         = 2u,
    WRIGHT_CBOM_KIND_CERTIFICATE = 3u,
    WRIGHT_CBOM_KIND_PROTOCOL    = 4u,
    WRIGHT_CBOM_KIND_CRYPTO_ASSET = 5u,
    WRIGHT_CBOM_KIND_PROVIDER    = 6u
};

typedef uint32_t WrightCbomFunctionKind;

enum {
    WRIGHT_CBOM_FUNCTION_NONE              = 0u,
    WRIGHT_CBOM_FUNCTION_KEM               = 1u,
    WRIGHT_CBOM_FUNCTION_SIGNATURE         = 2u,
    WRIGHT_CBOM_FUNCTION_AEAD              = 3u,
    WRIGHT_CBOM_FUNCTION_BLOCK_CIPHER      = 4u,
    WRIGHT_CBOM_FUNCTION_HASH              = 5u,
    WRIGHT_CBOM_FUNCTION_KEY_DERIVATION    = 6u,
    WRIGHT_CBOM_FUNCTION_KEY_ESTABLISHMENT = 7u,
    WRIGHT_CBOM_FUNCTION_RNG               = 8u,
    WRIGHT_CBOM_FUNCTION_DUAL_LAYER        = 9u
};

typedef uint32_t WrightCbomLifecycleState;

enum {
    WRIGHT_CBOM_LIFECYCLE_UNKNOWN    = 0u,
    WRIGHT_CBOM_LIFECYCLE_ACTIVE     = 1u,
    WRIGHT_CBOM_LIFECYCLE_DEPRECATED = 2u,
    WRIGHT_CBOM_LIFECYCLE_REVOKED    = 3u,
    WRIGHT_CBOM_LIFECYCLE_DESTROYED  = 4u
};

#define WRIGHT_CBOM_FLAG_QUANTUM_RESISTANT (UINT32_C(1) << 0)
#define WRIGHT_CBOM_FLAG_STATEFUL          (UINT32_C(1) << 1)
#define WRIGHT_CBOM_FLAG_HARDWARE_BACKED   (UINT32_C(1) << 2)
#define WRIGHT_CBOM_FLAG_APPROVED_CNSA2    (UINT32_C(1) << 3)
#define WRIGHT_CBOM_FLAG_LEGACY            (UINT32_C(1) << 4)
#define WRIGHT_CBOM_FLAG_EXTERNAL          (UINT32_C(1) << 5)
#define WRIGHT_CBOM_FLAG_FAIL_CLOSED       (UINT32_C(1) << 6)

/*
 * Fixed-size CBOM entry. String fields are zero-padded UTF-8 and must be
 * NUL-terminated when shorter than their array capacity. Binary IDs/digests
 * are fixed-length byte arrays. No heap allocation is required to produce,
 * serialize, or compare entries.
 */
typedef struct WrightCbomEntry {
    uint32_t schema_version;
    uint32_t struct_size;
    uint32_t entry_kind;
    uint32_t function_kind;
    uint32_t suite_id;
    uint32_t key_hierarchy;
    uint32_t key_generation;
    uint32_t security_category;
    uint32_t lifecycle_state;
    uint32_t flags;
    uint32_t key_bits;
    uint32_t reserved0;
    uint64_t observed_unix_ns;
    uint64_t expires_unix_ns;
    char     entry_id[WRIGHT_CBOM_ENTRY_ID_BYTES];
    char     asset_id[WRIGHT_CBOM_ASSET_ID_BYTES];
    char     name[WRIGHT_CBOM_NAME_BYTES];
    char     version[WRIGHT_CBOM_VERSION_BYTES];
    char     parameter_set[WRIGHT_CBOM_PARAMETER_SET_BYTES];
    char     protocol[WRIGHT_CBOM_PROTOCOL_BYTES];
    char     location[WRIGHT_CBOM_LOCATION_BYTES];
    char     oid[WRIGHT_CBOM_OID_BYTES];
    uint8_t  subject_key_id[WRIGHT_CBOM_SUBJECT_KEY_ID_BYTES];
    uint8_t  public_key_digest_sha512[WRIGHT_CRYPTO_SHA512_BYTES];
    uint8_t  provider_digest_sha512[WRIGHT_CRYPTO_SHA512_BYTES];
    uint8_t  policy_digest_sha384[WRIGHT_CRYPTO_SHA384_BYTES];
} WrightCbomEntry;

/* -------------------------------------------------------------------------
 * Compile-time ABI invariants
 * ------------------------------------------------------------------------- */

#if defined(__cplusplus) && __cplusplus >= 201103L
static_assert(WRIGHT_CRYPTO_SUITE_COUNT <= 64u, "suite_mask must cover every suite ID");
static_assert(WRIGHT_CRYPTO_SLH_DSA_MAX_SIGNATURE_BYTES == WRIGHT_CRYPTO_SLH_DSA_256F_SIGNATURE_BYTES, "SLH-DSA max signature mismatch");
static_assert(WRIGHT_CRYPTO_AES256_XTS_KEY_BYTES == (2u * WRIGHT_CRYPTO_AES256_KEY_BYTES), "XTS key is two AES-256 keys");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(WRIGHT_CRYPTO_SUITE_COUNT <= 64u, "suite_mask must cover every suite ID");
_Static_assert(WRIGHT_CRYPTO_SLH_DSA_MAX_SIGNATURE_BYTES == WRIGHT_CRYPTO_SLH_DSA_256F_SIGNATURE_BYTES, "SLH-DSA max signature mismatch");
_Static_assert(WRIGHT_CRYPTO_AES256_XTS_KEY_BYTES == (2u * WRIGHT_CRYPTO_AES256_KEY_BYTES), "XTS key is two AES-256 keys");
#endif

#ifdef __cplusplus
}
#endif

#endif /* WRIGHT_CONTRACTS_CRYPTO_ABI_H */
