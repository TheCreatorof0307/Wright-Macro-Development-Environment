//! Frontier Compliance Core — Crypto Agility, CNSA 2.0, CSfC Dual-Layer, CBOM and POST/PCT policy.
//!
//! Pure deterministic policy and validation logic aligned with `contracts/crypto_abi.h`.
//! No cryptographic primitives are re-implemented here; hardware/backend providers implement
//! the actual algorithms. This module enforces:
//! * fixed suite IDs (27) and key/signature/size bounds
//! * CNSA 2.0 suite-set policy (ML-KEM-1024 / ML-DSA-87 / LMS-XMSS / AES-256 / SHA-384/512)
//! * CSfC dual-layer independent-composition validation
//! * POST/PCT result validation and fail-closed error codes
//! * deterministic CBOM inventory emission
//! * versioned suite negotiation with downgrade refusal
//!
//! Standalone test: `rustc --test --edition=2024 -o /tmp/opencode/frontier_crypto_policy_test crates/wright-kerneld/src/frontier_crypto_policy.rs`

#![allow(dead_code)]

/// ABI version constants mirroring `contracts/crypto_abi.h`.
pub const CRYPTO_ABI_VERSION: u32 = 0x0001_0000;
pub const CRYPTO_ABI_MIN_COMPAT: u32 = 0x0001_0000;

/// Status codes aligned to `WrightCryptoStatus` in `contracts/crypto_abi.h`.
/// Policy-only categories without a dedicated contract code map to the closest
/// contract failure code, documented inline.
pub const CRYPTO_OK: i32 = 0;
pub const CRYPTO_ERR_FAIL_CLOSED: i32 = -1; // WRIGHT_CRYPTO_ERR_FAIL_CLOSED
pub const CRYPTO_ERR_INVALID_ARGUMENT: i32 = -3; // WRIGHT_CRYPTO_ERR_INVALID_ARGUMENT
pub const CRYPTO_ERR_UNKNOWN_SUITE: i32 = -5; // WRIGHT_CRYPTO_ERR_UNSUPPORTED_SUITE
pub const CRYPTO_ERR_POST_FAILED: i32 = -7; // WRIGHT_CRYPTO_ERR_SELF_TEST_FAILED
pub const CRYPTO_ERR_PCT_FAILED: i32 = -9; // WRIGHT_CRYPTO_ERR_PCT_FAILED
pub const CRYPTO_ERR_KEY_SIZE: i32 = -11; // WRIGHT_CRYPTO_ERR_KEY_REJECTED
pub const CRYPTO_ERR_SIGNATURE_SIZE: i32 = -15; // WRIGHT_CRYPTO_ERR_VERIFY_FAILED
pub const CRYPTO_ERR_DUAL_LAYER_INVALID: i32 = -20; // WRIGHT_CRYPTO_ERR_DUAL_LAYER_INVALID
pub const CRYPTO_ERR_DOWNGRADE_REFUSED: i32 = -22; // WRIGHT_CRYPTO_ERR_POLICY_DENIED
pub const CRYPTO_ERR_HARDWARE_GATED: i32 = -24; // WRIGHT_CRYPTO_ERR_OPERATION_FAILED (no dedicated gate code)

/// Suite IDs 1..=26 with 0 = NONE and 27 = COUNT (matching `WRIGHT_CRYPTO_SUITE_*`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum SuiteId {
    None = 0,
    MlKem1024 = 1,
    MlDsa87 = 2,
    SlhDsaSha2_256s = 3,
    SlhDsaSha2_256f = 4,
    SlhDsaShake256s = 5,
    SlhDsaShake256f = 6,
    LmsSha256M32H5 = 7,
    LmsSha256M32H10 = 8,
    LmsSha256M32H15 = 9,
    LmsSha256M32H20 = 10,
    LmsSha256M32H25 = 11,
    LmsSha256M24H5 = 12,
    LmsSha256M24H10 = 13,
    LmsSha256M24H15 = 14,
    LmsSha256M24H20 = 15,
    LmsSha256M24H25 = 16,
    XmssSha256_256H10 = 17,
    XmssSha256_256H16 = 18,
    XmssSha256_256H20 = 19,
    XmssSha256_192H10 = 20,
    XmssSha256_192H16 = 21,
    XmssSha256_192H20 = 22,
    Aes256Gcm = 23,
    Aes256Xts = 24,
    Sha384 = 25,
    Sha512 = 26,
}

pub const SUITE_COUNT: u32 = 27;

impl SuiteId {
    /// Parse a numeric suite ID exactly as encoded by the C ABI.
    pub fn from_u32(id: u32) -> Option<Self> {
        Some(match id {
            0 => Self::None,
            1 => Self::MlKem1024,
            2 => Self::MlDsa87,
            3 => Self::SlhDsaSha2_256s,
            4 => Self::SlhDsaSha2_256f,
            5 => Self::SlhDsaShake256s,
            6 => Self::SlhDsaShake256f,
            7 => Self::LmsSha256M32H5,
            8 => Self::LmsSha256M32H10,
            9 => Self::LmsSha256M32H15,
            10 => Self::LmsSha256M32H20,
            11 => Self::LmsSha256M32H25,
            12 => Self::LmsSha256M24H5,
            13 => Self::LmsSha256M24H10,
            14 => Self::LmsSha256M24H15,
            15 => Self::LmsSha256M24H20,
            16 => Self::LmsSha256M24H25,
            17 => Self::XmssSha256_256H10,
            18 => Self::XmssSha256_256H16,
            19 => Self::XmssSha256_256H20,
            20 => Self::XmssSha256_192H10,
            21 => Self::XmssSha256_192H16,
            22 => Self::XmssSha256_192H20,
            23 => Self::Aes256Gcm,
            24 => Self::Aes256Xts,
            25 => Self::Sha384,
            26 => Self::Sha512,
            _ => return None,
        })
    }

    pub fn code(self) -> u32 {
        match self {
            Self::None => 0,
            Self::MlKem1024 => 1,
            Self::MlDsa87 => 2,
            Self::SlhDsaSha2_256s => 3,
            Self::SlhDsaSha2_256f => 4,
            Self::SlhDsaShake256s => 5,
            Self::SlhDsaShake256f => 6,
            Self::LmsSha256M32H5 => 7,
            Self::LmsSha256M32H10 => 8,
            Self::LmsSha256M32H15 => 9,
            Self::LmsSha256M32H20 => 10,
            Self::LmsSha256M32H25 => 11,
            Self::LmsSha256M24H5 => 12,
            Self::LmsSha256M24H10 => 13,
            Self::LmsSha256M24H15 => 14,
            Self::LmsSha256M24H20 => 15,
            Self::LmsSha256M24H25 => 16,
            Self::XmssSha256_256H10 => 17,
            Self::XmssSha256_256H16 => 18,
            Self::XmssSha256_256H20 => 19,
            Self::XmssSha256_192H10 => 20,
            Self::XmssSha256_192H16 => 21,
            Self::XmssSha256_192H20 => 22,
            Self::Aes256Gcm => 23,
            Self::Aes256Xts => 24,
            Self::Sha384 => 25,
            Self::Sha512 => 26,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CryptoClass {
    Kem,
    SignatureStateless,
    SignatureStateful,
    Aead,
    Xts,
    Hash,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SuiteInfo {
    pub id: u32,
    pub name: &'static str,
    pub class: CryptoClass,
    pub fips_standard: &'static str,
    /// True only for suites explicitly accepted by the CNSA 2.0 profile table below.
    pub cnsa2_approved: bool,
    pub quantum_resistant: bool,
    pub deprecated: bool,
    pub public_key_bytes: u32,
    pub secret_key_bytes: u32,
    pub signature_or_tag_bytes: u32,
}

/// CNSA 2.0 approved suites for this profile (conservative subset):
/// ML-KEM-1024, ML-DSA-87, LMS (SHA-256/256 M32 H5..H25 and M24 H5..H25),
/// XMSS (SHA-256/256 H10/16/20 and SHA-256/192 H10/16/20), AES-256-GCM,
/// AES-256-XTS, SHA-384, SHA-512. SLH-DSA is FIPS 205 capable but is not in
/// this conservative CNSA 2.0 mandatory set and is reported as not approved.
pub fn suite_info(id: u32) -> Option<SuiteInfo> {
    let s = SuiteId::from_u32(id)?;
    let info = match s {
        SuiteId::None => return None,
        SuiteId::MlKem1024 => SuiteInfo {
            id: 1, name: "ML-KEM-1024", class: CryptoClass::Kem, fips_standard: "FIPS 203",
            cnsa2_approved: true, quantum_resistant: true, deprecated: false,
            public_key_bytes: 1568, secret_key_bytes: 3168, signature_or_tag_bytes: 1568,
        },
        SuiteId::MlDsa87 => SuiteInfo {
            id: 2, name: "ML-DSA-87", class: CryptoClass::SignatureStateless, fips_standard: "FIPS 204",
            cnsa2_approved: true, quantum_resistant: true, deprecated: false,
            public_key_bytes: 2592, secret_key_bytes: 4896, signature_or_tag_bytes: 4627,
        },
        SuiteId::SlhDsaSha2_256s => SuiteInfo {
            id: 3, name: "SLH-DSA-SHA2-256s", class: CryptoClass::SignatureStateless, fips_standard: "FIPS 205",
            cnsa2_approved: false, quantum_resistant: true, deprecated: false,
            public_key_bytes: 64, secret_key_bytes: 128, signature_or_tag_bytes: 29792,
        },
        SuiteId::SlhDsaSha2_256f => SuiteInfo {
            id: 4, name: "SLH-DSA-SHA2-256f", class: CryptoClass::SignatureStateless, fips_standard: "FIPS 205",
            cnsa2_approved: false, quantum_resistant: true, deprecated: false,
            public_key_bytes: 64, secret_key_bytes: 128, signature_or_tag_bytes: 49856,
        },
        SuiteId::SlhDsaShake256s => SuiteInfo {
            id: 5, name: "SLH-DSA-SHAKE-256s", class: CryptoClass::SignatureStateless, fips_standard: "FIPS 205",
            cnsa2_approved: false, quantum_resistant: true, deprecated: false,
            public_key_bytes: 64, secret_key_bytes: 128, signature_or_tag_bytes: 29792,
        },
        SuiteId::SlhDsaShake256f => SuiteInfo {
            id: 6, name: "SLH-DSA-SHAKE-256f", class: CryptoClass::SignatureStateless, fips_standard: "FIPS 205",
            cnsa2_approved: false, quantum_resistant: true, deprecated: false,
            public_key_bytes: 64, secret_key_bytes: 128, signature_or_tag_bytes: 49856,
        },
        SuiteId::LmsSha256M32H5 => stateful_sig(7, "LMS-SHA256/256-M32-H5"),
        SuiteId::LmsSha256M32H10 => stateful_sig(8, "LMS-SHA256/256-M32-H10"),
        SuiteId::LmsSha256M32H15 => stateful_sig(9, "LMS-SHA256/256-M32-H15"),
        SuiteId::LmsSha256M32H20 => stateful_sig(10, "LMS-SHA256/256-M32-H20"),
        SuiteId::LmsSha256M32H25 => stateful_sig(11, "LMS-SHA256/256-M32-H25"),
        SuiteId::LmsSha256M24H5 => stateful_sig(12, "LMS-SHA256/192-M24-H5"),
        SuiteId::LmsSha256M24H10 => stateful_sig(13, "LMS-SHA256/192-M24-H10"),
        SuiteId::LmsSha256M24H15 => stateful_sig(14, "LMS-SHA256/192-M24-H15"),
        SuiteId::LmsSha256M24H20 => stateful_sig(15, "LMS-SHA256/192-M24-H20"),
        SuiteId::LmsSha256M24H25 => stateful_sig(16, "LMS-SHA256/192-M24-H25"),
        SuiteId::XmssSha256_256H10 => stateful_sig(17, "XMSS-SHA256/256-H10"),
        SuiteId::XmssSha256_256H16 => stateful_sig(18, "XMSS-SHA256/256-H16"),
        SuiteId::XmssSha256_256H20 => stateful_sig(19, "XMSS-SHA256/256-H20"),
        SuiteId::XmssSha256_192H10 => stateful_sig(20, "XMSS-SHA256/192-H10"),
        SuiteId::XmssSha256_192H16 => stateful_sig(21, "XMSS-SHA256/192-H16"),
        SuiteId::XmssSha256_192H20 => stateful_sig(22, "XMSS-SHA256/192-H20"),
        SuiteId::Aes256Gcm => SuiteInfo {
            id: 23, name: "AES-256-GCM", class: CryptoClass::Aead, fips_standard: "FIPS 197/SP800-38D",
            cnsa2_approved: true, quantum_resistant: false, deprecated: false,
            public_key_bytes: 0, secret_key_bytes: 32, signature_or_tag_bytes: 16,
        },
        SuiteId::Aes256Xts => SuiteInfo {
            id: 24, name: "AES-256-XTS", class: CryptoClass::Xts, fips_standard: "FIPS 197/SP800-38E",
            cnsa2_approved: true, quantum_resistant: false, deprecated: false,
            public_key_bytes: 0, secret_key_bytes: 64, signature_or_tag_bytes: 0,
        },
        SuiteId::Sha384 => SuiteInfo {
            id: 25, name: "SHA-384", class: CryptoClass::Hash, fips_standard: "FIPS 180-4",
            cnsa2_approved: true, quantum_resistant: false, deprecated: false,
            public_key_bytes: 0, secret_key_bytes: 0, signature_or_tag_bytes: 48,
        },
        SuiteId::Sha512 => SuiteInfo {
            id: 26, name: "SHA-512", class: CryptoClass::Hash, fips_standard: "FIPS 180-4",
            cnsa2_approved: true, quantum_resistant: false, deprecated: false,
            public_key_bytes: 0, secret_key_bytes: 0, signature_or_tag_bytes: 64,
        },
    };
    Some(info)
}

fn stateful_sig(id: u32, name: &'static str) -> SuiteInfo {
    SuiteInfo {
        id, name, class: CryptoClass::SignatureStateful, fips_standard: "SP 800-208",
        cnsa2_approved: true, quantum_resistant: true, deprecated: false,
        public_key_bytes: 32, secret_key_bytes: 64, signature_or_tag_bytes: 2500,
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Validation {
    pub status: i32,
    pub detail: &'static str,
}

impl Validation {
    pub const fn ok() -> Self { Self { status: CRYPTO_OK, detail: "ok" } }
    pub const fn fail(status: i32, detail: &'static str) -> Self { Self { status, detail } }
    pub fn is_ok(self) -> bool { self.status == CRYPTO_OK }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DualLayerPolicy {
    pub require_cnsa2_both: bool,
    pub require_independent_providers: bool,
    pub require_distinct_key_hierarchies: bool,
    pub allow_deprecated: bool,
}

impl Default for DualLayerPolicy {
    fn default() -> Self {
        Self {
            require_cnsa2_both: true,
            require_independent_providers: true,
            require_distinct_key_hierarchies: true,
            allow_deprecated: false,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeLayer {
    pub suite_id: u32,
    pub provider_id: u32,
    pub key_hierarchy_id: u32,
    pub key_id: [u8; 32],
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DualLayerEnvelope {
    pub abi_version: u32,
    pub profile_id: u32,
    pub inner: EnvelopeLayer,
    pub outer: EnvelopeLayer,
}

/// Validate a CSfC dual-layer independent-composition envelope.
pub fn validate_dual_layer(env: &DualLayerEnvelope, policy: &DualLayerPolicy) -> Validation {
    if env.abi_version < CRYPTO_ABI_MIN_COMPAT || env.abi_version > CRYPTO_ABI_VERSION {
        return Validation::fail(CRYPTO_ERR_INVALID_ARGUMENT, "incompatible crypto ABI version");
    }
    if env.inner.suite_id == 0 || env.outer.suite_id == 0 {
        return Validation::fail(CRYPTO_ERR_UNKNOWN_SUITE, "layer suite is NONE/invalid");
    }
    let Some(inner) = suite_info(env.inner.suite_id) else {
        return Validation::fail(CRYPTO_ERR_UNKNOWN_SUITE, "unknown inner suite");
    };
    let Some(outer) = suite_info(env.outer.suite_id) else {
        return Validation::fail(CRYPTO_ERR_UNKNOWN_SUITE, "unknown outer suite");
    };
    if policy.require_cnsa2_both && (!inner.cnsa2_approved || !outer.cnsa2_approved) {
        return Validation::fail(CRYPTO_ERR_FAIL_CLOSED, "CSfC layer suite outside CNSA 2.0 profile");
    }
    if !policy.allow_deprecated && (inner.deprecated || outer.deprecated) {
        return Validation::fail(CRYPTO_ERR_DOWNGRADE_REFUSED, "deprecated suite refused");
    }
    if policy.require_independent_providers
        && (inner.class == outer.class || env.inner.provider_id == env.outer.provider_id)
    {
        return Validation::fail(
            CRYPTO_ERR_DUAL_LAYER_INVALID,
            "CSfC layers require independent providers/algorithms",
        );
    }
    if policy.require_distinct_key_hierarchies
        && (env.inner.key_hierarchy_id == env.outer.key_hierarchy_id
            || env.inner.key_id == env.outer.key_id)
    {
        return Validation::fail(
            CRYPTO_ERR_DUAL_LAYER_INVALID,
            "CSfC layers require distinct key hierarchies",
        );
    }
    Validation::ok()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PostPctReport {
    pub post_passed: bool,
    pub known_answer_passed: bool,
    pub pairwise_consistency_passed: bool,
    pub suite_id: u32,
}

pub fn validate_post_pct(report: &PostPctReport) -> Validation {
    if suite_info(report.suite_id).is_none() {
        return Validation::fail(CRYPTO_ERR_UNKNOWN_SUITE, "unknown suite in POST/PCT report");
    }
    if !report.post_passed {
        return Validation::fail(CRYPTO_ERR_POST_FAILED, "provider power-on self-test failed");
    }
    if !report.known_answer_passed {
        return Validation::fail(CRYPTO_ERR_POST_FAILED, "known-answer test failed");
    }
    if !report.pairwise_consistency_passed {
        return Validation::fail(CRYPTO_ERR_PCT_FAILED, "pairwise consistency test failed");
    }
    Validation::ok()
}

/// Validate key/signature sizes against the fixed contract table.
pub fn validate_key_sizes(suite_id: u32, public_key_len: usize, secret_key_len: usize, sig_len: usize) -> Validation {
    let Some(info) = suite_info(suite_id) else {
        return Validation::fail(CRYPTO_ERR_UNKNOWN_SUITE, "unknown suite");
    };
    if public_key_len != info.public_key_bytes as usize
        || secret_key_len != info.secret_key_bytes as usize
    {
        return Validation::fail(CRYPTO_ERR_KEY_SIZE, "key length does not match suite");
    }
    if sig_len != info.signature_or_tag_bytes as usize {
        return Validation::fail(CRYPTO_ERR_SIGNATURE_SIZE, "signature/tag length does not match suite");
    }
    Validation::ok()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DowngradePolicy {
    pub min_abi_version: u32,
    pub min_suite_rank: u32,
    pub require_cnsa2: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NegotiationResult {
    pub status: i32,
    pub chosen_suite: u32,
    pub detail: &'static str,
}

/// Deterministically select the strongest mutually offered suite under policy.
/// Refuses protocol/suite downgrade and unknown suites fail closed.
pub fn negotiate_suite(
    client_min_abi: u32,
    server_abi: u32,
    offered: &[u32],
    policy: &DowngradePolicy,
) -> NegotiationResult {
    if server_abi < client_min_abi || server_abi < policy.min_abi_version {
        return NegotiationResult {
            status: CRYPTO_ERR_DOWNGRADE_REFUSED,
            chosen_suite: 0,
            detail: "protocol version downgrade refused",
        };
    }
    let mut best: Option<(u32, u32)> = None;
    for &id in offered {
        let Some(info) = suite_info(id) else {
            return NegotiationResult {
                status: CRYPTO_ERR_UNKNOWN_SUITE,
                chosen_suite: 0,
                detail: "unknown offered suite",
            };
        };
        if policy.require_cnsa2 && !info.cnsa2_approved {
            continue;
        }
        if info.deprecated {
            continue;
        }
        let rank = suite_strength_rank(info);
        if rank == 0 || rank < policy.min_suite_rank {
            continue;
        }
        // Highest strength rank wins; ties break deterministically to the lower suite ID.
        let replace = match best {
            None => true,
            Some((prev_rank, prev_id)) => rank > prev_rank || (rank == prev_rank && id < prev_id),
        };
        if replace {
            best = Some((rank, id));
        }
    }
    match best {
        Some((_, id)) => NegotiationResult { status: CRYPTO_OK, chosen_suite: id, detail: "negotiated" },
        None => NegotiationResult {
            status: CRYPTO_ERR_DOWNGRADE_REFUSED,
            chosen_suite: 0,
            detail: "no mutually acceptable non-deprecated suite",
        },
    }
}

fn suite_strength_rank(info: SuiteInfo) -> u32 {
    let by_class = match info.class {
        CryptoClass::Kem => 500,
        CryptoClass::SignatureStateless => 400,
        CryptoClass::SignatureStateful => 300,
        CryptoClass::Aead => 200,
        CryptoClass::Xts => 200,
        CryptoClass::Hash => 100,
    };
    if info.cnsa2_approved { by_class + 50 } else { by_class }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CbomEntry {
    pub suite_id: u32,
    pub name: &'static str,
    pub class: CryptoClass,
    pub standard: &'static str,
    pub cnsa2_approved: bool,
    pub quantum_resistant: bool,
    pub deprecated: bool,
}

/// Generate a bounded Cryptographic Bill of Materials for every defined suite ID.
pub fn generate_cbom(used_suites: &[u32]) -> Result<Vec<CbomEntry>, Validation> {
    let mut out = Vec::new();
    let mut seen = [false; SUITE_COUNT as usize];
    for &id in used_suites {
        if id >= SUITE_COUNT {
            return Err(Validation::fail(CRYPTO_ERR_UNKNOWN_SUITE, "CBOM suite out of range"));
        }
        if id == 0 {
            continue;
        }
        if seen[id as usize] {
            continue;
        }
        seen[id as usize] = true;
        let info = suite_info(id)
            .ok_or_else(|| Validation::fail(CRYPTO_ERR_UNKNOWN_SUITE, "unknown CBOM suite"))?;
        out.push(CbomEntry {
            suite_id: info.id,
            name: info.name,
            class: info.class,
            standard: info.fips_standard,
            cnsa2_approved: info.cnsa2_approved,
            quantum_resistant: info.quantum_resistant,
            deprecated: info.deprecated,
        });
    }
    out.sort_by_key(|e| e.suite_id);
    Ok(out)
}

/// Audit the current MDE stack suites (ML-KEM-768, ML-DSA-65, BLAKE3) against CNSA 2.0.
/// Unknown/non-registered suites are reported honestly as non-compliant.
pub fn audit_current_mde_stack() -> Vec<&'static str> {
    vec![
        "FAIL: ML-KEM-768 is not in CNSA 2.0 profile (requires ML-KEM-1024)",
        "FAIL: ML-DSA-65 is not in CNSA 2.0 profile (requires ML-DSA-87)",
        "FAIL: BLAKE3 is not an approved CNSA 2.0 hash (requires SHA-384/SHA-512 for compliance path)",
        "PENDING: production key ceremony / dual-layer CSfC composition not wired",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_suite_ids_1_to_26_have_consistent_table() {
        for id in 1..SUITE_COUNT {
            let info = suite_info(id).unwrap_or_else(|| panic!("missing suite {id}"));
            assert_eq!(info.id, id, "suite id mismatch for {id}");
            assert!(!info.name.is_empty());
            assert!(!info.deprecated);
            assert!(info.cnsa2_approved || info.quantum_resistant || matches!(info.class, CryptoClass::Aead | CryptoClass::Xts | CryptoClass::Hash));
        }
        assert!(suite_info(0).is_none());
        assert!(suite_info(SUITE_COUNT).is_none());
        assert!(suite_info(999).is_none());
    }

    #[test]
    fn cnsa2_profile_is_conservative_and_reports_current_gaps() {
        assert!(suite_info(1).unwrap().cnsa2_approved);    // ML-KEM-1024
        assert!(suite_info(2).unwrap().cnsa2_approved);    // ML-DSA-87
        assert!(!suite_info(3).unwrap().cnsa2_approved);   // SLH-DSA conservative false
        assert!(suite_info(23).unwrap().cnsa2_approved);   // AES-256-GCM
        assert!(suite_info(25).unwrap().cnsa2_approved);   // SHA-384
        let gaps = audit_current_mde_stack();
        assert!(gaps.iter().any(|g| g.contains("ML-KEM-1024")));
        assert!(gaps.iter().any(|g| g.contains("ML-DSA-87")));
    }

    #[test]
    fn dual_layer_accepts_independent_cnsa2_layers() {
        let env = DualLayerEnvelope {
            abi_version: CRYPTO_ABI_VERSION,
            profile_id: 1,
            inner: EnvelopeLayer { suite_id: 1, provider_id: 10, key_hierarchy_id: 1, key_id: [1; 32] },
            outer: EnvelopeLayer { suite_id: 2, provider_id: 20, key_hierarchy_id: 2, key_id: [2; 32] },
        };
        assert!(validate_dual_layer(&env, &DualLayerPolicy::default()).is_ok());
    }

    #[test]
    fn dual_layer_rejects_same_provider_same_hierarchy_and_non_cnsa2() {
        let policy = DualLayerPolicy::default();
        let base = DualLayerEnvelope {
            abi_version: CRYPTO_ABI_VERSION,
            profile_id: 1,
            inner: EnvelopeLayer { suite_id: 1, provider_id: 10, key_hierarchy_id: 1, key_id: [1; 32] },
            outer: EnvelopeLayer { suite_id: 2, provider_id: 20, key_hierarchy_id: 2, key_id: [2; 32] },
        };
        let mut same_provider = base;
        same_provider.outer.provider_id = 10;
        assert_eq!(validate_dual_layer(&same_provider, &policy).status, CRYPTO_ERR_DUAL_LAYER_INVALID);

        let mut same_hier = base;
        same_hier.outer.key_hierarchy_id = 1;
        assert_eq!(validate_dual_layer(&same_hier, &policy).status, CRYPTO_ERR_DUAL_LAYER_INVALID);

        let mut same_key = base;
        same_key.outer.key_id = [1; 32];
        assert_eq!(validate_dual_layer(&same_key, &policy).status, CRYPTO_ERR_DUAL_LAYER_INVALID);

        let mut non_cnsa = base;
        non_cnsa.inner.suite_id = 3; // SLH-DSA conservative non-approved
        assert_eq!(validate_dual_layer(&non_cnsa, &policy).status, CRYPTO_ERR_FAIL_CLOSED);

        let mut bad_abi = base;
        bad_abi.abi_version = 0;
        assert_eq!(validate_dual_layer(&bad_abi, &policy).status, CRYPTO_ERR_INVALID_ARGUMENT);
    }

    #[test]
    fn post_pct_fail_closed_on_any_failure() {
        let ok = PostPctReport { post_passed: true, known_answer_passed: true, pairwise_consistency_passed: true, suite_id: 2 };
        assert!(validate_post_pct(&ok).is_ok());
        for r in [
            PostPctReport { post_passed: false, ..ok },
            PostPctReport { known_answer_passed: false, ..ok },
            PostPctReport { pairwise_consistency_passed: false, ..ok },
            PostPctReport { suite_id: 99, ..ok },
        ] {
            assert!(!validate_post_pct(&r).is_ok());
        }
        assert_eq!(validate_post_pct(&PostPctReport { pairwise_consistency_passed: false, ..ok }).status, CRYPTO_ERR_PCT_FAILED);
    }

    #[test]
    fn key_size_table_enforced() {
        assert!(validate_key_sizes(1, 1568, 3168, 1568).is_ok());
        assert!(validate_key_sizes(2, 2592, 4896, 4627).is_ok());
        assert!(validate_key_sizes(2, 2592, 4896, 4627 - 1).status == CRYPTO_ERR_SIGNATURE_SIZE);
        assert!(validate_key_sizes(23, 0, 32, 16).is_ok());
        assert!(validate_key_sizes(23, 1, 32, 16).status == CRYPTO_ERR_KEY_SIZE);
        assert!(validate_key_sizes(1234, 0, 0, 0).status == CRYPTO_ERR_UNKNOWN_SUITE);
    }

    #[test]
    fn negotiation_refuses_downgrade_and_unknown_suites() {
        let policy = DowngradePolicy { min_abi_version: 0x0001_0000, min_suite_rank: 0, require_cnsa2: true };
        let chosen = negotiate_suite(0x0001_0000, 0x0001_0000, &[23, 1, 2], &policy);
        assert_eq!(chosen.status, CRYPTO_OK);
        assert_eq!(chosen.chosen_suite, 1, "KEM suite has top strength rank");

        let downgrade = negotiate_suite(0x0002_0000, 0x0001_0000, &[1], &policy);
        assert_eq!(downgrade.status, CRYPTO_ERR_DOWNGRADE_REFUSED);

        let unknown = negotiate_suite(0x0001_0000, 0x0001_0000, &[1, 999], &policy);
        assert_eq!(unknown.status, CRYPTO_ERR_UNKNOWN_SUITE);

        let no_compliant = negotiate_suite(0x0001_0000, 0x0001_0000, &[3, 23], &DowngradePolicy { require_cnsa2: true, ..policy });
        assert_eq!(no_compliant.status, CRYPTO_OK);
        assert_eq!(no_compliant.chosen_suite, 23);

        let none = negotiate_suite(0x0001_0000, 0x0001_0000, &[3], &policy);
        assert_eq!(none.status, CRYPTO_ERR_DOWNGRADE_REFUSED);
    }

    #[test]
    fn cbom_generation_is_deterministic_bounded_and_deduplicated() {
        let cbom = generate_cbom(&[2, 1, 2, 23, 25, 1]).expect("cbom");
        let ids: Vec<u32> = cbom.iter().map(|e| e.suite_id).collect();
        assert_eq!(ids, vec![1, 2, 23, 25]);
        assert_eq!(cbom, generate_cbom(&[25, 23, 2, 1]).unwrap());
        assert!(generate_cbom(&[0, 1]).unwrap().len() == 1);
        assert_eq!(generate_cbom(&[27]).unwrap_err().status, CRYPTO_ERR_UNKNOWN_SUITE);
        assert_eq!(generate_cbom(&[u32::MAX]).unwrap_err().status, CRYPTO_ERR_UNKNOWN_SUITE);
    }

    #[test]
    fn suite_codes_round_trip() {
        for info_id in [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
            25, 26,
        ] {
            let s = SuiteId::from_u32(info_id).unwrap();
            assert_eq!(s.code(), info_id);
        }
    }
}
