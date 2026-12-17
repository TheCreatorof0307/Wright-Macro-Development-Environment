//! Frontier Compliance Core — DDIL (BPv7/BPSec/EAT/CoRIM/CRDT) and Maia IR extension
//! (proof-carrying/WCET/precision/conservation/AIR/RTL/capability) bounded validators.
//!
//! Pure deterministic contract/descriptor validation aligned with `contracts/ddil_bundle.h`
//! and `contracts/maia_ir_ext.h`. No network stack, proof-system verifier, RTL synthesis or
//! hardware attestation is claimed here; those remain IMPLEMENT/HARDWARE_GATED until wired
//! with real backends. Cryptographic signature/proof verification is never faked: descriptors
//! report `descriptor_valid` separately from `verified`.
//!
//! Standalone test: `rustc --test --edition=2024 -o /tmp/opencode/frontier_ddil_maia_test crates/wright-kerneld/src/frontier_ddil_maia.rs`

#![allow(dead_code)]

pub const DDIL_ABI_VERSION: u32 = 1;
pub const BP_V7_VERSION: u8 = 7;
pub const MAIA_IR_EXT_ABI_VERSION: u16 = 1;
pub const MAX_BLOCKS: usize = 32;
pub const MAX_ID_BYTES: usize = 64;
pub const MAX_FIELDS: usize = 32;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub ok: bool,
    pub code: &'static str,
    pub detail: &'static str,
}

impl Check {
    pub const fn ok() -> Self { Self { ok: true, code: "OK", detail: "ok" } }
    pub const fn fail(code: &'static str, detail: &'static str) -> Self { Self { ok: false, code, detail } }
}

fn bounded_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_ID_BYTES && s.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
}

// ============================================================================
// DDIL — BPv7 / BPSec / EAT / custody / CRDT
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BpBlockType {
    Payload,
    PreviousNode,
    BundleAge,
    HopCount,
    Bib,
    Bcb,
    Other(u8),
}

impl BpBlockType {
    fn known(v: u8) -> bool {
        matches!(v, 1 | 6 | 7 | 10 | 11 | 12)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CrcType {
    None = 0,
    Crc16 = 1,
    Crc32C = 2,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EidScheme {
    Dtn,
    Ip,
    Other(u8),
}

impl EidScheme {
    fn known(v: u8) -> bool { matches!(v, 1 | 2) }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BpBlock {
    pub block_type: u8,
    pub block_number: u8,
    pub flags: u8,
    pub payload_len: usize,
    pub crc_type: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BpPrimaryBlock {
    pub version: u8,
    pub flags: u8,
    pub crc_type: u8,
    pub dest_scheme: u8,
    pub dest_ssp: String,
    pub source_scheme: u8,
    pub source_ssp: String,
    pub report_to_scheme: u8,
    pub report_to_ssp: String,
    pub lifetime_ms: u64,
    pub blocks: Vec<BpBlock>,
}

/// Validate a bounded BPv7 bundle structure (no network I/O).
pub fn validate_bpv7_bundle(primary: &BpPrimaryBlock) -> Check {
    if primary.version != BP_V7_VERSION {
        return Check::fail("BPV7_VERSION", "bundle protocol version must be 7");
    }
    if !matches!(primary.crc_type, 0 | 1 | 2) {
        return Check::fail("BPV7_CRC", "unknown CRC type");
    }
    if !EidScheme::known(primary.dest_scheme)
        || !EidScheme::known(primary.source_scheme)
        || !EidScheme::known(primary.report_to_scheme)
    {
        return Check::fail("BPV7_EID", "unknown EID scheme");
    }
    for ssp in [&primary.dest_ssp, &primary.source_ssp, &primary.report_to_ssp] {
        if !bounded_id(ssp) {
            return Check::fail("BPV7_EID", "invalid EID SSP");
        }
    }
    if primary.lifetime_ms == 0 || primary.lifetime_ms > 30 * 24 * 3600 * 1000 {
        return Check::fail("BPV7_LIFETIME", "lifetime must be bounded positive");
    }
    if primary.blocks.is_empty() || primary.blocks.len() > MAX_BLOCKS {
        return Check::fail("BPV7_BLOCKS", "block count 1..=32 required");
    }
    let mut seen = [false; 256];
    let mut has_payload = false;
    for b in &primary.blocks {
        if !BpBlockType::known(b.block_type) {
            return Check::fail("BPV7_BLOCK_TYPE", "unknown canonical block type");
        }
        if b.block_number == 0 || seen[b.block_number as usize] {
            return Check::fail("BPV7_BLOCK_NUM", "block number must be unique non-zero");
        }
        seen[b.block_number as usize] = true;
        if !matches!(b.crc_type, 0 | 1 | 2) {
            return Check::fail("BPV7_CRC", "unknown block CRC type");
        }
        if b.payload_len > 64 * 1024 * 1024 {
            return Check::fail("BPV7_BLOCK_LEN", "block payload exceeds bound");
        }
        if b.block_type == 1 {
            has_payload = true;
        }
    }
    if !has_payload {
        return Check::fail("BPV7_PAYLOAD", "payload block required");
    }
    Check::ok()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BibResult {
    Verified = 0,
    Failed = 1,
    Unsupported = 2,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BcbResult {
    Decrypted = 0,
    Failed = 1,
    Unsupported = 2,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BpsecTarget {
    pub target_block_number: u8,
    pub security_block_number: u8,
    pub result: u8,
    pub context_id: u64,
}

/// Validate BPSec BIB/BCB targets and results. Unknown/failed results fail closed.
pub fn validate_bpsec_targets(targets: &[BpsecTarget], is_bib: bool) -> Check {
    if targets.is_empty() || targets.len() > MAX_BLOCKS {
        return Check::fail("BPSEC_TARGETS", "target count 1..=32 required");
    }
    let mut seen = [false; 256];
    for t in targets {
        if t.target_block_number == 0
            || t.security_block_number == 0
            || t.target_block_number == t.security_block_number
            || seen[t.security_block_number as usize]
        {
            return Check::fail("BPSEC_TARGET", "invalid/duplicate security block reference");
        }
        seen[t.security_block_number as usize] = true;
        let ok_result = if is_bib {
            t.result == BibResult::Verified as u8
        } else {
            t.result == BcbResult::Decrypted as u8
        };
        if !ok_result {
            return Check::fail("BPSEC_RESULT", "security block verification/decryption failed");
        }
        if t.context_id == 0 {
            return Check::fail("BPSEC_CONTEXT", "missing security context");
        }
    }
    Check::ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EatClaims {
    pub iss: String,
    pub sub: String,
    pub nonce: Vec<u8>,
    pub iat_ms: u64,
    pub exp_ms: u64,
    pub measurement_count: usize,
    pub debug_status: u8,
    pub boot_debug_enabled: bool,
    pub intended_use: Vec<String>,
    pub token_bytes_len: usize,
}

/// Validate EAT/RATS claim structure (descriptor-level; attestation signature verification is
/// delegated to the hardware/PQ verifier and tracked separately).
pub fn validate_eat_claims(claims: &EatClaims, now_ms: u64) -> Check {
    if !bounded_id(&claims.iss) || !bounded_id(&claims.sub) {
        return Check::fail("EAT_ISS_SUB", "issuer/subject invalid");
    }
    if claims.nonce.is_empty() || claims.nonce.len() > 64 {
        return Check::fail("EAT_NONCE", "nonce must be 1..=64 bytes");
    }
    if claims.exp_ms <= claims.iat_ms || now_ms > claims.exp_ms || now_ms.saturating_add(300_000) < claims.iat_ms {
        return Check::fail("EAT_TIME", "token expired or issued in future");
    }
    if claims.measurement_count == 0 || claims.measurement_count > 64 {
        return Check::fail("EAT_MEASUREMENTS", "measurement count 1..=64 required");
    }
    if claims.boot_debug_enabled || claims.debug_status != 0 {
        return Check::fail("EAT_DEBUG", "debug-enabled attestation rejected");
    }
    if claims.intended_use.is_empty() || claims.intended_use.len() > 8 {
        return Check::fail("EAT_INTENDED_USE", "intended use claim missing");
    }
    if claims.token_bytes_len == 0 || claims.token_bytes_len > 1024 * 1024 {
        return Check::fail("EAT_SIZE", "token size bounded positive required");
    }
    Check::ok()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CustodyStatus {
    Intact = 0,
    Transferred = 1,
    Quarantined = 2,
    Lost = 3,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RevocationKind {
    None = 0,
    Superseded = 1,
    Compromised = 2,
    Expired = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyTransfer {
    pub custody_status: CustodyStatus,
    pub revocation: RevocationKind,
    pub revocation_epoch: u64,
    pub last_seen_epoch: u64,
    pub offline_epoch: u64,
}

/// Validate custody and monotonic offline revocation epochs (transplant/rollback fails closed).
pub fn validate_custody_epochs(c: &CustodyTransfer) -> Check {
    if c.offline_epoch < c.last_seen_epoch {
        return Check::fail("DDIL_EPOCH_ROLLBACK", "offline epoch regressed");
    }
    if c.revocation_epoch > c.offline_epoch {
        return Check::fail("DDIL_REVOCATION_FUTURE", "revocation epoch ahead of offline epoch");
    }
    if c.custody_status == CustodyStatus::Lost {
        return Check::fail("DDIL_CUSTODY_LOST", "custody lost rejects transfer");
    }
    if c.custody_status == CustodyStatus::Quarantined {
        return Check::fail("DDIL_QUARANTINE", "quarantined artifact rejects transfer");
    }
    if c.revocation != RevocationKind::None && c.revocation_epoch == 0 {
        return Check::fail("DDIL_REVOCATION", "non-empty revocation requires epoch");
    }
    Check::ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrdtEnvelope {
    pub replica_id: String,
    pub lamport: u64,
    pub operation: u8,
    pub payload_len: usize,
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct CrdtState {
    pub last_lamport: u64,
    pub generation: u64,
    pub applied_ids: Vec<String>,
}

fn op_valid(op: u8) -> bool {
    matches!(op, 1..=6)
}

/// Deterministic, idempotent, commutative-enough CRDT delta application for bounded metadata.
/// Duplicate envelopes are idempotent; stale lamport deltas are ignored deterministically by
/// tie-break/union of applied ids.
pub fn apply_crdt_delta(state: &mut CrdtState, delta: &CrdtEnvelope) -> Check {
    if !bounded_id(&delta.replica_id) || !op_valid(delta.operation) {
        return Check::fail("CRDT_INVALID", "invalid replica/operation");
    }
    if delta.payload_len > 8 * 1024 * 1024 {
        return Check::fail("CRDT_SIZE", "delta exceeds bound");
    }
    let key = format!("{}:{}:{}", delta.replica_id, delta.lamport, delta.operation);
    if state.applied_ids.iter().any(|k| k == &key) {
        return Check::ok();
    }
    if state.applied_ids.len() >= 1024 {
        return Check::fail("CRDT_LIMIT", "applied delta window full (deterministic fail-closed)");
    }
    if delta.lamport >= state.last_lamport {
        state.last_lamport = delta.lamport;
        state.generation = state.generation.saturating_add(1);
    }
    state.applied_ids.push(key);
    Check::ok()
}

// ============================================================================
// Maia IR extension — proof-carrying, WCET, precision, conservation, AIR/RTL
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaiaSectionRef {
    pub kind: u16,
    pub offset: usize,
    pub length: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaiaExtHeader {
    pub abi_version: u16,
    pub payload_len: usize,
    pub sections: Vec<MaiaSectionRef>,
}

fn section_kind_known(kind: u16) -> bool {
    // MaiaIrSectionKind: EXTENSION_HEADER=1 ..= NON_INTERFERENCE_PROOF=10.
    (1..=10).contains(&kind)
}

pub fn validate_maia_ext_header(h: &MaiaExtHeader) -> Check {
    if h.abi_version != MAIA_IR_EXT_ABI_VERSION {
        return Check::fail("MAIA_ABI", "unsupported extension ABI version");
    }
    if h.sections.is_empty() || h.sections.len() > MAX_FIELDS {
        return Check::fail("MAIA_SECTIONS", "section count 1..=32 required");
    }
    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(h.sections.len());
    for s in &h.sections {
        if !section_kind_known(s.kind) {
            return Check::fail("MAIA_SECTION_KIND", "unknown section kind");
        }
        if s.length == 0 {
            return Check::fail("MAIA_SECTION_LEN", "empty section");
        }
        let end = match s.offset.checked_add(s.length) {
            Some(e) if e <= h.payload_len => e,
            _ => return Check::fail("MAIA_SECTION_BOUNDS", "section exceeds payload"),
        };
        ranges.push((s.offset, end));
    }
    ranges.sort_unstable();
    for pair in ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Check::fail("MAIA_SECTION_OVERLAP", "overlapping sections");
        }
    }
    Check::ok()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WcetBound {
    pub bound_ns: u64,
    pub period_ns: u64,
    pub domain: u8, // 0..=4 known domains
    pub flags: u32,
}

/// Validate WCET bound: positive, bounded, utilization <= 1, known domain, proof descriptor
/// presence is validated separately from actual timing proof.
pub fn validate_wcet_bound(w: &WcetBound) -> Check {
    // MaiaIrWcetDomain: UNSPECIFIED=0 ..= ENERGY_MICROJOULES=4.
    if w.domain > 4 {
        return Check::fail("MAIA_WCET_DOMAIN", "unknown WCET domain");
    }
    if w.bound_ns == 0 || w.period_ns == 0 {
        return Check::fail("MAIA_WCET_ZERO", "bound and period must be positive");
    }
    if w.bound_ns > w.period_ns {
        return Check::fail("MAIA_WCET_UTIL", "bound exceeds period (utilization > 1)");
    }
    if w.bound_ns > 10_000_000_000_000 {
        return Check::fail("MAIA_WCET_LIMIT", "WCET bound exceeds sanity ceiling");
    }
    // Proof + measurement flags must be explicitly present for a verified timing claim.
    const FLAG_MEASURED: u32 = 1 << 0;
    const FLAG_PROOF: u32 = 1 << 1;
    if (w.flags & (FLAG_MEASURED | FLAG_PROOF)) != (FLAG_MEASURED | FLAG_PROOF) {
        return Check::fail("MAIA_WCET_UNVERIFIED", "WCET lacks measured+proof flags");
    }
    Check::ok()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PrecisionBound {
    pub kind: u8, // 1..=10 mirrors MaiaIrPrecisionKind
    pub rounding_mode: u8,
    pub overflow_mode: u8,
    pub eps_positive: bool,
    pub max_abs_finite: bool,
}

pub fn validate_precision_bound(p: &PrecisionBound) -> Check {
    if !(1..=10).contains(&p.kind) {
        return Check::fail("MAIA_PRECISION_KIND", "unknown precision kind");
    }
    // MaiaIrRoundingMode 0..=5; MaiaIrOverflowMode 0..=3.
    if p.rounding_mode > 5 || p.overflow_mode > 3 {
        return Check::fail("MAIA_PRECISION_MODE", "unknown rounding/overflow mode");
    }
    if !p.eps_positive || !p.max_abs_finite {
        return Check::fail("MAIA_PRECISION_BOUNDS", "epsilon/range bounds invalid/NaN");
    }
    Check::ok()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ConservationLaw {
    pub kind: u8, // 1..=8
    pub dims: u16,
    pub tolerance_positive: bool,
    pub equation_id_present: bool,
    pub checked_flag: bool,
}

pub fn validate_conservation_law(c: &ConservationLaw) -> Check {
    if !(1..=8).contains(&c.kind) {
        return Check::fail("MAIA_CONSERVATION_KIND", "unknown conservation kind");
    }
    if c.dims == 0 || c.dims > 16 {
        return Check::fail("MAIA_CONSERVATION_DIMS", "dimensionality 1..=16 required");
    }
    if !c.tolerance_positive || !c.equation_id_present {
        return Check::fail("MAIA_CONSERVATION_META", "tolerance/equation metadata invalid");
    }
    if !c.checked_flag {
        return Check::fail("MAIA_CONSERVATION_UNCHECKED", "conservation law not checked");
    }
    Check::ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AirStarkDescriptor {
    pub proof_system: u8, // 1=STARK 2=Air 3=... bounded
    pub field_id: u8,
    pub hash_id: u8,
    pub trace_length: u64,
    pub blowup_factor: u32,
    pub query_count: u32,
    pub proof_digest: Vec<u8>,
    /// Never flipped by descriptor validation; only an actual verifier may set this.
    pub proof_cryptographically_verified: bool,
}

/// Validate a STARK/AIR proof descriptor. Returns descriptor validity only; cryptographic
/// verification is explicitly reported as not performed unless a verifier already set it.
pub fn validate_air_descriptor(d: &AirStarkDescriptor) -> Check {
    // MaiaIrProofSystem 1..=4, MaiaIrProofField 1..=4, MaiaIrProofHash 1..=4.
    if !(1..=4).contains(&d.proof_system)
        || !(1..=4).contains(&d.field_id)
        || !(1..=4).contains(&d.hash_id)
    {
        return Check::fail("MAIA_AIR_HEADER", "unknown proof system/field/hash");
    }
    if d.trace_length < 8 || d.trace_length > (1u64 << 24) || !d.trace_length.is_power_of_two() {
        return Check::fail("MAIA_AIR_TRACE", "trace length must be power of two in 8..=2^24");
    }
    if d.blowup_factor < 2 || d.blowup_factor > 128 || !d.blowup_factor.is_power_of_two() {
        return Check::fail("MAIA_AIR_BLOWUP", "invalid blowup factor");
    }
    if d.query_count == 0 || d.query_count > 1024 {
        return Check::fail("MAIA_AIR_QUERIES", "query count must be 1..=1024");
    }
    if d.proof_digest.len() != 32 {
        return Check::fail("MAIA_AIR_DIGEST", "proof descriptor digest must be 32 bytes");
    }
    if d.proof_cryptographically_verified {
        return Check::fail("MAIA_AIR_FAKE_VERIFY", "descriptor validation cannot self-certify proof verification");
    }
    Check::ok()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RtlLoweringTag {
    pub target: u8, // 1..=6 known targets
    pub reset_kind: u8,
    pub constraints_present: bool,
    pub hardware_gated: bool,
}

pub fn validate_rtl_lowering_tag(t: &RtlLoweringTag) -> Check {
    // MaiaIrRtlTarget 1..=6; MaiaIrRtlResetKind 0..=4.
    if !(1..=6).contains(&t.target) || t.reset_kind > 4 {
        return Check::fail("MAIA_RTL_TARGET", "unknown RTL target/reset kind");
    }
    if !t.constraints_present {
        return Check::fail("MAIA_RTL_CONSTRAINTS", "synthesis constraints required");
    }
    if t.hardware_gated {
        return Check::fail("MAIA_RTL_HARDWARE_GATED", "RTL synthesis/bitstream is hardware-gated; not verified");
    }
    Check::ok()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CapabilityNonInterference {
    pub capability_proof_present: bool,
    pub non_interference_present: bool,
    pub scheduler_model_known: bool,
    pub lane_a_protected: bool,
}

pub fn validate_capability_non_interference(c: &CapabilityNonInterference) -> Check {
    if !c.capability_proof_present || !c.non_interference_present || !c.scheduler_model_known {
        return Check::fail("MAIA_PROOF_MISSING", "capability/non-interference proof metadata required");
    }
    if !c.lane_a_protected {
        return Check::fail("MAIA_LANE_A", "Lane A protection must be proven");
    }
    Check::ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn primary() -> BpPrimaryBlock {
        BpPrimaryBlock {
            version: 7,
            flags: 0,
            crc_type: 2,
            dest_scheme: 1,
            dest_ssp: "node-b".into(),
            source_scheme: 1,
            source_ssp: "node-a".into(),
            report_to_scheme: 1,
            report_to_ssp: "node-a".into(),
            lifetime_ms: 3600_000,
            blocks: vec![BpBlock { block_type: 1, block_number: 1, flags: 0, payload_len: 512, crc_type: 2 }],
        }
    }

    #[test]
    fn bpv7_valid_bundle_and_rejections() {
        let p = primary();
        assert!(validate_bpv7_bundle(&p).ok);
        let mut bad = p.clone();
        bad.version = 6;
        assert!(!validate_bpv7_bundle(&bad).ok);
        let mut bad = p.clone();
        bad.lifetime_ms = 0;
        assert!(!validate_bpv7_bundle(&bad).ok);
        let mut bad = p.clone();
        bad.blocks.clear();
        assert!(!validate_bpv7_bundle(&bad).ok);
        let mut bad = p.clone();
        bad.blocks.push(BpBlock { block_type: 1, block_number: 1, flags: 0, payload_len: 10, crc_type: 2 });
        assert!(!validate_bpv7_bundle(&bad).ok);
        let mut bad = p.clone();
        bad.blocks[0].block_type = 99;
        assert!(!validate_bpv7_bundle(&bad).ok);
        let mut bad = p.clone();
        bad.source_scheme = 77;
        assert!(!validate_bpv7_bundle(&bad).ok);
    }

    #[test]
    fn bpsec_requires_successful_targets_and_unique_refs() {
        let good = vec![BpsecTarget { target_block_number: 1, security_block_number: 2, result: 0, context_id: 1 }];
        assert!(validate_bpsec_targets(&good, true).ok);
        assert!(validate_bpsec_targets(&good, false).ok);
        let failed = vec![BpsecTarget { result: 1, ..good[0] }];
        assert!(!validate_bpsec_targets(&failed, true).ok);
        assert!(!validate_bpsec_targets(&failed, false).ok);
        let dup = vec![good[0], good[0]];
        assert!(!validate_bpsec_targets(&dup, true).ok);
        assert!(!validate_bpsec_targets(&[], true).ok);
        let zero_target = vec![BpsecTarget { target_block_number: 0, ..good[0] }];
        assert!(!validate_bpsec_targets(&zero_target, true).ok);
    }

    #[test]
    fn eat_claims_validation_rejects_expired_debug_and_bad_sizes() {
        let now = 1_700_000_000_000;
        let good = EatClaims {
            iss: "attester-1".into(),
            sub: "node-7".into(),
            nonce: vec![1, 2, 3, 4],
            iat_ms: now - 1000,
            exp_ms: now + 60_000,
            measurement_count: 4,
            debug_status: 0,
            boot_debug_enabled: false,
            intended_use: vec!["operational".into()],
            token_bytes_len: 1024,
        };
        assert!(validate_eat_claims(&good, now).ok);
        assert!(!validate_eat_claims(&good, now + 120_000).ok);
        let mut bad = good.clone();
        bad.boot_debug_enabled = true;
        assert!(!validate_eat_claims(&bad, now).ok);
        let mut bad = good.clone();
        bad.nonce.clear();
        assert!(!validate_eat_claims(&bad, now).ok);
        let mut bad = good.clone();
        bad.exp_ms = bad.iat_ms;
        assert!(!validate_eat_claims(&bad, now).ok);
    }

    #[test]
    fn custody_revocation_epochs_fail_closed_on_rollback_and_loss() {
        let good = CustodyTransfer {
            custody_status: CustodyStatus::Intact,
            revocation: RevocationKind::None,
            revocation_epoch: 0,
            last_seen_epoch: 10,
            offline_epoch: 10,
        };
        assert!(validate_custody_epochs(&good).ok);
        let rollback = CustodyTransfer { offline_epoch: 9, ..good.clone() };
        assert!(!validate_custody_epochs(&rollback).ok);
        let lost = CustodyTransfer { custody_status: CustodyStatus::Lost, ..good.clone() };
        assert!(!validate_custody_epochs(&lost).ok);
        let revoked = CustodyTransfer { revocation: RevocationKind::Compromised, revocation_epoch: 11, ..good.clone() };
        assert!(!validate_custody_epochs(&revoked).ok);
        let future = CustodyTransfer { revocation: RevocationKind::Superseded, revocation_epoch: 10, ..good };
        assert!(validate_custody_epochs(&future).ok);
    }

    #[test]
    fn crdt_apply_is_idempotent_and_bounded() {
        let mut st = CrdtState::default();
        let d = CrdtEnvelope { replica_id: "r1".into(), lamport: 1, operation: 1, payload_len: 16 };
        assert!(apply_crdt_delta(&mut st, &d).ok);
        // Sending same envelope concurrently/again must not double increment or fail.
        assert!(apply_crdt_delta(&mut st, &d).ok);
        assert_eq!(st.generation, 1);
        assert_eq!(st.applied_ids.len(), 1);
        // Out of order older delta is still recorded without lowering last_lamport.
        let old = CrdtEnvelope { replica_id: "r2".into(), lamport: 0, operation: 2, payload_len: 8 };
        assert!(apply_crdt_delta(&mut st, &old).ok);
        assert_eq!(st.last_lamport, 1);
        let bad = CrdtEnvelope { replica_id: "r2".into(), lamport: 2, operation: 99, payload_len: 8 };
        assert!(!apply_crdt_delta(&mut st, &bad).ok);
    }

    #[test]
    fn maia_ext_header_sections_bounds_overlap() {
        let good = MaiaExtHeader {
            abi_version: 1,
            payload_len: 128,
            sections: vec![
                MaiaSectionRef { kind: 1, offset: 0, length: 32 },
                MaiaSectionRef { kind: 7, offset: 32, length: 32 },
            ],
        };
        assert!(validate_maia_ext_header(&good).ok);
        let mut overlap = good.clone();
        overlap.sections[1].offset = 31;
        assert!(!validate_maia_ext_header(&overlap).ok);
        let mut oob = good.clone();
        oob.sections[1].length = 128;
        assert!(!validate_maia_ext_header(&oob).ok);
        let mut bad_kind = good.clone();
        bad_kind.sections[0].kind = 99;
        assert!(!validate_maia_ext_header(&bad_kind).ok);
        let mut bad_ver = good;
        bad_ver.abi_version = 2;
        assert!(!validate_maia_ext_header(&bad_ver).ok);
    }

    #[test]
    fn wcet_precision_conservation_validation() {
        let ok_w = WcetBound { bound_ns: 1000, period_ns: 100_000, domain: 1, flags: 3 };
        assert!(validate_wcet_bound(&ok_w).ok);
        assert!(!validate_wcet_bound(&WcetBound { bound_ns: 200_000, ..ok_w }).ok);
        assert!(!validate_wcet_bound(&WcetBound { flags: 1, ..ok_w }).ok);
        assert!(!validate_wcet_bound(&WcetBound { bound_ns: 0, ..ok_w }).ok);
        assert!(!validate_wcet_bound(&WcetBound { domain: 9, ..ok_w }).ok);

        let ok_p = PrecisionBound { kind: 1, rounding_mode: 0, overflow_mode: 0, eps_positive: true, max_abs_finite: true };
        assert!(validate_precision_bound(&ok_p).ok);
        assert!(validate_precision_bound(&PrecisionBound { rounding_mode: 5, overflow_mode: 3, ..ok_p }).ok);
        assert!(!validate_precision_bound(&PrecisionBound { rounding_mode: 6, ..ok_p }).ok);
        assert!(!validate_precision_bound(&PrecisionBound { overflow_mode: 4, ..ok_p }).ok);
        assert!(!validate_precision_bound(&PrecisionBound { kind: 0, ..ok_p }).ok);
        assert!(!validate_precision_bound(&PrecisionBound { eps_positive: false, ..ok_p }).ok);

        let ok_c = ConservationLaw { kind: 1, dims: 4, tolerance_positive: true, equation_id_present: true, checked_flag: true };
        assert!(validate_conservation_law(&ok_c).ok);
        assert!(!validate_conservation_law(&ConservationLaw { checked_flag: false, ..ok_c }).ok);
        assert!(!validate_conservation_law(&ConservationLaw { dims: 0, ..ok_c }).ok);
        assert!(!validate_conservation_law(&ConservationLaw { kind: 99, ..ok_c }).ok);
    }

    #[test]
    fn air_descriptor_validation_never_self_certifies_proof() {
        let good = AirStarkDescriptor {
            proof_system: 1, field_id: 1, hash_id: 1, trace_length: 1024,
            blowup_factor: 8, query_count: 32, proof_digest: vec![0u8; 32],
            proof_cryptographically_verified: false,
        };
        assert!(validate_air_descriptor(&good).ok);
        let fake = AirStarkDescriptor { proof_cryptographically_verified: true, ..good.clone() };
        assert_eq!(validate_air_descriptor(&fake).code, "MAIA_AIR_FAKE_VERIFY");
        let bad_trace = AirStarkDescriptor { trace_length: 1000, ..good.clone() };
        assert!(!validate_air_descriptor(&bad_trace).ok);
        let bad_blow = AirStarkDescriptor { blowup_factor: 3, ..good.clone() };
        assert!(!validate_air_descriptor(&bad_blow).ok);
        let bad_digest = AirStarkDescriptor { proof_digest: vec![0u8; 31], ..good };
        assert!(!validate_air_descriptor(&bad_digest).ok);
    }

    #[test]
    fn rtl_hardware_gated_and_capability_proofs_fail_closed() {
        let rtl = RtlLoweringTag { target: 1, reset_kind: 0, constraints_present: true, hardware_gated: false };
        assert!(validate_rtl_lowering_tag(&rtl).ok);
        assert!(validate_rtl_lowering_tag(&RtlLoweringTag { reset_kind: 4, ..rtl }).ok);
        assert!(!validate_rtl_lowering_tag(&RtlLoweringTag { reset_kind: 5, ..rtl }).ok);
        assert_eq!(validate_rtl_lowering_tag(&RtlLoweringTag { hardware_gated: true, ..rtl }).code, "MAIA_RTL_HARDWARE_GATED");
        assert!(!validate_rtl_lowering_tag(&RtlLoweringTag { constraints_present: false, ..rtl }).ok);
        let ni = CapabilityNonInterference { capability_proof_present: true, non_interference_present: true, scheduler_model_known: true, lane_a_protected: true };
        assert!(validate_capability_non_interference(&ni).ok);
        assert!(!validate_capability_non_interference(&CapabilityNonInterference { lane_a_protected: false, ..ni }).ok);
        assert!(!validate_capability_non_interference(&CapabilityNonInterference { non_interference_present: false, ..ni }).ok);
    }
}
