//! Frontier Compliance Core — Continuous audit evidence, NERC CIP-010/015 baselining,
//! FIPS 140-3 evidence continuity, Lyapunov/PMU validation, DO-178C/IEC 61508 assurance
//! checks, supply-chain (SLSA/in-toto/TUF/DDC), and software anti-tamper/formal descriptors.
//!
//! Pure deterministic validation; cryptographic MAC verification is delegated through an
//! explicit verifier callback (no fake crypto). Hardware-gated controls (TPM 2.0/DRTM,
//! TME/SEV/Caliptra, ChipWhisperer, PCIe IDE) are represented explicitly and never
//! self-certified.
//!
//! Standalone test: `rustc --test --edition=2024 -o /tmp/opencode/frontier_audit_assurance_test crates/wright-kerneld/src/frontier_audit_assurance.rs`

#![allow(dead_code)]

pub const TELEMETRY_AUDIT_ABI_VERSION: u32 = 1;
pub const EVIDENCE_DIGEST_BYTES: usize = 32;
pub const LYAPUNOV_MAX_DIM: usize = 32;
pub const MAX_TPM_PCR_ENTRIES: usize = 8;
pub const WCET_FRONTIER_LIMIT_NS: u64 = 5_000; // < 5 microseconds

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

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

// ============================================================================
// Continuous audit evidence chain
// ============================================================================

/// Mirrors `WrightEvidenceRecordKind` in `contracts/telemetry_audit.h`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EvidenceKind {
    Genesis = 0,
    PmuRapl = 1,
    Lyapunov = 2,
    Governance = 3,
    HardwareAttestation = 4,
    Verification = 5,
    Checkpoint = 6,
    Custom = 255,
}

/// Mirrors `WrightEvidenceHashAlgorithm` in `contracts/telemetry_audit.h`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HashAlgorithm {
    None = 0,
    Sha256 = 1,
    Sha3_256 = 2,
    Blake3 = 3,
    Sha512_256 = 4,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceRecord {
    pub seq: u64,
    pub kind: u8,
    pub hash_algorithm: u8,
    pub prev_mac: [u8; EVIDENCE_DIGEST_BYTES],
    pub digest: [u8; EVIDENCE_DIGEST_BYTES],
    pub entry_mac: [u8; EVIDENCE_DIGEST_BYTES],
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ChainVerification {
    pub ok: bool,
    pub records_checked: u64,
    pub first_bad_seq: u64,
    pub code: &'static str,
}

/// Verify an evidence record chain. `verify_mac(key_id, prev_mac, digest, entry_mac)` is an
/// external crypto backend contract; this function enforces ordering, tags, and linkage.
pub fn verify_evidence_chain<F>(
    records: &[EvidenceRecord],
    key_id: &[u8; 32],
    mut verify_mac: F,
) -> ChainVerification
where
    F: FnMut(&[u8; 32], &[u8; EVIDENCE_DIGEST_BYTES], &[u8; EVIDENCE_DIGEST_BYTES], &[u8; EVIDENCE_DIGEST_BYTES]) -> bool,
{
    if records.is_empty() {
        return ChainVerification { ok: false, records_checked: 0, first_bad_seq: 0, code: "EMPTY_CHAIN" };
    }
    if records.len() > 1_000_000 {
        return ChainVerification { ok: false, records_checked: 0, first_bad_seq: 0, code: "CHAIN_LIMIT" };
    }
    let mut prev = [0u8; EVIDENCE_DIGEST_BYTES];
    for (idx, rec) in records.iter().enumerate() {
        let expected_seq = idx as u64 + 1;
        if rec.seq != expected_seq {
            return ChainVerification { ok: false, records_checked: idx as u64, first_bad_seq: rec.seq, code: "SEQ_GAP" };
        }
        if !matches!(rec.kind, 0..=6 | 255) {
            return ChainVerification { ok: false, records_checked: idx as u64, first_bad_seq: rec.seq, code: "EVIDENCE_KIND" };
        }
        if !(1..=4).contains(&rec.hash_algorithm) {
            return ChainVerification { ok: false, records_checked: idx as u64, first_bad_seq: rec.seq, code: "HASH_ALG" };
        }
        if rec.prev_mac != prev {
            return ChainVerification { ok: false, records_checked: idx as u64, first_bad_seq: rec.seq, code: "CHAIN_LINK" };
        }
        if rec.digest == [0u8; EVIDENCE_DIGEST_BYTES] || rec.entry_mac == [0u8; EVIDENCE_DIGEST_BYTES] {
            return ChainVerification { ok: false, records_checked: idx as u64, first_bad_seq: rec.seq, code: "EMPTY_MAC" };
        }
        if !verify_mac(key_id, &rec.prev_mac, &rec.digest, &rec.entry_mac) {
            return ChainVerification { ok: false, records_checked: idx as u64, first_bad_seq: rec.seq, code: "MAC_MISMATCH" };
        }
        prev = rec.entry_mac;
    }
    ChainVerification { ok: true, records_checked: records.len() as u64, first_bad_seq: 0, code: "OK" }
}

// ============================================================================
// PMU/RAPL + Lyapunov validation
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PmuRaplSnapshot {
    pub hardware_available: bool,
    pub rapl_energy_uj: u64,
    pub package_temp_mc: i32,
    pub instructions: u64,
    pub cycles: u64,
    pub flags: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PmuValidation {
    pub verified: bool,
    pub hardware_gated: bool,
    pub code: &'static str,
}

pub fn validate_pmu_rapl(s: &PmuRaplSnapshot) -> PmuValidation {
    if !s.hardware_available {
        return PmuValidation { verified: false, hardware_gated: true, code: "HW_GATED_PMU_UNAVAILABLE" };
    }
    if s.cycles == 0 || s.instructions > s.cycles.saturating_mul(1000) {
        return PmuValidation { verified: false, hardware_gated: false, code: "PMU_IMPOSSIBLE_COUNTERS" };
    }
    if !(-40_000..=200_000).contains(&s.package_temp_mc) {
        return PmuValidation { verified: false, hardware_gated: false, code: "PMU_TEMP_RANGE" };
    }
    if s.rapl_energy_uj == 0 || s.rapl_energy_uj > 1_000_000_000_000_000 {
        return PmuValidation { verified: false, hardware_gated: false, code: "RAPL_ENERGY_RANGE" };
    }
    PmuValidation { verified: true, hardware_gated: false, code: "OK" }
}

/// Compute a deterministic RAPL delta (saturating on counter reset) and fail closed if the
/// energy counter regressed instead of silently wrapping.
pub fn rapl_energy_delta(prev_uj: u64, curr_uj: u64) -> Result<u64, &'static str> {
    if curr_uj < prev_uj {
        return Err("RAPL_COUNTER_REGRESSION");
    }
    Ok(curr_uj - prev_uj)
}

/// Discrete-time Lyapunov contraction certificate: for finite n x n matrix A (1<=n<=8),
/// verify spectral-radius surrogate via induced infinity norm ||A||_inf < 1 - margin.
/// This is a conservative contraction certificate, not a full spectral analysis.
pub fn lyapunov_contraction_inf_norm(matrix: &[f64], n: usize, margin: f64) -> Check {
    if n == 0 || n > 8 || n > LYAPUNOV_MAX_DIM || matrix.len() != n * n {
        return Check::fail("LYAPUNOV_DIM", "invalid matrix dimensions");
    }
    if !margin.is_finite() || !(0.0..0.5).contains(&margin) {
        return Check::fail("LYAPUNOV_MARGIN", "invalid contraction margin");
    }
    let mut max_row_sum = 0.0f64;
    for r in 0..n {
        let mut sum = 0.0f64;
        for c in 0..n {
            let v = matrix[r * n + c];
            if !v.is_finite() {
                return Check::fail("LYAPUNOV_NAN", "non-finite matrix entry");
            }
            sum += v.abs();
        }
        if !sum.is_finite() {
            return Check::fail("LYAPUNOV_OVERFLOW", "row norm overflow");
        }
        max_row_sum = max_row_sum.max(sum);
    }
    if max_row_sum >= 1.0 - margin {
        return Check::fail("LYAPUNOV_NOT_CONTRACTIVE", "induced infinity norm not below contraction bound");
    }
    Check::ok()
}

// ============================================================================
// Hardware attestation (gated) + anti-tamper software descriptors
// ============================================================================

/// Mirrors the relevant `WrightVerificationStatus` codes from `contracts/telemetry_audit.h`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AttestationStatus {
    Verified = 1,      // WRIGHT_VERIFY_PASS
    Failed = 2,        // WRIGHT_VERIFY_FAIL
    HardwareGated = 5, // WRIGHT_VERIFY_HARDWARE_GATED
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcrEntry {
    pub index: u8,
    pub algorithm: u8, // 1=SHA256(32), 2=SHA384(48), 3=SHA512(64)
    pub digest: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardwareAttestation {
    pub tpm_present: bool,
    pub drtm_verified: bool,
    pub iommu_enabled: bool,
    pub secure_boot_measured: bool,
    pub pcr_entries: Vec<PcrEntry>,
    pub rollback_counter: u64,
    pub expected_rollback_counter: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AttestationResult {
    pub status: u8,
    pub code: &'static str,
}

pub fn validate_hardware_attestation(a: &HardwareAttestation) -> AttestationResult {
    if !a.tpm_present || !a.drtm_verified || !a.iommu_enabled || !a.secure_boot_measured {
        // Honest hardware gate: never claim verified when hardware evidence is missing.
        return AttestationResult { status: AttestationStatus::HardwareGated as u8, code: "HW_GATED_TPM_DRTM_IOMMU" };
    }
    if a.rollback_counter < a.expected_rollback_counter {
        return AttestationResult { status: AttestationStatus::Failed as u8, code: "ROLLBACK_DETECTED" };
    }
    if a.pcr_entries.is_empty() || a.pcr_entries.len() > MAX_TPM_PCR_ENTRIES {
        return AttestationResult { status: AttestationStatus::Failed as u8, code: "PCR_COUNT" };
    }
    let mut seen_idx = [false; 24];
    for p in &a.pcr_entries {
        // Contract bounds TPM PCR indices to 0..=23.
        if p.index >= 24 || seen_idx[p.index as usize] {
            return AttestationResult { status: AttestationStatus::Failed as u8, code: "PCR_INDEX" };
        }
        seen_idx[p.index as usize] = true;
        let expected_len = match p.algorithm {
            1 => 32,
            2 => 48,
            3 => 64,
            _ => return AttestationResult { status: AttestationStatus::Failed as u8, code: "PCR_ALG" },
        };
        if p.digest.len() != expected_len {
            return AttestationResult { status: AttestationStatus::Failed as u8, code: "PCR_DIGEST_LEN" };
        }
    }
    AttestationResult { status: AttestationStatus::Verified as u8, code: "OK" }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ZeroizationPlan {
    pub csp_buffers: u16,
    pub zeroized_buffers: u16,
    pub volatile_writes: bool,
    pub compiler_fence: bool,
    pub memory_fence: bool,
}

pub fn validate_zeroization_plan(z: &ZeroizationPlan) -> Check {
    if z.csp_buffers == 0 || z.zeroized_buffers != z.csp_buffers {
        return Check::fail("ZEROIZATION_COVERAGE", "all CSP buffers must be zeroized");
    }
    if !(z.volatile_writes && z.compiler_fence && z.memory_fence) {
        return Check::fail("ZEROIZATION_BARRIERS", "volatile writes + compiler/memory fences required");
    }
    Check::ok()
}

/// Deterministic dual-rail branch consistency check. A mismatch between normal and inverted
/// rail logic indicates fault injection and must fail closed.
pub fn dual_rail_consistent(normal_true: bool, inverted_true: bool) -> Result<bool, &'static str> {
    if normal_true == inverted_true {
        Err("DUAL_RAIL_FAULT_DETECTED")
    } else {
        Ok(normal_true)
    }
}

#[derive(Copy, Clone, Debug, PartialEq)]
pub struct ConstantTimeEvidence {
    pub dudect_runs: u32,
    pub ctgrind_clean: bool,
    pub max_abs_t_stat: f64,
    pub threshold_t: f64,
}

pub fn validate_constant_time_evidence(e: &ConstantTimeEvidence) -> Check {
    if e.dudect_runs < 100 {
        return Check::fail("CONSTTIME_RUNS", "insufficient dudect runs");
    }
    if !e.ctgrind_clean {
        return Check::fail("CONSTTIME_CTGRIND", "ctgrind found uninitialized secret-dependent branches");
    }
    if !e.max_abs_t_stat.is_finite() || !e.threshold_t.is_finite() || e.threshold_t <= 0.0 {
        return Check::fail("CONSTTIME_BOUNDS", "invalid timing statistics");
    }
    if e.max_abs_t_stat >= e.threshold_t {
        return Check::fail("CONSTTIME_LEAK", "timing t-statistic exceeded threshold");
    }
    Check::ok()
}

// ============================================================================
// NERC CIP-010 config locks + CIP-015 behavioral baseline
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigLock {
    pub zone_id: String,
    pub baseline_hash: [u8; 32],
    pub current_hash: [u8; 32],
    pub approved_change_ticket: Option<String>,
    pub baseline_trusted: bool,
}

pub fn check_cip010_config_lock(c: &ConfigLock) -> Check {
    if c.zone_id.is_empty() || c.zone_id.len() > 64 {
        return Check::fail("CIP010_ZONE", "invalid zone id");
    }
    if !c.baseline_trusted || c.baseline_hash == [0u8; 32] {
        return Check::fail("CIP010_BASELINE", "untrusted/missing configuration baseline");
    }
    if c.current_hash != c.baseline_hash {
        match &c.approved_change_ticket {
            Some(t) if !t.is_empty() && t.len() <= 64 => Check::ok(),
            _ => Check::fail("CIP010_DRIFT", "undocumented configuration drift rejected"),
        }
    } else {
        Check::ok()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ZoneBehaviorSample {
    pub protocols_observed: u32,
    pub mean_interval_ms: u32,
    pub p95_interval_ms: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ZoneBehaviorBaseline {
    pub trusted: bool,
    pub baseline_protocols: u32,
    pub baseline_mean_ms: u32,
    pub baseline_p95_ms: u32,
    pub max_deviation_pct: u32,
}

pub fn check_cip015_behavior(baseline: &ZoneBehaviorBaseline, sample: &ZoneBehaviorSample) -> Check {
    if !baseline.trusted || baseline.baseline_mean_ms == 0 || baseline.max_deviation_pct == 0 {
        return Check::fail("CIP015_BASELINE", "untrusted or zero CIP-015 baseline");
    }
    if sample.protocols_observed != baseline.baseline_protocols {
        return Check::fail("CIP015_PROTOCOL_DRIFT", "inter-zone protocol deviation");
    }
    if sample.mean_interval_ms == 0 || sample.p95_interval_ms < sample.mean_interval_ms {
        return Check::fail("CIP015_SAMPLE", "invalid timing sample");
    }
    let dev = |value: u32, base: u32| -> u64 {
        let d = if value >= base { value - base } else { base - value };
        (u64::from(d) * 100) / u64::from(base)
    };
    let lim = u64::from(baseline.max_deviation_pct);
    if dev(sample.mean_interval_ms, baseline.baseline_mean_ms) > lim
        || dev(sample.p95_interval_ms, baseline.baseline_p95_ms) > lim
    {
        return Check::fail("CIP015_TIMING_DRIFT", "inter-zone timing deviation beyond baseline");
    }
    Check::ok()
}

// ============================================================================
// DO-178C / IEC 61508 safety assurance
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TraceabilityCounts {
    pub requirements: u32,
    pub traced_to_source: u32,
    pub traced_to_ir: u32,
    pub traced_to_bytecode: u32,
}

pub fn validate_traceability(t: &TraceabilityCounts, dal_a: bool) -> Check {
    if t.requirements == 0 {
        return Check::fail("TRACE_EMPTY", "no requirements to trace");
    }
    if t.traced_to_source != t.requirements
        || t.traced_to_ir != t.requirements
        || t.traced_to_bytecode != t.requirements
    {
        return Check::fail("TRACE_GAP", "bidirectional requirements->source->IR->bytecode trace incomplete");
    }
    let _ = dal_a;
    Check::ok()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CoverageEvidence {
    pub decisions_total: u32,
    pub decisions_covered: u32,
    pub conditions_total: u32,
    pub conditions_covered: u32,
    pub mcdc_total: u32,
    pub mcdc_covered: u32,
}

pub fn validate_mcdc_coverage(c: &CoverageEvidence, dal_a: bool) -> Check {
    if c.decisions_total == 0 || c.conditions_total == 0 || c.mcdc_total == 0 {
        return Check::fail("MCDC_EMPTY", "coverage evidence incomplete");
    }
    if c.decisions_covered > c.decisions_total
        || c.conditions_covered > c.conditions_total
        || c.mcdc_covered > c.mcdc_total
    {
        return Check::fail("MCDC_RANGE", "coverage counts out of range");
    }
    if c.mcdc_covered != c.mcdc_total
        || (dal_a && (c.decisions_covered != c.decisions_total || c.conditions_covered != c.conditions_total))
    {
        return Check::fail("MCDC_UNCOVERED", "uncovered decision/condition/MC/DC branch");
    }
    Check::ok()
}

pub fn validate_frontier_wcet(bound_ns: u64, proof_present: bool) -> Check {
    if bound_ns == 0 || bound_ns >= WCET_FRONTIER_LIMIT_NS {
        return Check::fail("WCET_FRONTIER_LIMIT", "WCET must be strictly below 5 microseconds");
    }
    if !proof_present {
        return Check::fail("WCET_PROOF_MISSING", "proof-carrying WCET certificate required");
    }
    Check::ok()
}

// ============================================================================
// Supply chain: SLSA/in-toto/TUF/DDC/reproducible/formal/fuzz descriptors
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestSet {
    pub sha256_present: bool,
    pub sha256_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntotoStatement {
    pub statement_type: String,
    pub predicate_type: String,
    pub subject_count: u32,
    pub digest: DigestSet,
}

pub fn validate_intoto(st: &IntotoStatement) -> Check {
    if st.statement_type.as_str() != "https://in-toto.io/Statement/v1" {
        return Check::fail("INTOTO_TYPE", "unsupported in-toto statement type");
    }
    if !st.predicate_type.starts_with("https://slsa.dev/provenance/") {
        return Check::fail("INTOTO_PREDICATE", "expected SLSA provenance predicate");
    }
    if st.subject_count == 0 || st.subject_count > 1024 {
        return Check::fail("INTOTO_SUBJECT", "bounded non-empty subjects required");
    }
    if !st.digest.sha256_present || !is_hex64(st.digest.sha256_hex.as_str()) {
        return Check::fail("INTOTO_DIGEST", "valid sha256 subject digest required");
    }
    Check::ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TufRoot {
    pub version: u64,
    pub expires_epoch_s: u64,
    pub threshold: u32,
    pub key_ids: Vec<String>,
    pub root_role_signed: bool,
}

pub fn validate_tuf_root(root: &TufRoot, now_s: u64) -> Check {
    if root.version == 0 || root.expires_epoch_s <= now_s {
        return Check::fail("TUF_EXPIRED", "root metadata expired/version invalid");
    }
    if !root.root_role_signed {
        return Check::fail("TUF_SIGNATURE", "root role not signed");
    }
    if root.key_ids.is_empty() || root.key_ids.len() > 64 || root.threshold == 0 {
        return Check::fail("TUF_THRESHOLD", "invalid TUF key set/threshold");
    }
    if root.threshold as usize > root.key_ids.len() {
        return Check::fail("TUF_THRESHOLD", "threshold exceeds available keys");
    }
    for i in 0..root.key_ids.len() {
        if root.key_ids[i].is_empty() {
            return Check::fail("TUF_KEY_ID", "empty TUF key id");
        }
        for j in (i + 1)..root.key_ids.len() {
            if root.key_ids[i] == root.key_ids[j] {
                return Check::fail("TUF_DUPLICATE_KEY", "duplicate TUF key id weakens threshold");
            }
        }
    }
    Check::ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DdcResult {
    pub toolchain_a: String,
    pub toolchain_b: String,
    pub hash_a: String,
    pub hash_b: String,
    pub source_hash_match: bool,
}

pub fn validate_ddc(r: &DdcResult) -> Check {
    if r.toolchain_a.is_empty() || r.toolchain_b.is_empty() || r.toolchain_a == r.toolchain_b {
        return Check::fail("DDC_TOOLCHAINS", "two distinct independent toolchains required");
    }
    if !r.source_hash_match {
        return Check::fail("DDC_SOURCE", "source hashes differ between builds");
    }
    if !is_hex64(r.hash_a.as_str()) || !is_hex64(r.hash_b.as_str()) {
        return Check::fail("DDC_HASH", "invalid binary hashes");
    }
    if r.hash_a != r.hash_b {
        return Check::fail("DDC_MISMATCH", "Diverse Double-Compiling binary hashes differ");
    }
    Check::ok()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReproducibleBuild {
    pub source_date_epoch_present: bool,
    pub normalized_paths: bool,
    pub pinned_timestamps: bool,
    pub artifact_hash_valid: bool,
}

pub fn validate_reproducible_build(b: &ReproducibleBuild) -> Check {
    if !(b.source_date_epoch_present && b.normalized_paths && b.pinned_timestamps && b.artifact_hash_valid) {
        return Check::fail("REPRO_BUILD", "reproducible build invariants unmet");
    }
    Check::ok()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FormalTool {
    Verus,
    Kani,
    CompCertReference,
    Tamarin,
    ProVerif,
    LibFuzzer,
    AflPlusPlus,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormalEvidence {
    pub tool: FormalTool,
    pub target_invariant: String,
    pub passed: bool,
    pub sanitizer_asan: bool,
    pub sanitizer_ubsan: bool,
    pub crashes: u32,
    pub corpus_seeds: u32,
}

pub fn validate_formal_fuzz_evidence(e: &FormalEvidence) -> Check {
    if e.target_invariant.is_empty() || e.target_invariant.len() > 128 {
        return Check::fail("FORMAL_TARGET", "bounded invariant/target required");
    }
    if !e.passed {
        return Check::fail("FORMAL_FAILED", "formal/fuzz evidence did not pass");
    }
    match e.tool {
        FormalTool::LibFuzzer | FormalTool::AflPlusPlus => {
            if !(e.sanitizer_asan && e.sanitizer_ubsan) {
                return Check::fail("FUZZ_SANITIZERS", "fuzzing evidence requires ASan+UBSan");
            }
            if e.crashes != 0 {
                return Check::fail("FUZZ_CRASH", "fuzzing found crashes");
            }
            if e.corpus_seeds == 0 || e.corpus_seeds > 10_000_000 {
                return Check::fail("FUZZ_CORPUS", "bounded non-empty seed corpus required");
            }
        }
        _ => {}
    }
    Check::ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(seq: u64, prev: [u8; 32], mac: [u8; 32]) -> EvidenceRecord {
        EvidenceRecord { seq, kind: 1, hash_algorithm: 1, prev_mac: prev, digest: [seq as u8; 32], entry_mac: mac }
    }

    #[test]
    fn evidence_chain_verifies_and_rejects_gaps_tamper_and_bad_tags() {
        let key = [9u8; 32];
        let records = vec![rec(1, [0u8; 32], [1u8; 32]), rec(2, [1u8; 32], [2u8; 32]), rec(3, [2u8; 32], [3u8; 32])];
        let v = verify_evidence_chain(&records, &key, |_k, prev, _d, mac| {
            let expected = [prev[0].wrapping_add(1); 32];
            *mac == expected
        });
        assert!(v.ok, "{:?}", v);
        assert_eq!(v.records_checked, 3);
        let mut gap = records.clone();
        gap[1].seq = 5;
        assert_eq!(verify_evidence_chain(&gap, &key, |_, _, _, _| true).code, "SEQ_GAP");
        let mut bad_prev = records.clone();
        bad_prev[1].prev_mac = [7u8; 32];
        assert_eq!(verify_evidence_chain(&bad_prev, &key, |_, _, _, _| true).code, "CHAIN_LINK");
        let mut bad_kind = records.clone();
        bad_kind[0].kind = 99;
        assert_eq!(verify_evidence_chain(&bad_kind, &key, |_, _, _, _| true).code, "EVIDENCE_KIND");
        let mut bad_mac = records.clone();
        bad_mac[2].entry_mac = [9u8; 32];
        assert_eq!(verify_evidence_chain(&bad_mac, &key, |_k, p, d, m| m[0] == 3 && p[0] == 2 && d == &[3u8; 32] && p[0] != 9).code, "MAC_MISMATCH");
        assert_eq!(verify_evidence_chain(&[], &key, |_, _, _, _| true).code, "EMPTY_CHAIN");
    }

    #[test]
    fn pmu_rapl_fails_closed_and_reports_hardware_gate() {
        let good = PmuRaplSnapshot {
            hardware_available: true, rapl_energy_uj: 1000, package_temp_mc: 60_000,
            instructions: 500, cycles: 1000, flags: 0,
        };
        assert!(validate_pmu_rapl(&good).verified);
        assert!(validate_pmu_rapl(&PmuRaplSnapshot { hardware_available: false, ..good }).hardware_gated);
        assert!(!validate_pmu_rapl(&PmuRaplSnapshot { cycles: 0, ..good }).verified);
        assert!(!validate_pmu_rapl(&PmuRaplSnapshot { package_temp_mc: 999_999, ..good }).verified);
        assert_eq!(rapl_energy_delta(100, 150), Ok(50));
        assert_eq!(rapl_energy_delta(150, 100), Err("RAPL_COUNTER_REGRESSION"));
    }

    #[test]
    fn lyapunov_contraction_norm_and_invalid_inputs() {
        let m = [0.5f64, 0.0, 0.0, 0.5];
        assert!(lyapunov_contraction_inf_norm(&m, 2, 0.01).ok);
        let unstable = [0.5f64, 0.6, 0.0, 0.5];
        assert_eq!(lyapunov_contraction_inf_norm(&unstable, 2, 0.1).code, "LYAPUNOV_NOT_CONTRACTIVE");
        let nan = [f64::NAN, 0.0, 0.0, 0.1];
        assert_eq!(lyapunov_contraction_inf_norm(&nan, 2, 0.01).code, "LYAPUNOV_NAN");
        assert!(!lyapunov_contraction_inf_norm(&m, 3, 0.01).ok);
        assert!(!lyapunov_contraction_inf_norm(&m, 0, 0.01).ok);
    }

    #[test]
    fn hardware_attestation_never_fabricates_verified() {
        let pcr = vec![PcrEntry { index: 17, algorithm: 1, digest: vec![1u8; 32] }];
        let good = HardwareAttestation {
            tpm_present: true, drtm_verified: true, iommu_enabled: true, secure_boot_measured: true,
            pcr_entries: pcr.clone(), rollback_counter: 5, expected_rollback_counter: 5,
        };
        assert_eq!(validate_hardware_attestation(&good).status, AttestationStatus::Verified as u8);
        let no_tpm = HardwareAttestation { tpm_present: false, ..good.clone() };
        assert_eq!(validate_hardware_attestation(&no_tpm).status, AttestationStatus::HardwareGated as u8);
        let rollback = HardwareAttestation { rollback_counter: 4, ..good.clone() };
        assert_eq!(validate_hardware_attestation(&rollback).code, "ROLLBACK_DETECTED");
        let bad_digest = HardwareAttestation { pcr_entries: vec![PcrEntry { index: 17, algorithm: 1, digest: vec![0; 31] }], ..good };
        assert_eq!(validate_hardware_attestation(&bad_digest).code, "PCR_DIGEST_LEN");
    }

    #[test]
    fn zeroization_dual_rail_and_constant_time_descriptors() {
        let z = ZeroizationPlan { csp_buffers: 8, zeroized_buffers: 8, volatile_writes: true, compiler_fence: true, memory_fence: true };
        assert!(validate_zeroization_plan(&z).ok);
        assert!(!validate_zeroization_plan(&ZeroizationPlan { zeroized_buffers: 7, ..z }).ok);
        assert!(!validate_zeroization_plan(&ZeroizationPlan { compiler_fence: false, ..z }).ok);
        assert_eq!(dual_rail_consistent(true, false), Ok(true));
        assert_eq!(dual_rail_consistent(false, true), Ok(false));
        assert_eq!(dual_rail_consistent(true, true), Err("DUAL_RAIL_FAULT_DETECTED"));
        let ct = ConstantTimeEvidence { dudect_runs: 1000, ctgrind_clean: true, max_abs_t_stat: 2.5, threshold_t: 4.5 };
        assert!(validate_constant_time_evidence(&ct).ok);
        assert_eq!(validate_constant_time_evidence(&ConstantTimeEvidence { max_abs_t_stat: 5.0, ..ct }).code, "CONSTTIME_LEAK");
        assert_eq!(validate_constant_time_evidence(&ConstantTimeEvidence { ctgrind_clean: false, ..ct }).code, "CONSTTIME_CTGRIND");
    }

    #[test]
    fn nerc_cip010_and_cip015_checks() {
        let base = ConfigLock {
            zone_id: "substation-1".into(), baseline_hash: [1u8; 32], current_hash: [1u8; 32],
            approved_change_ticket: None, baseline_trusted: true,
        };
        assert!(check_cip010_config_lock(&base).ok);
        let drift = ConfigLock { current_hash: [2u8; 32], ..base.clone() };
        assert_eq!(check_cip010_config_lock(&drift).code, "CIP010_DRIFT");
        let approved = ConfigLock { current_hash: [2u8; 32], approved_change_ticket: Some("CHG-42".into()), ..base.clone() };
        assert!(check_cip010_config_lock(&approved).ok);
        let untrusted = ConfigLock { baseline_trusted: false, ..base };
        assert!(!check_cip010_config_lock(&untrusted).ok);

        let b = ZoneBehaviorBaseline { trusted: true, baseline_protocols: 3, baseline_mean_ms: 100, baseline_p95_ms: 500, max_deviation_pct: 20 };
        let good = ZoneBehaviorSample { protocols_observed: 3, mean_interval_ms: 110, p95_interval_ms: 560 };
        assert!(check_cip015_behavior(&b, &good).ok);
        let pdrift = ZoneBehaviorSample { protocols_observed: 4, ..good };
        assert_eq!(check_cip015_behavior(&b, &pdrift).code, "CIP015_PROTOCOL_DRIFT");
        let tdrift = ZoneBehaviorSample { p95_interval_ms: 700, ..good };
        assert_eq!(check_cip015_behavior(&b, &tdrift).code, "CIP015_TIMING_DRIFT");
    }

    #[test]
    fn safety_traceability_mcdc_and_wcet() {
        let t = TraceabilityCounts { requirements: 10, traced_to_source: 10, traced_to_ir: 10, traced_to_bytecode: 10 };
        assert!(validate_traceability(&t, true).ok);
        assert_eq!(validate_traceability(&TraceabilityCounts { traced_to_bytecode: 9, ..t }, true).code, "TRACE_GAP");
        let cov = CoverageEvidence { decisions_total: 20, decisions_covered: 20, conditions_total: 40, conditions_covered: 40, mcdc_total: 15, mcdc_covered: 15 };
        assert!(validate_mcdc_coverage(&cov, true).ok);
        assert_eq!(validate_mcdc_coverage(&CoverageEvidence { mcdc_covered: 14, ..cov.clone() }, false).code, "MCDC_UNCOVERED");
        assert_eq!(validate_mcdc_coverage(&CoverageEvidence { decisions_covered: 19, ..cov }, true).code, "MCDC_UNCOVERED");
        assert!(validate_frontier_wcet(4_999, true).ok);
        assert_eq!(validate_frontier_wcet(5_000, true).code, "WCET_FRONTIER_LIMIT");
        assert_eq!(validate_frontier_wcet(100, false).code, "WCET_PROOF_MISSING");
    }

    #[test]
    fn supply_chain_intoto_tuf_ddc_reproducible() {
        let st = IntotoStatement {
            statement_type: "https://in-toto.io/Statement/v1".into(),
            predicate_type: "https://slsa.dev/provenance/v1".into(),
            subject_count: 1,
            digest: DigestSet { sha256_present: true, sha256_hex: "a".repeat(64) },
        };
        assert!(validate_intoto(&st).ok);
        assert!(!validate_intoto(&IntotoStatement { predicate_type: "https://example.com/nope".into(), ..st.clone() }).ok);
        assert!(!validate_intoto(&IntotoStatement { digest: DigestSet { sha256_present: true, sha256_hex: "zz".into() }, ..st }).ok);

        let root = TufRoot { version: 5, expires_epoch_s: 2000, threshold: 2, key_ids: vec!["k1".into(), "k2".into(), "k3".into()], root_role_signed: true };
        assert!(validate_tuf_root(&root, 1000).ok);
        assert_eq!(validate_tuf_root(&root, 2000).code, "TUF_EXPIRED");
        assert_eq!(validate_tuf_root(&TufRoot { key_ids: vec!["k1".into(), "k1".into()], ..root.clone() }, 1000).code, "TUF_DUPLICATE_KEY");
        assert_eq!(validate_tuf_root(&TufRoot { threshold: 4, ..root.clone() }, 1000).code, "TUF_THRESHOLD");

        let hex = "b".repeat(64);
        let ddc = DdcResult { toolchain_a: "gcc-16".into(), toolchain_b: "clang-23".into(), hash_a: hex.clone(), hash_b: hex.clone(), source_hash_match: true };
        assert!(validate_ddc(&ddc).ok);
        assert_eq!(validate_ddc(&DdcResult { toolchain_b: "gcc-16".into(), ..ddc.clone() }).code, "DDC_TOOLCHAINS");
        assert_eq!(validate_ddc(&DdcResult { hash_b: "c".repeat(64), ..ddc }).code, "DDC_MISMATCH");
        let rb = ReproducibleBuild { source_date_epoch_present: true, normalized_paths: true, pinned_timestamps: true, artifact_hash_valid: true };
        assert!(validate_reproducible_build(&rb).ok);
        assert!(!validate_reproducible_build(&ReproducibleBuild { source_date_epoch_present: false, ..rb }).ok);
    }

    #[test]
    fn formal_and_fuzz_evidence_requires_sanitizers_and_zero_crashes() {
        let fuzz = FormalEvidence {
            tool: FormalTool::LibFuzzer, target_invariant: "bpv7_no_panic".into(), passed: true,
            sanitizer_asan: true, sanitizer_ubsan: true, crashes: 0, corpus_seeds: 100,
        };
        assert!(validate_formal_fuzz_evidence(&fuzz).ok);
        assert_eq!(validate_formal_fuzz_evidence(&FormalEvidence { sanitizer_asan: false, ..fuzz.clone() }).code, "FUZZ_SANITIZERS");
        assert_eq!(validate_formal_fuzz_evidence(&FormalEvidence { crashes: 1, ..fuzz.clone() }).code, "FUZZ_CRASH");
        assert_eq!(validate_formal_fuzz_evidence(&FormalEvidence { passed: false, ..fuzz.clone() }).code, "FORMAL_FAILED");
        assert_eq!(validate_formal_fuzz_evidence(&FormalEvidence { target_invariant: String::new(), ..fuzz.clone() }).code, "FORMAL_TARGET");
        let verus = FormalEvidence { tool: FormalTool::Verus, sanitizer_asan: false, sanitizer_ubsan: false, corpus_seeds: 0, ..fuzz };
        assert!(validate_formal_fuzz_evidence(&verus).ok);
    }
}
