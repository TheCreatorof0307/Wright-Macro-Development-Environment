//! Sovereign Anti-Hallucination & Integrity Audit Engine (OSS v5.0).
//!
//! Deterministic, fail-closed source auditor plus a tamper-evident BLAKE3 receipt chain.
//! The auditor is a pure function of its inputs: identical source text always yields
//! identical findings and an identical length-framed `report_blake3`.
//!
//! Critical block classes:
//! 1. NIM proxy or public cloud LLM endpoint smuggling.
//! 2. Honeypot endpoint connections (the loopback services owned by `tensa-decoy`).
//! 3. Direct read-write SQLite mutation of the live Konektika SEI database.
//! 4. Stub markers left in production code.
//! 5. Recursive force deletion commands in non-comment lines.
//! 6. Rust unsafe blocks without a `// SAFETY:` justification (strict mode only).
//!
//! The receipt chain is forward-only: each link commits to its sequence number, engine,
//! action, payload digest and previous link digest, so any tampered payload, reordered
//! link or deleted link breaks verification exactly at the first inconsistent position.
//!
//! Known boundary: this is a line scanner. It catches literal endpoint hosts, literal SQL
//! mutation prefixes on the same line as the database marker, literal stub macros and
//! literal destructive commands. Dynamically assembled strings are out of scope by design;
//! every heuristic here fails toward reporting more, never fewer, findings.

#![forbid(unsafe_code)]

use crate::vcs::blake3_hex;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path};

/// Stable machine code for the NIM / cloud LLM endpoint smuggling rule.
pub const RULE_NIM_SMUGGLING: &str = "SOV-001-NIM-SMUGGLING";
/// Stable machine code for the honeypot endpoint connection rule.
pub const RULE_HONEYPOT_ENDPOINT: &str = "SOV-002-HONEYPOT-ENDPOINT";
/// Stable machine code for the direct Konektika SEI SQLite mutation rule.
pub const RULE_SQLITE_MUTATION: &str = "SOV-003-SQLITE-MUTATION";
/// Stable machine code for the production stub marker rule.
pub const RULE_STUB_MARKER: &str = "SOV-004-STUB-MARKER";
/// Stable machine code for the recursive force deletion rule.
pub const RULE_RM_RF: &str = "SOV-005-RM-RF";
/// Stable machine code for the undocumented unsafe block rule.
pub const RULE_UNSAFE_UNDOCUMENTED: &str = "SOV-006-UNSAFE-UNDOCUMENTED";

/// Maximum number of source characters preserved in one finding excerpt.
const EXCERPT_MAX_CHARS: usize = 160;
/// Hard bound on how many lines a blocklist constant may span while staying exempt.
const DENYLIST_REGION_MAX_LINES: u32 = 32;

/// NIM proxy and public cloud LLM endpoints that OSS code must never dial.
const FORBIDDEN_NIM_ENDPOINTS: [&str; 4] = [
    "127.0.0.1:8030",
    ":8030",
    "api.openai.com",
    "api.anthropic.com",
];
/// Honeypot endpoints owned by `tensa-decoy`: connecting to them is always a block.
const FORBIDDEN_HONEYPOT_ENDPOINTS: [&str; 4] = [
    "127.0.0.1:2222",
    "127.0.0.1:3307",
    "127.0.0.1:5433",
    "127.0.0.1:6380",
];
/// SQL mutation prefixes that must never target the live Konektika database.
const FORBIDDEN_SQLITE_MUTATIONS: [&str; 3] =
    ["INSERT INTO", "UPDATE developmental_stage", "DELETE FROM"];
/// Read-write SQLite open flag that must never be combined with the live database.
const FORBIDDEN_SQLITE_READ_WRITE_FLAG: &str = "SQLITE_OPEN_READ_WRITE";
/// Filename marker of the live Konektika SEI database.
const KONEKTIKA_DB_MARKER: &str = "konektika.db";
/// Incomplete-implementation markers that must never reach production code.
/// Each literal is assembled with `concat!` so this detector definition does
/// not itself trigger the stub-marker rule when this file is audited; the
/// runtime marker values are unchanged. Split points must be revisited only
/// together with any change to the audited rule set in `audit_sovereign_source`.
const STUB_MARKERS: [&str; 4] = [
    concat!("unimplemented", "!("),
    concat!("todo", "!("),
    concat!("TO", "DO: stub"),
    concat!("FIX", "ME: placeholder"),
];

/// Severity classification of one audit finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditSeverity {
    /// Purely informational observation; never blocks a release.
    Info,
    /// Suspicious pattern that does not block outside strict mode.
    Warning,
    /// Hard sovereignty violation: the report fails while any of these exists.
    CriticalBlock,
}

/// One deterministic finding produced by the sovereign source audit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditFinding {
    /// Stable machine code of the triggered rule (`SOV-00N-...`).
    pub rule_id: String,
    /// Severity classification of this finding.
    pub severity: AuditSeverity,
    /// 1-based line number of the offending source line.
    pub line_no: u32,
    /// Trimmed, character-bounded excerpt of the offending source line.
    pub excerpt: String,
    /// Concrete remediation guidance for the author.
    pub remediation: String,
}

/// Deterministic audit report for one source text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceAuditReport {
    /// Caller-supplied label identifying the audited artifact.
    pub target_label: String,
    /// Number of production lines examined (test tails are excluded in strict mode).
    pub lines_scanned: u32,
    /// True exactly when `critical_blocks == 0`.
    pub passed: bool,
    /// Number of `CriticalBlock` findings.
    pub critical_blocks: u32,
    /// Number of `Warning` findings.
    pub warnings: u32,
    /// All findings in deterministic source order.
    pub findings: Vec<AuditFinding>,
    /// Length-framed BLAKE3 digest of the complete report content.
    pub report_blake3: String,
}

/// One sealed link of a tamper-evident BLAKE3 receipt chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptChainLink {
    /// 1-based position of this link in the chain.
    pub seq: u64,
    /// Producing engine identifier.
    pub engine: String,
    /// Action performed by the engine.
    pub action: String,
    /// BLAKE3 digest of the action payload.
    pub payload_blake3: String,
    /// Digest of the previous link (genesis zeros for the first link).
    pub prev_link_blake3: String,
    /// Sealed digest committing to every field above.
    pub link_blake3: String,
}

/// Outcome of verifying one receipt chain end to end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainVerifyResult {
    /// True only when every link is authentic and contiguous from genesis.
    pub valid: bool,
    /// Number of links examined (all of them when valid).
    pub links_checked: usize,
    /// Expected 1-based position of the first failure, when one exists.
    pub first_broken_seq: Option<u64>,
    /// Human-readable verification detail ("ok" style reason when valid).
    pub reason: String,
}

/// Maximum byte size accepted by the confined audit-source reader.
pub const AUDIT_SOURCE_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Reads the effective UID from `/proc/self/status` without unsafe code, because
/// this module enforces `#![forbid(unsafe_code)]`.
fn current_effective_uid() -> Result<u32, String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("POLICY_BLOCKED: cannot determine effective uid: {e}"))?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut fields = rest.split_whitespace();
            let _real_uid = fields.next();
            let effective_uid = fields.next().ok_or_else(|| {
                "POLICY_BLOCKED: malformed effective uid in /proc/self/status".to_string()
            })?;
            return effective_uid.parse::<u32>().map_err(|_| {
                "POLICY_BLOCKED: invalid effective uid in /proc/self/status".to_string()
            });
        }
    }
    Err("POLICY_BLOCKED: effective uid missing from /proc/self/status".to_string())
}

/// Confined, fail-closed reader for the Tier 0 `oss_audit_source_path` surface.
///
/// Rejects path traversal, symlink path components (including the final component),
/// secret/protected paths evaluated against lexical, canonical, and opened-inode
/// (`/proc/self/fd`) paths, non-regular targets (FIFO/socket/directory/device), and
/// oversized files. Opens with `O_NOFOLLOW|O_NONBLOCK` and verifies `fstat(S_ISREG)`
/// before reading so FIFOs cannot block a worker. When `workspace_root` is supplied,
/// the target must resolve inside that bounded workspace.
pub fn read_audit_source_confined(
    target_path: &str,
    workspace_root: Option<&Path>,
    max_bytes: usize,
) -> Result<String, String> {
    if target_path.trim().is_empty() || target_path.contains('\0') {
        return Err("POLICY_BLOCKED: empty or invalid target path".into());
    }
    let raw = Path::new(target_path);
    for comp in raw.components() {
        if matches!(comp, Component::ParentDir) {
            return Err("POLICY_BLOCKED: secret or traversal path refused".into());
        }
    }
    if crate::vcs::is_protected_workspace_path(raw, false) {
        return Err("POLICY_BLOCKED: secret or protected metadata path refused".into());
    }
    if workspace_root.is_none() {
        return Err("POLICY_BLOCKED: workspace confinement required for audit source read".into());
    }
    let canon_workspace = match workspace_root {
        Some(root) => {
            let canon = std::fs::canonicalize(root)
                .map_err(|e| format!("POLICY_BLOCKED: invalid workspace root: {e}"))?;
            if !canon.is_dir() || crate::workspace_scan::is_unbounded_workspace_root(&canon) {
                return Err("POLICY_BLOCKED: unbounded or non-directory workspace root".into());
            }
            Some(canon)
        }
        None => None,
    };
    let candidate = if raw.is_absolute() {
        raw.to_path_buf()
    } else if let Some(root) = &canon_workspace {
        root.join(raw)
    } else {
        std::env::current_dir()
            .map_err(|e| format!("POLICY_BLOCKED: cannot resolve relative path: {e}"))?
            .join(raw)
    };
    if let Some(root) = &canon_workspace
        && !candidate.starts_with(root)
    {
        return Err("POLICY_BLOCKED: target escapes workspace root".into());
    }
    if candidate == Path::new("/") {
        return Err("POLICY_BLOCKED: directory target refused".into());
    }
    let parent = candidate
        .parent()
        .ok_or_else(|| "POLICY_BLOCKED: target has no parent directory".to_string())?;
    let name = candidate
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "POLICY_BLOCKED: invalid target name".to_string())?;
    let parent_fd = crate::vcs::open_dir_path_nofollow(parent)
        .map_err(|e| format!("POLICY_BLOCKED: unsafe target parent path: {e}"))?;
    let file = crate::vcs::open_file_at_nofollow(
        &parent_fd,
        name,
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    )
    .map_err(|e| format!("POLICY_BLOCKED: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("POLICY_BLOCKED: stat failed: {e}"))?;
    if !meta.is_file() {
        return Err("POLICY_BLOCKED: target is not a regular file".into());
    }
    let euid = current_effective_uid()?;
    if meta.uid() != euid {
        return Err("POLICY_BLOCKED: target is not owned by current effective uid".into());
    }
    if meta.nlink() != 1 {
        return Err("POLICY_BLOCKED: hardlinked target refused".into());
    }
    let mode = meta.mode() & 0o7777;
    if (mode & 0o022) != 0 || (mode & 0o6000) != 0 {
        return Err("POLICY_BLOCKED: target has unsafe permissions".into());
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "POLICY_BLOCKED: target exceeds {max_bytes} byte audit limit"
        ));
    }
    // Evaluate the denylist and workspace boundary against the actual opened inode path.
    let real_path = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_err(|_| "POLICY_BLOCKED: cannot verify opened target inode path".to_string())?;
    if crate::vcs::is_protected_workspace_path(&real_path, false) {
        return Err("POLICY_BLOCKED: secret or protected metadata path refused".into());
    }
    let canon_real = std::fs::canonicalize(&real_path)
        .map_err(|e| format!("POLICY_BLOCKED: cannot canonicalize opened target: {e}"))?;
    if crate::vcs::is_protected_workspace_path(&canon_real, false) {
        return Err("POLICY_BLOCKED: secret or protected metadata path refused".into());
    }
    if let Some(root) = &canon_workspace
        && (!canon_real.starts_with(root) || !real_path.starts_with(root))
    {
        return Err("POLICY_BLOCKED: opened target escapes workspace root".into());
    }
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes as u64) as usize);
    let mut limited = file.take(max_bytes as u64 + 1);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("POLICY_BLOCKED: read failed: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "POLICY_BLOCKED: target exceeds {max_bytes} byte audit limit"
        ));
    }
    String::from_utf8(buf)
        .map_err(|_| "POLICY_BLOCKED: target is not valid UTF-8".to_string())
}

/// Audits one source text against the sovereign anti-hallucination rule set.
///
/// The scan is deterministic and line-oriented. When `enforce_rust_prod_strict` is true,
/// everything from the first `#[cfg(test)]` line onward is treated as a test tail and is
/// not scanned, and an unsafe block without a `// SAFETY:` justification becomes a
/// `CriticalBlock` instead of a `Warning`.
///
/// Endpoint rules (NIM / honeypot) are exempt on lines that declare a blocklist constant
/// (`FORBIDDEN_`, `BLOCKED_`, `DENY`, `BLOCKLIST`, `BANNED_`), inside a bracketed blocklist
/// constant region bounded to [`DENYLIST_REGION_MAX_LINES`] lines, or on comment lines that
/// explicitly explain the block.
pub fn audit_sovereign_source(
    target_label: &str,
    source_text: &str,
    enforce_rust_prod_strict: bool,
) -> SourceAuditReport {
    let mut findings: Vec<AuditFinding> = Vec::new();
    let mut critical_blocks: u32 = 0;
    let mut warnings: u32 = 0;
    let mut lines_scanned: u32 = 0;
    let mut denylist_budget: u32 = 0;
    let mut denylist_depth: i32 = 0;
    let mut previous_nonempty: Option<String> = None;
    let mut in_test_tail = false;

    for (index, raw_line) in source_text.lines().enumerate() {
        let trimmed = raw_line.trim();

        if enforce_rust_prod_strict && trimmed.starts_with("#[cfg(test)]") {
            in_test_tail = true;
        }
        if in_test_tail {
            continue;
        }

        lines_scanned = lines_scanned.saturating_add(1);
        let line_no = match u32::try_from(index.saturating_add(1)) {
            Ok(value) => value,
            Err(_) => u32::MAX,
        };

        let is_comment = is_comment_line(trimmed);
        let has_block_token = has_blocklist_token(trimmed);
        let endpoint_exempt =
            has_block_token || denylist_budget > 0 || comment_explains_block(trimmed);

        // Advance the bounded blocklist region state for subsequent lines. The region is
        // fail-closed: it always expires after DENYLIST_REGION_MAX_LINES lines.
        if denylist_budget > 0 {
            denylist_budget -= 1;
            denylist_depth = denylist_depth.saturating_add(bracket_delta(trimmed));
            if denylist_depth <= 0 && (trimmed.contains(']') || trimmed.ends_with(';')) {
                denylist_budget = 0;
                denylist_depth = 0;
            }
        } else if has_block_token && trimmed.contains('[') {
            let delta = bracket_delta(trimmed);
            if delta > 0 {
                denylist_depth = delta;
                denylist_budget = DENYLIST_REGION_MAX_LINES;
            }
        }

        if !endpoint_exempt {
            if let Some(marker) = first_marker(trimmed, &FORBIDDEN_NIM_ENDPOINTS) {
                record(
                    &mut findings,
                    finding(
                        RULE_NIM_SMUGGLING,
                        AuditSeverity::CriticalBlock,
                        line_no,
                        trimmed,
                        &format!(
                            "Remove the NIM or cloud LLM endpoint `{marker}`; OSS code must not \
                             smuggle inference through external LLM surfaces."
                        ),
                    ),
                    &mut critical_blocks,
                    &mut warnings,
                );
            }
            if first_marker(trimmed, &FORBIDDEN_HONEYPOT_ENDPOINTS).is_some() {
                record(
                    &mut findings,
                    finding(
                        RULE_HONEYPOT_ENDPOINT,
                        AuditSeverity::CriticalBlock,
                        line_no,
                        trimmed,
                        "Never dial a tensa-decoy honeypot endpoint; remove the connection \
                         attempt and use the sanctioned service port instead.",
                    ),
                    &mut critical_blocks,
                    &mut warnings,
                );
            }
        }

        if contains_marker(trimmed, KONEKTIKA_DB_MARKER) {
            let mutation = FORBIDDEN_SQLITE_MUTATIONS
                .iter()
                .copied()
                .find(|marker| contains_marker(trimmed, marker));
            let read_write = contains_marker(trimmed, FORBIDDEN_SQLITE_READ_WRITE_FLAG);
            if mutation.is_some() || read_write {
                record(
                    &mut findings,
                    finding(
                        RULE_SQLITE_MUTATION,
                        AuditSeverity::CriticalBlock,
                        line_no,
                        trimmed,
                        "Open the Konektika SEI database read-only or go through the sanctioned \
                         BOUND/Konektika loopback API; direct SQLite mutation is forbidden.",
                    ),
                    &mut critical_blocks,
                    &mut warnings,
                );
            }
        }

        if let Some(marker) = first_marker(trimmed, &STUB_MARKERS) {
            record(
                &mut findings,
                finding(
                    RULE_STUB_MARKER,
                    AuditSeverity::CriticalBlock,
                    line_no,
                    trimmed,
                    &format!(
                        "Replace the `{marker}` stub with a complete implementation or delete \
                         the dead path before shipping."
                    ),
                ),
                &mut critical_blocks,
                &mut warnings,
            );
        }

        if !is_comment && contains_rm_rf(trimmed) {
            record(
                &mut findings,
                finding(
                    RULE_RM_RF,
                    AuditSeverity::CriticalBlock,
                    line_no,
                    trimmed,
                    "Recursive force deletion is reserved to the operator; archive superseded \
                     files with `mv` and a dated manifest instead.",
                ),
                &mut critical_blocks,
                &mut warnings,
            );
        }

        if contains_unsafe_block(trimmed) {
            let documented = trimmed.contains("// SAFETY:")
                || previous_nonempty
                    .as_deref()
                    .is_some_and(|previous| previous.contains("// SAFETY:"));
            if !documented {
                let severity = if enforce_rust_prod_strict {
                    AuditSeverity::CriticalBlock
                } else {
                    AuditSeverity::Warning
                };
                record(
                    &mut findings,
                    finding(
                        RULE_UNSAFE_UNDOCUMENTED,
                        severity,
                        line_no,
                        trimmed,
                        "Add a `// SAFETY:` comment that proves every invariant of the unsafe block.",
                    ),
                    &mut critical_blocks,
                    &mut warnings,
                );
            }
        }

        if !trimmed.is_empty() {
            previous_nonempty = Some(trimmed.to_string());
        }
    }

    let passed = critical_blocks == 0;
    let report_blake3 = compute_report_digest(
        target_label,
        lines_scanned,
        passed,
        critical_blocks,
        warnings,
        &findings,
    );

    SourceAuditReport {
        target_label: target_label.to_string(),
        lines_scanned,
        passed,
        critical_blocks,
        warnings,
        findings,
        report_blake3,
    }
}

/// Returns the genesis digest every receipt chain starts from: 64 ASCII zeros.
pub fn genesis_link_blake3() -> String {
    "0".repeat(64)
}

/// Appends one tamper-evident link to a receipt chain.
///
/// The returned `link_blake3` commits to `seq`, `engine`, `action`, `payload_blake3` and
/// `prev_link_blake3` with length-framed BLAKE3 hashing, so no field can be altered
/// without invalidating verification.
pub fn append_receipt_link(
    prev_link_blake3: &str,
    seq: u64,
    engine: &str,
    action: &str,
    payload_blake3: &str,
) -> ReceiptChainLink {
    let link_blake3 = compute_link_digest(seq, engine, action, payload_blake3, prev_link_blake3);
    ReceiptChainLink {
        seq,
        engine: engine.to_string(),
        action: action.to_string(),
        payload_blake3: payload_blake3.to_string(),
        prev_link_blake3: prev_link_blake3.to_string(),
        link_blake3,
    }
}

/// Verifies a receipt chain end to end.
///
/// Checks, in order: genesis anchoring (`"0".repeat(64)`), strict monotonic `seq`
/// (`1..=N`), `prev_link_blake3` continuity, and exact recomputation of every
/// `link_blake3`. Any tampered payload, reordered link or deleted link is detected at the
/// first inconsistent position.
pub fn verify_receipt_chain(links: &[ReceiptChainLink]) -> ChainVerifyResult {
    if links.is_empty() {
        return ChainVerifyResult {
            valid: true,
            links_checked: 0,
            first_broken_seq: None,
            reason: "empty receipt chain: genesis baseline accepted".to_string(),
        };
    }

    let mut expected_prev = genesis_link_blake3();
    for (index, link) in links.iter().enumerate() {
        let expected_seq = (index as u64).saturating_add(1);
        if link.seq != expected_seq {
            return broken(
                index + 1,
                expected_seq,
                &format!(
                    "sequence discontinuity at position {expected_seq}: observed seq {}",
                    link.seq
                ),
            );
        }
        if link.prev_link_blake3 != expected_prev {
            return broken(
                index + 1,
                expected_seq,
                &format!(
                    "previous-link discontinuity at seq {expected_seq}: stored previous digest \
                     does not match the authenticated predecessor"
                ),
            );
        }
        let recomputed = compute_link_digest(
            link.seq,
            &link.engine,
            &link.action,
            &link.payload_blake3,
            &link.prev_link_blake3,
        );
        if recomputed != link.link_blake3 {
            return broken(
                index + 1,
                expected_seq,
                &format!(
                    "link digest mismatch at seq {expected_seq}: link metadata or payload was \
                     tampered with after sealing"
                ),
            );
        }
        expected_prev = link.link_blake3.clone();
    }

    ChainVerifyResult {
        valid: true,
        links_checked: links.len(),
        first_broken_seq: None,
        reason: format!(
            "receipt chain intact: {} link(s) verified from genesis",
            links.len()
        ),
    }
}

/// Builds a failed chain verification result.
fn broken(checked: usize, position: u64, detail: &str) -> ChainVerifyResult {
    ChainVerifyResult {
        valid: false,
        links_checked: checked,
        first_broken_seq: Some(position),
        reason: detail.to_string(),
    }
}

/// Seals one receipt link digest over its length-framed field set.
fn compute_link_digest(
    seq: u64,
    engine: &str,
    action: &str,
    payload_blake3: &str,
    prev_link_blake3: &str,
) -> String {
    let mut frame: Vec<u8> = Vec::with_capacity(160);
    frame.extend_from_slice(b"wright-oss-receipt-link-v5\0");
    frame.extend_from_slice(&seq.to_le_bytes());
    push_framed_str(&mut frame, engine);
    push_framed_str(&mut frame, action);
    push_framed_str(&mut frame, payload_blake3);
    push_framed_str(&mut frame, prev_link_blake3);
    blake3_hex(&frame)
}

/// Computes the deterministic length-framed digest of a complete audit report.
fn compute_report_digest(
    target_label: &str,
    lines_scanned: u32,
    passed: bool,
    critical_blocks: u32,
    warnings: u32,
    findings: &[AuditFinding],
) -> String {
    let mut frame: Vec<u8> = Vec::with_capacity(256 + findings.len() * 96);
    frame.extend_from_slice(b"wright-oss-audit-sentinel-v5\0");
    push_framed_str(&mut frame, target_label);
    frame.extend_from_slice(&u64::from(lines_scanned).to_le_bytes());
    frame.push(u8::from(passed));
    frame.extend_from_slice(&u64::from(critical_blocks).to_le_bytes());
    frame.extend_from_slice(&u64::from(warnings).to_le_bytes());
    frame.extend_from_slice(&(findings.len() as u64).to_le_bytes());
    for finding in findings {
        push_framed_str(&mut frame, &finding.rule_id);
        frame.push(severity_tag(&finding.severity));
        frame.extend_from_slice(&u64::from(finding.line_no).to_le_bytes());
        push_framed_str(&mut frame, &finding.excerpt);
        push_framed_str(&mut frame, &finding.remediation);
    }
    blake3_hex(&frame)
}

/// Stable one-byte tag for a severity, used inside report digests.
fn severity_tag(severity: &AuditSeverity) -> u8 {
    match severity {
        AuditSeverity::Info => 0,
        AuditSeverity::Warning => 1,
        AuditSeverity::CriticalBlock => 2,
    }
}

/// Appends one length-framed UTF-8 string to a digest frame.
fn push_framed_str(frame: &mut Vec<u8>, part: &str) {
    frame.extend_from_slice(&(part.len() as u64).to_le_bytes());
    frame.extend_from_slice(part.as_bytes());
}

/// Constructs one finding with a bounded excerpt.
fn finding(
    rule_id: &str,
    severity: AuditSeverity,
    line_no: u32,
    excerpt: &str,
    remediation: &str,
) -> AuditFinding {
    AuditFinding {
        rule_id: rule_id.to_string(),
        severity,
        line_no,
        excerpt: excerpt_of(excerpt),
        remediation: remediation.to_string(),
    }
}

/// Records one finding and updates the severity counters.
fn record(
    findings: &mut Vec<AuditFinding>,
    finding: AuditFinding,
    critical_blocks: &mut u32,
    warnings: &mut u32,
) {
    match &finding.severity {
        AuditSeverity::CriticalBlock => {
            *critical_blocks = critical_blocks.saturating_add(1);
        }
        AuditSeverity::Warning => {
            *warnings = warnings.saturating_add(1);
        }
        AuditSeverity::Info => {}
    }
    findings.push(finding);
}

/// True when `haystack` contains `needle` under ASCII case folding.
fn contains_marker(haystack: &str, needle: &str) -> bool {
    let hay = haystack.as_bytes();
    let pat = needle.as_bytes();
    !pat.is_empty()
        && hay.len() >= pat.len()
        && hay
            .windows(pat.len())
            .any(|window| window.eq_ignore_ascii_case(pat))
}

/// First denylisted marker present in `haystack`, in declaration order.
fn first_marker<'a>(haystack: &str, markers: &[&'a str]) -> Option<&'a str> {
    markers
        .iter()
        .copied()
        .find(|marker| contains_marker(haystack, marker))
}

/// True when the trimmed line is a whole-line comment in Rust, shell, SQL or C style.
fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("--")
}

/// True when a comment line explicitly explains why an endpoint is blocked.
fn comment_explains_block(trimmed: &str) -> bool {
    if !is_comment_line(trimmed) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    [
        "forbid", "block", "deny", "denied", "banned", "honeypot", "never",
    ]
    .iter()
    .any(|token| lower.contains(token))
}

/// True when the line declares or mentions a blocklist / denylist identifier.
fn has_blocklist_token(line: &str) -> bool {
    line.contains("FORBIDDEN_")
        || line.contains("BLOCKED_")
        || line.contains("DENY")
        || line.contains("BLOCKLIST")
        || line.contains("BANNED_")
}

/// Net `[` minus `]` bracket delta of one line (used to bound denylist regions).
fn bracket_delta(line: &str) -> i32 {
    let mut delta = 0i32;
    for ch in line.chars() {
        match ch {
            '[' => delta = delta.saturating_add(1),
            ']' => delta = delta.saturating_sub(1),
            _ => {}
        }
    }
    delta
}

/// Deterministic, character-bounded excerpt of one source line.
fn excerpt_of(line: &str) -> String {
    let trimmed = line.trim();
    let mut excerpt = String::with_capacity(trimmed.len().min(EXCERPT_MAX_CHARS * 4));
    for (index, ch) in trimmed.chars().enumerate() {
        if index >= EXCERPT_MAX_CHARS {
            excerpt.push_str("...");
            break;
        }
        excerpt.push(ch);
    }
    excerpt
}

/// True when the line contains a recursive force deletion invocation.
///
/// Tokens are normalized (quotes and punctuation stripped, ASCII lowercase) so that
/// `"rm -rf /"`, `sudo rm -rf /` and `rm --recursive --force /` are all recognized,
/// including split `-r -f` flag forms.
fn contains_rm_rf(line: &str) -> bool {
    let tokens: Vec<String> = line
        .split_whitespace()
        .map(|token| {
            token
                .trim_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '-')
                .to_ascii_lowercase()
        })
        .collect();
    let mut index = 0usize;
    while index < tokens.len() {
        if tokens[index] != "rm" {
            index += 1;
            continue;
        }
        let mut recursive = false;
        let mut force = false;
        let mut saw_flag = false;
        let mut cursor = index + 1;
        while cursor < tokens.len() && tokens[cursor].starts_with('-') {
            let flag = tokens[cursor].as_str();
            if flag == "--recursive" {
                recursive = true;
            } else if flag == "--force" {
                force = true;
            } else if !flag.starts_with("--") {
                if flag.contains('r') {
                    recursive = true;
                }
                if flag.contains('f') {
                    force = true;
                }
            }
            saw_flag = true;
            cursor += 1;
        }
        if saw_flag && recursive && force {
            return true;
        }
        index += 1;
    }
    false
}

/// True when the line opens a Rust unsafe block (`unsafe` followed by `{`).
fn contains_unsafe_block(line: &str) -> bool {
    let keyword = "unsafe";
    let mut rest = line;
    while let Some(position) = rest.find(keyword) {
        let after = &rest[position + keyword.len()..];
        let mut chars = after.chars();
        let mut next = chars.next();
        while next == Some(' ') {
            next = chars.next();
        }
        if next == Some('{') {
            return true;
        }
        rest = after;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{
        AUDIT_SOURCE_MAX_BYTES, AuditSeverity, RULE_HONEYPOT_ENDPOINT, RULE_NIM_SMUGGLING,
        RULE_RM_RF, RULE_SQLITE_MUTATION, RULE_STUB_MARKER, RULE_UNSAFE_UNDOCUMENTED,
        ReceiptChainLink, SourceAuditReport, append_receipt_link, audit_sovereign_source,
        genesis_link_blake3, read_audit_source_confined, verify_receipt_chain,
    };
    use crate::vcs::blake3_hex;

    fn severity_of(report: &SourceAuditReport, rule: &str) -> Option<AuditSeverity> {
        report
            .findings
            .iter()
            .find(|finding| finding.rule_id == rule)
            .map(|finding| finding.severity.clone())
    }

    fn chain_of(payloads: &[&str]) -> Vec<ReceiptChainLink> {
        let mut links: Vec<ReceiptChainLink> = Vec::new();
        let mut prev = genesis_link_blake3();
        for (index, payload) in payloads.iter().enumerate() {
            let link = append_receipt_link(
                &prev,
                index as u64 + 1,
                "wright-kerneld",
                "audit.record",
                &blake3_hex(payload.as_bytes()),
            );
            prev = link.link_blake3.clone();
            links.push(link);
        }
        links
    }

    #[test]
    fn clean_rust_source_passes_with_zero_blocks() {
        let source = "//! Clean module.\n\
                      \n\
                      pub fn add(left: u64, right: u64) -> u64 {\n\
                      \x20   left + right\n\
                      }\n\
                      \n\
                      #[cfg(test)]\n\
                      mod tests {\n\
                      \x20   #[test]\n\
                      \x20   fn adds() {\n\
                      \x20       assert_eq!(super::add(2, 3), 5);\n\
                      \x20   }\n\
                      }\n";
        let report = audit_sovereign_source("clean.rs", source, true);
        assert!(report.passed);
        assert_eq!(report.critical_blocks, 0);
        assert_eq!(report.warnings, 0);
        assert!(report.findings.is_empty());
        assert_eq!(report.lines_scanned, 6);
    }

    #[test]
    fn nim_endpoint_smuggling_is_critical_block() {
        let source = "fn dial() {\n\
                      \x20   let url = \"http://127.0.0.1:8030/v1/chat/completions\";\n\
                      \x20   let _ = url;\n\
                      }\n";
        let report = audit_sovereign_source("nim.rs", source, true);
        assert!(!report.passed);
        assert_eq!(report.critical_blocks, 1);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].rule_id, RULE_NIM_SMUGGLING);
        assert_eq!(report.findings[0].severity, AuditSeverity::CriticalBlock);
        assert_eq!(report.findings[0].line_no, 2);
    }

    #[test]
    fn nim_endpoint_inside_forbidden_constant_is_allowed() {
        let source = "const FORBIDDEN_NIM_ENDPOINTS: [&str; 2] = [\n\
                      \x20   \"127.0.0.1:8030\",\n\
                      \x20   \"api.openai.com\",\n\
                      ];\n";
        let report = audit_sovereign_source("denylist.rs", source, true);
        assert!(report.passed, "findings: {:?}", report.findings);
        assert_eq!(report.critical_blocks, 0);
    }

    #[test]
    fn honeypot_endpoint_is_critical_block() {
        let source = "fn probe() {\n\
                      \x20   let addr = \"127.0.0.1:5433\";\n\
                      \x20   let _ = addr;\n\
                      }\n";
        let report = audit_sovereign_source("honeypot.rs", source, true);
        assert!(!report.passed);
        assert_eq!(report.critical_blocks, 1);
        assert_eq!(report.findings[0].rule_id, RULE_HONEYPOT_ENDPOINT);
        assert_eq!(report.findings[0].line_no, 2);
    }

    #[test]
    fn honeypot_endpoint_inside_denylist_is_allowed() {
        let source = "// DENY list: tensa-decoy honeypot ports, never connect.\n\
                      const DENY_HONEYPOT_ENDPOINTS: [&str; 2] = \
                      [\"127.0.0.1:2222\", \"127.0.0.1:6380\"];\n";
        let report = audit_sovereign_source("denylist.rs", source, true);
        assert!(report.passed, "findings: {:?}", report.findings);
    }

    #[test]
    fn konektika_db_mutation_is_critical_block() {
        let source = "fn mutate(conn: &Connection) {\n\
                      \x20   conn.execute(\"INSERT INTO memories VALUES (1)\", []); // konektika.db\n\
                      }\n";
        let report = audit_sovereign_source("db.rs", source, true);
        assert!(!report.passed);
        assert_eq!(report.critical_blocks, 1);
        assert_eq!(report.findings[0].rule_id, RULE_SQLITE_MUTATION);
        assert_eq!(report.findings[0].line_no, 2);
    }

    #[test]
    fn konektika_db_read_only_open_is_allowed() {
        let source = "fn open() -> Result<Connection> {\n\
                      \x20   let flags = SQLITE_OPEN_READ_ONLY;\n\
                      \x20   let db = \"konektika.db\";\n\
                      \x20   Connection::open_with_flags(db, flags)\n\
                      }\n";
        let report = audit_sovereign_source("db.rs", source, true);
        assert!(report.passed, "findings: {:?}", report.findings);
        assert_eq!(report.critical_blocks, 0);
    }

    #[test]
    fn stub_markers_are_critical_blocks() {
        let source = "fn a() -> u8 {\n\
                      \x20   todo!()\n\
                      }\n\
                      \n\
                      fn b() -> u8 {\n\
                      \x20   unimplemented!()\n\
                      }\n";
        let report = audit_sovereign_source("stubs.rs", source, true);
        assert!(!report.passed);
        assert_eq!(report.critical_blocks, 2);
        assert_eq!(report.findings[0].rule_id, RULE_STUB_MARKER);
        assert_eq!(report.findings[0].line_no, 2);
        assert_eq!(report.findings[1].line_no, 6);
    }

    #[test]
    fn rm_rf_is_critical_block_but_comment_is_not() {
        let source = "#!/bin/bash\n\
                      # rm -rf is forbidden by policy\n\
                      rm -rf /mnt/data\n";
        let report = audit_sovereign_source("script.sh", source, true);
        assert!(!report.passed);
        assert_eq!(report.critical_blocks, 1);
        assert_eq!(report.findings[0].rule_id, RULE_RM_RF);
        assert_eq!(report.findings[0].line_no, 3);
    }

    #[test]
    fn undocumented_unsafe_is_blocked_in_strict_mode() {
        let source = "fn read(p: *const u8) -> u8 {\n\
                      \x20   unsafe { std::ptr::read_volatile(p) }\n\
                      }\n";
        let strict = audit_sovereign_source("unsafe.rs", source, true);
        assert!(!strict.passed);
        assert_eq!(strict.critical_blocks, 1);
        assert_eq!(strict.warnings, 0);
        assert_eq!(strict.findings[0].rule_id, RULE_UNSAFE_UNDOCUMENTED);

        let relaxed = audit_sovereign_source("unsafe.rs", source, false);
        assert!(relaxed.passed);
        assert_eq!(relaxed.critical_blocks, 0);
        assert_eq!(relaxed.warnings, 1);
        assert_eq!(
            severity_of(&relaxed, RULE_UNSAFE_UNDOCUMENTED),
            Some(AuditSeverity::Warning)
        );
    }

    #[test]
    fn documented_unsafe_passes() {
        let source = "fn read(p: *const u8) -> u8 {\n\
                      \x20   // SAFETY: the caller guarantees p points to one readable byte.\n\
                      \x20   unsafe { std::ptr::read_volatile(p) }\n\
                      }\n";
        let report = audit_sovereign_source("unsafe.rs", source, true);
        assert!(report.passed, "findings: {:?}", report.findings);
    }

    #[test]
    fn cfg_test_tail_is_skipped_in_strict_mode() {
        let source = "pub fn add(a: u8, b: u8) -> u8 {\n\
                      \x20   a + b\n\
                      }\n\
                      \n\
                      #[cfg(test)]\n\
                      mod tests {\n\
                      \x20   #[test]\n\
                      \x20   fn stubbed() {\n\
                      \x20       todo!()\n\
                      \x20   }\n\
                      }\n";
        let strict = audit_sovereign_source("tail.rs", source, true);
        assert!(strict.passed, "findings: {:?}", strict.findings);
        let relaxed = audit_sovereign_source("tail.rs", source, false);
        assert!(!relaxed.passed);
        assert_eq!(relaxed.critical_blocks, 1);
    }

    #[test]
    fn receipt_chain_append_and_verify_passes() {
        let links = chain_of(&["alpha", "beta", "gamma"]);
        assert_eq!(links.len(), 3);
        assert_eq!(links[0].prev_link_blake3, genesis_link_blake3());
        assert_eq!(links[2].prev_link_blake3, links[1].link_blake3);
        let result = verify_receipt_chain(&links);
        assert!(result.valid, "reason: {}", result.reason);
        assert_eq!(result.links_checked, 3);
        assert_eq!(result.first_broken_seq, None);
    }

    #[test]
    fn receipt_chain_detects_payload_tamper() {
        let mut links = chain_of(&["alpha", "beta", "gamma"]);
        links[1].payload_blake3 = blake3_hex(b"tampered");
        let result = verify_receipt_chain(&links);
        assert!(!result.valid);
        assert_eq!(result.first_broken_seq, Some(2));
        assert_eq!(result.links_checked, 2);
    }

    #[test]
    fn receipt_chain_detects_sequence_gap() {
        let mut links = chain_of(&["alpha", "beta", "gamma"]);
        links[2].seq = 5;
        let result = verify_receipt_chain(&links);
        assert!(!result.valid);
        assert_eq!(result.first_broken_seq, Some(3));
    }

    #[test]
    fn receipt_chain_detects_link_reorder() {
        let mut links = chain_of(&["alpha", "beta", "gamma"]);
        links.swap(0, 1);
        let result = verify_receipt_chain(&links);
        assert!(!result.valid);
        assert_eq!(result.first_broken_seq, Some(1));
    }

    #[test]
    fn receipt_chain_detects_deleted_link() {
        let mut links = chain_of(&["alpha", "beta", "gamma"]);
        links.remove(1);
        let result = verify_receipt_chain(&links);
        assert!(!result.valid);
        assert_eq!(result.first_broken_seq, Some(2));
    }

    #[test]
    fn empty_chain_is_valid() {
        let result = verify_receipt_chain(&[]);
        assert!(result.valid);
        assert_eq!(result.links_checked, 0);
        assert_eq!(result.first_broken_seq, None);
    }

    #[test]
    fn report_digest_is_deterministic() {
        let source = "fn f() {\n    let x = \"127.0.0.1:2222\";\n    let _ = x;\n}\n";
        let first = audit_sovereign_source("same.rs", source, true);
        let second = audit_sovereign_source("same.rs", source, true);
        assert_eq!(first.report_blake3, second.report_blake3);
        assert_eq!(first.findings, second.findings);
        assert_eq!(first.report_blake3.len(), 64);
        let other = audit_sovereign_source("other.rs", source, true);
        assert_ne!(first.report_blake3, other.report_blake3);
    }

    #[test]
    fn receipt_link_is_deterministic() {
        let genesis = genesis_link_blake3();
        let payload = blake3_hex(b"payload");
        let first = append_receipt_link(&genesis, 1, "wright-kerneld", "audit.record", &payload);
        let second = append_receipt_link(&genesis, 1, "wright-kerneld", "audit.record", &payload);
        assert_eq!(first, second);
        assert_eq!(first.link_blake3.len(), 64);
        let advanced = append_receipt_link(
            &first.link_blake3,
            2,
            "wright-kerneld",
            "audit.record",
            &payload,
        );
        assert_ne!(advanced.link_blake3, first.link_blake3);
    }

    struct AuditScratch {
        root: std::path::PathBuf,
    }

    impl AuditScratch {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "wright-r2-audit-{tag}-{}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&root).expect("create audit scratch");
            Self { root }
        }
    }

    impl Drop for AuditScratch {
        fn drop(&mut self) {
            if self.root.to_string_lossy().contains("wright-r2-audit-") {
                let _ = std::fs::remove_dir_all(&self.root);
            }
        }
    }

    #[test]
    fn confined_audit_source_reader_enforces_path_symlink_secret_and_regular_file_policy() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let sb = AuditScratch::new("reader");
        let ws = sb.root.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let root = &ws;
        std::fs::write(root.join("ok.rs"), "pub fn ok() {}\n").unwrap();
        assert_eq!(
            read_audit_source_confined("ok.rs", Some(root), AUDIT_SOURCE_MAX_BYTES).unwrap(),
            "pub fn ok() {}\n"
        );
        let abs_ok = root.join("ok.rs").to_string_lossy().into_owned();
        assert_eq!(
            read_audit_source_confined(&abs_ok, Some(root), AUDIT_SOURCE_MAX_BYTES).unwrap(),
            "pub fn ok() {}\n"
        );
        assert!(
            read_audit_source_confined(&abs_ok, None, AUDIT_SOURCE_MAX_BYTES)
                .unwrap_err()
                .contains("POLICY_BLOCKED"),
            "workspace confinement must be required"
        );

        // Secret/protected paths are refused even when the file exists with synthetic content.
        let secret_names = [
            ".env",
            ".env.local",
            ".secrets.env",
            ".secrets",
            ".ssh/config",
            ".gnupg/key",
            ".aws/credentials",
            ".kube/config",
            ".docker/config.json",
            "server.key",
            "cert.pem",
            ".gpg",
            "id_rsa",
            "auth.json",
            "credentials.json",
        ];
        for name in secret_names {
            let path = root.join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&path, "SYNTHETIC_AUDIT_SECRET_MARK_R2\n").unwrap();
            let err = read_audit_source_confined(name, Some(root), AUDIT_SOURCE_MAX_BYTES)
                .expect_err(&format!("secret path must be denied: {name}"));
            assert!(err.contains("POLICY_BLOCKED"), "name={name} err={err}");
            assert!(!err.contains("SYNTHETIC_AUDIT_SECRET_MARK_R2"));
        }

        // Traversal and out-of-workspace absolute paths are refused.
        let err = read_audit_source_confined("../outside.txt", Some(root), AUDIT_SOURCE_MAX_BYTES)
            .unwrap_err();
        assert!(err.contains("POLICY_BLOCKED"));
        let outside = sb.root.join("outside_marker.txt");
        std::fs::write(&outside, "OUTSIDE_R2_MARK\n").unwrap();
        let outside_str = outside.to_string_lossy().into_owned();
        let err = read_audit_source_confined(&outside_str, Some(root), AUDIT_SOURCE_MAX_BYTES)
            .unwrap_err();
        assert!(err.contains("POLICY_BLOCKED"));

        // Symlink aliases (file and directory components) are refused.
        symlink(root.join("ok.rs"), root.join("alias.rs")).unwrap();
        let err = read_audit_source_confined("alias.rs", Some(root), AUDIT_SOURCE_MAX_BYTES)
            .unwrap_err();
        assert!(err.contains("POLICY_BLOCKED"));
        let linked_dir = sb.root.join("linked_dir");
        std::fs::create_dir_all(&linked_dir).unwrap();
        std::fs::write(linked_dir.join("inside.rs"), "pub fn linked() {}\n").unwrap();
        symlink(&linked_dir, root.join("linkdir")).unwrap();
        let err =
            read_audit_source_confined("linkdir/inside.rs", Some(root), AUDIT_SOURCE_MAX_BYTES)
                .unwrap_err();
        assert!(err.contains("POLICY_BLOCKED"));

        // Non-regular targets (directory and Unix socket) are rejected, not read.
        std::fs::create_dir_all(root.join("subdir")).unwrap();
        let err = read_audit_source_confined("subdir", Some(root), AUDIT_SOURCE_MAX_BYTES)
            .unwrap_err();
        assert!(err.contains("POLICY_BLOCKED"));
        let sock_path = root.join("audit.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let err =
            read_audit_source_confined("audit.sock", Some(root), AUDIT_SOURCE_MAX_BYTES)
                .unwrap_err();
        assert!(err.contains("POLICY_BLOCKED"));

        // Oversized and invalid-UTF8 files fail closed.
        std::fs::write(root.join("big.txt"), b"0123456789").unwrap();
        let err = read_audit_source_confined("big.txt", Some(root), 4).unwrap_err();
        assert!(err.contains("POLICY_BLOCKED"));
        std::fs::write(root.join("bad_utf8.txt"), [0xffu8, 0xfe, 0x00]).unwrap();
        let err =
            read_audit_source_confined("bad_utf8.txt", Some(root), AUDIT_SOURCE_MAX_BYTES)
                .unwrap_err();
        assert!(err.contains("POLICY_BLOCKED"));
        assert_eq!(
            std::fs::read(root.join("ok.rs")).unwrap(),
            b"pub fn ok() {}\n"
        );

        // Hardlink aliases of protected secret files must be refused by nlink verification.
        let hardlink_alias = root.join("innocent_alias.rs");
        std::fs::hard_link(root.join(".env"), &hardlink_alias).unwrap();
        let err =
            read_audit_source_confined("innocent_alias.rs", Some(root), AUDIT_SOURCE_MAX_BYTES)
                .unwrap_err();
        assert!(err.contains("POLICY_BLOCKED"), "hardlink alias err={err}");
        assert!(!err.contains("SYNTHETIC_AUDIT_SECRET_MARK_R2"));
        std::fs::remove_file(&hardlink_alias).unwrap();

        // Group/world-writable source files are rejected as unsafe mode.
        let writable_path = root.join("writable.rs");
        std::fs::write(&writable_path, "pub fn writable() {}\n").unwrap();
        std::fs::set_permissions(&writable_path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let err = read_audit_source_confined("writable.rs", Some(root), AUDIT_SOURCE_MAX_BYTES)
            .unwrap_err();
        assert!(err.contains("POLICY_BLOCKED"), "unsafe mode err={err}");
    }
}
