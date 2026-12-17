//! Observation-based governance evidence, not a certification engine.
//!
//! A PASS means the named technical check completed with favorable observed
//! state. It never establishes operating effectiveness, legal applicability,
//! auditor independence, or complete population of financial transactions.
use crate::agent_providers;
use crate::artifacts::{ArtifactKind, ArtifactManager};
use crate::quorum::QuorumManager;
use crate::rbac::{ActorRole, AuditSnapshot, RdeTier, RbacBroker, AUDIT_RING_CAPACITY};
use crate::semantic::is_unbounded_workspace_root;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const EVIDENCE_ID_PREFIX: &str = "compliance-evidence-";
static EVIDENCE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug)]
pub struct Control {
    pub id: &'static str,
    pub framework: &'static str,
    pub title: &'static str,
    pub state: &'static str,
    pub evidence: String,
}

pub struct Report {
    pub controls: Vec<Control>,
    pub audit: AuditSnapshot,
    pub generated_epoch_ms: u64,
}

pub fn now_ms() -> Result<u64, String> {
    let ms = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| format!("clock unavailable: {e}"))?.as_millis();
    u64::try_from(ms).map_err(|_| "clock outside supported epoch range".into())
}

pub fn bounded_workspace(raw: &str) -> Result<std::path::PathBuf, String> {
    let path = fs::canonicalize(raw).map_err(|e| format!("workspace root unavailable: {e}"))?;
    if !path.is_dir() || is_unbounded_workspace_root(&path) {
        return Err("workspace must be a bounded project directory, not home or a system root".into());
    }
    Ok(path)
}

fn control(id: &'static str, framework: &'static str, title: &'static str, state: &'static str, evidence: impl Into<String>) -> Control {
    Control { id, framework, title, state, evidence: evidence.into() }
}

/// Evaluate observed technical state only. Persistence is the same-host fd and
/// inode/byte-length check in `audit_snapshot`, not fsync or off-host retention.
pub fn evaluate(
    rbac: &RbacBroker,
    artifacts: &ArtifactManager,
    quorum: &QuorumManager,
    ws: &Path,
) -> Result<Report, String> {
    let audit = rbac.audit_snapshot();
    let generated_epoch_ms = now_ms()?;
    let mut controls = Vec::new();

    let sessions = rbac.list_sessions();
    let live = sessions.iter().filter(|s| !s.revoked).collect::<Vec<_>>();
    let principal_count = rbac.list_principals().len();
    let signed = live.iter().filter(|s| s.key_fingerprint.len() == 64 && !s.signing_key.iter().all(|b| *b == 0)).count();
    let total = live.len();
    let privileged_bound = live.iter().filter(|s| s.tier.at_least(RdeTier::Tier2Execute)).count();
    let identity_ok = !live.is_empty() && signed == live.len()
        && live.iter().any(|s| s.role == ActorRole::HumanOperator && s.tier == RdeTier::Tier3Commit);
    controls.push(control(
        "SOC2-CC6.1", "SOC 2 (technical readiness)", "Signed identity and tiered access",
        if identity_ok { "PASS" } else { "FAIL" },
        format!("Deny-by-default RBAC active; {signed}/{total} live sessions carry key fingerprints; {privileged_bound} live session(s) at Tier 2 or above; {principal_count} enrolled principal(s). Role caps and per-method tiers are a technical check, not evidence of operator authorization or least privilege."),
    ));

    let vault = agent_providers::status();
    controls.push(control(
        "SOC2-CC6.6", "SOC 2 (technical readiness)", "Credential vault posture",
        if !vault.vault_exists { "NOT_CONFIGURED" } else { "PASS" },
        format!("Vault metadata: {}, vault file {}, {} credential entr{}. No secret values are read into this report; lock scheduling and access review remain procedural.", if vault.unlocked { "unlocked in this daemon" } else { "locked" }, if vault.vault_exists { "present" } else { "absent" }, vault.credential_count, if vault.credential_count == 1 { "y" } else { "ies" }),
    ));

    let retained_ok = audit.retained <= AUDIT_RING_CAPACITY && audit.verified;
    controls.push(control(
        "SOC2-CC7.2", "SOC 2 (technical readiness)", "Audit-chain verification and journal attachment",
        if !audit.verified { "FAIL" } else if !audit.persisted { "NOT_CONFIGURED" } else { "PASS" },
        format!("Retained keyed BLAKE3-MAC chain {}; seq {}; {} event(s) retained; audit journal {} (same-host inode + appended-byte check). This does not detect rollback of the entire journal, protect copied backups, or provide an external time witness.", if audit.verified { "verified" } else { "FAILED verification" }, audit.records, audit.retained, if audit.persisted { "attached" } else { "not attached/readable" }),
    ));

    let applied = rbac.audit_log(AUDIT_RING_CAPACITY)
        .into_iter()
        .filter(|ev| ev.decision.as_str() == "ALLOW" && ev.detail == "rpc:ok")
        .count();
    let failed = rbac.audit_log(AUDIT_RING_CAPACITY)
        .into_iter()
        .filter(|ev| ev.decision.as_str() == "ALLOW" && ev.detail == "rpc:error")
        .count();
    controls.push(control(
        "SOC2-CC8.1", "SOC 2 (technical readiness)", "Allowlisted change receipts in retained journal",
        if !audit.verified { "FAIL" } else if applied == 0 { "NOT_CONFIGURED" } else if failed > 0 { "FAIL" } else { "PASS" },
        format!("{applied} applied and {failed} failed allowlisted mutation outcome(s) in the retained window (capacity {AUDIT_RING_CAPACITY}). Metadata is recorded; this check does not establish approved design, testing, segregation, or completeness of the wider change population."),
    ));

    let proposals = quorum.list_proposals(Some(ws));
    let mut valid_dual = 0usize;
    let mut invalid_signatures = 0usize;
    for p in &proposals {
        if !quorum.verify_proposal_signatures(p) {
            invalid_signatures += 1;
        } else if matches!(p.state, crate::quorum::QuorumState::QuorumMet | crate::quorum::QuorumState::Committing | crate::quorum::QuorumState::Committed)
            && p.approve_count() >= usize::from(p.required_m) && p.approve_count() >= 2
            && p.has_human_approver()
        {
            valid_dual += 1;
        }
    }
    controls.push(control(
        "SOX-SEG.1", "SOX-inspired (technical readiness)", "Maker-checker quorum for protected changes",
        if invalid_signatures > 0 { "FAIL" } else if valid_dual == 0 { "NOT_CONFIGURED" } else { "PASS" },
        format!("{} persisted proposal(s) inspected without mutating them; {valid_dual} carry at least two distinct verified approvals including a Tier-3 human operator; {invalid_signatures} proposal(s) failed signature/chain verification. Only quorum-guarded operations are covered, not all financial roles or journal entries.", proposals.len()),
    ));

    let artifact_present = ws.join(".wright/artifacts.db").exists() || ws.join(".wright/artifacts.anchor").exists();
    let artifact_state = if !artifact_present {
        control("SOX-EVD.1", "SOX-inspired (technical readiness)", "Sealed evidence artifact store", "NOT_CONFIGURED", "No sealed artifact store in this workspace; no evidence pack has been generated here. This is not a statement about financial books or records elsewhere.")
    } else {
        match artifacts.list_artifacts(ws, None, None) {
            Ok((items, _anchor)) => {
                let packs: Vec<_> = items.iter().filter(|s| s.artifact_id.starts_with(EVIDENCE_ID_PREFIX) && s.kind == ArtifactKind::AuditReceipt).collect();
                let receipts = items.iter().filter(|s| s.kind == ArtifactKind::AuditReceipt).count();
                let last = packs.iter().map(|s| s.updated_epoch_ms).max();
                control(
                    "SOX-EVD.1", "SOX-inspired (technical readiness)", "Sealed evidence artifact store",
                    if packs.is_empty() { "NOT_CONFIGURED" } else { "PASS" },
                    format!("{} artifact(s) authenticated during snapshot load (MAC + pinned PQ receipt), including {receipts} audit receipt(s) and {} evidence pack(s); latest evidence pack epoch ms: {}. Approval review state is stored per artifact; an authenticated draft is not an approved record.", items.len(), packs.len(), last.map_or("none".into(), |x| x.to_string())),
                )
            }
            Err(e) => control("SOX-EVD.1", "SOX-inspired (technical readiness)", "Sealed evidence artifact store", "FAIL", format!("Artifact store failed authentication/integrity verification: {e}. Do not produce a summary that treats unverifiable evidence as valid.")),
        }
    };
    controls.push(artifact_state);

    let anchor_ready = audit.verified && audit.persisted && retained_ok
        && (audit.records <= AUDIT_RING_CAPACITY as u64 || audit.anchor != "0".repeat(64));
    controls.push(control(
        "FIFO-RET.1", "Local retention check", "Bounded audit retention and chain anchor",
        if !audit.verified || (audit.persisted && !retained_ok) { "FAIL" } else if !audit.persisted { "NOT_CONFIGURED" } else if anchor_ready { "PASS" } else { "FAIL" },
        format!("{}/{} records retained (FIFO eviction of oldest in-memory records); anchor {}; head {}; chain {}. Retention checks okay only when a journal is attached and verified.", audit.retained, AUDIT_RING_CAPACITY, short_hash(&audit.anchor), short_hash(&audit.head), if audit.verified { "verified" } else { "failed verification" }),
    ));

    Ok(Report { controls, audit, generated_epoch_ms })
}

fn short_hash(h: &str) -> &str {
    h.get(..12).unwrap_or(h)
}

fn table_cell(value: &str) -> String {
    value.replace(['\r', '\n'], " ").replace('|', "\\|")
}

/// A sealed, draft audit receipt. No confidence or compliance certification is
/// implied: controls retain PASS/FAIL/NOT_CONFIGURED and their scope limits.
pub fn create_evidence_pack(
    rbac: &RbacBroker,
    artifacts: &ArtifactManager,
    quorum: &QuorumManager,
    ws: &Path,
    session_id: &str,
) -> Result<(String, u64, String, u64), String> {
    let report = evaluate(rbac, artifacts, quorum, ws)?;
    if !report.audit.verified {
        return Err("audit chain failed verification; refusing to seal misleading evidence".into());
    }
    let mut md = format!(
        "# Wright compliance evidence snapshot\n\nGenerated (Unix ms): {}\n\n> Point-in-time technical observations for internal review, not a SOC 2 report, SOX certification, audit opinion, or statement of financial control effectiveness. Scope limits appear with each check.\n\n## Verification boundary\n\n- Retained audit chain: {} (head `{}`, evicted-frontier anchor `{}`)\n- Retained events: {} of {}\n- Audit journal attached and readable: {}\n- Evaluation covers this daemon and this workspace only. External systems, all repositories, financial ledgers, backup integrity, identity provider configuration and review timestamps are outside scope.\n\n## Observations\n\n| Check | Framework | State | Observation |\n|---|---|---|---|\n",
        report.generated_epoch_ms,
        if report.audit.verified { "verified" } else { "failed verification" },
        table_cell(&report.audit.head), table_cell(&report.audit.anchor),
        report.audit.retained, AUDIT_RING_CAPACITY,
        if report.audit.persisted { "yes" } else { "no" },
    );
    for c in &report.controls {
        md.push_str(&format!("| {} | {} | {} | {} |\n", table_cell(c.id), table_cell(c.framework), c.state, table_cell(&c.evidence)));
    }
    let sequence = EVIDENCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let id = format!("{EVIDENCE_ID_PREFIX}{}-{sequence}", report.generated_epoch_ms);
    let title = format!("Compliance Evidence — {} (UTC epoch ms)", report.generated_epoch_ms);
    let run_id = format!("compliance:{sequence}");
    let record = artifacts.upsert_artifact(
        ws, &id, ArtifactKind::AuditReceipt, &title, session_id, &run_id, &md, true,
    ).map_err(|e| format!("sealing evidence pack failed: {e}"))?;
    Ok((record.summary.artifact_id, record.summary.revision, report.audit.head, report.generated_epoch_ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_cells_cannot_inject_markdown_rows() {
        assert_eq!(table_cell("a|b\nc"), "a\\|b c");
    }

    #[test]
    fn workspace_validation_rejects_root_and_regular_files() {
        assert!(bounded_workspace("/").is_err());
        let scratch = std::env::temp_dir().join(format!("wright-compliance-file-{}-{}.md", std::process::id(), now_ms().unwrap()));
        assert!(bounded_workspace("/etc/hosts").is_err());
        assert!(!scratch.exists());
        // Keep a unique path unused: bounded_workspace must reject nonexistent paths too.
        assert!(bounded_workspace(&scratch.to_string_lossy()).is_err());
    }
}
