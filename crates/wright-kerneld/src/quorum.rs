//! Cryptographic M-of-N Quorum Quarantine Engine (M24 v2.4.0).
//!
//! Enforces independent distinct-actor attestations, role diversity (`require_human_signer`),
//! immediate VerifierNode/HumanOperator veto, BLAKE3 attestation hash chains, TOCTOU
//! `payload_blake3` re-verification before disk commit, and SQLite WAL persistence
//! (`<workspace>/.wright/quorum.db`) with zero ghost DB resurrection on shutdown.

use crate::cicd::CiCdManager;
use crate::rbac::{ActorRole, RbacBroker, RdeTier};
use crate::swarm_vcs::{SemanticConflictTicket, SwarmVcsManager};
use crate::vcs::{blake3_hash_parts, blake3_hex};
use crate::wire::MsgValue;
use crate::workspace_scan::is_unbounded_workspace_root;
use crate::wright_bus::{BusTopic, WrightBus};
use rusqlite::{Connection, OpenFlags, params};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const QUORUM_MAX_ELIGIBLE_N: u8 = 16;
pub const QUORUM_DEFAULT_TTL_MS: u64 = 3_600_000; // 1 hour
const QUORUM_SIG_DOMAIN: &[u8] = b"wright-quorum-attest-v2";
const QUORUM_POLICY_MAC_DOMAIN: &[u8] = b"wright-quorum-proposal-policy-mac-v1";
const QUORUM_ANCHOR_MAC_DOMAIN: &[u8] = b"wright-quorum-state-anchor-v1";

static QUORUM_SEQ: AtomicU64 = AtomicU64::new(1);
static QUORUM_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
thread_local! {
    static TEST_QUORUM_STATE_HOME_OVERRIDE: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

fn random_proposal_suffix() -> String {
    let mut b = [0u8; 4];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut b);
    }
    format!("{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3])
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum QuorumKind {
    SwarmOverlayMerge,
    CiCdReleasePromote,
    MultiFilePatch,
}

impl QuorumKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SwarmOverlayMerge => "SwarmOverlayMerge",
            Self::CiCdReleasePromote => "CiCdReleasePromote",
            Self::MultiFilePatch => "MultiFilePatch",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "SwarmOverlayMerge" => Some(Self::SwarmOverlayMerge),
            "CiCdReleasePromote" => Some(Self::CiCdReleasePromote),
            "MultiFilePatch" => Some(Self::MultiFilePatch),
            _ => None,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum QuorumState {
    Open,
    QuorumMet,
    Committing,
    Committed,
    Rejected,
    Expired,
}

impl QuorumState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::QuorumMet => "QUORUM_MET",
            Self::Committing => "COMMITTING",
            Self::Committed => "COMMITTED",
            Self::Rejected => "REJECTED",
            Self::Expired => "EXPIRED",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "OPEN" => Some(Self::Open),
            "QUORUM_MET" => Some(Self::QuorumMet),
            "COMMITTING" => Some(Self::Committing),
            "COMMITTED" => Some(Self::Committed),
            "REJECTED" => Some(Self::Rejected),
            "EXPIRED" => Some(Self::Expired),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct QuorumAttestation {
    pub seq: u64,
    pub session_id: String,
    pub actor_id: String,
    pub role: ActorRole,
    pub tier: u8,
    pub decision: String, // "APPROVE" | "REJECT"
    pub reason: String,
    pub epoch_ms: u64,
    pub prev_attestation_hash: String,
    pub attestation_hash: String,
    pub key_fingerprint: String,
    pub signature: String,
    pub root_authority_id: String,
}

#[derive(Clone, Debug)]
pub struct QuorumProposal {
    pub proposal_id: String,
    pub workspace_root: String,
    pub kind: QuorumKind,
    pub proposer_actor_id: String,
    pub summary: String,
    pub overlay_ids: Vec<String>,
    pub release_run_id: Option<String>,
    pub payload_blake3: String,
    pub required_m: u8,
    pub eligible_n: u8,
    pub require_human_signer: bool,
    pub premise_verified: bool,
    pub state: QuorumState,
    pub deadline_epoch_ms: u64,
    pub created_epoch_ms: u64,
    pub attestations: Vec<QuorumAttestation>,
    pub commit_tx_hash: Option<String>,
}

impl QuorumProposal {
    pub fn approve_count(&self) -> usize {
        let mut seen_actors = BTreeSet::new();
        let mut seen_keys = BTreeSet::new();
        for a in &self.attestations {
            if a.decision == "APPROVE"
                && a.role != ActorRole::NmiWorker
                && a.role != ActorRole::ReadOnlyObserver
                && a.tier >= RdeTier::Tier2Execute.level()
                && !a.signature.is_empty()
                && !a.key_fingerprint.is_empty()
            {
                if seen_keys.insert(a.key_fingerprint.as_str()) {
                    seen_actors.insert(a.actor_id.as_str());
                }
            }
        }
        seen_actors.len()
    }

    pub fn has_human_approver(&self) -> bool {
        self.attestations.iter().any(|a| {
            a.decision == "APPROVE"
                && a.role == ActorRole::HumanOperator
                && a.tier >= RdeTier::Tier3Commit.level()
                && !a.signature.is_empty()
                && !a.key_fingerprint.is_empty()
        })
    }

    pub fn approver_ids(&self) -> Vec<String> {
        let mut out = Vec::new();
        for a in &self.attestations {
            if a.decision == "APPROVE" && !out.contains(&a.actor_id) {
                out.push(a.actor_id.clone());
            }
        }
        out
    }

    pub fn verify_attestation_chain(&self) -> bool {
        let mut prev = "0".repeat(64);
        for (idx, a) in self.attestations.iter().enumerate() {
            if a.seq != (idx as u64) + 1 {
                return false;
            }
            if a.prev_attestation_hash != prev {
                return false;
            }
            let expect = compute_attestation_hash(
                &self.proposal_id,
                &self.payload_blake3,
                &a.actor_id,
                a.role,
                a.tier,
                &a.decision,
                &prev,
            );
            if a.attestation_hash != expect {
                return false;
            }
            prev = a.attestation_hash.clone();
        }
        true
    }
}

#[derive(Clone, Debug)]
pub struct QuorumCommitOutcome {
    pub proposal: QuorumProposal,
    pub commit_tx_hash: String,
    pub written_rel_paths: Vec<String>,
    pub release_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct QuorumError {
    pub code: String,
    pub message: String,
    pub conflicts: Vec<SemanticConflictTicket>,
}

impl QuorumError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
            conflicts: Vec::new(),
        }
    }

    pub fn with_conflicts(
        code: &str,
        message: impl Into<String>,
        conflicts: Vec<SemanticConflictTicket>,
    ) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
            conflicts,
        }
    }
}

impl fmt::Display for QuorumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for QuorumError {}

pub fn compute_attestation_hash(
    proposal_id: &str,
    payload_blake3: &str,
    actor_id: &str,
    role: ActorRole,
    tier: u8,
    decision: &str,
    prev_attestation_hash: &str,
) -> String {
    let tier_b = [tier];
    let parts: [&[u8]; 7] = [
        proposal_id.as_bytes(),
        payload_blake3.as_bytes(),
        actor_id.as_bytes(),
        role.as_str().as_bytes(),
        &tier_b,
        decision.as_bytes(),
        prev_attestation_hash.as_bytes(),
    ];
    blake3_hex(&blake3_hash_parts(&parts))
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn encode_overlay_ids(ids: &[String]) -> String {
    ids.join("\n")
}

fn decode_overlay_ids(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn open_quorum_db(canon_root: &Path) -> Result<Connection, QuorumError> {
    let wright_dir = canon_root.join(".wright");
    fs::create_dir_all(&wright_dir)
        .map_err(|e| QuorumError::new("IO_ERROR", format!("create .wright dir failed: {e}")))?;
    let _ = fs::set_permissions(&wright_dir, fs::Permissions::from_mode(0o700));
    let db_path = wright_dir.join("quorum.db");
    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
    )
    .map_err(|e| QuorumError::new("IO_ERROR", format!("open quorum.db failed: {e}")))?;
    let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600));
    let _ = conn.busy_timeout(Duration::from_millis(2000));
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=FULL;
         CREATE TABLE IF NOT EXISTS quorum_proposals (
             proposal_id TEXT PRIMARY KEY,
             workspace_root TEXT NOT NULL,
             kind TEXT NOT NULL,
             proposer_actor_id TEXT NOT NULL,
             summary TEXT NOT NULL,
             overlay_ids TEXT NOT NULL,
             release_run_id TEXT,
             payload_blake3 TEXT NOT NULL,
             required_m INTEGER NOT NULL,
             eligible_n INTEGER NOT NULL,
             require_human_signer INTEGER NOT NULL,
             premise_verified INTEGER NOT NULL,
             state TEXT NOT NULL,
             deadline_epoch_ms INTEGER NOT NULL,
             created_epoch_ms INTEGER NOT NULL,
             commit_tx_hash TEXT
         );
         CREATE TABLE IF NOT EXISTS quorum_attestations (
             proposal_id TEXT NOT NULL,
             seq INTEGER NOT NULL,
             session_id TEXT NOT NULL DEFAULT '',
             actor_id TEXT NOT NULL,
             role TEXT NOT NULL,
             tier INTEGER NOT NULL,
             decision TEXT NOT NULL,
             reason TEXT NOT NULL,
             epoch_ms INTEGER NOT NULL,
             prev_attestation_hash TEXT NOT NULL,
             attestation_hash TEXT NOT NULL,
             key_fingerprint TEXT NOT NULL DEFAULT '',
             signature TEXT NOT NULL DEFAULT '',
             root_authority_id TEXT NOT NULL DEFAULT '',
             PRIMARY KEY (proposal_id, seq)
         );",
    )
    .map_err(|e| QuorumError::new("IO_ERROR", format!("init quorum.db schema failed: {e}")))?;
    let _ = conn.execute("ALTER TABLE quorum_attestations ADD COLUMN session_id TEXT NOT NULL DEFAULT ''", []);
    let _ = conn.execute("ALTER TABLE quorum_attestations ADD COLUMN key_fingerprint TEXT NOT NULL DEFAULT ''", []);
    let _ = conn.execute("ALTER TABLE quorum_attestations ADD COLUMN signature TEXT NOT NULL DEFAULT ''", []);
    let _ = conn.execute("ALTER TABLE quorum_attestations ADD COLUMN root_authority_id TEXT NOT NULL DEFAULT ''", []);

    let check: String = conn
        .query_row("PRAGMA quick_check;", [], |r| r.get(0))
        .unwrap_or_else(|_| "error".to_string());
    if !check.eq_ignore_ascii_case("ok") {
        return Err(QuorumError::new(
            "INTEGRITY_ERROR",
            format!("quorum.db PRAGMA quick_check failed: {check}"),
        ));
    }
    Ok(conn)
}

fn quorum_anchor_state_home() -> PathBuf {
    std::env::var_os("XDG_STATE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

fn quorum_anchor_file_path(canon_root: &Path) -> PathBuf {
    #[cfg(test)]
    let base = TEST_QUORUM_STATE_HOME_OVERRIDE
        .with(|slot| slot.borrow().clone())
        .unwrap_or_else(quorum_anchor_state_home);
    #[cfg(not(test))]
    let base = quorum_anchor_state_home();
    let root_id = blake3_hex(canon_root.to_string_lossy().as_bytes());
    base.join("wright")
        .join("quorum-anchors")
        .join(format!("{root_id}.anchor"))
}

fn push_len_prefixed(out: &mut String, val: &str) {
    out.push_str(&val.len().to_string());
    out.push(':');
    out.push_str(val);
    out.push('|');
}

/// Computes a keyed BLAKE3 policy MAC binding EVERY security-critical proposal field
/// (`required_m`, `eligible_n`, `require_human_signer`, `payload_blake3`, `state`,
/// `commit_tx_hash`, etc.) together with the exact ordered attestation chain (count + every
/// attestation's decision, lineage, and signature). Tampering `required_m` or deleting a
/// trailing `REJECT` attestation invalidates this MAC.
fn compute_proposal_policy_mac(key: &[u8; 32], prop: &QuorumProposal) -> String {
    let mut mat = String::new();
    push_len_prefixed(&mut mat, &prop.proposal_id);
    push_len_prefixed(&mut mat, &prop.workspace_root);
    push_len_prefixed(&mut mat, prop.kind.as_str());
    push_len_prefixed(&mut mat, &prop.proposer_actor_id);
    push_len_prefixed(&mut mat, &prop.summary);
    push_len_prefixed(&mut mat, &encode_overlay_ids(&prop.overlay_ids));
    push_len_prefixed(&mut mat, prop.release_run_id.as_deref().unwrap_or(""));
    push_len_prefixed(&mut mat, &prop.payload_blake3);
    push_len_prefixed(&mut mat, &prop.required_m.to_string());
    push_len_prefixed(&mut mat, &prop.eligible_n.to_string());
    push_len_prefixed(&mut mat, if prop.require_human_signer { "1" } else { "0" });
    push_len_prefixed(&mut mat, if prop.premise_verified { "1" } else { "0" });
    push_len_prefixed(&mut mat, prop.state.as_str());
    push_len_prefixed(&mut mat, &prop.deadline_epoch_ms.to_string());
    push_len_prefixed(&mut mat, &prop.created_epoch_ms.to_string());
    push_len_prefixed(&mut mat, prop.commit_tx_hash.as_deref().unwrap_or(""));
    push_len_prefixed(&mut mat, &prop.attestations.len().to_string());
    for a in &prop.attestations {
        push_len_prefixed(&mut mat, &a.seq.to_string());
        push_len_prefixed(&mut mat, &a.session_id);
        push_len_prefixed(&mut mat, &a.actor_id);
        push_len_prefixed(&mut mat, a.role.as_str());
        push_len_prefixed(&mut mat, &a.tier.to_string());
        push_len_prefixed(&mut mat, &a.decision);
        push_len_prefixed(&mut mat, &a.reason);
        push_len_prefixed(&mut mat, &a.epoch_ms.to_string());
        push_len_prefixed(&mut mat, &a.prev_attestation_hash);
        push_len_prefixed(&mut mat, &a.attestation_hash);
        push_len_prefixed(&mut mat, &a.key_fingerprint);
        push_len_prefixed(&mut mat, &a.signature);
        push_len_prefixed(&mut mat, &a.root_authority_id);
    }
    blake3_hex(&blake3_hash_parts(&[
        QUORUM_POLICY_MAC_DOMAIN,
        key,
        mat.as_bytes(),
    ]))
}

fn compute_workspace_quorum_digest(key: &[u8; 32], proposals: &[QuorumProposal]) -> String {
    let mut sorted: Vec<&QuorumProposal> = proposals.iter().collect();
    sorted.sort_by(|a, b| a.proposal_id.cmp(&b.proposal_id));
    let mut buf = String::new();
    for p in sorted {
        let pmac = compute_proposal_policy_mac(key, p);
        buf.push_str(&p.proposal_id);
        buf.push(':');
        buf.push_str(&pmac);
        buf.push('\n');
    }
    blake3_hex(buf.as_bytes())
}

fn compute_quorum_anchor_mac(
    key: &[u8; 32],
    canon_root: &Path,
    count: usize,
    state_digest: &str,
) -> String {
    let count_s = count.to_string();
    blake3_hex(&blake3_hash_parts(&[
        QUORUM_ANCHOR_MAC_DOMAIN,
        key,
        canon_root.to_string_lossy().as_bytes(),
        b"|",
        count_s.as_bytes(),
        b"|",
        state_digest.as_bytes(),
    ]))
}

fn read_all_proposals_from_conn(conn: &Connection) -> Result<Vec<QuorumProposal>, QuorumError> {
    let mut stmt = conn
        .prepare(
            "SELECT proposal_id, workspace_root, kind, proposer_actor_id, summary, overlay_ids,
                    release_run_id, payload_blake3, required_m, eligible_n, require_human_signer,
                    premise_verified, state, deadline_epoch_ms, created_epoch_ms, commit_tx_hash
             FROM quorum_proposals
             ORDER BY created_epoch_ms ASC, proposal_id ASC",
        )
        .map_err(|e| QuorumError::new("IO_ERROR", format!("prepare quorum select failed: {e}")))?;

    let rows = stmt
        .query_map([], |r| {
            let kind_s: String = r.get(2)?;
            let state_s: String = r.get(12)?;
            let ov_raw: String = r.get(5)?;
            Ok(QuorumProposal {
                proposal_id: r.get(0)?,
                workspace_root: r.get(1)?,
                kind: QuorumKind::parse(&kind_s).unwrap_or(QuorumKind::SwarmOverlayMerge),
                proposer_actor_id: r.get(3)?,
                summary: r.get(4)?,
                overlay_ids: decode_overlay_ids(&ov_raw),
                release_run_id: r.get(6)?,
                payload_blake3: r.get(7)?,
                required_m: (r.get::<_, i64>(8)?).clamp(1, 16) as u8,
                eligible_n: (r.get::<_, i64>(9)?).clamp(1, 16) as u8,
                require_human_signer: r.get::<_, i64>(10)? != 0,
                premise_verified: r.get::<_, i64>(11)? != 0,
                state: QuorumState::parse(&state_s).unwrap_or(QuorumState::Open),
                deadline_epoch_ms: r.get::<_, i64>(13)?.max(0) as u64,
                created_epoch_ms: r.get::<_, i64>(14)?.max(0) as u64,
                attestations: Vec::new(),
                commit_tx_hash: r.get(15)?,
            })
        })
        .map_err(|e| QuorumError::new("IO_ERROR", format!("query quorum proposals failed: {e}")))?;

    let has_root_auth_col = conn
        .prepare("SELECT root_authority_id FROM quorum_attestations LIMIT 0")
        .is_ok();
    let sql = if has_root_auth_col {
        "SELECT seq, session_id, actor_id, role, tier, decision, reason, epoch_ms,
                prev_attestation_hash, attestation_hash, key_fingerprint, signature, root_authority_id
         FROM quorum_attestations
         WHERE proposal_id = ?1
         ORDER BY seq ASC"
    } else {
        "SELECT seq, session_id, actor_id, role, tier, decision, reason, epoch_ms,
                prev_attestation_hash, attestation_hash, key_fingerprint, signature, ''
         FROM quorum_attestations
         WHERE proposal_id = ?1
         ORDER BY seq ASC"
    };
    let mut astmt = conn
        .prepare(sql)
        .map_err(|e| QuorumError::new("IO_ERROR", format!("prepare attestation select failed: {e}")))?;

    let mut proposals = Vec::new();
    for row in rows {
        let mut prop = row
            .map_err(|e| QuorumError::new("IO_ERROR", format!("read quorum proposal failed: {e}")))?;
        let arows = astmt
            .query_map(params![prop.proposal_id], |r| {
                let role_s: String = r.get(3)?;
                Ok(QuorumAttestation {
                    seq: r.get::<_, i64>(0)?.max(0) as u64,
                    session_id: r.get(1)?,
                    actor_id: r.get(2)?,
                    role: ActorRole::parse(&role_s).unwrap_or(ActorRole::ReadOnlyObserver),
                    tier: r.get::<_, i64>(4)?.clamp(0, 3) as u8,
                    decision: r.get(5)?,
                    reason: r.get(6)?,
                    epoch_ms: r.get::<_, i64>(7)?.max(0) as u64,
                    prev_attestation_hash: r.get(8)?,
                    attestation_hash: r.get(9)?,
                    key_fingerprint: r.get(10)?,
                    signature: r.get(11)?,
                    root_authority_id: r.get(12)?,
                })
            })
            .map_err(|e| {
                QuorumError::new("IO_ERROR", format!("query quorum attestations failed: {e}"))
            })?;
        for ar in arows {
            prop.attestations.push(ar.map_err(|e| {
                QuorumError::new("IO_ERROR", format!("read quorum attestation failed: {e}"))
            })?);
        }
        proposals.push(prop);
    }
    Ok(proposals)
}

/// Fail-closed verification of all persisted quorum proposals against the keyed external anchor
/// (`~/.local/state/wright/quorum-anchors/<hash>.anchor`). Rejects missing anchor, tampered anchor,
/// modified policy fields (`required_m`, `require_human_signer`, `state`, `payload_blake3`),
/// deleted/truncated `REJECT` attestations, and corrupt attestation chains.
fn verify_quorum_state_anchor(
    canon_root: &Path,
    proposals: &[QuorumProposal],
) -> Result<(), QuorumError> {
    let anchor_path = quorum_anchor_file_path(canon_root);
    if proposals.is_empty() && !anchor_path.exists() {
        return Ok(());
    }
    for p in proposals {
        if !p.verify_attestation_chain() {
            return Err(QuorumError::new(
                "INTEGRITY_ERROR",
                format!(
                    "quorum proposal '{}' failed attestation hash-chain verification on load",
                    p.proposal_id
                ),
            ));
        }
    }
    if !anchor_path.exists() {
        return Err(QuorumError::new(
            "INTEGRITY_ERROR",
            format!(
                "missing external quorum state anchor for '{}' (fail-closed)",
                canon_root.display()
            ),
        ));
    }
    let meta = fs::symlink_metadata(&anchor_path).map_err(|e| {
        QuorumError::new("INTEGRITY_ERROR", format!("stat quorum anchor failed: {e}"))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(QuorumError::new(
            "INTEGRITY_ERROR",
            "external quorum anchor is not a regular file",
        ));
    }
    let text = fs::read_to_string(&anchor_path).map_err(|e| {
        QuorumError::new("INTEGRITY_ERROR", format!("read quorum anchor failed: {e}"))
    })?;
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() < 3 {
        return Err(QuorumError::new(
            "INTEGRITY_ERROR",
            "malformed external quorum anchor",
        ));
    }
    let stored_count: usize = lines[0].parse().map_err(|_| {
        QuorumError::new("INTEGRITY_ERROR", "invalid proposal count in quorum anchor")
    })?;
    let stored_digest = lines[1];
    let stored_mac = lines[2];
    let key = crate::vcs::load_or_create_machine_anchor_key().map_err(|e| {
        QuorumError::new("INTEGRITY_ERROR", format!("load machine anchor key failed: {e}"))
    })?;
    let expect_mac = compute_quorum_anchor_mac(&key, canon_root, stored_count, stored_digest);
    if expect_mac != stored_mac {
        return Err(QuorumError::new(
            "INTEGRITY_ERROR",
            "external quorum anchor MAC mismatch (anchor tampered)",
        ));
    }
    let actual_digest = compute_workspace_quorum_digest(&key, proposals);
    if proposals.len() != stored_count || actual_digest != stored_digest {
        return Err(QuorumError::new(
            "INTEGRITY_ERROR",
            format!(
                "quorum.db policy/attestation state tampered vs external anchor (db_count={} anchor_count={})",
                proposals.len(),
                stored_count
            ),
        ));
    }
    Ok(())
}

fn write_quorum_state_anchor(canon_root: &Path, conn: &Connection) -> Result<(), QuorumError> {
    let proposals = read_all_proposals_from_conn(conn)?;
    let key = crate::vcs::load_or_create_machine_anchor_key().map_err(|e| {
        QuorumError::new("IO_ERROR", format!("load machine anchor key failed: {e}"))
    })?;
    let digest = compute_workspace_quorum_digest(&key, &proposals);
    let mac = compute_quorum_anchor_mac(&key, canon_root, proposals.len(), &digest);
    let anchor_path = quorum_anchor_file_path(canon_root);
    if let Some(parent) = anchor_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| QuorumError::new("IO_ERROR", format!("create quorum anchor dir: {e}")))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let tmp = anchor_path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        QUORUM_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let payload = format!("{}\n{digest}\n{mac}\n", proposals.len());
    {
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| QuorumError::new("IO_ERROR", format!("create quorum anchor tmp: {e}")))?;
        f.write_all(payload.as_bytes())
            .map_err(|e| QuorumError::new("IO_ERROR", format!("write quorum anchor tmp: {e}")))?;
        f.sync_all()
            .map_err(|e| QuorumError::new("IO_ERROR", format!("sync quorum anchor tmp: {e}")))?;
    }
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, &anchor_path)
        .map_err(|e| QuorumError::new("IO_ERROR", format!("rename quorum anchor: {e}")))?;
    Ok(())
}

fn persist_proposal(canon_root: &Path, prop: &QuorumProposal, is_new: bool) -> Result<(), QuorumError> {
    if !canon_root.is_dir() {
        return Ok(());
    }
    let conn = open_quorum_db(canon_root)?;
    // Fail closed BEFORE mutating quorum.db or writing a new anchor so tampered DB state
    // can never be laundered by a subsequent legitimate write.
    let existing_before = read_all_proposals_from_conn(&conn)?;
    verify_quorum_state_anchor(canon_root, &existing_before)?;

    if is_new {
        conn.execute(
            "INSERT INTO quorum_proposals
             (proposal_id, workspace_root, kind, proposer_actor_id, summary, overlay_ids,
              release_run_id, payload_blake3, required_m, eligible_n, require_human_signer,
              premise_verified, state, deadline_epoch_ms, created_epoch_ms, commit_tx_hash)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
            params![
                prop.proposal_id,
                prop.workspace_root,
                prop.kind.as_str(),
                prop.proposer_actor_id,
                prop.summary,
                encode_overlay_ids(&prop.overlay_ids),
                prop.release_run_id,
                prop.payload_blake3,
                i64::from(prop.required_m),
                i64::from(prop.eligible_n),
                i64::from(prop.require_human_signer),
                i64::from(prop.premise_verified),
                prop.state.as_str(),
                prop.deadline_epoch_ms as i64,
                prop.created_epoch_ms as i64,
                prop.commit_tx_hash,
            ],
        )
        .map_err(|e| QuorumError::new("IO_ERROR", format!("insert quorum proposal failed: {e}")))?;
    } else {
        // Monotonic state-transition guard: prevent any stale update from regressing
        // COMMITTING / COMMITTED / REJECTED states on disk.
        let sql = match prop.state {
            QuorumState::Open | QuorumState::QuorumMet | QuorumState::Expired => {
                "UPDATE quorum_proposals SET state = ?2, commit_tx_hash = ?3
                 WHERE proposal_id = ?1 AND state NOT IN ('COMMITTING', 'COMMITTED', 'REJECTED')"
            }
            QuorumState::Committing => {
                "UPDATE quorum_proposals SET state = ?2, commit_tx_hash = ?3
                 WHERE proposal_id = ?1 AND state = 'QUORUM_MET'"
            }
            QuorumState::Committed => {
                "UPDATE quorum_proposals SET state = ?2, commit_tx_hash = ?3
                 WHERE proposal_id = ?1 AND state = 'COMMITTING'"
            }
            QuorumState::Rejected => {
                "UPDATE quorum_proposals SET state = ?2, commit_tx_hash = ?3
                 WHERE proposal_id = ?1 AND state NOT IN ('COMMITTED', 'COMMITTING')"
            }
        };
        conn.execute(sql, params![prop.proposal_id, prop.state.as_str(), prop.commit_tx_hash])
            .map_err(|e| QuorumError::new("IO_ERROR", format!("update quorum proposal failed: {e}")))?;
    }

    for att in &prop.attestations {
        conn.execute(
            "INSERT OR IGNORE INTO quorum_attestations
             (proposal_id, seq, session_id, actor_id, role, tier, decision, reason, epoch_ms,
              prev_attestation_hash, attestation_hash, key_fingerprint, signature, root_authority_id)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            params![
                prop.proposal_id,
                att.seq as i64,
                att.session_id,
                att.actor_id,
                att.role.as_str(),
                i64::from(att.tier),
                att.decision,
                att.reason,
                att.epoch_ms as i64,
                att.prev_attestation_hash,
                att.attestation_hash,
                att.key_fingerprint,
                att.signature,
                att.root_authority_id,
            ],
        )
        .map_err(|e| {
            QuorumError::new("IO_ERROR", format!("persist quorum attestation failed: {e}"))
        })?;
    }
    write_quorum_state_anchor(canon_root, &conn)?;
    Ok(())
}

/// Persists explicit `COMMITTING -> QUORUM_MET` rollback when merge/release execution fails,
/// verifying the pre-existing anchor and updating the external quorum anchor atomically.
fn persist_rollback_committing_to_met(
    canon_root: &Path,
    proposal_id: &str,
) -> Result<(), QuorumError> {
    if !canon_root.is_dir() {
        return Ok(());
    }
    let conn = open_quorum_db(canon_root)?;
    let existing_before = read_all_proposals_from_conn(&conn)?;
    verify_quorum_state_anchor(canon_root, &existing_before)?;
    conn.execute(
        "UPDATE quorum_proposals SET state = 'QUORUM_MET' WHERE proposal_id = ?1 AND state = 'COMMITTING'",
        params![proposal_id],
    )
    .map_err(|e| QuorumError::new("IO_ERROR", format!("rollback COMMITTING failed: {e}")))?;
    write_quorum_state_anchor(canon_root, &conn)?;
    Ok(())
}

fn load_persisted_proposals(canon_root: &Path) -> Result<Vec<QuorumProposal>, QuorumError> {
    let db_path = canon_root.join(".wright").join("quorum.db");
    if !db_path.is_file() {
        // Fail closed if quorum.db was deleted while an external anchor commits to prior proposals.
        verify_quorum_state_anchor(canon_root, &[])?;
        return Ok(Vec::new());
    }
    // Strictly read-only open so Tier 0 `quorum_list` never mutates disk or creates WAL files.
    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| QuorumError::new("IO_ERROR", format!("open quorum.db read-only failed: {e}")))?;
    let proposals = read_all_proposals_from_conn(&conn)?;
    verify_quorum_state_anchor(canon_root, &proposals)?;
    Ok(proposals)
}

pub struct QuorumManager {
    bus: Arc<WrightBus>,
    swarm_vcs: Arc<SwarmVcsManager>,
    cicd: Arc<CiCdManager>,
    rbac: Arc<RbacBroker>,
    proposals: Mutex<BTreeMap<String, QuorumProposal>>,
    /// Tracks proposal IDs with a live in-flight `commit()` inside this process so
    /// `abort_committing` cannot race an active merge/release and corrupt state.
    active_commits: Mutex<BTreeSet<String>>,
    lock_poison_recoveries: AtomicU64,
}

struct ActiveCommitGuard<'a> {
    active_commits: &'a Mutex<BTreeSet<String>>,
    proposal_id: String,
}

impl Drop for ActiveCommitGuard<'_> {
    fn drop(&mut self) {
        let mut set = self
            .active_commits
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set.remove(&self.proposal_id);
    }
}

impl QuorumManager {
    pub fn new(
        bus: Arc<WrightBus>,
        swarm_vcs: Arc<SwarmVcsManager>,
        cicd: Arc<CiCdManager>,
        rbac: Arc<RbacBroker>,
    ) -> Arc<Self> {
        Arc::new(Self {
            bus,
            swarm_vcs,
            cicd,
            rbac,
            proposals: Mutex::new(BTreeMap::new()),
            active_commits: Mutex::new(BTreeSet::new()),
            lock_poison_recoveries: AtomicU64::new(0),
        })
    }

    fn lock_proposals(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, QuorumProposal>> {
        self.proposals.lock().unwrap_or_else(|e| {
            self.lock_poison_recoveries.fetch_add(1, Ordering::Relaxed);
            e.into_inner()
        })
    }

    /// Loads persisted proposals from `<workspace>/.wright/quorum.db` into memory (idempotent).
    pub fn load_workspace(&self, workspace_root: &Path) -> Result<usize, QuorumError> {
        let canon_root = fs::canonicalize(workspace_root)
            .map_err(|e| QuorumError::new("POLICY_BLOCKED", format!("invalid workspace root: {e}")))?;
        if !canon_root.is_dir() || is_unbounded_workspace_root(&canon_root) {
            return Err(QuorumError::new(
                "POLICY_BLOCKED",
                "unbounded or non-directory workspace root rejected",
            ));
        }
        let persisted = load_persisted_proposals(&canon_root)?;
        let count = persisted.len();
        let mut guard = self.lock_proposals();
        for prop in persisted {
            if let Some(num_str) = prop
                .proposal_id
                .strip_prefix("qrm_")
                .and_then(|rest| rest.split('_').next())
                && let Ok(n) = num_str.parse::<u64>()
            {
                let _ = QUORUM_SEQ.fetch_max(n.saturating_add(1), Ordering::AcqRel);
            }
            guard.entry(prop.proposal_id.clone()).or_insert(prop);
        }
        Ok(count)
    }

    /// Proposes a cryptographically bound M-of-N quorum item (Tier 1 Propose+).
    #[allow(clippy::too_many_arguments)]
    pub fn propose(
        &self,
        workspace_root: &Path,
        kind: QuorumKind,
        proposer_actor_id: &str,
        overlay_ids: Vec<String>,
        required_m: u8,
        eligible_n: u8,
        require_human_signer: bool,
        summary: &str,
        release_run_id: Option<String>,
        deadline_ttl_ms: Option<u64>,
    ) -> Result<QuorumProposal, QuorumError> {
        let canon_root = fs::canonicalize(workspace_root)
            .map_err(|e| QuorumError::new("POLICY_BLOCKED", format!("invalid workspace root: {e}")))?;
        if !canon_root.is_dir() || is_unbounded_workspace_root(&canon_root) {
            return Err(QuorumError::new(
                "POLICY_BLOCKED",
                "unbounded or non-directory workspace root rejected",
            ));
        }
        if required_m < 1 || required_m > eligible_n || eligible_n > QUORUM_MAX_ELIGIBLE_N {
            return Err(QuorumError::new(
                "INVALID_ARG",
                format!(
                    "invalid quorum bounds: required_m={required_m} eligible_n={eligible_n} (must satisfy 1 <= m <= n <= {QUORUM_MAX_ELIGIBLE_N})"
                ),
            ));
        }
        if eligible_n == 1 && !require_human_signer {
            return Err(QuorumError::new(
                "INVALID_ARG",
                "1-of-1 quorum without require_human_signer=true is forbidden",
            ));
        }
        if eligible_n > 1 && usize::from(required_m) * 2 <= usize::from(eligible_n) {
            return Err(QuorumError::new(
                "INVALID_ARG",
                format!(
                    "quorum threshold {required_m}-of-{eligible_n} must be a strict majority (2*m > n)"
                ),
            ));
        }

        let (canonical_overlays, payload_blake3, premise_verified, normalized_run_id) = match kind {
            QuorumKind::SwarmOverlayMerge | QuorumKind::MultiFilePatch => {
                if overlay_ids.is_empty() {
                    return Err(QuorumError::new(
                        "INVALID_ARG",
                        "overlay_ids must not be empty for overlay/patch quorum proposal",
                    ));
                }
                let plan = self
                    .swarm_vcs
                    .dry_run_merge_for_quorum(&canon_root, &overlay_ids, proposer_actor_id)
                    .map_err(|e| QuorumError::with_conflicts(&e.code, e.message, e.conflicts))?;
                (plan.overlay_ids, plan.ast_merkle_root, true, None)
            }
            QuorumKind::CiCdReleasePromote => {
                let run_id = release_run_id
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        QuorumError::new(
                            "INVALID_ARG",
                            "release_run_id is required for CiCdReleasePromote proposal",
                        )
                    })?;
                let (bundle_hash, _, _) = self
                    .cicd
                    .inspect_run_for_quorum(&canon_root, &run_id)
                    .map_err(|e| QuorumError::new(&e.code, e.message))?;
                (Vec::new(), bundle_hash, true, Some(run_id))
            }
        };

        let now = epoch_ms();
        let ttl = deadline_ttl_ms
            .unwrap_or(QUORUM_DEFAULT_TTL_MS)
            .clamp(50, 7 * 24 * 3_600_000);
        let seq = QUORUM_SEQ.fetch_add(1, Ordering::AcqRel);
        let proposal_id = format!("qrm_{seq}_{}", random_proposal_suffix());
        let prop = QuorumProposal {
            proposal_id: proposal_id.clone(),
            workspace_root: canon_root.to_string_lossy().into_owned(),
            kind,
            proposer_actor_id: proposer_actor_id.to_string(),
            summary: if summary.trim().is_empty() {
                format!("{} ({}-of-{})", kind.as_str(), required_m, eligible_n)
            } else {
                summary.trim().to_string()
            },
            overlay_ids: canonical_overlays,
            release_run_id: normalized_run_id,
            payload_blake3: payload_blake3.clone(),
            required_m,
            eligible_n,
            require_human_signer,
            premise_verified,
            state: QuorumState::Open,
            deadline_epoch_ms: now.saturating_add(ttl),
            created_epoch_ms: now,
            attestations: Vec::new(),
            commit_tx_hash: None,
        };

        {
            let mut guard = self.lock_proposals();
            persist_proposal(&canon_root, &prop, true)?;
            guard.insert(proposal_id.clone(), prop.clone());
        }

        let _ = self.bus.publish(
            BusTopic::QuorumEvent,
            proposer_actor_id,
            format!(
                "proposed {proposal_id} ({}, {required_m}-of-{eligible_n}, hash={})",
                kind.as_str(),
                &payload_blake3[..payload_blake3.len().min(12)]
            ),
            MsgValue::Map(vec![
                (MsgValue::Str("action".into()), MsgValue::Str("propose".into())),
                (MsgValue::Str("proposal_id".into()), MsgValue::Str(proposal_id)),
                (MsgValue::Str("kind".into()), MsgValue::Str(kind.as_str().into())),
                (MsgValue::Str("state".into()), MsgValue::Str("OPEN".into())),
                (MsgValue::Str("payload_blake3".into()), MsgValue::Str(payload_blake3)),
            ]),
        );
        Ok(prop)
    }

    /// Cryptographically authenticated attestation bound to the caller's active RBAC session key.
    /// Rejects unauthenticated/revoked tokens, self-asserted roles, duplicate actor/session/key
    /// votes, and non-binding NmiWorker approvals.
    pub fn attest_with_token(
        &self,
        proposal_id: &str,
        session_token: Option<&str>,
        decision: &str,
        reason: &str,
    ) -> Result<QuorumProposal, QuorumError> {
        let Some(verified) = self.rbac.resolve_verified_actor(session_token) else {
            return Err(QuorumError::new(
                "POLICY_BLOCKED",
                "quorum_attest requires a valid, non-revoked session_token",
            ));
        };
        let dec = decision.trim().to_ascii_uppercase();
        if dec != "APPROVE" && dec != "REJECT" {
            return Err(QuorumError::new(
                "INVALID_ARG",
                format!("decision must be 'APPROVE' or 'REJECT' (got '{decision}')"),
            ));
        }

        let actor_id = verified.actor_id.as_str();
        let role = verified.role;
        let tier = verified.tier;

        if role == ActorRole::ReadOnlyObserver || tier.level() < RdeTier::Tier1Propose.level() {
            return Err(QuorumError::new(
                "POLICY_BLOCKED",
                format!("actor '{actor_id}' ({}) cannot attest quorum proposals", role.as_str()),
            ));
        }
        if dec == "APPROVE"
            && (role == ActorRole::NmiWorker || tier.level() < RdeTier::Tier2Execute.level())
        {
            return Err(QuorumError::new(
                "POLICY_BLOCKED",
                format!(
                    "NmiWorker cannot issue binding quorum APPROVE (actor '{actor_id}', role={}, tier={})",
                    role.as_str(),
                    tier.as_str()
                ),
            ));
        }

        let now = epoch_ms();
        let (updated, expired_err) = {
            let mut guard = self.lock_proposals();
            let prop = guard.get_mut(proposal_id).ok_or_else(|| {
                QuorumError::new("NOT_FOUND", format!("quorum proposal not found: {proposal_id}"))
            })?;
            let root = PathBuf::from(&prop.workspace_root);

            if prop.state == QuorumState::Committed {
                return Err(QuorumError::new(
                    "QUORUM_ALREADY_COMMITTED",
                    format!("proposal '{proposal_id}' is already COMMITTED"),
                ));
            }
            if prop.state == QuorumState::Committing {
                return Err(QuorumError::new(
                    "QUORUM_COMMIT_IN_PROGRESS",
                    format!("proposal '{proposal_id}' commit is already in progress"),
                ));
            }
            if prop.state == QuorumState::Rejected {
                return Err(QuorumError::new(
                    "QUORUM_REJECTED",
                    format!("proposal '{proposal_id}' is already REJECTED"),
                ));
            }
            if prop.state == QuorumState::Expired || now > prop.deadline_epoch_ms {
                prop.state = QuorumState::Expired;
                let snap = prop.clone();
                persist_proposal(&root, &snap, false)?;
                (snap, true)
            } else {
                if prop.attestations.iter().any(|a| {
                    let persisted_same_lineage = !a.root_authority_id.is_empty()
                        && a.root_authority_id == verified.root_authority_id;
                    let live_same_lineage = !a.session_id.is_empty()
                        && self
                            .rbac
                            .session_root_authority(&a.session_id)
                            .is_some_and(|root_auth| root_auth == verified.root_authority_id);
                    a.actor_id == actor_id
                        || (!a.session_id.is_empty() && a.session_id == verified.session_id)
                        || (!a.key_fingerprint.is_empty() && a.key_fingerprint == verified.key_fingerprint)
                        || persisted_same_lineage
                        || live_same_lineage
                }) {
                    return Err(QuorumError::new(
                        "DUPLICATE_QUORUM_VOTE",
                        format!("actor/key/authority '{actor_id}' already attested proposal '{proposal_id}'"),
                    ));
                }

                let seq = (prop.attestations.len() as u64) + 1;
                let prev_hash = prop
                    .attestations
                    .last()
                    .map(|a| a.attestation_hash.clone())
                    .unwrap_or_else(|| "0".repeat(64));
                let att_hash = compute_attestation_hash(
                    &prop.proposal_id,
                    &prop.payload_blake3,
                    actor_id,
                    role,
                    tier.level(),
                    &dec,
                    &prev_hash,
                );
                let sig_payload = format!(
                    "{}|{}|{}|{}|{}|{}|{}|{}|{}",
                    prop.proposal_id,
                    prop.workspace_root,
                    prop.payload_blake3,
                    seq,
                    dec,
                    reason,
                    now,
                    prev_hash,
                    att_hash
                );
                let Some((signed_actor, signature)) = self.rbac.sign_for_session(
                    session_token,
                    QUORUM_SIG_DOMAIN,
                    sig_payload.as_bytes(),
                ) else {
                    return Err(QuorumError::new(
                        "POLICY_BLOCKED",
                        "failed signing quorum attestation with active session key",
                    ));
                };
                let prev_state = prop.state;
                let prev_att_len = prop.attestations.len();
                prop.attestations.push(QuorumAttestation {
                    seq,
                    session_id: signed_actor.session_id,
                    actor_id: signed_actor.actor_id,
                    role: signed_actor.role,
                    tier: signed_actor.tier.level(),
                    decision: dec.clone(),
                    reason: reason.to_string(),
                    epoch_ms: now,
                    prev_attestation_hash: prev_hash,
                    attestation_hash: att_hash,
                    key_fingerprint: signed_actor.key_fingerprint,
                    signature,
                    root_authority_id: signed_actor.root_authority_id,
                });

                if dec == "REJECT"
                    && matches!(role, ActorRole::VerifierNode | ActorRole::HumanOperator)
                    && tier.at_least(RdeTier::Tier2Execute)
                {
                    prop.state = QuorumState::Rejected;
                } else if prop.state == QuorumState::Open {
                    let approvals = prop.approve_count();
                    let human_ok = !prop.require_human_signer || prop.has_human_approver();
                    if approvals >= usize::from(prop.required_m) && human_ok {
                        prop.state = QuorumState::QuorumMet;
                    }
                }
                let snap = prop.clone();
                // Persist INSIDE the proposals mutex critical section; roll back memory on error
                // so RAM and anchored quorum.db never diverge.
                if let Err(e) = persist_proposal(&root, &snap, false) {
                    prop.attestations.truncate(prev_att_len);
                    prop.state = prev_state;
                    return Err(e);
                }
                (snap, false)
            }
        };

        if expired_err {
            let _ = self.bus.publish(
                BusTopic::QuorumEvent,
                actor_id,
                format!("proposal {proposal_id} EXPIRED"),
                MsgValue::Map(vec![
                    (MsgValue::Str("action".into()), MsgValue::Str("expired".into())),
                    (MsgValue::Str("proposal_id".into()), MsgValue::Str(proposal_id.to_string())),
                    (MsgValue::Str("state".into()), MsgValue::Str("EXPIRED".into())),
                ]),
            );
            return Err(QuorumError::new(
                "QUORUM_EXPIRED",
                format!("proposal '{proposal_id}' deadline expired"),
            ));
        }

        let _ = self.bus.publish(
            BusTopic::QuorumEvent,
            actor_id,
            format!(
                "attest {proposal_id}: {actor_id} ({}) -> {dec} [state={}, {}/{}]",
                role.as_str(),
                updated.state.as_str(),
                updated.approve_count(),
                updated.required_m
            ),
            MsgValue::Map(vec![
                (MsgValue::Str("action".into()), MsgValue::Str("attest".into())),
                (MsgValue::Str("proposal_id".into()), MsgValue::Str(proposal_id.to_string())),
                (MsgValue::Str("actor_id".into()), MsgValue::Str(actor_id.to_string())),
                (MsgValue::Str("decision".into()), MsgValue::Str(dec)),
                (
                    MsgValue::Str("state".into()),
                    MsgValue::Str(updated.state.as_str().into()),
                ),
                (
                    MsgValue::Str("approvals".into()),
                    MsgValue::Uint(updated.approve_count() as u64),
                ),
                (
                    MsgValue::Str("required_m".into()),
                    MsgValue::Uint(u64::from(updated.required_m)),
                ),
            ]),
        );

        Ok(updated)
    }

    /// Verifies every cryptographic session signature on `prop.attestations` against `RbacBroker`.
    pub fn verify_proposal_signatures(&self, prop: &QuorumProposal) -> bool {
        if !prop.verify_attestation_chain() {
            return false;
        }
        for att in &prop.attestations {
            if att.session_id.is_empty() || att.signature.is_empty() || att.key_fingerprint.is_empty() {
                return false;
            }
            let Some(tier) = RdeTier::from_level(att.tier) else {
                return false;
            };
            let sig_payload = format!(
                "{}|{}|{}|{}|{}|{}|{}|{}|{}",
                prop.proposal_id,
                prop.workspace_root,
                prop.payload_blake3,
                att.seq,
                att.decision,
                att.reason,
                att.epoch_ms,
                att.prev_attestation_hash,
                att.attestation_hash
            );
            if !self.rbac.verify_session_signature_with_authority(
                &att.session_id,
                if att.root_authority_id.is_empty() {
                    None
                } else {
                    Some(att.root_authority_id.as_str())
                },
                Some(att.key_fingerprint.as_str()),
                &att.actor_id,
                att.role,
                tier,
                QUORUM_SIG_DOMAIN,
                sig_payload.as_bytes(),
                &att.signature,
            ) {
                return false;
            }
        }
        true
    }

    /// Commits a `QUORUM_MET` proposal (Tier 3 Commit ONLY). Re-verifies full BLAKE3
    /// attestation hash chain + TOCTOU `payload_blake3` parity before mutating a single disk byte.
    pub fn commit(
        &self,
        proposal_id: &str,
        caller_actor: &str,
        caller_tier: RdeTier,
        commit_message: Option<&str>,
        premise_sha256_hex: &str,
    ) -> Result<QuorumCommitOutcome, QuorumError> {
        if !caller_tier.at_least(RdeTier::Tier3Commit) {
            return Err(QuorumError::new(
                "POLICY_BLOCKED",
                format!(
                    "quorum_commit requires Tier3Commit (caller '{}' is {})",
                    caller_actor,
                    caller_tier.as_str()
                ),
            ));
        }

        let now = epoch_ms();
        let snapshot = {
            let mut guard = self.lock_proposals();
            let prop = guard.get_mut(proposal_id).ok_or_else(|| {
                QuorumError::new("NOT_FOUND", format!("quorum proposal not found: {proposal_id}"))
            })?;
            if prop.state == QuorumState::Committed {
                return Err(QuorumError::new(
                    "QUORUM_ALREADY_COMMITTED",
                    format!("proposal '{proposal_id}' is already COMMITTED"),
                ));
            }
            if prop.state == QuorumState::Committing {
                return Err(QuorumError::new(
                    "QUORUM_COMMIT_IN_PROGRESS",
                    format!("proposal '{proposal_id}' commit is already in progress"),
                ));
            }
            if prop.state == QuorumState::Rejected {
                return Err(QuorumError::new(
                    "QUORUM_REJECTED",
                    format!("proposal '{proposal_id}' was REJECTED and cannot be committed"),
                ));
            }
            if prop.state == QuorumState::Expired || now > prop.deadline_epoch_ms {
                prop.state = QuorumState::Expired;
                let root = PathBuf::from(&prop.workspace_root);
                let clone = prop.clone();
                let _ = persist_proposal(&root, &clone, false);
                return Err(QuorumError::new(
                    "QUORUM_EXPIRED",
                    format!("proposal '{proposal_id}' deadline expired"),
                ));
            }
            if prop.state != QuorumState::QuorumMet {
                return Err(QuorumError::new(
                    "QUORUM_NOT_MET",
                    format!(
                        "proposal '{proposal_id}' has not reached quorum (state={}, approvals={}/{}, human_signed={})",
                        prop.state.as_str(),
                        prop.approve_count(),
                        prop.required_m,
                        prop.has_human_approver()
                    ),
                ));
            }
            if !prop.premise_verified {
                return Err(QuorumError::new(
                    "PREMISE_BLOCKED",
                    format!("proposal '{proposal_id}' is not Premise-verified"),
                ));
            }
            if !self.verify_proposal_signatures(prop) {
                return Err(QuorumError::new(
                    "QUORUM_CHAIN_CORRUPT",
                    format!("proposal '{proposal_id}' failed cryptographic attestation signature/chain verification"),
                ));
            }
            if prop.approve_count() < usize::from(prop.required_m)
                || (prop.require_human_signer && !prop.has_human_approver())
            {
                return Err(QuorumError::new(
                    "QUORUM_NOT_MET",
                    format!("proposal '{proposal_id}' failed final quorum diversity verification"),
                ));
            }
            // Atomically claim the proposal in `Committing` state, persist the `COMMITTING`
            // WAL marker + external quorum anchor, AND register in `active_commits` while
            // holding `self.proposals` mutex so no concurrent attestation or `abort_committing`
            // can race an in-flight merge/release.
            prop.state = QuorumState::Committing;
            let root = PathBuf::from(&prop.workspace_root);
            let snap = prop.clone();
            if let Err(e) = persist_proposal(&root, &snap, false) {
                prop.state = QuorumState::QuorumMet;
                return Err(e);
            }
            self.active_commits
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(proposal_id.to_string());
            snap
        };
        let _active_commit_guard = ActiveCommitGuard {
            active_commits: &self.active_commits,
            proposal_id: proposal_id.to_string(),
        };

        let canon_root = PathBuf::from(&snapshot.workspace_root);

        let signers = snapshot.approver_ids();
        let msg = commit_message
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&snapshot.summary);

        let exec_res: Result<(String, Vec<String>, Option<String>), QuorumError> = match snapshot.kind {
            QuorumKind::SwarmOverlayMerge | QuorumKind::MultiFilePatch => {
                self.swarm_vcs
                    .apply_quorum_verified_merge(
                        &canon_root,
                        &snapshot.overlay_ids,
                        &snapshot.payload_blake3,
                        &snapshot.proposal_id,
                        msg,
                        &signers,
                        caller_actor,
                        premise_sha256_hex,
                    )
                    .map(|applied| (applied.op_hash, applied.written_rel_paths, None))
                    .map_err(|e| QuorumError::with_conflicts(&e.code, e.message, e.conflicts))
            }
            QuorumKind::CiCdReleasePromote => {
                let run_id = snapshot.release_run_id.as_deref().ok_or_else(|| {
                    QuorumError::new("INVALID_STATE", "proposal missing release_run_id")
                });
                match run_id {
                    Ok(rid) => self
                        .cicd
                        .promote_quorum_verified_release(
                            &canon_root,
                            rid,
                            &snapshot.payload_blake3,
                            caller_actor,
                            &snapshot.proposal_id,
                            &signers,
                        )
                        .map(|(rel_id, _)| (rel_id.clone(), Vec::new(), Some(rel_id)))
                        .map_err(|e| QuorumError::new(&e.code, e.message)),
                    Err(e) => Err(e),
                }
            }
        };

        let (commit_tx_hash, written_rel_paths, release_id) = match exec_res {
            Ok(v) => v,
            Err(e) => {
                {
                    let mut guard = self.lock_proposals();
                    if let Some(prop) = guard.get_mut(proposal_id)
                        && prop.state == QuorumState::Committing
                    {
                        prop.state = QuorumState::QuorumMet;
                        let _ = persist_rollback_committing_to_met(&canon_root, proposal_id);
                    }
                }
                return Err(e);
            }
        };

        let updated = {
            let mut guard = self.lock_proposals();
            let prop = guard.get_mut(proposal_id).ok_or_else(|| {
                QuorumError::new("NOT_FOUND", format!("quorum proposal disappeared: {proposal_id}"))
            })?;
            if prop.state != QuorumState::Committing {
                return Err(QuorumError::new(
                    "INVALID_STATE",
                    format!(
                        "proposal '{proposal_id}' left COMMITTING state unexpectedly ({})",
                        prop.state.as_str()
                    ),
                ));
            }
            prop.state = QuorumState::Committed;
            prop.commit_tx_hash = Some(commit_tx_hash.clone());
            let snap = prop.clone();
            if let Err(e) = persist_proposal(&canon_root, &snap, false) {
                return Err(e);
            }
            snap
        };

        let _ = self.bus.publish(
            BusTopic::QuorumEvent,
            caller_actor,
            format!(
                "committed {proposal_id} (tx={}, signers={})",
                &commit_tx_hash[..commit_tx_hash.len().min(12)],
                signers.join(",")
            ),
            MsgValue::Map(vec![
                (MsgValue::Str("action".into()), MsgValue::Str("commit".into())),
                (MsgValue::Str("proposal_id".into()), MsgValue::Str(proposal_id.to_string())),
                (MsgValue::Str("state".into()), MsgValue::Str("COMMITTED".into())),
                (
                    MsgValue::Str("commit_tx_hash".into()),
                    MsgValue::Str(commit_tx_hash.clone()),
                ),
            ]),
        );

        Ok(QuorumCommitOutcome {
            proposal: updated,
            commit_tx_hash,
            written_rel_paths,
            release_id,
        })
    }

    /// Explicit Tier 3 operator recovery for a proposal orphaned in `COMMITTING` state after an
    /// abrupt crash during merge/release promotion. Transitions `COMMITTING -> REJECTED` safely
    /// under the mutex and persists cleanly without requiring manual SQLite edits.
    pub fn abort_committing(
        &self,
        proposal_id: &str,
        caller_actor: &str,
        caller_tier: RdeTier,
        reason: &str,
    ) -> Result<QuorumProposal, QuorumError> {
        if !caller_tier.at_least(RdeTier::Tier3Commit) {
            return Err(QuorumError::new(
                "POLICY_BLOCKED",
                format!(
                    "quorum_abort_committing requires Tier3Commit (caller '{}' is {})",
                    caller_actor,
                    caller_tier.as_str()
                ),
            ));
        }
        let updated = {
            let mut guard = self.lock_proposals();
            let prop = guard.get_mut(proposal_id).ok_or_else(|| {
                QuorumError::new("NOT_FOUND", format!("quorum proposal not found: {proposal_id}"))
            })?;
            if prop.state != QuorumState::Committing {
                return Err(QuorumError::new(
                    "INVALID_STATE",
                    format!(
                        "proposal '{proposal_id}' is in state {}, not COMMITTING",
                        prop.state.as_str()
                    ),
                ));
            }
            if self
                .active_commits
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(proposal_id)
            {
                return Err(QuorumError::new(
                    "QUORUM_COMMIT_IN_PROGRESS",
                    format!(
                        "proposal '{proposal_id}' has a live in-flight commit; abort_committing is restricted to orphaned COMMITTING proposals"
                    ),
                ));
            }
            let root = PathBuf::from(&prop.workspace_root);
            let conn = open_quorum_db(&root)?;
            let existing_before = read_all_proposals_from_conn(&conn)?;
            verify_quorum_state_anchor(&root, &existing_before)?;
            conn.execute(
                "UPDATE quorum_proposals SET state = 'REJECTED' WHERE proposal_id = ?1 AND state = 'COMMITTING'",
                params![prop.proposal_id],
            )
            .map_err(|e| QuorumError::new("IO_ERROR", format!("abort_committing DB update failed: {e}")))?;
            write_quorum_state_anchor(&root, &conn)?;
            prop.state = QuorumState::Rejected;
            prop.clone()
        };
        let _ = self.bus.publish(
            BusTopic::QuorumEvent,
            caller_actor,
            format!("aborted orphaned COMMITTING proposal {proposal_id}: {reason}"),
            MsgValue::Map(vec![
                (MsgValue::Str("action".into()), MsgValue::Str("abort_committing".into())),
                (MsgValue::Str("proposal_id".into()), MsgValue::Str(proposal_id.to_string())),
                (MsgValue::Str("state".into()), MsgValue::Str("REJECTED".into())),
            ]),
        );
        Ok(updated)
    }

    pub fn list_proposals(&self, workspace_root: Option<&Path>) -> Vec<QuorumProposal> {
        if let Some(ws) = workspace_root
            && ws.is_dir()
        {
            let _ = self.load_workspace(ws);
        }
        let filter_root = workspace_root
            .and_then(|p| fs::canonicalize(p).ok())
            .map(|p| p.to_string_lossy().into_owned());
        let guard = self.lock_proposals();
        let mut list: Vec<QuorumProposal> = guard
            .values()
            .filter(|p| {
                filter_root
                    .as_ref()
                    .is_none_or(|fr| p.workspace_root == *fr)
            })
            .cloned()
            .collect();
        list.sort_by(|a, b| {
            a.created_epoch_ms
                .cmp(&b.created_epoch_ms)
                .then_with(|| a.proposal_id.cmp(&b.proposal_id))
        });
        list
    }

    pub fn get_proposal(&self, proposal_id: &str) -> Option<QuorumProposal> {
        self.lock_proposals().get(proposal_id).cloned()
    }

    /// Clean teardown on daemon shutdown: never writes to disk so removed temp directories
    /// can never have `.wright/quorum.db` resurrected.
    pub fn shutdown(&self) {
        self.lock_proposals().clear();
    }
}

#[cfg(test)]
mod wave_b_tests {
    use super::*;
    use crate::default_premise_rules;
    use crate::supervisor::JobSupervisor;
    use crate::vcs::VcsEngine;

    struct QuorumSandbox {
        base: PathBuf,
        root: PathBuf,
        previous_state_home: Option<PathBuf>,
    }

    impl QuorumSandbox {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let base = PathBuf::from(format!(
                "/tmp/wright-waveb-qrm-{tag}-{}-{nanos}",
                std::process::id()
            ));
            let root = base.join("workspace");
            let state_home = base.join("state");
            fs::create_dir_all(root.join("src")).unwrap();
            fs::create_dir_all(&state_home).unwrap();
            let canon = fs::canonicalize(&root).unwrap();
            let state_home = fs::canonicalize(&state_home).unwrap();
            let previous_state_home = TEST_QUORUM_STATE_HOME_OVERRIDE
                .with(|slot| slot.borrow_mut().replace(state_home));
            Self {
                base,
                root: canon,
                previous_state_home,
            }
        }
    }

    impl Drop for QuorumSandbox {
        fn drop(&mut self) {
            let anchor = quorum_anchor_file_path(&self.root);
            let _ = fs::remove_file(anchor);
            TEST_QUORUM_STATE_HOME_OVERRIDE.with(|slot| {
                *slot.borrow_mut() = self.previous_state_home.clone();
            });
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn make_quorum_stack(sb: &QuorumSandbox) -> (Arc<RbacBroker>, Arc<SwarmVcsManager>, Arc<QuorumManager>, Arc<WrightBus>, Arc<JobSupervisor>) {
        crate::vcs::ensure_test_machine_anchor_key();
        let bus = Arc::new(WrightBus::new());
        let leases = crate::resource_lease::ResourceLeaseManager::new(Arc::clone(&bus));
        let rules = default_premise_rules();
        let rbac = Arc::new(RbacBroker::try_new().expect("provisioned RBAC broker"));
        rbac.attach_principals_db_for_provisioning(&sb.root.join(".wright/principals.db"))
            .expect("explicit principals db provisioning");
        let sup = Arc::new(JobSupervisor::new(sb.root.join(".wright/sup.db"), [0u8; 32]).unwrap());
        let cicd = Arc::new(CiCdManager::new(Arc::clone(&sup), rules.clone()));
        let swarm_vcs = SwarmVcsManager::new(Arc::clone(&bus), leases, rules);
        let quorum = QuorumManager::new(
            Arc::clone(&bus),
            Arc::clone(&swarm_vcs),
            cicd,
            Arc::clone(&rbac),
        );
        (rbac, swarm_vcs, quorum, bus, sup)
    }

    #[test]
    fn test_wave_b_h2_quorum_external_anchor_tamper_missing_and_active_commit_guard() {
        crate::vcs::ensure_test_machine_anchor_key();
        let sb = QuorumSandbox::new("h2");
        fs::write(sb.root.join("src/lib.rs"), "pub fn f(x: f128) -> f128 { x + 1.0 }\n").unwrap();
        let mut vcs = VcsEngine::new();
        vcs.init_repo(&sb.root).unwrap();
        let mut parser = crate::ffi_arena::UniversalParser::new().unwrap();
        let _ = vcs
            .commit(&sb.root, "init", &default_premise_rules(), "r", &mut parser)
            .unwrap();

        let (rbac, swarm_vcs, q1, bus1, sup1) = make_quorum_stack(&sb);
        let (_p_ver, s_ver) = rbac.enroll_principal("ver-1", "VerifierNode", 2).unwrap();
        let (_p_hum, s_hum) = rbac.enroll_principal("hum-1", "HumanOperator", 3).unwrap();
        let ver_sess = rbac.authenticate_principal(&s_ver, "ver-1").unwrap();
        let hum_sess = rbac.authenticate_principal(&s_hum, "hum-1").unwrap();

        let ov = swarm_vcs.open_overlay(&sb.root, "nmi-1", None).unwrap();
        swarm_vcs
            .put_file(
                &ov.overlay_id,
                "src/lib.rs",
                "pub fn f(x: f128) -> f128 { x + 2.0 }\n",
            )
            .unwrap();
        let prop = q1
            .propose(
                &sb.root,
                QuorumKind::SwarmOverlayMerge,
                "nmi-1",
                vec![ov.overlay_id.clone()],
                2,
                3,
                true,
                "H2 anchor test",
                None,
                None,
            )
            .unwrap();

        // Approve then Veto (REJECT) -> state becomes REJECTED with 2 attestations.
        q1.attest_with_token(&prop.proposal_id, Some(&ver_sess.session_token), "APPROVE", "ok")
            .unwrap();
        let rej = q1
            .attest_with_token(&prop.proposal_id, Some(&hum_sess.session_token), "REJECT", "veto")
            .unwrap();
        assert_eq!(rej.state, QuorumState::Rejected);

        let anchor_path = quorum_anchor_file_path(&sb.root);
        assert!(anchor_path.is_file(), "external quorum anchor MUST exist");
        let saved_anchor = fs::read(&anchor_path).unwrap();

        // 1. Missing external anchor -> fresh QuorumManager MUST fail closed (INTEGRITY_ERROR).
        fs::remove_file(&anchor_path).unwrap();
        let (_, _, q_missing, bus_m, sup_m) = make_quorum_stack(&sb);
        let err_missing = q_missing
            .load_workspace(&sb.root)
            .expect_err("missing external quorum anchor MUST fail closed");
        assert_eq!(err_missing.code, "INTEGRITY_ERROR", "{err_missing:?}");
        bus_m.shutdown_all();
        sup_m.shutdown_all();

        // Restore anchor -> reload succeeds cleanly.
        fs::write(&anchor_path, &saved_anchor).unwrap();
        let (_, _, q_ok, bus_ok, sup_ok) = make_quorum_stack(&sb);
        assert_eq!(q_ok.load_workspace(&sb.root).unwrap(), 1);
        assert_eq!(
            q_ok.get_proposal(&prop.proposal_id).unwrap().state,
            QuorumState::Rejected
        );
        bus_ok.shutdown_all();
        sup_ok.shutdown_all();

        // 1b. Deleting `quorum.db` while external anchor exists MUST fail closed (no silent empty load!).
        let db_path = sb.root.join(".wright/quorum.db");
        let saved_db = fs::read(&db_path).unwrap();
        fs::remove_file(&db_path).unwrap();
        let (_, _, q_deleted_db, bus_d, sup_d) = make_quorum_stack(&sb);
        let err_deleted_db = q_deleted_db
            .load_workspace(&sb.root)
            .expect_err("deleted quorum.db with existing external anchor MUST fail closed");
        assert_eq!(err_deleted_db.code, "INTEGRITY_ERROR", "{err_deleted_db:?}");
        bus_d.shutdown_all();
        sup_d.shutdown_all();
        fs::write(&db_path, &saved_db).unwrap();

        // 2. Tamper policy (`required_m` lowered 2->1, state flipped to QUORUM_MET) -> fail closed!
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE quorum_proposals SET required_m = 1, state = 'QUORUM_MET' WHERE proposal_id = ?1",
                params![prop.proposal_id],
            )
            .unwrap();
        }
        let (_, _, q_tamper1, bus_t1, sup_t1) = make_quorum_stack(&sb);
        let err_t1 = q_tamper1
            .load_workspace(&sb.root)
            .expect_err("lowered required_m / flipped state MUST fail closed on load");
        assert_eq!(err_t1.code, "INTEGRITY_ERROR", "{err_t1:?}");
        bus_t1.shutdown_all();
        sup_t1.shutdown_all();

        // 3. Delete trailing REJECT attestation + flip state OPEN -> fail closed on BOTH load AND subsequent write (no laundering!).
        fs::write(&db_path, &saved_db).unwrap();
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "DELETE FROM quorum_attestations WHERE proposal_id = ?1 AND decision = 'REJECT'",
                params![prop.proposal_id],
            )
            .unwrap();
            conn.execute(
                "UPDATE quorum_proposals SET state = 'OPEN' WHERE proposal_id = ?1",
                params![prop.proposal_id],
            )
            .unwrap();
        }
        let (_, _, q_tamper2, bus_t2, sup_t2) = make_quorum_stack(&sb);
        let err_t2 = q_tamper2
            .load_workspace(&sb.root)
            .expect_err("deleted trailing REJECT attestation MUST fail closed on load");
        assert_eq!(err_t2.code, "INTEGRITY_ERROR", "{err_t2:?}");
        let err_launder = q_tamper2
            .propose(
                &sb.root,
                QuorumKind::SwarmOverlayMerge,
                "nmi-1",
                vec![ov.overlay_id.clone()],
                2,
                3,
                true,
                "attempt launder",
                None,
                None,
            )
            .expect_err("subsequent propose MUST NOT launder tampered quorum.db");
        assert_eq!(err_launder.code, "INTEGRITY_ERROR", "{err_launder:?}");
        bus_t2.shutdown_all();
        sup_t2.shutdown_all();

        // 4. Restore valid DB & anchor, simulate legitimate COMMITTING persisted with valid anchor,
        //    prove `active_commits` blocks abort while in-flight, and succeeds once orphaned.
        fs::write(&db_path, &saved_db).unwrap();
        fs::write(&anchor_path, &saved_anchor).unwrap();
        let prop2 = q1
            .propose(
                &sb.root,
                QuorumKind::SwarmOverlayMerge,
                "nmi-1",
                vec![ov.overlay_id],
                2,
                3,
                true,
                "committing guard test",
                None,
                None,
            )
            .unwrap();
        q1.attest_with_token(&prop2.proposal_id, Some(&ver_sess.session_token), "APPROVE", "ok")
            .unwrap();
        let met = q1
            .attest_with_token(&prop2.proposal_id, Some(&hum_sess.session_token), "APPROVE", "ok")
            .unwrap();
        assert_eq!(met.state, QuorumState::QuorumMet);
        {
            let mut guard = q1.lock_proposals();
            let p = guard.get_mut(&prop2.proposal_id).unwrap();
            p.state = QuorumState::Committing;
            let snap = p.clone();
            persist_proposal(&sb.root, &snap, false).unwrap();
            q1.active_commits
                .lock()
                .unwrap()
                .insert(prop2.proposal_id.clone());
        }
        // In-flight commit MUST NOT be abortable!
        let err_inflight = q1
            .abort_committing(&prop2.proposal_id, "hum-1", RdeTier::Tier3Commit, "race")
            .expect_err("abort_committing MUST reject live in-flight commit");
        assert_eq!(err_inflight.code, "QUORUM_COMMIT_IN_PROGRESS");

        // Fresh QuorumManager (simulating restart after crash; active_commits is empty):
        let (_, _, q_rec, bus_r, sup_r) = make_quorum_stack(&sb);
        assert_eq!(q_rec.load_workspace(&sb.root).unwrap(), 2);
        let aborted = q_rec
            .abort_committing(&prop2.proposal_id, "hum-1", RdeTier::Tier3Commit, "orphan recovery")
            .expect("orphaned COMMITTING proposal with valid anchor MUST abort cleanly");
        assert_eq!(aborted.state, QuorumState::Rejected);
        // Reload again after abort -> anchor updated and verifies cleanly as REJECTED!
        let (_, _, q_rec2, bus_r2, sup_r2) = make_quorum_stack(&sb);
        assert_eq!(q_rec2.load_workspace(&sb.root).unwrap(), 2);
        assert_eq!(
            q_rec2.get_proposal(&prop2.proposal_id).unwrap().state,
            QuorumState::Rejected
        );

        bus_r2.shutdown_all();
        sup_r2.shutdown_all();
        bus_r.shutdown_all();
        sup_r.shutdown_all();
        bus1.shutdown_all();
        sup1.shutdown_all();
    }
}
