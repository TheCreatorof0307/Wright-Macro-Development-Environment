//! Cryptographic actor identity, capability-tier RBAC (RdeTier) & immutable
//! BLAKE3 hash-chained audit ledger (M21 v2.1.0).
//!
//! Zero external crates: BLAKE3 via existing `crate::vcs::blake3_hash_parts` /
//! `crate::vcs::blake3_hex` (`wright_blake3_hash` FFI). Unpredictable entropy
//! from `/dev/urandom`. Local primary 0600 UDS/SHM with no explicit
//! `session_token` binds to an implicit local primary `HumanOperator`
//! (`Tier3Commit`) for full backward compatibility.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::Read;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::vcs::{blake3_hash_parts, blake3_hex};

pub const AUDIT_RING_CAPACITY: usize = 4096;
pub const POLICY_BLOCKED: &str = "POLICY_BLOCKED";

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RdeTier {
    Tier0Observe = 0,
    Tier1Propose = 1,
    Tier2Execute = 2,
    Tier3Commit = 3,
}

impl RdeTier {
    pub fn level(self) -> u8 { self as u8 }
    pub fn from_level(level: u8) -> Option<Self> {
        match level {
            0 => Some(RdeTier::Tier0Observe),
            1 => Some(RdeTier::Tier1Propose),
            2 => Some(RdeTier::Tier2Execute),
            3 => Some(RdeTier::Tier3Commit),
            _ => None,
        }
    }
    pub fn at_least(self, required: RdeTier) -> bool { self.level() >= required.level() }
    pub fn as_str(self) -> &'static str {
        match self {
            RdeTier::Tier0Observe => "Tier0Observe",
            RdeTier::Tier1Propose => "Tier1Propose",
            RdeTier::Tier2Execute => "Tier2Execute",
            RdeTier::Tier3Commit => "Tier3Commit",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ActorRole {
    HumanOperator,
    NmiWorker,
    VerifierNode,
    ReadOnlyObserver,
}

impl ActorRole {
    pub fn max_tier(self) -> RdeTier {
        match self {
            ActorRole::HumanOperator => RdeTier::Tier3Commit,
            ActorRole::VerifierNode => RdeTier::Tier2Execute,
            ActorRole::NmiWorker => RdeTier::Tier1Propose,
            ActorRole::ReadOnlyObserver => RdeTier::Tier0Observe,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            ActorRole::HumanOperator => "HumanOperator",
            ActorRole::NmiWorker => "NmiWorker",
            ActorRole::VerifierNode => "VerifierNode",
            ActorRole::ReadOnlyObserver => "ReadOnlyObserver",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "HumanOperator" => Some(ActorRole::HumanOperator),
            "NmiWorker" => Some(ActorRole::NmiWorker),
            "VerifierNode" => Some(ActorRole::VerifierNode),
            "ReadOnlyObserver" => Some(ActorRole::ReadOnlyObserver),
            _ => None,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AuditDecision { Allow, PolicyBlocked, Revoked }

impl AuditDecision {
    pub fn as_str(self) -> &'static str {
        match self { AuditDecision::Allow => "ALLOW", AuditDecision::PolicyBlocked => POLICY_BLOCKED, AuditDecision::Revoked => "REVOKED" }
    }
}

#[derive(Clone, Debug)]
pub struct ActorSession {
    pub session_id: String,
    pub session_token: String,
    pub actor_id: String,
    pub role: ActorRole,
    pub tier: RdeTier,
    pub label: String,
    pub revoked: bool,
    pub shm_slot: Option<u16>,
    pub created_epoch_ms: u64,
}

#[derive(Clone, Debug)]
pub struct AuditEvent {
    pub seq: u64,
    pub epoch_ms: u64,
    pub session_id: String,
    pub actor_id: String,
    pub role: ActorRole,
    pub tier: RdeTier,
    pub method: String,
    pub decision: AuditDecision,
    pub detail: String,
    pub entry_hash: String,
}

#[derive(Clone, Debug)]
pub struct PolicyBlocked {
    pub actor_id: String,
    pub tier: RdeTier,
    pub method: String,
    pub required_tier: RdeTier,
    pub detail: String,
}

impl std::fmt::Display for PolicyBlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{POLICY_BLOCKED}: actor '{}' ({}) denied '{}' (requires {})", self.actor_id, self.tier.as_str(), self.method, self.required_tier.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RbacError {
    OverPrivileged { requested: RdeTier, max: RdeTier },
    InvalidRole,
    InvalidTier,
    UnknownMethod,
    SessionRevoked,
    InvalidToken,
    NotFound,
    Entropy,
}

impl std::fmt::Display for RbacError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RbacError::OverPrivileged { requested, max } => write!(f, "{POLICY_BLOCKED}: requested {} exceeds role max {}", requested.as_str(), max.as_str()),
            RbacError::InvalidRole => write!(f, "invalid actor role"),
            RbacError::InvalidTier => write!(f, "invalid RdeTier"),
            RbacError::UnknownMethod => write!(f, "unknown RPC method"),
            RbacError::SessionRevoked => write!(f, "{POLICY_BLOCKED}: invalid or revoked session token"),
            RbacError::InvalidToken => write!(f, "{POLICY_BLOCKED}: invalid or revoked session token"),
            RbacError::NotFound => write!(f, "session not found"),
            RbacError::Entropy => write!(f, "failed reading /dev/urandom"),
        }
    }
}

impl std::error::Error for RbacError {}

fn epoch_ms() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }

fn read_urandom32() -> Result<[u8; 32], RbacError> {
    let mut buf = [0u8; 32];
    let mut f = File::open("/dev/urandom").map_err(|_| RbacError::Entropy)?;
    f.read_exact(&mut buf).map_err(|_| RbacError::Entropy)?;
    Ok(buf)
}

/// Map an RPC method to its minimum required `RdeTier`.
pub fn required_tier(method: &str) -> RdeTier {
    match method {
        // Tier 3: state-mutating approvals + commits
        "apply_verified_tx" | "apply_patch" | "apply_verified_transaction" | "pipeline_apply_bundle"
        | "git_stage_file" | "git_unstage_file" | "git_stage_hunk" | "git_unstage_hunk"
        | "git_discard_file" | "git_commit_verified" | "git_checkout_branch" | "rde_session_revoke" => RdeTier::Tier3Commit,
        // Tier 2: bounded execution
        "job_spawn" | "shell_spawn" | "pipeline_start" | "pipeline_step" | "debug_launch" | "debug_command"
        | "job_write" | "job_resize" | "job_cancel" | "job_interrupt" => RdeTier::Tier2Execute,
        // Tier 1: propose into quarantine only
        "workspace_replace_quarantine" | "agent_propose" | "validate_premise" | "validate_premise_ast" => RdeTier::Tier1Propose,
        // Tier 0: everything else (reads, ping, RDE reads, shell list, etc.)
        _ => RdeTier::Tier0Observe,
    }
}

pub struct RbacBroker {
    sessions: Mutex<HashMap<String, ActorSession>>,
    token_index: Mutex<HashMap<String, String>>, // session_token -> session_id
    audit: Mutex<VecDeque<AuditEvent>>,
    seq: AtomicU64,
    nonce: AtomicU64,
    prev_hash: Mutex<String>,
    policy_blocked_total: AtomicU64,
}

impl Default for RbacBroker { fn default() -> Self { Self::new() } }

impl RbacBroker {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            token_index: Mutex::new(HashMap::new()),
            audit: Mutex::new(VecDeque::new()),
            seq: AtomicU64::new(0),
            nonce: AtomicU64::new(0),
            prev_hash: Mutex::new("0".repeat(64)),
            policy_blocked_total: AtomicU64::new(0),
        }
    }

    fn record(&self, session_id: &str, actor_id: &str, role: ActorRole, tier: RdeTier, method: &str, decision: AuditDecision, detail: &str) {
        let seq = self.seq.fetch_add(1, Ordering::AcqRel) + 1;
        let epoch_ms = epoch_ms();
        // Hold `prev_hash` + `audit` locks together so the BLAKE3 chain order == ring order under concurrency.
        let mut ring = self.audit.lock().expect("audit");
        let mut prev = self.prev_hash.lock().expect("prev_hash");
        let seq_b = seq.to_be_bytes();
        let epoch_b = epoch_ms.to_be_bytes();
        let parts: [&[u8]; 7] = [
            prev.as_bytes(), &seq_b, actor_id.as_bytes(), method.as_bytes(), decision.as_str().as_bytes(), detail.as_bytes(), &epoch_b,
        ];
        let entry_hash = blake3_hex(&blake3_hash_parts(&parts));
        *prev = entry_hash.clone();
        let ev = AuditEvent {
            seq, epoch_ms, session_id: session_id.to_string(), actor_id: actor_id.to_string(), role, tier,
            method: method.to_string(), decision, detail: detail.to_string(), entry_hash,
        };
        if decision == AuditDecision::PolicyBlocked { self.policy_blocked_total.fetch_add(1, Ordering::AcqRel); }
        if ring.len() >= AUDIT_RING_CAPACITY { ring.pop_front(); }
        ring.push_back(ev);
    }

    /// `rde_session_open`. Reject over-privileged `requested_tier` with `POLICY_BLOCKED`.
    pub fn open_session(&self, actor_id: &str, role_str: &str, requested_tier_level: u8, label: &str, request_shm: bool) -> Result<ActorSession, RbacError> {
        let role = ActorRole::parse(role_str).ok_or(RbacError::InvalidRole)?;
        let requested = RdeTier::from_level(requested_tier_level).ok_or(RbacError::InvalidTier)?;
        let max = role.max_tier();
        if !requested.at_least(RdeTier::Tier0Observe) || requested.level() > max.level() {
            self.record("", actor_id, role, requested, "rde_session_open", AuditDecision::PolicyBlocked,
                &format!("requested {} exceeds role max {}", requested.as_str(), max.as_str()));
            return Err(RbacError::OverPrivileged { requested, max });
        }
        let tier = requested;
        let entropy = read_urandom32()?;
        let nonce = self.nonce.fetch_add(1, Ordering::AcqRel) + 1;
        let epoch = epoch_ms();
        let nonce_b = nonce.to_be_bytes();
        let epoch_b = epoch.to_be_bytes();
        let session_key_parts: [&[u8]; 5] = [&entropy, &nonce_b, actor_id.as_bytes(), &epoch_b, label.as_bytes()];
        let session_key = blake3_hash_parts(&session_key_parts);
        let session_id = blake3_hex(&session_key).chars().take(32).collect::<String>();
        let token_parts: [&[u8]; 4] = [&session_key, &entropy, b"wright-rde-v2.1.0", &nonce_b];
        let session_token = blake3_hex(&blake3_hash_parts(&token_parts));
        let session = ActorSession {
            session_id: session_id.clone(), session_token: session_token.clone(), actor_id: actor_id.to_string(),
            role, tier, label: label.to_string(), revoked: false, shm_slot: None, created_epoch_ms: epoch,
        };
        self.sessions.lock().expect("sessions").insert(session_id.clone(), session.clone());
        self.token_index.lock().expect("token_index").insert(session_token, session_id.clone());
        self.record(&session_id, actor_id, role, tier, "rde_session_open", AuditDecision::Allow, if request_shm { "shm requested" } else { "" });
        Ok(session)
    }

    /// `rde_session_close`.
    pub fn close_session(&self, session_id: &str) -> bool {
        let mut sessions = self.sessions.lock().expect("sessions");
        if let Some(s) = sessions.get_mut(session_id) {
            s.revoked = true;
            let token = s.session_token.clone();
            let actor = s.actor_id.clone(); let role = s.role; let tier = s.tier;
            drop(sessions);
            self.token_index.lock().expect("token_index").remove(&token);
            self.record(session_id, &actor, role, tier, "rde_session_close", AuditDecision::Revoked, "");
            true
        } else { false }
    }

    /// `rde_session_revoke`. Returns shm slot that should be released by caller.
    pub fn revoke_session(&self, session_id: &str) -> Option<u16> {
        let mut sessions = self.sessions.lock().expect("sessions");
        if let Some(s) = sessions.get_mut(session_id) {
            s.revoked = true;
            let slot = s.shm_slot;
            let token = s.session_token.clone();
            let actor = s.actor_id.clone(); let role = s.role; let tier = s.tier;
            drop(sessions);
            self.token_index.lock().expect("token_index").remove(&token);
            self.record(session_id, &actor, role, tier, "rde_session_revoke", AuditDecision::Revoked, "");
            slot
        } else { None }
    }

    pub fn set_shm_slot(&self, session_id: &str, slot: Option<u16>) { if let Some(s) = self.sessions.lock().expect("sessions").get_mut(session_id) { s.shm_slot = slot; } }

    /// Validate `session_token`. When `session_token` is `None`, bind implicit local primary `HumanOperator`.
    /// Explicit token MUST match an active non-revoked session AND tier >= `required_tier(method)`.
    pub fn check(&self, session_token: Option<&str>, method: &str) -> Result<RdeTier, PolicyBlocked> {
        let required = required_tier(method);
        let token = session_token.filter(|t| !t.is_empty());
        let Some(token) = token else {
            // Local primary 0600 UDS/SHM, no explicit token -> implicit Tier3Commit (backward compatible).
            if method != "ping" { self.record("local-primary", "local-operator", ActorRole::HumanOperator, RdeTier::Tier3Commit, method, AuditDecision::Allow, "implicit local primary"); }
            return Ok(RdeTier::Tier3Commit);
        };
        let sid = {
            let idx = self.token_index.lock().expect("token_index");
            idx.get(token).cloned()
        };
        let Some(sid) = sid else {
            self.record("", "unknown", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, method, AuditDecision::PolicyBlocked, "invalid or revoked session token");
            return Err(PolicyBlocked { actor_id: "unknown".into(), tier: RdeTier::Tier0Observe, method: method.into(), required_tier: required, detail: "invalid or revoked session token".into() });
        };
        let sessions = self.sessions.lock().expect("sessions");
        let Some(s) = sessions.get(&sid) else {
            drop(sessions);
            self.record(&sid, "unknown", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, method, AuditDecision::PolicyBlocked, "invalid or revoked session token");
            return Err(PolicyBlocked { actor_id: "unknown".into(), tier: RdeTier::Tier0Observe, method: method.into(), required_tier: required, detail: "invalid or revoked session token".into() });
        };
        if s.revoked {
            let actor = s.actor_id.clone(); let role = s.role; let tier = s.tier;
            drop(sessions);
            self.record(&sid, &actor, role, tier, method, AuditDecision::PolicyBlocked, "invalid or revoked session token");
            return Err(PolicyBlocked { actor_id: actor, tier, method: method.into(), required_tier: required, detail: "invalid or revoked session token".into() });
        }
        if !s.tier.at_least(required) {
            let actor = s.actor_id.clone(); let role = s.role; let tier = s.tier;
            drop(sessions);
            self.record(&sid, &actor, role, tier, method, AuditDecision::PolicyBlocked, &format!("actor '{actor}' ({}) denied '{method}' (requires {})", tier.as_str(), required.as_str()));
            return Err(PolicyBlocked { actor_id: actor, tier, method: method.into(), required_tier: required, detail: format!("actor denied '{method}' (requires {})", required.as_str()) });
        }
        let tier = s.tier; let actor = s.actor_id.clone(); let role = s.role;
        drop(sessions);
        // M21 trim: skip routine allowed `ping` from the BLAKE3 audit ring to keep <5us p50 RTT.
        // Full hash-chained audit is preserved on rde_session_*, POLICY_BLOCKED denials, and all mutating/non-ping calls.
        if method != "ping" { self.record(&sid, &actor, role, tier, method, AuditDecision::Allow, ""); }
        Ok(tier)
    }

    pub fn audit_log(&self, limit: usize) -> Vec<AuditEvent> {
        let ring = self.audit.lock().expect("audit");
        let n = ring.len();
        let start = n.saturating_sub(limit);
        ring.iter().skip(start).cloned().collect()
    }

    pub fn list_sessions(&self) -> Vec<ActorSession> { self.sessions.lock().expect("sessions").values().cloned().collect() }
    pub fn active_sessions(&self) -> Vec<ActorSession> { self.sessions.lock().expect("sessions").values().filter(|s| !s.revoked).cloned().collect() }
    pub fn policy_blocked_total(&self) -> u64 { self.policy_blocked_total.load(Ordering::Acquire) }
    pub fn seq(&self) -> u64 { self.seq.load(Ordering::Acquire) }

    /// Verify BLAKE3 hash chain integrity (recompute `entry_hash` chaining `prev_hash`).
    pub fn verify_audit_chain(&self) -> bool {
        let ring = self.audit.lock().expect("audit");
        let mut prev = "0".repeat(64);
        for ev in ring.iter() {
            let seq_b = ev.seq.to_be_bytes();
            let epoch_b = ev.epoch_ms.to_be_bytes();
            let parts: [&[u8]; 7] = [prev.as_bytes(), &seq_b, ev.actor_id.as_bytes(), ev.method.as_bytes(), ev.decision.as_str().as_bytes(), ev.detail.as_bytes(), &epoch_b];
            let expect = blake3_hex(&blake3_hash_parts(&parts));
            if expect != ev.entry_hash { return false; }
            prev = ev.entry_hash.clone();
        }
        true
    }
}
