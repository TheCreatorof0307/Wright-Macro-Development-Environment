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
    pub prev_hash: String,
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
        // Tier 3: state-mutating approvals + commits + sovereign workspace mutations + CD rollback + Ring 1 test panic
        "apply_patch" | "apply_verified_transaction" | "pipeline_apply_bundle"
        | "git_stage_file" | "git_unstage_file" | "git_stage_hunk" | "git_unstage_hunk"
        | "git_discard_file" | "git_commit_verified" | "git_checkout_branch" | "rde_session_revoke"
        | "crud_create" | "crud_update" | "crud_rename" | "crud_delete" | "crud_restore"
        | "cicd_rollback" | "ring1_inject_test_panic" => RdeTier::Tier3Commit,
        // Tier 2: bounded execution + surface lifecycle + CI execution
        "job_spawn" | "shell_spawn" | "pipeline_start" | "pipeline_step" | "debug_launch" | "debug_command"
        | "job_write" | "job_resize" | "job_cancel" | "job_interrupt"
        | "surface_open" | "surface_commit" | "surface_bind_resource" | "surface_close" | "surface_kill"
        | "cicd_run_start" | "cicd_cancel" | "cicd_kill" => RdeTier::Tier2Execute,
        // Tier 1: propose into quarantine / ephemeral swarm overlays (apply=true checked dynamically for Tier3Commit)
        "workspace_replace_quarantine" | "agent_propose" | "validate_premise" | "validate_premise_ast"
        | "vcs_overlay_open" | "vcs_overlay_put" | "vcs_overlay_discard" | "vcs_overlay_merge_nway" => RdeTier::Tier1Propose,
        // Tier 0: reads, ping, RDE reads, shell list, surface_list, crud_read, crud_list_trash,
        // cicd_load_spec/status/list, bus_subscribe_wake/unsubscribe/poll_events/publish_editor_focus,
        // rde_resource_leases, rde_ring1_status, vcs_overlay_list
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
    lock_poison_recoveries: AtomicU64,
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
            lock_poison_recoveries: AtomicU64::new(0),
        }
    }

    fn lock_or_recover<'a, T>(&self, m: &'a Mutex<T>) -> std::sync::MutexGuard<'a, T> {
        m.lock().unwrap_or_else(|e| {
            self.lock_poison_recoveries.fetch_add(1, Ordering::Relaxed);
            e.into_inner()
        })
    }

    fn compute_entry_hash(
        prev_hash: &str,
        seq: u64,
        session_id: &str,
        actor_id: &str,
        role: ActorRole,
        tier: RdeTier,
        method: &str,
        decision: AuditDecision,
        detail: &str,
        epoch_ms: u64,
    ) -> String {
        let seq_b = seq.to_be_bytes();
        let tier_b = [tier.level()];
        let epoch_b = epoch_ms.to_be_bytes();
        let parts: [&[u8]; 10] = [
            prev_hash.as_bytes(),
            &seq_b,
            session_id.as_bytes(),
            actor_id.as_bytes(),
            role.as_str().as_bytes(),
            &tier_b,
            method.as_bytes(),
            decision.as_str().as_bytes(),
            detail.as_bytes(),
            &epoch_b,
        ];
        blake3_hex(&blake3_hash_parts(&parts))
    }

    fn record(&self, session_id: &str, actor_id: &str, role: ActorRole, tier: RdeTier, method: &str, decision: AuditDecision, detail: &str) {
        // Sequence allocation occurs under the same locks as chain insertion so concurrent
        // callers cannot publish monotonically inverted audit records.
        let mut ring = self.lock_or_recover(&self.audit);
        let mut prev = self.lock_or_recover(&self.prev_hash);
        let seq = self.seq.fetch_add(1, Ordering::AcqRel) + 1;
        let epoch_ms = epoch_ms();
        let prev_hash = prev.clone();
        let entry_hash = Self::compute_entry_hash(
            &prev_hash, seq, session_id, actor_id, role, tier, method, decision, detail, epoch_ms,
        );
        *prev = entry_hash.clone();
        let ev = AuditEvent {
            seq,
            epoch_ms,
            prev_hash,
            session_id: session_id.to_string(),
            actor_id: actor_id.to_string(),
            role,
            tier,
            method: method.to_string(),
            decision,
            detail: detail.to_string(),
            entry_hash,
        };
        if decision == AuditDecision::PolicyBlocked { self.policy_blocked_total.fetch_add(1, Ordering::AcqRel); }
        if ring.len() >= AUDIT_RING_CAPACITY { ring.pop_front(); }
        ring.push_back(ev);
    }

    /// Strict u64 tier parser entrypoint (never truncates via `as u8` before bounds check).
    pub fn open_session_u64(&self, actor_id: &str, role_str: &str, requested_tier_raw: u64, label: &str, request_shm: bool) -> Result<ActorSession, RbacError> {
        let Ok(level_u8) = u8::try_from(requested_tier_raw) else {
            self.record("", actor_id, ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, "rde_session_open", AuditDecision::PolicyBlocked,
                &format!("invalid requested_tier {requested_tier_raw} (must be 0..=3)"));
            return Err(RbacError::InvalidTier);
        };
        self.open_session(actor_id, role_str, level_u8, label, request_shm)
    }

    pub fn record_invalid_tier_request(&self, actor_id: &str, detail: &str) {
        self.record("", actor_id, ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, "rde_session_open", AuditDecision::PolicyBlocked, detail);
    }

    /// `rde_session_open`. Reject over-privileged `requested_tier` with `POLICY_BLOCKED`.
    pub fn open_session(&self, actor_id: &str, role_str: &str, requested_tier_level: u8, label: &str, request_shm: bool) -> Result<ActorSession, RbacError> {
        let role = ActorRole::parse(role_str).ok_or(RbacError::InvalidRole)?;
        let Some(requested) = RdeTier::from_level(requested_tier_level) else {
            self.record("", actor_id, role, RdeTier::Tier0Observe, "rde_session_open", AuditDecision::PolicyBlocked,
                &format!("invalid requested_tier {requested_tier_level} (must be 0..=3)"));
            return Err(RbacError::InvalidTier);
        };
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
        self.lock_or_recover(&self.sessions).insert(session_id.clone(), session.clone());
        self.lock_or_recover(&self.token_index).insert(session_token, session_id.clone());
        self.record(&session_id, actor_id, role, tier, "rde_session_open", AuditDecision::Allow, if request_shm { "shm requested" } else { "" });
        Ok(session)
    }

    /// `rde_session_close` enforcing caller ownership (session's own token) or `Tier3Commit` authority.
    pub fn close_session_authorized(&self, session_id: &str, caller_token: Option<&str>) -> Result<(bool, Option<u16>), PolicyBlocked> {
        let tok_opt = caller_token.filter(|t| !t.is_empty());
        if let Some(tok) = tok_opt {
            let caller_sid = self.lock_or_recover(&self.token_index).get(tok).cloned();
            let Some(csid) = caller_sid else {
                let pb = PolicyBlocked {
                    actor_id: "unknown".into(),
                    tier: RdeTier::Tier0Observe,
                    method: "rde_session_close".into(),
                    required_tier: RdeTier::Tier3Commit,
                    detail: "invalid caller session token".into(),
                };
                self.record("", "unknown", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, "rde_session_close", AuditDecision::PolicyBlocked, &pb.detail);
                return Err(pb);
            };
            let sessions = self.lock_or_recover(&self.sessions);
            let Some(caller) = sessions.get(&csid) else {
                drop(sessions);
                let pb = PolicyBlocked {
                    actor_id: "unknown".into(),
                    tier: RdeTier::Tier0Observe,
                    method: "rde_session_close".into(),
                    required_tier: RdeTier::Tier3Commit,
                    detail: "caller session missing".into(),
                };
                self.record(&csid, "unknown", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, "rde_session_close", AuditDecision::PolicyBlocked, &pb.detail);
                return Err(pb);
            };
            if caller.revoked {
                let pb = PolicyBlocked {
                    actor_id: caller.actor_id.clone(),
                    tier: caller.tier,
                    method: "rde_session_close".into(),
                    required_tier: RdeTier::Tier3Commit,
                    detail: "revoked caller session".into(),
                };
                let role = caller.role;
                drop(sessions);
                self.record(&csid, &pb.actor_id, role, pb.tier, "rde_session_close", AuditDecision::PolicyBlocked, &pb.detail);
                return Err(pb);
            }
            if csid != session_id && !caller.tier.at_least(RdeTier::Tier3Commit) {
                let actor = caller.actor_id.clone();
                let role = caller.role;
                let tier = caller.tier;
                drop(sessions);
                let detail = format!("actor '{actor}' ({}) cannot close another actor's session", tier.as_str());
                self.record(&csid, &actor, role, tier, "rde_session_close", AuditDecision::PolicyBlocked, &detail);
                return Err(PolicyBlocked {
                    actor_id: actor,
                    tier,
                    method: "rde_session_close".into(),
                    required_tier: RdeTier::Tier3Commit,
                    detail,
                });
            }
        }
        Ok(self.close_session_internal(session_id))
    }

    fn close_session_internal(&self, session_id: &str) -> (bool, Option<u16>) {
        let mut sessions = self.lock_or_recover(&self.sessions);
        if let Some(s) = sessions.get_mut(session_id) {
            if s.revoked {
                return (false, None);
            }
            s.revoked = true;
            let slot = s.shm_slot;
            let token = s.session_token.clone();
            let actor = s.actor_id.clone(); let role = s.role; let tier = s.tier;
            drop(sessions);
            self.lock_or_recover(&self.token_index).remove(&token);
            self.record(session_id, &actor, role, tier, "rde_session_close", AuditDecision::Revoked, "");
            (true, slot)
        } else { (false, None) }
    }

    /// Legacy/internal close helper.
    pub fn close_session(&self, session_id: &str) -> bool {
        self.close_session_internal(session_id).0
    }

    /// `rde_session_revoke`. Returns `(session_found_and_revoked, shm_slot_if_any)` so non-SHM sessions report `revoked=true`.
    pub fn revoke_session(&self, session_id: &str) -> (bool, Option<u16>) {
        let mut sessions = self.lock_or_recover(&self.sessions);
        if let Some(s) = sessions.get_mut(session_id) {
            if s.revoked {
                return (false, None);
            }
            s.revoked = true;
            let slot = s.shm_slot;
            let token = s.session_token.clone();
            let actor = s.actor_id.clone(); let role = s.role; let tier = s.tier;
            drop(sessions);
            self.lock_or_recover(&self.token_index).remove(&token);
            self.record(session_id, &actor, role, tier, "rde_session_revoke", AuditDecision::Revoked, "");
            (true, slot)
        } else { (false, None) }
    }

    /// Ring 1 anomaly containment hook: deterministically revokes active non-human
    /// Tier 0/1 sessions belonging to `actor_id` while NEVER touching `HumanOperator`
    /// or Tier 2/3 sessions. Returns `(session_id, shm_slot)` pairs for SHM teardown.
    pub fn contain_nonhuman_actor(&self, actor_id: &str, reason: &str) -> Vec<(String, Option<u16>)> {
        let mut to_revoke: Vec<(String, String, ActorRole, RdeTier, Option<u16>)> = Vec::new();
        {
            let mut sessions = self.lock_or_recover(&self.sessions);
            for s in sessions.values_mut() {
                if !s.revoked
                    && s.actor_id == actor_id
                    && s.role != ActorRole::HumanOperator
                    && s.tier.level() <= RdeTier::Tier1Propose.level()
                {
                    s.revoked = true;
                    to_revoke.push((
                        s.session_id.clone(),
                        s.session_token.clone(),
                        s.role,
                        s.tier,
                        s.shm_slot,
                    ));
                }
            }
        }
        let mut out = Vec::with_capacity(to_revoke.len());
        if !to_revoke.is_empty() {
            let mut idx = self.lock_or_recover(&self.token_index);
            for (_, tok, _, _, _) in &to_revoke {
                idx.remove(tok);
            }
            drop(idx);
            for (sid, _, role, tier, slot) in to_revoke {
                self.record(
                    &sid,
                    actor_id,
                    role,
                    tier,
                    "ring1_anomaly_contain",
                    AuditDecision::Revoked,
                    reason,
                );
                out.push((sid, slot));
            }
        }
        out
    }

    pub fn set_shm_slot(&self, session_id: &str, slot: Option<u16>) {
        if let Some(s) = self.lock_or_recover(&self.sessions).get_mut(session_id) { s.shm_slot = slot; }
    }

    pub fn session_id_for_token(&self, token: &str) -> Option<String> {
        self.lock_or_recover(&self.token_index).get(token).cloned()
    }

    pub fn lock_poison_recoveries(&self) -> u64 {
        self.lock_poison_recoveries.load(Ordering::Relaxed)
    }

    /// Validate `session_token`. When `session_token` is `None`, bind implicit local primary `HumanOperator`.
    /// Fast-path `ping` & `validate_premise` without heap allocs or audit/prev_hash lock overhead when local primary SHM.
    pub fn check(&self, session_token: Option<&str>, method: &str) -> Result<RdeTier, PolicyBlocked> {
        let token = session_token.filter(|t| !t.is_empty());
        let Some(token) = token else {
            // Local primary 0600 UDS/SHM, no explicit token -> implicit Tier3Commit (zero alloc/lock hot path on F6).
            if method != "ping" && method != "validate_premise" {
                self.record("local-primary", "local-operator", ActorRole::HumanOperator, RdeTier::Tier3Commit, method, AuditDecision::Allow, "implicit local primary");
            }
            return Ok(RdeTier::Tier3Commit);
        };
        let required = required_tier(method);
        let sid = {
            let idx = self.lock_or_recover(&self.token_index);
            idx.get(token).cloned()
        };
        let Some(sid) = sid else {
            self.record("", "unknown", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, method, AuditDecision::PolicyBlocked, "invalid or revoked session token");
            return Err(PolicyBlocked { actor_id: "unknown".into(), tier: RdeTier::Tier0Observe, method: method.into(), required_tier: required, detail: "invalid or revoked session token".into() });
        };
        let sessions = self.lock_or_recover(&self.sessions);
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
        let tier = s.tier;
        if method == "ping" || method == "validate_premise" {
            return Ok(tier);
        }
        let actor = s.actor_id.clone();
        let role = s.role;
        drop(sessions);
        self.record(&sid, &actor, role, tier, method, AuditDecision::Allow, "");
        Ok(tier)
    }

    /// Resolve caller identity `(session_id, actor_id, role, tier)` for audit and ownership checks.
    pub fn resolve_actor(&self, session_token: Option<&str>) -> (String, String, ActorRole, RdeTier) {
        let Some(token) = session_token.filter(|t| !t.is_empty()) else {
            return (
                "local-primary".to_string(),
                "local-operator".to_string(),
                ActorRole::HumanOperator,
                RdeTier::Tier3Commit,
            );
        };
        let sid = {
            let idx = self.lock_or_recover(&self.token_index);
            idx.get(token).cloned()
        };
        let Some(sid) = sid else {
            return (
                String::new(),
                "unknown".to_string(),
                ActorRole::ReadOnlyObserver,
                RdeTier::Tier0Observe,
            );
        };
        let sessions = self.lock_or_recover(&self.sessions);
        if let Some(s) = sessions.get(&sid)
            && !s.revoked
        {
            return (sid, s.actor_id.clone(), s.role, s.tier);
        }
        (
            sid,
            "unknown".to_string(),
            ActorRole::ReadOnlyObserver,
            RdeTier::Tier0Observe,
        )
    }

    /// Dynamic minimum-tier gate for parameterized RPCs (e.g. `cicd_run_start(deploy=true)` or cross-actor `surface_kill`).
    pub fn enforce_min_tier(
        &self,
        session_token: Option<&str>,
        method: &str,
        required: RdeTier,
        reason: &str,
    ) -> Result<RdeTier, PolicyBlocked> {
        let (sid, actor, role, tier) = self.resolve_actor(session_token);
        if !tier.at_least(required) {
            let detail = format!(
                "actor '{actor}' ({}) denied '{method}' ({reason}; requires {})",
                tier.as_str(),
                required.as_str()
            );
            self.record(&sid, &actor, role, tier, method, AuditDecision::PolicyBlocked, &detail);
            return Err(PolicyBlocked {
                actor_id: actor,
                tier,
                method: method.to_string(),
                required_tier: required,
                detail,
            });
        }
        Ok(tier)
    }

    /// Record a domain policy block (secret denylist, confinement escape, etc.) in the BLAKE3 audit chain.
    pub fn record_policy_blocked(&self, session_token: Option<&str>, method: &str, detail: &str) {
        let (sid, actor, role, tier) = self.resolve_actor(session_token);
        self.record(&sid, &actor, role, tier, method, AuditDecision::PolicyBlocked, detail);
    }

    /// Record a verified domain action receipt in the BLAKE3 audit chain.
    pub fn record_audit_event(&self, session_token: Option<&str>, method: &str, detail: &str) {
        let (sid, actor, role, tier) = self.resolve_actor(session_token);
        self.record(&sid, &actor, role, tier, method, AuditDecision::Allow, detail);
    }

    pub fn audit_log(&self, limit: usize) -> Vec<AuditEvent> {
        let capped = limit.min(AUDIT_RING_CAPACITY);
        let ring = self.lock_or_recover(&self.audit);
        let n = ring.len();
        let start = n.saturating_sub(capped);
        ring.iter().skip(start).cloned().collect()
    }

    pub fn list_sessions(&self) -> Vec<ActorSession> { self.lock_or_recover(&self.sessions).values().cloned().collect() }
    pub fn active_sessions(&self) -> Vec<ActorSession> { self.lock_or_recover(&self.sessions).values().filter(|s| !s.revoked).cloned().collect() }
    pub fn policy_blocked_total(&self) -> u64 { self.policy_blocked_total.load(Ordering::Acquire) }
    pub fn seq(&self) -> u64 { self.seq.load(Ordering::Acquire) }

    /// Verify BLAKE3 hash chain integrity, anchored on the oldest retained event's `prev_hash`
    /// so validation stays accurate past `AUDIT_RING_CAPACITY` (4096) ring evictions.
    pub fn verify_audit_chain(&self) -> bool {
        let ring = self.lock_or_recover(&self.audit);
        let Some(first) = ring.front() else {
            return true;
        };
        if first.seq == 1 && first.prev_hash != "0".repeat(64) {
            return false;
        }
        let mut prev = first.prev_hash.clone();
        for ev in ring.iter() {
            if ev.prev_hash != prev {
                return false;
            }
            let expect = Self::compute_entry_hash(
                &prev,
                ev.seq,
                &ev.session_id,
                &ev.actor_id,
                ev.role,
                ev.tier,
                &ev.method,
                ev.decision,
                &ev.detail,
                ev.epoch_ms,
            );
            if expect != ev.entry_hash {
                return false;
            }
            prev = ev.entry_hash.clone();
        }
        true
    }

    /// Test-only helper to tamper with a retained audit event and prove chain integrity detection.
    pub fn tamper_audit_event_for_test(&self, idx: usize, fake_detail: &str) -> bool {
        let mut ring = self.lock_or_recover(&self.audit);
        if let Some(ev) = ring.get_mut(idx) {
            ev.detail = fake_detail.to_string();
            true
        } else {
            false
        }
    }
}
