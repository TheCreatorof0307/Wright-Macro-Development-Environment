//! Cryptographic actor identity, capability-tier RBAC (RdeTier) & keyed
//! BLAKE3-MAC hash-chained audit ledger (M21 v2.1.0 + Security Hardening).
//!
//! Zero external crates: BLAKE3 via existing `crate::vcs::blake3_hash_parts` /
//! `crate::vcs::blake3_hex` (`wright_blake3_hash` FFI). Unpredictable entropy
//! from `/dev/urandom`.
//!
//! Security posture:
//! - Strictly deny-by-default: missing, empty, unknown, or revoked `session_token`
//!   is ALWAYS rejected with `POLICY_BLOCKED`.
//! - Local UI/CLI authenticates via the daemon's `0600` bootstrap operator token
//!   written alongside the `0600` Unix socket.
//! - Unlisted/unknown RPC methods fail closed (`POLICY_BLOCKED`).
//! - Session minting (`rde_session_open`) requires caller authority >= requested
//!   tier, and only an authenticated `HumanOperator` (`Tier3Commit`) may mint
//!   `HumanOperator`, `VerifierNode`, or `Tier2+` sessions.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags, params};

use crate::vcs::{blake3_hash_parts, blake3_hex, load_or_create_machine_anchor_key};

pub const AUDIT_RING_CAPACITY: usize = 4096;
pub const POLICY_BLOCKED: &str = "POLICY_BLOCKED";
const AUDIT_MAC_DOMAIN: &[u8] = b"wright-audit-mac-v2";
const SESSION_SIG_DOMAIN: &[u8] = b"wright-actor-sig-v2";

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
    /// Per-session 256-bit cryptographic signing secret bound to this actor/role/tier.
    pub signing_key: [u8; 32],
    /// Public BLAKE3 fingerprint of `signing_key` (safe to expose in telemetry/quorum logs).
    pub key_fingerprint: String,
    /// Root authority lineage: delegated sessions minted via `open_session_authorized`
    /// inherit their caller's `root_authority_id` so one bearer cannot self-mint multiple
    /// independent quorum signers.
    pub root_authority_id: String,
}

#[derive(Clone, Debug)]
pub struct VerifiedActor {
    pub session_id: String,
    pub actor_id: String,
    pub role: ActorRole,
    pub tier: RdeTier,
    pub key_fingerprint: String,
    pub root_authority_id: String,
}

/// Ring 0 verified identity of a live authenticated session, consumable by the Ring 1
/// anomaly sentinel. Every field is read from the session table, never from a bus or
/// request string, so Ring 1 can key containment on non-spoofable identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSessionIdentity {
    pub session_id: String,
    pub actor_id: String,
    pub role: ActorRole,
    pub tier: RdeTier,
    pub root_authority_id: String,
}

#[derive(Clone, Debug)]
pub struct EnrolledPrincipal {
    pub principal_id: String,
    pub actor_id: String,
    pub role: ActorRole,
    pub tier: RdeTier,
    pub key_fingerprint: String,
    pub revoked: bool,
    pub created_epoch_ms: u64,
}

#[derive(Clone)]
struct EnrolledPrincipalSecret {
    info: EnrolledPrincipal,
    token_hash: String,
    signing_key: [u8; 32],
}

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..ab.len() {
        diff |= ab[i] ^ bb[i];
    }
    diff == 0
}

fn parse_jsonl_u64_field(line: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<u64>().ok()
}

fn parse_jsonl_str_field(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = line.find(&needle)? + needle.len();
    let bytes = line.as_bytes();
    let mut i = start;
    let mut out = String::new();
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'"' {
            return Some(out);
        }
        if ch == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if i + 4 >= bytes.len() {
                        return None;
                    }
                    let hex = std::str::from_utf8(&bytes[i + 1..i + 5]).ok()?;
                    let code = u32::from_str_radix(hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                    i += 4;
                }
                other => out.push(other as char),
            }
            i += 1;
        } else {
            let s = std::str::from_utf8(&bytes[i..]).ok()?;
            let c = s.chars().next()?;
            out.push(c);
            i += c.len_utf8();
        }
    }
    None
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
    pub session_id: String,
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
    CallerUnauthorized(String),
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
            RbacError::CallerUnauthorized(msg) => write!(f, "{POLICY_BLOCKED}: {msg}"),
            RbacError::InvalidRole => write!(f, "invalid actor role"),
            RbacError::InvalidTier => write!(f, "invalid RdeTier"),
            RbacError::UnknownMethod => write!(f, "{POLICY_BLOCKED}: unknown RPC method"),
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

/// Exhaustive fail-closed mapping of every dispatched RPC method to its minimum `RdeTier`.
/// Any unlisted or unknown method returns `None` and is rejected with `POLICY_BLOCKED`.
pub fn required_tier_strict(method: &str) -> Option<RdeTier> {
    match method {
        // Tier 3: state-mutating approvals, VCS commits/restores/imports, workspace switching,
        // binary capability execution, sovereign CRUD, CD rollback, session revocation,
        // agent attachment, ECC scrub, Ring 1 test panic, and Quorum commit.
        "apply_patch"
        | "apply_verified_transaction"
        | "apply_pipeline_bundle"
        | "pipeline_apply_all"
        | "pipeline_apply_bundle"
        | "pipeline_discard_bundle"
        | "set_workspace_root"
        | "exec_capability"
        | "vcs_init"
        | "vcs_commit"
        | "vcs_restore"
        | "vcs_merge"
        | "vcs_git_export"
        | "vcs_git_import"
        | "git_stage_file"
        | "git_unstage_file"
        | "git_stage_hunk"
        | "git_unstage_hunk"
        | "git_discard_file"
        | "git_commit_verified"
        | "git_checkout_branch"
        | "rde_session_revoke"
        | "crud_create"
        | "crud_update"
        | "crud_rename"
        | "crud_delete"
        | "crud_restore"
        | "cicd_rollback"
        | "ring1_inject_test_panic"
        | "quorum_commit"
        | "quorum_abort_committing"
        | "rde_principal_enroll"
        | "rde_principal_list"
        | "rde_principal_revoke"
        | "vcs_reanchor"
        | "ecc_scrub"
        | "watch_workspace"
        | "watch_path"
        | "attach_agent"
        | "detach_agent"
        | "modality_switch"
        | "super_system_seal_handoff"
        | "mde_policy_kill_switch"
        | "mde_federation_suspend_org"
        | "mde_federation_enroll_org"
        | "mde_policy_register_rule"
        | "ring1_kill_respawn_test"
        | "sync_set_state"
        | "sync_register_peer"
        | "artifact_review"
        | "artifact_delete"
        | "policy_matrix_set_override"
        | "policy_matrix_remove_override"
        | "scheduled_task_upsert"
        | "scheduled_task_set_enabled"
        | "oss_target_register"
        | "oss_target_remove"
        | "oss_fleet_deploy_qemu"
        | "oss_kinematic_adapt_firmware"
        | "maia_deploy_baremetal"
        | "oss_bound_invoke_local"
        | "agent_provider_set_credential"
        | "agent_provider_clear_credential"
        | "agent_provider_get_credential" => Some(RdeTier::Tier3Commit),

        // Tier 2: bounded execution, debugger control, surface lifecycle, synthesis plugins,
        // CI execution, SwarmPipeline DAG orchestration, and subordinate session minting.
        "job_spawn"
        | "shell_spawn"
        | "pipeline_start"
        | "pipeline_step"
        | "pipeline_pause"
        | "pipeline_kill"
        | "debug_launch"
        | "debug_set_breakpoint"
        | "debug_remove_breakpoint"
        | "debug_command"
        | "debug_stop"
        | "job_write"
        | "job_resize"
        | "job_cancel"
        | "job_interrupt"
        | "surface_open"
        | "surface_commit"
        | "surface_bind_resource"
        | "surface_close"
        | "surface_kill"
        | "cicd_run_start"
        | "cicd_cancel"
        | "cicd_kill"
        | "swarm_pipeline_run"
        | "swarm_pipeline_cancel"
        | "run_synthesis_plugin"
        | "synthesize_transform"
        | "synthesize_ffi_shim"
        | "enforce_types"
        | "rde_session_open"
        | "rs_km_stripe"
        | "rs_km_recover"
        | "flight_checkpoint_save"
        | "flight_failover_resume"
        | "sync_ingest_delta"
        | "sync_mesh_tls_exchange"
        | "mde_policy_evaluate"
        | "scheduled_task_record_run"
        | "oss_sys_throttle_pid"
        | "oss_sys_cgroup_probe"
        | "agent_vault_unlock"
        | "agent_vault_lock" => Some(RdeTier::Tier2Execute),

        // Tier 1: propose into quarantine, ephemeral buffer edits / swarm overlays,
        // premise verification, and quorum proposals/attestations.
        // (Binding quorum APPROVE & vcs_overlay_merge_nway apply=true enforce higher tiers dynamically.)
        "workspace_replace_quarantine"
        | "agent_propose"
        | "submit_agent_proposal"
        | "validate_premise"
        | "validate_premise_ast"
        | "verify_and_attest"
        | "edit_buffer_delta"
        | "vcs_snapshot"
        | "vcs_overlay_open"
        | "vcs_overlay_put"
        | "vcs_overlay_discard"
        | "vcs_overlay_merge_nway"
        | "quorum_propose"
        | "quorum_attest"
        | "maia_ir_register_node"
        | "maia_ir_register_edge"
        | "ring1_neuro_symbolic_analyze"
        | "sync_queue_delta"
        | "flight_record_event"
        | "mde_twin_upsert_node"
        | "mde_twin_upsert_corridor"
        | "mde_federation_propose"
        | "mde_federation_attest"
        | "pq_sign_audit_checkpoint"
        | "artifact_upsert"
        | "oss_nls_execute"
        | "oss_workspace_evolve"
        | "oss_operator_observe"
        | "oss_workspace_revert_evolution"
        | "oss_kinematic_rebalance"
        | "oss_konektika_feed_workspace" => Some(RdeTier::Tier1Propose),

        // Tier 0: strictly read-only inspection, ping, SHM negotiation, self-session close
        // (ownership or Tier 3 enforced in handler), event bus polling, telemetry, and listings.
        "ping"
        | "negotiate_shm"
        | "agent_providers_list"
        | "agent_vault_status"
        | "rde_principal_auth"
        | "rde_session_close"
        | "rde_list_sessions"
        | "rde_shm_slots"
        | "rde_audit_log"
        | "list_shell_profiles"
        | "open_buffer"
        | "query_proximity"
        | "search_capabilities"
        | "artifact_get"
        | "artifact_list"
        | "artifact_verify"
        | "policy_matrix_resolve"
        | "policy_matrix_posture"
        | "tools_inventory_search"
        | "scheduled_task_list"
        | "scheduled_task_due"
        | "workspace_customizations_discover"
        | "oss_target_list"
        | "oss_telemetry_bridge_snapshot"
        | "oss_ecosystem_snapshot"
        | "oss_live_fabric_snapshot"
        | "oss_nls_live_synthesize"
        | "oss_sys_telemetry_snapshot"
        | "oss_konektika_native_health"
        | "oss_konektika_native_ask"
        | "oss_konektika_sse_sample"
        | "oss_konektika_telemetry_snapshot"
        | "oss_tensa_immune_snapshot"
        | "oss_compute_mesh_snapshot"
        | "oss_compute_mesh_plan_job"
        | "oss_workflow_synthesize"
        | "oss_workflow_builtins"
        | "oss_saasdex_snapshot"
        | "oss_saasdex_trial_check"
        | "oss_nls_v2_route"
        | "oss_audit_source_path"
        | "oss_audit_verify_chain"
        | "oss_metrics_openmetrics"
        | "maia_compile_verify"
        | "oss_nls_compile"
        | "oss_operator_model_snapshot"
        | "oss_kinematic_ledger_list"
        | "oss_sentinel_snapshot"
        | "vcs_diff"
        | "vcs_log"
        | "index_workspace_graph"
        | "reindex_cancel"
        | "query_nhop_proximity"
        | "find_references"
        | "job_read"
        | "job_subscribe_wake"
        | "job_diagnostics"
        | "job_list"
        | "probe_system"
        | "probe_job"
        | "probe_airgap"
        | "pipeline_status"
        | "pipeline_bundle"
        | "agent_status"
        | "intel_complete"
        | "intel_hover"
        | "intel_definition"
        | "intel_diagnostics"
        | "intel_quick_fixes"
        | "lsp_status"
        | "debug_inspect"
        | "git_status"
        | "git_diff_hunks"
        | "git_branches"
        | "git_log_graph"
        | "git_blame"
        | "workspace_search"
        | "surface_list"
        | "crud_read"
        | "crud_list_trash"
        | "cicd_load_spec"
        | "cicd_run_status"
        | "cicd_list_runs"
        | "cicd_list_releases"
        | "cicd_verify_release"
        | "pq_posture_status"
        | "pq_verify_receipt"
        | "bus_subscribe_wake"
        | "bus_unsubscribe"
        | "bus_poll_events"
        | "bus_publish_editor_focus"
        | "rde_resource_leases"
        | "rde_ring1_status"
        | "rde_optimizer_plan"
        | "vcs_overlay_list"
        | "quorum_list"
        | "quorum_get"
        | "swarm_pipeline_status"
        | "swarm_pipeline_list"
        | "maia_ir_verify"
        | "maia_ir_blast_radius"
        | "maia_ir_list"
        | "modality_list"
        | "modality_status"
        | "modality_history"
        | "ring1_probe_seccomp"
        | "rs_km_idle_check"
        | "sync_status"
        | "sync_list_deltas"
        | "flight_replay_run"
        | "flight_list_runs"
        | "super_system_verify_handoff"
        | "super_system_list"
        | "mde_twin_list"
        | "mde_twin_simulate"
        | "mde_federation_list"
        | "mde_policy_status"
        | "mde_policy_list" => Some(RdeTier::Tier0Observe),

        #[cfg(test)]
        "__test_panic" | "__test_heavy_block" => Some(RdeTier::Tier3Commit),

        // Fail closed on any unknown/unregistered RPC method.
        _ => None,
    }
}

/// Legacy helper returning `Tier3Commit` (fail-closed ceiling) if a method is unknown.
pub fn required_tier(method: &str) -> RdeTier {
    required_tier_strict(method).unwrap_or(RdeTier::Tier3Commit)
}

/// The daemon's root authority session. It is seeded at construction and is the
/// operator's recovery path; it must never be revocable through the RPC surface.
pub const ROOT_SESSION_ID: &str = "bootstrap-operator";

/// Append-only audit journal handle.
///
/// The file is opened once and reused. Writing through a persistent handle keeps
/// the journal faithful to the in-memory chain without paying `open`/`close` for
/// every audited action.
struct AuditSink {
    file: std::fs::File,
}

pub struct RbacBroker {
    sessions: Mutex<HashMap<String, ActorSession>>,
    token_index: Mutex<HashMap<String, String>>, // session_token -> session_id
    enrolled_principals: Mutex<HashMap<String, EnrolledPrincipalSecret>>, // principal_id -> secret
    principals_db_path: Mutex<Option<PathBuf>>,
    /// Serializes principal enrollment, re-hydration, authentication, and revocation so
    /// a concurrent `rde_principal_auth` cannot mint a session for a simultaneously revoked principal.
    principal_lifecycle_lock: Mutex<()>,
    audit: Mutex<VecDeque<AuditEvent>>,
    audit_mac_key: [u8; 32],
    audit_sink: Mutex<Option<AuditSink>>,
    bootstrap_token: String,
    seq: AtomicU64,
    evicted_seq: AtomicU64,
    evicted_anchor_hash: Mutex<String>,
    nonce: AtomicU64,
    prev_hash: Mutex<String>,
    policy_blocked_total: AtomicU64,
    lock_poison_recoveries: AtomicU64,
}

impl Default for RbacBroker { fn default() -> Self { Self::new() } }

impl RbacBroker {
    pub fn new() -> Self {
        let audit_mac_key = load_or_create_machine_anchor_key()
            .unwrap_or_else(|_| read_urandom32().expect("failed reading /dev/urandom for RBAC MAC key"));
        let boot_entropy = read_urandom32().expect("failed reading /dev/urandom for bootstrap operator token");
        let boot_sign_key = read_urandom32().expect("failed reading /dev/urandom for bootstrap signing key");
        let boot_token = blake3_hex(&blake3_hash_parts(&[
            b"wright-bootstrap-operator-v2",
            &boot_entropy,
            &audit_mac_key,
        ]));
        let boot_fp = blake3_hex(&blake3_hash_parts(&[b"wright-key-fp-v2", &boot_sign_key]));
        let boot_session = ActorSession {
            session_id: ROOT_SESSION_ID.to_string(),
            session_token: boot_token.clone(),
            actor_id: "local-operator".to_string(),
            role: ActorRole::HumanOperator,
            tier: RdeTier::Tier3Commit,
            label: "daemon-bootstrap-operator".to_string(),
            revoked: false,
            shm_slot: None,
            created_epoch_ms: epoch_ms(),
            signing_key: boot_sign_key,
            key_fingerprint: boot_fp,
            root_authority_id: ROOT_SESSION_ID.to_string(),
        };
        let mut sessions = HashMap::new();
        let mut token_index = HashMap::new();
        sessions.insert(boot_session.session_id.clone(), boot_session);
        token_index.insert(boot_token.clone(), ROOT_SESSION_ID.to_string());
        Self {
            sessions: Mutex::new(sessions),
            token_index: Mutex::new(token_index),
            enrolled_principals: Mutex::new(HashMap::new()),
            principals_db_path: Mutex::new(None),
            principal_lifecycle_lock: Mutex::new(()),
            audit: Mutex::new(VecDeque::new()),
            audit_mac_key,
            audit_sink: Mutex::new(None),
            bootstrap_token: boot_token,
            seq: AtomicU64::new(0),
            evicted_seq: AtomicU64::new(0),
            evicted_anchor_hash: Mutex::new("0".repeat(64)),
            nonce: AtomicU64::new(0),
            prev_hash: Mutex::new("0".repeat(64)),
            policy_blocked_total: AtomicU64::new(0),
            lock_poison_recoveries: AtomicU64::new(0),
        }
    }

    /// Cryptographic bootstrap `HumanOperator` (`Tier3Commit`) token minted at daemon startup.
    /// Written to `<sock_path>.token` with `0600` permissions for the local UI/CLI.
    pub fn bootstrap_operator_token(&self) -> String {
        self.bootstrap_token.clone()
    }

    /// Attach and hydrate the `0600` persistent enrolled-principal registry (used for independent
    /// M-of-N quorum signers provisioned out-of-band via `wright-kerneld enroll-principal`).
    pub fn attach_principals_db(&self, path: &Path) -> Result<usize, RbacError> {
        let _pl_guard = self.lock_or_recover(&self.principal_lifecycle_lock);
        self.attach_principals_db_locked(path)
    }

    fn attach_principals_db_locked(&self, path: &Path) -> Result<usize, RbacError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|_| RbacError::Entropy)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )
        .map_err(|_| RbacError::Entropy)?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS enrolled_principals (
                 principal_id TEXT PRIMARY KEY,
                 actor_id TEXT NOT NULL,
                 role TEXT NOT NULL,
                 tier INTEGER NOT NULL,
                 token_hash TEXT NOT NULL UNIQUE,
                 signing_key_hex TEXT NOT NULL,
                 key_fingerprint TEXT NOT NULL,
                 revoked INTEGER NOT NULL DEFAULT 0,
                 created_epoch_ms INTEGER NOT NULL
             );",
        )
        .map_err(|_| RbacError::Entropy)?;
        let mut stmt = conn
            .prepare(
                "SELECT principal_id, actor_id, role, tier, token_hash, signing_key_hex, key_fingerprint, revoked, created_epoch_ms
                 FROM enrolled_principals",
            )
            .map_err(|_| RbacError::Entropy)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, i64>(7)? != 0,
                    r.get::<_, i64>(8)? as u64,
                ))
            })
            .map_err(|_| RbacError::Entropy)?;
        let mut loaded = HashMap::new();
        for row in rows.flatten() {
            let (pid, actor_id, role_s, tier_i, token_hash, sk_hex, fp, revoked, created_ms) = row;
            if let (Some(role), Some(tier), Some(sk)) = (
                ActorRole::parse(&role_s),
                RdeTier::from_level(tier_i.clamp(0, 3) as u8),
                hex_decode_32(&sk_hex),
            ) {
                loaded.insert(
                    pid.clone(),
                    EnrolledPrincipalSecret {
                        info: EnrolledPrincipal {
                            principal_id: pid,
                            actor_id,
                            role,
                            tier,
                            key_fingerprint: fp,
                            revoked,
                            created_epoch_ms: created_ms,
                        },
                        token_hash,
                        signing_key: sk,
                    },
                );
            }
        }
        let count = loaded.len();
        *self.lock_or_recover(&self.enrolled_principals) = loaded;
        *self.lock_or_recover(&self.principals_db_path) = Some(path.to_path_buf());
        Ok(count)
    }

    /// Out-of-band principal enrollment (CLI admin / test provisioning).
    /// Produces a unique independent `principal_id` (`root_authority_id`), a persistent 256-bit
    /// signing key, and a one-time bearer `principal_secret` (only its BLAKE3 hash is stored).
    pub fn enroll_principal(
        &self,
        actor_id: &str,
        role_str: &str,
        tier_level: u8,
    ) -> Result<(EnrolledPrincipal, String), RbacError> {
        let _pl_guard = self.lock_or_recover(&self.principal_lifecycle_lock);
        let role = ActorRole::parse(role_str).ok_or(RbacError::InvalidRole)?;
        let requested = RdeTier::from_level(tier_level).ok_or(RbacError::InvalidTier)?;
        let max = role.max_tier();
        if requested.level() > max.level() {
            return Err(RbacError::OverPrivileged { requested, max });
        }
        let id_ent = read_urandom32()?;
        let secret_ent = read_urandom32()?;
        let signing_key = read_urandom32()?;
        let principal_id = format!("prn_{}", &blake3_hex(&id_ent)[..16]);
        let principal_secret = blake3_hex(&blake3_hash_parts(&[
            b"wright-principal-secret-v2",
            &secret_ent,
            principal_id.as_bytes(),
        ]));
        let token_hash = blake3_hex(&blake3_hash_parts(&[
            b"wright-principal-token-hash-v2",
            principal_secret.as_bytes(),
        ]));
        let key_fingerprint = blake3_hex(&blake3_hash_parts(&[b"wright-key-fp-v2", &signing_key]));
        let created_epoch_ms = epoch_ms();
        let info = EnrolledPrincipal {
            principal_id: principal_id.clone(),
            actor_id: actor_id.to_string(),
            role,
            tier: requested,
            key_fingerprint: key_fingerprint.clone(),
            revoked: false,
            created_epoch_ms,
        };
        if let Some(ref db_path) = *self.lock_or_recover(&self.principals_db_path) {
            let conn = Connection::open_with_flags(
                db_path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
            )
            .map_err(|_| RbacError::Entropy)?;
            let _ = fs::set_permissions(db_path, fs::Permissions::from_mode(0o600));
            conn.execute(
                "INSERT INTO enrolled_principals
                 (principal_id, actor_id, role, tier, token_hash, signing_key_hex, key_fingerprint, revoked, created_epoch_ms)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,0,?8)",
                params![
                    principal_id,
                    actor_id,
                    role.as_str(),
                    i64::from(requested.level()),
                    token_hash,
                    hex_encode_32(&signing_key),
                    key_fingerprint,
                    created_epoch_ms as i64,
                ],
            )
            .map_err(|_| RbacError::Entropy)?;
        }
        self.lock_or_recover(&self.enrolled_principals).insert(
            principal_id,
            EnrolledPrincipalSecret {
                info: info.clone(),
                token_hash,
                signing_key,
            },
        );
        Ok((info, principal_secret))
    }

    /// Returns the safe public infos of every enrolled principal (including revoked ones,
    /// flagged via `revoked`), sorted by creation time then principal id. Secret material
    /// (`token_hash`, `signing_key`) is never included: only the `EnrolledPrincipal` view
    /// is cloned out. When a principals DB is attached the registry is first re-hydrated
    /// from disk (mirroring `authenticate_principal`) so principals enrolled out-of-band
    /// via the CLI while the daemon is live are visible; a hydration failure falls back
    /// to the in-memory registry rather than failing the listing closed to empty.
    pub fn list_principals(&self) -> Vec<EnrolledPrincipal> {
        let _pl_guard = self.lock_or_recover(&self.principal_lifecycle_lock);
        let maybe_db = self.lock_or_recover(&self.principals_db_path).clone();
        if let Some(ref p) = maybe_db {
            let _ = self.attach_principals_db_locked(p);
        }
        let mut out: Vec<EnrolledPrincipal> = self
            .lock_or_recover(&self.enrolled_principals)
            .values()
            .map(|s| s.info.clone())
            .collect();
        out.sort_by(|a, b| {
            a.created_epoch_ms
                .cmp(&b.created_epoch_ms)
                .then_with(|| a.principal_id.cmp(&b.principal_id))
        });
        out
    }

    /// Authenticates an out-of-band enrolled principal using its bearer `principal_secret` and
    /// opens an active session bound to that principal's independent `root_authority_id` and
    /// persistent cryptographic signing key (enabling production M-of-N quorum across restarts).
    pub fn authenticate_principal(
        &self,
        principal_secret: &str,
        label: &str,
    ) -> Result<ActorSession, RbacError> {
        if principal_secret.is_empty() {
            return Err(RbacError::InvalidToken);
        }
        // Hold principal_lifecycle_lock across DB sync, credential check, and session minting
        // so concurrent `revoke_principal` cannot race session creation (eliminates TOCTOU).
        let _pl_guard = self.lock_or_recover(&self.principal_lifecycle_lock);
        let maybe_db = self.lock_or_recover(&self.principals_db_path).clone();
        if let Some(ref p) = maybe_db {
            let _ = self.attach_principals_db_locked(p);
        }
        let target_hash = blake3_hex(&blake3_hash_parts(&[
            b"wright-principal-token-hash-v2",
            principal_secret.as_bytes(),
        ]));
        let matched = {
            let guard = self.lock_or_recover(&self.enrolled_principals);
            guard
                .values()
                .find(|p| !p.info.revoked && ct_eq_hex(&p.token_hash, &target_hash))
                .cloned()
        };
        let Some(p) = matched else {
            self.record(
                "",
                "unauthenticated",
                ActorRole::ReadOnlyObserver,
                RdeTier::Tier0Observe,
                "rde_principal_auth",
                AuditDecision::PolicyBlocked,
                "invalid or revoked principal_secret",
            );
            return Err(RbacError::InvalidToken);
        };
        self.mint_session_with_key(
            &p.info.actor_id,
            p.info.role,
            p.info.tier,
            label,
            false,
            p.info.principal_id,
            p.signing_key,
        )
    }

    /// Permanently revokes an enrolled principal in `principals.db` AND immediately terminates
    /// every active session sharing `root_authority_id == principal_id`.
    /// Returns the number of live sessions terminated.
    pub fn revoke_principal(&self, principal_id: &str, reason: &str) -> Result<usize, RbacError> {
        Ok(self.revoke_principal_detailed(principal_id, reason)?.len())
    }

    /// Detailed variant returning `(session_id, shm_slot)` for every revoked live session so
    /// the daemon can tear down leased SHM slot listeners atomically.
    pub fn revoke_principal_detailed(
        &self,
        principal_id: &str,
        reason: &str,
    ) -> Result<Vec<(String, Option<u16>)>, RbacError> {
        let _pl_guard = self.lock_or_recover(&self.principal_lifecycle_lock);
        let mut found = false;
        if let Some(ref db_path) = *self.lock_or_recover(&self.principals_db_path) {
            let conn = Connection::open_with_flags(
                db_path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
            )
            .map_err(|_| RbacError::Entropy)?;
            let _ = fs::set_permissions(db_path, fs::Permissions::from_mode(0o600));
            let changed = conn
                .execute(
                    "UPDATE enrolled_principals SET revoked = 1 WHERE principal_id = ?1",
                    params![principal_id],
                )
                .map_err(|_| RbacError::Entropy)?;
            if changed > 0 {
                found = true;
            }
        }
        {
            let mut principals = self.lock_or_recover(&self.enrolled_principals);
            if let Some(p) = principals.get_mut(principal_id) {
                p.info.revoked = true;
                found = true;
            }
        }
        if !found {
            return Err(RbacError::NotFound);
        }
        // Immediately revoke all live sessions bound to this principal's root authority.
        let mut revoked_tokens: Vec<(String, String, String, ActorRole, RdeTier, Option<u16>)> = Vec::new();
        {
            let mut sessions = self.lock_or_recover(&self.sessions);
            for s in sessions.values_mut() {
                if !s.revoked && s.root_authority_id == principal_id {
                    s.revoked = true;
                    revoked_tokens.push((
                        s.session_id.clone(),
                        s.session_token.clone(),
                        s.actor_id.clone(),
                        s.role,
                        s.tier,
                        s.shm_slot,
                    ));
                }
            }
        }
        if !revoked_tokens.is_empty() {
            let mut idx = self.lock_or_recover(&self.token_index);
            for (_, tok, _, _, _, _) in &revoked_tokens {
                idx.remove(tok);
            }
        }
        let mut out = Vec::with_capacity(revoked_tokens.len());
        for (sid, _, aid, role, tier, slot) in &revoked_tokens {
            self.record(
                sid,
                aid,
                *role,
                *tier,
                "rde_principal_revoke",
                AuditDecision::Revoked,
                reason,
            );
            out.push((sid.clone(), *slot));
        }
        self.record(
            principal_id,
            principal_id,
            ActorRole::HumanOperator,
            RdeTier::Tier3Commit,
            "rde_principal_revoke",
            AuditDecision::Revoked,
            reason,
        );
        Ok(out)
    }

    /// Attach a `0600` append-only JSONL audit sink so audit entries survive ring eviction
    /// and resume sequence/hash chaining cleanly across daemon restarts.
    /// Verifies the keyed BLAKE3 MAC of the existing tail entry before resuming `seq`/`prev_hash`;
    /// fails closed on invalid UTF-8, malformed JSON, or tampered MACs.
    pub fn attach_audit_log_path(&self, path: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        if let Some(parent) = path.parent() {
            if let Ok(pmeta) = fs::symlink_metadata(parent)
                && pmeta.file_type().is_symlink()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "audit log parent directory must not be a symlink",
                ));
            }
            fs::create_dir_all(parent)?;
        }
        // Single O_NOFOLLOW | O_CLOEXEC open + FD-bound fchmod/fstat/read to eliminate TOCTOU.
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let meta = file.metadata()?;
        // SAFETY: `geteuid` is always safe.
        let euid = unsafe { libc::geteuid() };
        if !meta.is_file() || meta.uid() != euid || meta.nlink() != 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "audit log file failed regular-file/owner/nlink verification",
            ));
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        // Fail closed on invalid UTF-8 or unreadable audit file — never silently reset seq!
        let mut existing = String::new();
        file.read_to_string(&mut existing)?;
        if let Some(last_line) = existing.lines().rev().find(|l| !l.trim().is_empty()) {
            let tail_seq = parse_jsonl_u64_field(last_line, "seq").ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "audit JSONL tail missing seq")
            })?;
            let tail_epoch = parse_jsonl_u64_field(last_line, "epoch_ms").ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "audit JSONL tail missing epoch_ms")
            })?;
            let tail_prev = parse_jsonl_str_field(last_line, "prev_hash").ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "audit JSONL tail missing prev_hash")
            })?;
            let tail_sid = parse_jsonl_str_field(last_line, "session_id").ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "audit JSONL tail missing session_id")
            })?;
            let tail_actor = parse_jsonl_str_field(last_line, "actor_id").ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "audit JSONL tail missing actor_id")
            })?;
            let tail_role_s = parse_jsonl_str_field(last_line, "role").ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "audit JSONL tail missing role")
            })?;
            let tail_tier_u = parse_jsonl_u64_field(last_line, "tier").ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "audit JSONL tail missing tier")
            })? as u8;
            let tail_method = parse_jsonl_str_field(last_line, "method").ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "audit JSONL tail missing method")
            })?;
            let tail_dec_s = parse_jsonl_str_field(last_line, "decision").ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "audit JSONL tail missing decision")
            })?;
            let tail_detail = parse_jsonl_str_field(last_line, "detail").ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "audit JSONL tail missing detail")
            })?;
            let tail_hash = parse_jsonl_str_field(last_line, "entry_hash").ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "audit JSONL tail missing entry_hash")
            })?;
            let tail_role = ActorRole::parse(&tail_role_s).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "audit JSONL tail invalid role")
            })?;
            let tail_tier = RdeTier::from_level(tail_tier_u).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "audit JSONL tail invalid tier")
            })?;
            let tail_dec = match tail_dec_s.as_str() {
                "ALLOW" => AuditDecision::Allow,
                "POLICY_BLOCKED" => AuditDecision::PolicyBlocked,
                "REVOKED" => AuditDecision::Revoked,
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "audit JSONL tail invalid decision",
                    ));
                }
            };
            let expect_hash = Self::compute_entry_hash(
                &self.audit_mac_key,
                &tail_prev,
                tail_seq,
                &tail_sid,
                &tail_actor,
                tail_role,
                tail_tier,
                &tail_method,
                tail_dec,
                &tail_detail,
                tail_epoch,
            );
            if !ct_eq_hex(&expect_hash, &tail_hash) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "audit JSONL tail MAC verification failed (tampered audit sink)",
                ));
            }
            let mut prev_guard = self.lock_or_recover(&self.prev_hash);
            let cur_seq = self.seq.load(Ordering::Acquire);
            if tail_seq > cur_seq {
                self.seq.store(tail_seq, Ordering::Release);
                self.evicted_seq.store(tail_seq, Ordering::Release);
                *prev_guard = tail_hash.clone();
                *self.lock_or_recover(&self.evicted_anchor_hash) = tail_hash;
            }
            drop(prev_guard);
        }
        *self.lock_or_recover(&self.audit_sink) = Some(AuditSink { file });
        Ok(())
    }

    fn lock_or_recover<'a, T>(&self, m: &'a Mutex<T>) -> std::sync::MutexGuard<'a, T> {
        m.lock().unwrap_or_else(|e| {
            self.lock_poison_recoveries.fetch_add(1, Ordering::Relaxed);
            e.into_inner()
        })
    }

    fn compute_entry_hash(
        mac_key: &[u8; 32],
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
        let parts: [&[u8]; 12] = [
            AUDIT_MAC_DOMAIN,
            mac_key,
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
            &self.audit_mac_key,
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
        if ring.len() >= AUDIT_RING_CAPACITY
            && let Some(evicted) = ring.pop_front()
        {
            *self.lock_or_recover(&self.evicted_anchor_hash) = evicted.entry_hash;
            self.evicted_seq.store(evicted.seq, Ordering::Release);
        }
        ring.push_back(ev.clone());

        // Journal inside the same critical section that allocates `seq` and links
        // `prev_hash`, so on-disk order is exactly chain order. Appending after
        // releasing these locks let two concurrent records reach the file out of
        // order, and a faithful line-order verifier would read that as a tamper.
        let mut sink = self.lock_or_recover(&self.audit_sink);
        if let Some(s) = sink.as_mut() {
            let _ = writeln!(
                s.file,
                "{{\"seq\":{},\"epoch_ms\":{},\"prev_hash\":\"{}\",\"session_id\":\"{}\",\"actor_id\":\"{}\",\"role\":\"{}\",\"tier\":{},\"method\":\"{}\",\"decision\":\"{}\",\"detail\":\"{}\",\"entry_hash\":\"{}\"}}",
                ev.seq,
                ev.epoch_ms,
                ev.prev_hash,
                json_escape_str(&ev.session_id),
                json_escape_str(&ev.actor_id),
                ev.role.as_str(),
                ev.tier.level(),
                json_escape_str(&ev.method),
                ev.decision.as_str(),
                json_escape_str(&ev.detail),
                ev.entry_hash,
            );
        }
        drop(sink);
        drop(prev);
        drop(ring);
    }

    /// Strict caller-authorized `rde_session_open`:
    /// - Caller MUST present an active, non-revoked `session_token`.
    /// - `ReadOnlyObserver` (Tier 0) and `NmiWorker` (Tier 1) cannot mint sessions.
    /// - Only `HumanOperator` (`Tier3Commit`) may mint `HumanOperator`, `VerifierNode`,
    ///   or any session with `requested_tier >= Tier2Execute`.
    /// - `VerifierNode` (`Tier2Execute`) may only delegate subordinate `Tier0`/`Tier1` sessions.
    pub fn open_session_authorized(
        &self,
        caller_token: Option<&str>,
        actor_id: &str,
        role_str: &str,
        requested_tier_raw: u64,
        label: &str,
        request_shm: bool,
    ) -> Result<ActorSession, RbacError> {
        let Some(caller) = self.resolve_verified_actor(caller_token) else {
            let detail = "rde_session_open requires a valid authenticated caller session_token".to_string();
            // Attribute the denial to the unauthenticated caller, never to a request-supplied actor_id.
            self.record("", "unauthenticated", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, "rde_session_open", AuditDecision::PolicyBlocked, &detail);
            return Err(RbacError::CallerUnauthorized(detail));
        };
        if !caller.tier.at_least(RdeTier::Tier2Execute) {
            let detail = format!(
                "caller '{}' ({}) lacks authority to mint sessions (requires Tier2Execute+)",
                caller.actor_id,
                caller.tier.as_str()
            );
            self.record(&caller.session_id, &caller.actor_id, caller.role, caller.tier, "rde_session_open", AuditDecision::PolicyBlocked, &detail);
            return Err(RbacError::CallerUnauthorized(detail));
        }
        let role = ActorRole::parse(role_str).ok_or(RbacError::InvalidRole)?;
        let Ok(level_u8) = u8::try_from(requested_tier_raw) else {
            self.record(&caller.session_id, &caller.actor_id, caller.role, caller.tier, "rde_session_open", AuditDecision::PolicyBlocked,
                &format!("invalid requested_tier {requested_tier_raw} (must be 0..=3)"));
            return Err(RbacError::InvalidTier);
        };
        let Some(requested) = RdeTier::from_level(level_u8) else {
            self.record(&caller.session_id, &caller.actor_id, caller.role, caller.tier, "rde_session_open", AuditDecision::PolicyBlocked,
                &format!("invalid requested_tier {level_u8} (must be 0..=3)"));
            return Err(RbacError::InvalidTier);
        };
        let max = role.max_tier();
        if requested.level() > max.level() {
            // Attribute the denial to the authenticated caller: `actor_id`/`role`/`requested`
            // are request-controlled and must never label a PolicyBlocked audit event.
            self.record(&caller.session_id, &caller.actor_id, caller.role, caller.tier, "rde_session_open", AuditDecision::PolicyBlocked,
                &format!("requested {} exceeds role max {}", requested.as_str(), max.as_str()));
            return Err(RbacError::OverPrivileged { requested, max });
        }
        let privileged_target = role == ActorRole::HumanOperator
            || role == ActorRole::VerifierNode
            || requested.level() >= RdeTier::Tier2Execute.level();
        if privileged_target && (caller.role != ActorRole::HumanOperator || !caller.tier.at_least(RdeTier::Tier3Commit)) {
            let detail = format!(
                "caller '{}' ({}/{}) cannot mint privileged session role={} tier={}",
                caller.actor_id,
                caller.role.as_str(),
                caller.tier.as_str(),
                role.as_str(),
                requested.as_str()
            );
            self.record(&caller.session_id, &caller.actor_id, caller.role, caller.tier, "rde_session_open", AuditDecision::PolicyBlocked, &detail);
            return Err(RbacError::CallerUnauthorized(detail));
        }
        if requested.level() > caller.tier.level() {
            let detail = format!(
                "caller '{}' ({}) cannot mint session above own tier ({})",
                caller.actor_id,
                caller.tier.as_str(),
                requested.as_str()
            );
            self.record(&caller.session_id, &caller.actor_id, caller.role, caller.tier, "rde_session_open", AuditDecision::PolicyBlocked, &detail);
            return Err(RbacError::CallerUnauthorized(detail));
        }
        self.mint_session_internal(
            actor_id,
            role,
            requested,
            label,
            request_shm,
            Some(caller.root_authority_id),
        )
    }

    /// Strict u64 tier parser entrypoint for internal/daemon-privileged callers (tests / daemon bootstrap).
    pub fn open_session_u64(&self, actor_id: &str, role_str: &str, requested_tier_raw: u64, label: &str, request_shm: bool) -> Result<ActorSession, RbacError> {
        let Ok(level_u8) = u8::try_from(requested_tier_raw) else {
            self.record("", actor_id, ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, "rde_session_open", AuditDecision::PolicyBlocked,
                &format!("invalid requested_tier {requested_tier_raw} (must be 0..=3)"));
            return Err(RbacError::InvalidTier);
        };
        self.open_session(actor_id, role_str, level_u8, label, request_shm)
    }

    /// Record a malformed `requested_tier` denial against the *authenticated caller* resolved
    /// from `session_token`; a request-supplied `actor_id` is never trusted for attribution.
    pub fn record_invalid_tier_request(&self, session_token: Option<&str>, detail: &str) {
        let (sid, actor, role, tier) = self.resolve_actor(session_token);
        self.record(&sid, &actor, role, tier, "rde_session_open", AuditDecision::PolicyBlocked, detail);
    }

    /// Internal/broker-privileged session creation (enforces role max tier).
    /// External RPC handlers MUST call `open_session_authorized`.
    pub fn open_session(&self, actor_id: &str, role_str: &str, requested_tier_level: u8, label: &str, request_shm: bool) -> Result<ActorSession, RbacError> {
        let role = ActorRole::parse(role_str).ok_or(RbacError::InvalidRole)?;
        let Some(requested) = RdeTier::from_level(requested_tier_level) else {
            self.record("", actor_id, role, RdeTier::Tier0Observe, "rde_session_open", AuditDecision::PolicyBlocked,
                &format!("invalid requested_tier {requested_tier_level} (must be 0..=3)"));
            return Err(RbacError::InvalidTier);
        };
        let max = role.max_tier();
        if requested.level() > max.level() {
            self.record("", actor_id, role, requested, "rde_session_open", AuditDecision::PolicyBlocked,
                &format!("requested {} exceeds role max {}", requested.as_str(), max.as_str()));
            return Err(RbacError::OverPrivileged { requested, max });
        }
        self.mint_session_internal(actor_id, role, requested, label, request_shm, None)
    }

    fn mint_session_internal(
        &self,
        actor_id: &str,
        role: ActorRole,
        tier: RdeTier,
        label: &str,
        request_shm: bool,
        inherited_root_authority: Option<String>,
    ) -> Result<ActorSession, RbacError> {
        let signing_key = read_urandom32()?;
        let entropy = read_urandom32()?;
        let nonce = self.nonce.fetch_add(1, Ordering::AcqRel) + 1;
        let epoch = epoch_ms();
        let nonce_b = nonce.to_be_bytes();
        let epoch_b = epoch.to_be_bytes();
        let session_key_parts: [&[u8]; 5] = [&entropy, &nonce_b, actor_id.as_bytes(), &epoch_b, label.as_bytes()];
        let session_key = blake3_hash_parts(&session_key_parts);
        let session_id = blake3_hex(&session_key).chars().take(32).collect::<String>();
        let root_authority_id = inherited_root_authority.unwrap_or_else(|| session_id.clone());
        self.mint_session_with_key_and_id(
            session_id,
            &session_key,
            &entropy,
            nonce,
            epoch,
            actor_id,
            role,
            tier,
            label,
            request_shm,
            root_authority_id,
            signing_key,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn mint_session_with_key(
        &self,
        actor_id: &str,
        role: ActorRole,
        tier: RdeTier,
        label: &str,
        request_shm: bool,
        root_authority_id: String,
        signing_key: [u8; 32],
    ) -> Result<ActorSession, RbacError> {
        let entropy = read_urandom32()?;
        let nonce = self.nonce.fetch_add(1, Ordering::AcqRel) + 1;
        let epoch = epoch_ms();
        let nonce_b = nonce.to_be_bytes();
        let epoch_b = epoch.to_be_bytes();
        let session_key_parts: [&[u8]; 5] = [&entropy, &nonce_b, actor_id.as_bytes(), &epoch_b, label.as_bytes()];
        let session_key = blake3_hash_parts(&session_key_parts);
        let session_id = blake3_hex(&session_key).chars().take(32).collect::<String>();
        self.mint_session_with_key_and_id(
            session_id,
            &session_key,
            &entropy,
            nonce,
            epoch,
            actor_id,
            role,
            tier,
            label,
            request_shm,
            root_authority_id,
            signing_key,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn mint_session_with_key_and_id(
        &self,
        session_id: String,
        session_key: &[u8; 32],
        entropy: &[u8; 32],
        nonce: u64,
        epoch: u64,
        actor_id: &str,
        role: ActorRole,
        tier: RdeTier,
        label: &str,
        request_shm: bool,
        root_authority_id: String,
        signing_key: [u8; 32],
    ) -> Result<ActorSession, RbacError> {
        let key_fingerprint = blake3_hex(&blake3_hash_parts(&[b"wright-key-fp-v2", &signing_key]));
        let nonce_b = nonce.to_be_bytes();
        let token_parts: [&[u8]; 4] = [session_key, entropy, b"wright-rde-v2.4.0", &nonce_b];
        let session_token = blake3_hex(&blake3_hash_parts(&token_parts));
        let session = ActorSession {
            session_id: session_id.clone(),
            session_token: session_token.clone(),
            actor_id: actor_id.to_string(),
            role,
            tier,
            label: label.to_string(),
            revoked: false,
            shm_slot: None,
            created_epoch_ms: epoch,
            signing_key,
            key_fingerprint,
            root_authority_id,
        };
        self.lock_or_recover(&self.sessions).insert(session_id.clone(), session.clone());
        self.lock_or_recover(&self.token_index).insert(session_token, session_id.clone());
        self.record(&session_id, actor_id, role, tier, "rde_session_open", AuditDecision::Allow, if request_shm { "shm requested" } else { "" });
        Ok(session)
    }

    /// Sign an arbitrary domain-separated payload using the active session's per-session cryptographic key.
    pub fn sign_for_session(
        &self,
        session_token: Option<&str>,
        domain: &[u8],
        payload: &[u8],
    ) -> Option<(VerifiedActor, String)> {
        let tok = session_token.filter(|t| !t.is_empty())?;
        let sid = self.lock_or_recover(&self.token_index).get(tok).cloned()?;
        let sessions = self.lock_or_recover(&self.sessions);
        let s = sessions.get(&sid)?;
        if s.revoked {
            return None;
        }
        let tier_b = [s.tier.level()];
        let sig = blake3_hex(&blake3_hash_parts(&[
            SESSION_SIG_DOMAIN,
            domain,
            &s.signing_key,
            s.session_id.as_bytes(),
            s.actor_id.as_bytes(),
            s.role.as_str().as_bytes(),
            &tier_b,
            payload,
        ]));
        Some((
            VerifiedActor {
                session_id: s.session_id.clone(),
                actor_id: s.actor_id.clone(),
                role: s.role,
                tier: s.tier,
                key_fingerprint: s.key_fingerprint.clone(),
                root_authority_id: s.root_authority_id.clone(),
            },
            sig,
        ))
    }

    /// Verify a signature produced by `sign_for_session` against the recorded session's key,
    /// falling back to persisted enrolled principal keys so enrolled-principal quorum proposals
    /// remain cryptographically verifiable and committable across daemon restarts.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_session_signature(
        &self,
        session_id: &str,
        actor_id: &str,
        role: ActorRole,
        tier: RdeTier,
        domain: &[u8],
        payload: &[u8],
        sig_hex: &str,
    ) -> bool {
        self.verify_session_signature_with_authority(
            session_id,
            None,
            None,
            actor_id,
            role,
            tier,
            domain,
            payload,
            sig_hex,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_session_signature_with_authority(
        &self,
        session_id: &str,
        root_authority_id: Option<&str>,
        key_fingerprint: Option<&str>,
        actor_id: &str,
        role: ActorRole,
        tier: RdeTier,
        domain: &[u8],
        payload: &[u8],
        sig_hex: &str,
    ) -> bool {
        let signing_key_opt: Option<[u8; 32]> = {
            let sessions = self.lock_or_recover(&self.sessions);
            if let Some(s) = sessions.get(session_id) {
                if s.revoked || s.actor_id != actor_id || s.role != role || s.tier != tier {
                    return false;
                }
                if let Some(fp) = key_fingerprint
                    && !fp.is_empty()
                    && s.key_fingerprint != fp
                {
                    return false;
                }
                Some(s.signing_key)
            } else {
                None
            }
        }
        .or_else(|| {
            let pid = root_authority_id.filter(|s| !s.is_empty())?;
            let principals = self.lock_or_recover(&self.enrolled_principals);
            let p = principals.get(pid)?;
            if p.info.revoked
                || p.info.actor_id != actor_id
                || p.info.role != role
                || tier.level() > p.info.tier.level()
            {
                return None;
            }
            if let Some(fp) = key_fingerprint
                && !fp.is_empty()
                && p.info.key_fingerprint != fp
            {
                return None;
            }
            Some(p.signing_key)
        });
        let Some(signing_key) = signing_key_opt else {
            return false;
        };
        let tier_b = [tier.level()];
        let expect = blake3_hex(&blake3_hash_parts(&[
            SESSION_SIG_DOMAIN,
            domain,
            &signing_key,
            session_id.as_bytes(),
            actor_id.as_bytes(),
            role.as_str().as_bytes(),
            &tier_b,
            payload,
        ]));
        ct_eq_hex(&expect, sig_hex)
    }

    /// `rde_session_close` enforcing caller ownership (session's own token) or `Tier3Commit` authority.
    /// Strictly deny-by-default: missing/empty `caller_token` is rejected.
    pub fn close_session_authorized(&self, session_id: &str, caller_token: Option<&str>) -> Result<(bool, Option<u16>), PolicyBlocked> {
        let Some(tok) = caller_token.filter(|t| !t.is_empty()) else {
            let pb = PolicyBlocked {
                session_id: String::new(),
                actor_id: "unauthenticated".into(),
                tier: RdeTier::Tier0Observe,
                method: "rde_session_close".into(),
                required_tier: RdeTier::Tier0Observe,
                detail: "missing session_token (deny-by-default)".into(),
            };
            self.record("", "unauthenticated", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, "rde_session_close", AuditDecision::PolicyBlocked, &pb.detail);
            return Err(pb);
        };
        let caller_sid = self.lock_or_recover(&self.token_index).get(tok).cloned();
        let Some(csid) = caller_sid else {
            let pb = PolicyBlocked {
                session_id: String::new(),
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
                session_id: String::new(),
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
                session_id: String::new(),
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
                session_id: csid,
                actor_id: actor,
                tier,
                method: "rde_session_close".into(),
                required_tier: RdeTier::Tier3Commit,
                detail,
            });
        }
        drop(sessions);
        Ok(self.close_session_internal(session_id))
    }

    /// Internal kernel teardown helper (called only after surface close/kill has already passed RBAC).
    pub fn close_session_for_teardown(&self, session_id: &str) -> (bool, Option<u16>) {
        self.close_session_internal(session_id)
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
        // The root authority is the daemon's only recovery identity. Revoking it
        // would leave every Tier-3 RPC locked out until a restart, so the guard
        // lives here rather than in any single caller.
        if session_id == ROOT_SESSION_ID {
            return (false, None);
        }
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

    /// Ring 1 anomaly containment hook (session-keyed, Wave C H12):
    /// Deterministically revokes strictly the single verified `session_id` if and only if
    /// it is an active non-human Tier 0/1 session, NEVER touching `HumanOperator`, Tier 2/3,
    /// or any sibling session sharing the same `actor_id` string.
    pub fn contain_nonhuman_session(&self, session_id: &str, reason: &str) -> Option<(String, Option<u16>)> {
        if session_id.is_empty() {
            return None;
        }
        let target = {
            let mut sessions = self.lock_or_recover(&self.sessions);
            let s = sessions.get_mut(session_id)?;
            if s.revoked
                || s.role == ActorRole::HumanOperator
                || s.tier.level() > RdeTier::Tier1Propose.level()
            {
                return None;
            }
            s.revoked = true;
            (
                s.session_id.clone(),
                s.actor_id.clone(),
                s.session_token.clone(),
                s.role,
                s.tier,
                s.shm_slot,
            )
        };
        let (sid, actor_id, tok, role, tier, slot) = target;
        self.lock_or_recover(&self.token_index).remove(&tok);
        self.record(
            &sid,
            &actor_id,
            role,
            tier,
            "ring1_anomaly_contain",
            AuditDecision::Revoked,
            reason,
        );
        Some((sid, slot))
    }

    /// Legacy name-keyed containment hook retained for the compatibility `Ring1Core::start`
    /// constructor (which fails closed and never signals containment). The authenticated
    /// Ring 1 sentinel routes through `contain_nonhuman_session`.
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

    /// SwarmPipeline runaway/poisoned worker containment hook (M24 v2.4.0):
    /// Revokes ALL active non-human sessions belonging to `actor_id` (ReadOnlyObserver,
    /// NmiWorker, VerifierNode) while strictly preserving `HumanOperator` immunity.
    pub fn revoke_nonhuman_sessions_for_actor(
        &self,
        actor_id: &str,
        reason: &str,
    ) -> Vec<(String, Option<u16>)> {
        let mut to_revoke: Vec<(String, String, ActorRole, RdeTier, Option<u16>)> = Vec::new();
        {
            let mut sessions = self.lock_or_recover(&self.sessions);
            for s in sessions.values_mut() {
                if !s.revoked
                    && s.actor_id == actor_id
                    && s.role != ActorRole::HumanOperator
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
                    "swarm_worker_contain",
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

    /// Validate `session_token` strictly (deny-by-default) and fail closed on unknown methods.
    pub fn check(&self, session_token: Option<&str>, method: &str) -> Result<RdeTier, PolicyBlocked> {
        let Some(required) = required_tier_strict(method) else {
            let (sid, actor, role, tier) = self.resolve_actor(session_token);
            let detail = format!("unknown RPC method '{method}' denied (fail-closed)");
            self.record(&sid, &actor, role, tier, method, AuditDecision::PolicyBlocked, &detail);
            return Err(PolicyBlocked {
                session_id: sid,
                actor_id: actor,
                tier,
                method: method.into(),
                required_tier: RdeTier::Tier3Commit,
                detail,
            });
        };
        let Some(token) = session_token.filter(|t| !t.is_empty()) else {
            let detail = "missing session_token (deny-by-default)".to_string();
            self.record("", "unauthenticated", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, method, AuditDecision::PolicyBlocked, &detail);
            return Err(PolicyBlocked {
                session_id: String::new(),
                actor_id: "unauthenticated".into(),
                tier: RdeTier::Tier0Observe,
                method: method.into(),
                required_tier: required,
                detail,
            });
        };
        let sid = {
            let idx = self.lock_or_recover(&self.token_index);
            idx.get(token).cloned()
        };
        let Some(sid) = sid else {
            self.record("", "unknown", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, method, AuditDecision::PolicyBlocked, "invalid or revoked session token");
            return Err(PolicyBlocked { session_id: String::new(), actor_id: "unknown".into(), tier: RdeTier::Tier0Observe, method: method.into(), required_tier: required, detail: "invalid or revoked session token".into() });
        };
        let sessions = self.lock_or_recover(&self.sessions);
        let Some(s) = sessions.get(&sid) else {
            drop(sessions);
            self.record(&sid, "unknown", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, method, AuditDecision::PolicyBlocked, "invalid or revoked session token");
            return Err(PolicyBlocked { session_id: String::new(), actor_id: "unknown".into(), tier: RdeTier::Tier0Observe, method: method.into(), required_tier: required, detail: "invalid or revoked session token".into() });
        };
        if s.revoked {
            let actor = s.actor_id.clone(); let role = s.role; let tier = s.tier;
            drop(sessions);
            self.record(&sid, &actor, role, tier, method, AuditDecision::PolicyBlocked, "invalid or revoked session token");
            return Err(PolicyBlocked { session_id: String::new(), actor_id: actor, tier, method: method.into(), required_tier: required, detail: "invalid or revoked session token".into() });
        }
        if !s.tier.at_least(required) {
            let actor = s.actor_id.clone(); let role = s.role; let tier = s.tier;
            drop(sessions);
            self.record(&sid, &actor, role, tier, method, AuditDecision::PolicyBlocked, &format!("actor '{actor}' ({}) denied '{method}' (requires {})", tier.as_str(), required.as_str()));
            return Err(PolicyBlocked { session_id: sid, actor_id: actor, tier, method: method.into(), required_tier: required, detail: format!("actor denied '{method}' (requires {})", required.as_str()) });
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

    /// Resolve a verified, non-revoked session actor (strictly `None` for missing/invalid/revoked tokens).
    pub fn resolve_verified_actor(&self, session_token: Option<&str>) -> Option<VerifiedActor> {
        let token = session_token.filter(|t| !t.is_empty())?;
        let sid = self.lock_or_recover(&self.token_index).get(token).cloned()?;
        let sessions = self.lock_or_recover(&self.sessions);
        let s = sessions.get(&sid)?;
        if s.revoked {
            return None;
        }
        Some(VerifiedActor {
            session_id: sid,
            actor_id: s.actor_id.clone(),
            role: s.role,
            tier: s.tier,
            key_fingerprint: s.key_fingerprint.clone(),
            root_authority_id: s.root_authority_id.clone(),
        })
    }

    /// Resolve a session id to its live, non-revoked verified identity (Ring 0 authority).
    /// This is the only identity source the Ring 1 anomaly sentinel may key on.
    pub fn resolve_verified_session_identity(
        &self,
        session_id: &str,
    ) -> Option<VerifiedSessionIdentity> {
        if session_id.is_empty() {
            return None;
        }
        let sessions = self.lock_or_recover(&self.sessions);
        let s = sessions.get(session_id)?;
        if s.revoked {
            return None;
        }
        Some(VerifiedSessionIdentity {
            session_id: s.session_id.clone(),
            actor_id: s.actor_id.clone(),
            role: s.role,
            tier: s.tier,
            root_authority_id: s.root_authority_id.clone(),
        })
    }

    /// Resolve an actor name to its unique live session id, failing closed on
    /// unauthenticated/unknown/ambiguous names. Used for bus telemetry attribution only;
    /// authorization decisions always carry an explicit verified session id.
    pub fn unique_live_session_id_for_actor(&self, actor_id: &str) -> Option<String> {
        if actor_id.is_empty() || actor_id == "unauthenticated" || actor_id == "unknown" {
            return None;
        }
        let sessions = self.lock_or_recover(&self.sessions);
        let mut matches = sessions
            .values()
            .filter(|s| !s.revoked && s.actor_id == actor_id);
        let first = matches.next()?;
        if matches.next().is_some() {
            return None; // ambiguous identity: fail closed
        }
        Some(first.session_id.clone())
    }

    /// Look up the root authority lineage of a recorded session (for quorum independence).
    pub fn session_root_authority(&self, session_id: &str) -> Option<String> {
        let sessions = self.lock_or_recover(&self.sessions);
        sessions.get(session_id).map(|s| s.root_authority_id.clone())
    }

    /// Resolve caller identity `(session_id, actor_id, role, tier)` for audit and ownership checks.
    /// Deny-by-default: missing/invalid/revoked tokens NEVER escalate to `HumanOperator`/`Tier3Commit`.
    pub fn resolve_actor(&self, session_token: Option<&str>) -> (String, String, ActorRole, RdeTier) {
        let Some(token) = session_token.filter(|t| !t.is_empty()) else {
            return (
                String::new(),
                "unauthenticated".to_string(),
                ActorRole::ReadOnlyObserver,
                RdeTier::Tier0Observe,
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
            String::new(),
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
                session_id: sid,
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

    /// Consistent `(sequence, head hash)` pair for checkpointing.
    ///
    /// The `prev_hash` lock is taken before reading `seq`. `record()` increments
    /// `seq` only after acquiring that lock and publishes the new head before
    /// releasing it, so a concurrent record is either fully reflected in both
    /// values or in neither.
    pub fn audit_head(&self) -> (u64, String) {
        let head = self.lock_or_recover(&self.prev_hash);
        let seq = self.seq.load(Ordering::Acquire);
        (seq, head.clone())
    }

    /// Verify keyed BLAKE3-MAC audit chain integrity against both the evicted-frontier anchor
    /// and the current head hash/sequence. Detects silent truncation, dropped head/tail events,
    /// sequence gaps, and forged/rewritten entries.
    pub fn verify_audit_chain(&self) -> bool {
        let ring = self.lock_or_recover(&self.audit);
        let head_hash = self.lock_or_recover(&self.prev_hash);
        let evicted_anchor = self.lock_or_recover(&self.evicted_anchor_hash);
        let evicted_seq = self.evicted_seq.load(Ordering::Acquire);
        let current_seq = self.seq.load(Ordering::Acquire);

        let Some(first) = ring.front() else {
            return current_seq == 0 && evicted_seq == 0 && *head_hash == "0".repeat(64);
        };
        if first.seq != evicted_seq.saturating_add(1) {
            return false;
        }
        if first.prev_hash != *evicted_anchor {
            return false;
        }
        let mut prev = evicted_anchor.clone();
        let mut expected_seq = evicted_seq.saturating_add(1);
        for ev in ring.iter() {
            if ev.seq != expected_seq || ev.prev_hash != prev {
                return false;
            }
            let expect = Self::compute_entry_hash(
                &self.audit_mac_key,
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
            expected_seq = expected_seq.saturating_add(1);
        }
        prev == *head_hash && expected_seq.saturating_sub(1) == current_seq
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

    /// Test-only helper to simulate unauthorized ring truncation and prove anchor verification catches it.
    pub fn truncate_audit_front_for_test(&self, count: usize) -> usize {
        let mut ring = self.lock_or_recover(&self.audit);
        let mut removed = 0;
        for _ in 0..count {
            if ring.pop_front().is_some() {
                removed += 1;
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_contain_nonhuman_session_revalidates_verified_identity() {
        let broker = RbacBroker::new();
        let victim = broker
            .open_session("victim", "NmiWorker", 1, "victim-t1", false)
            .expect("victim session");
        let caller = broker
            .open_session("caller", "NmiWorker", 1, "caller-t1", false)
            .expect("caller session");

        // Containment is keyed strictly on the verified session id handed in.
        let contained = broker.contain_nonhuman_session(&caller.session_id, "burst");
        assert_eq!(
            contained.as_ref().map(|(sid, _)| sid.as_str()),
            Some(caller.session_id.as_str())
        );
        let victim_rec = broker
            .list_sessions()
            .into_iter()
            .find(|s| s.session_id == victim.session_id)
            .expect("victim session recorded");
        assert!(
            !victim_rec.revoked,
            "a sibling actor's session must never be revoked by session-keyed containment"
        );

        // The anchor is revalidated: an already-revoked session cannot drive containment again.
        assert!(broker.contain_nonhuman_session(&caller.session_id, "burst").is_none());

        // HumanOperator and Tier 2 sessions are immune by role/tier, never by actor name.
        let human = broker
            .open_session("human-m", "HumanOperator", 3, "human", false)
            .expect("human session");
        let verifier = broker
            .open_session("verifier", "VerifierNode", 2, "verifier", false)
            .expect("verifier session");
        assert!(broker.contain_nonhuman_session(&human.session_id, "burst").is_none());
        assert!(broker.contain_nonhuman_session(&verifier.session_id, "burst").is_none());
    }

    #[test]
    fn root_bootstrap_session_cannot_be_revoked() {
        let broker = RbacBroker::new();
        let root = broker
            .list_sessions()
            .into_iter()
            .find(|s| s.session_id == ROOT_SESSION_ID)
            .expect("root session seeded");
        assert!(!root.revoked);

        assert_eq!(broker.revoke_session(ROOT_SESSION_ID), (false, None));
        let after = broker
            .list_sessions()
            .into_iter()
            .find(|s| s.session_id == ROOT_SESSION_ID)
            .expect("root session still present");
        assert!(!after.revoked, "root authority must survive a revoke attempt");

        // A normal spawned session still revokes cleanly.
        let spawned = broker
            .open_session("worker", "NmiWorker", 1, "worker-t1", false)
            .expect("spawn worker");
        assert_eq!(broker.revoke_session(&spawned.session_id), (true, None));
        let rec = broker
            .list_sessions()
            .into_iter()
            .find(|s| s.session_id == spawned.session_id)
            .expect("worker still listed");
        assert!(rec.revoked);
    }

    #[test]
    fn concurrent_audit_records_journal_strictly_in_seq_order() {
        use std::io::BufRead;

        let broker = std::sync::Arc::new(RbacBroker::new());
        let path = std::env::temp_dir().join(format!(
            "wright-audit-order-{}-{}.jsonl",
            std::process::id(),
            epoch_ms()
        ));
        broker.attach_audit_log_path(&path).expect("attach audit sink");

        let mut handles = Vec::new();
        for t in 0..8 {
            let b = broker.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..100 {
                    b.record_audit_event(None, "unit_test", &format!("t{t}-i{i}"));
                }
            }));
        }
        for h in handles {
            h.join().expect("record thread");
        }

        let file = std::fs::File::open(&path).expect("open journal");
        let mut seqs = Vec::new();
        let mut prev_hashes = Vec::new();
        let mut entry_hashes = Vec::new();
        for line in std::io::BufReader::new(file).lines() {
            let line = line.expect("read journal line");
            let seq = line
                .split("\"seq\":")
                .nth(1)
                .and_then(|s| s.split(',').next())
                .and_then(|s| s.parse::<u64>().ok())
                .expect("seq field");
            let prev = line
                .split("\"prev_hash\":\"")
                .nth(1)
                .and_then(|s| s.split('"').next())
                .expect("prev_hash field")
                .to_string();
            let hash = line
                .split("\"entry_hash\":\"")
                .nth(1)
                .and_then(|s| s.split('"').next())
                .expect("entry_hash field")
                .to_string();
            seqs.push(seq);
            prev_hashes.push(prev);
            entry_hashes.push(hash);
        }
        let _ = std::fs::remove_file(&path);

        assert_eq!(seqs.len(), 800, "every record must reach the journal");
        for (i, w) in seqs.windows(2).enumerate() {
            assert_eq!(
                w[1],
                w[0] + 1,
                "journal order broken at line {i}: seq {} followed by {}",
                w[0],
                w[1]
            );
        }
        for (i, prev) in prev_hashes.iter().enumerate().skip(1) {
            assert_eq!(prev, &entry_hashes[i - 1], "journal chain broken at line {i}");
        }
        assert!(
            broker.verify_audit_chain(),
            "in-memory chain must remain valid under concurrent recording"
        );
    }

    #[test]
    fn audit_head_is_anchorable_by_a_pq_checkpoint_receipt() {
        let broker = RbacBroker::new();
        for i in 0..5 {
            broker.record_audit_event(None, "unit_test", &format!("checkpoint-{i}"));
        }
        assert!(broker.verify_audit_chain());

        let (seq, head) = broker.audit_head();
        assert_eq!(seq, 5);
        assert_eq!(head.len(), 64);
        assert_eq!(seq, broker.seq());

        let key = crate::pq::ReceiptKey::generate().expect("ML-DSA-65 key");
        let root = crate::pq::checkpoint_root(seq, &head);
        let receipt = key
            .sign("wright-audit-checkpoint-v1", &root)
            .expect("sign audit checkpoint");
        crate::pq::verify(key.public_pem(), &receipt).expect("verify audit checkpoint");

        // A receipt for a different head must not verify against this one.
        let other_root = crate::pq::checkpoint_root(seq, &"00".repeat(32));
        let mut forged = receipt.clone();
        forged.root = other_root;
        assert!(crate::pq::verify(key.public_pem(), &forged).is_err());
    }
}
