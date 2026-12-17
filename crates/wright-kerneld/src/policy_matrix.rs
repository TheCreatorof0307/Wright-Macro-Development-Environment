//! M29 effective policy. Resolution explains constraints; it never mints authority.
use crate::flight_recorder::journal::{self, Stream, blocked, id, now, number, text};
use crate::maia_ir::{MaiaError, sealed::Signer};
use crate::rbac::{ActorRole, RbacBroker, RdeTier, required_tier_strict};
use crate::{CapabilityTier, registry, workspace_scan as scan};
use std::{
    collections::BTreeMap,
    fmt, fs,
    path::{Component, Path},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyMatrixError {
    pub code: String,
    pub message: String,
}
impl fmt::Display for PolicyMatrixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for PolicyMatrixError {}
impl From<MaiaError> for PolicyMatrixError {
    fn from(e: MaiaError) -> Self {
        Self {
            code: e.code.into(),
            message: e.message,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolicyDecision {
    Allow,
    AskTier3,
    Deny,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyScope {
    Ring0Invariant,
    GlobalPosture,
    WorkspaceOverride,
    CapabilityRegistry,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyTargetKind {
    RpcMethod,
    FilePath,
    ToolCommand,
}
use PolicyDecision::{Allow, AskTier3, Deny};
use PolicyScope::{CapabilityRegistry, GlobalPosture, Ring0Invariant, WorkspaceOverride};
use PolicyTargetKind::{FilePath, RpcMethod, ToolCommand};
impl PolicyDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Allow => "ALLOW",
            AskTier3 => "ASK_TIER3",
            Deny => "DENY",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_uppercase().as_str() {
            "ALLOW" => Some(Allow),
            "ASK_TIER3" | "ASKTIER3" => Some(AskTier3),
            "DENY" => Some(Deny),
            _ => None,
        }
    }
}
impl PolicyScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Ring0Invariant => "Ring0Invariant",
            GlobalPosture => "GlobalPosture",
            WorkspaceOverride => "WorkspaceOverride",
            CapabilityRegistry => "CapabilityRegistry",
        }
    }
}
impl PolicyTargetKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            RpcMethod => "RPC_METHOD",
            FilePath => "FILE_PATH",
            ToolCommand => "TOOL_COMMAND",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_uppercase().as_str() {
            "RPC_METHOD" | "RPCMETHOD" | "RPC" => Some(RpcMethod),
            "FILE_PATH" | "FILEPATH" | "FILE" => Some(FilePath),
            "TOOL_COMMAND" | "TOOLCOMMAND" | "TOOL" => Some(ToolCommand),
            _ => None,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyTraceStep {
    pub scope: PolicyScope,
    pub rule_id: String,
    pub decision: PolicyDecision,
    pub detail: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectivePolicyResolution {
    pub target_kind: PolicyTargetKind,
    pub target: String,
    pub decision: PolicyDecision,
    pub winning_scope: PolicyScope,
    pub winning_rule_id: String,
    pub reason: String,
    pub trace: Vec<PolicyTraceStep>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspacePolicyOverride {
    pub rule_id: String,
    pub target_kind: PolicyTargetKind,
    pub pattern: String,
    pub decision: PolicyDecision,
    pub reason: String,
    pub created_by: String,
    pub epoch_ms: u64,
    pub entry_mac: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyPostureEntry {
    pub category: String,
    pub target_kind: PolicyTargetKind,
    pub sample_target: String,
    pub decision: PolicyDecision,
    pub winning_scope: PolicyScope,
    pub reason: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectivePostureSnapshot {
    pub agents_enabled: bool,
    pub kill_switch_active: bool,
    pub actor_role: String,
    pub actor_tier: u8,
    pub anchor_mac: String,
    pub overrides: Vec<WorkspacePolicyOverride>,
    pub entries: Vec<PolicyPostureEntry>,
}
fn invalid() -> MaiaError {
    MaiaError::new(
        "INVALID_INPUT",
        "expected bounded rule, pattern, reason and ASK_TIER3 or DENY",
    )
}
fn operator(broker: &RbacBroker, token: Option<&str>) -> Result<String, MaiaError> {
    broker
        .resolve_verified_actor(token)
        .filter(|a| a.role == ActorRole::HumanOperator && a.tier == RdeTier::Tier3Commit)
        .map(|a| a.actor_id)
        .ok_or_else(|| blocked("live Tier3Commit HumanOperator required"))
}

#[derive(Default)]
struct Rules(BTreeMap<String, WorkspacePolicyOverride>);
impl Stream for Rules {
    const NAME: &'static str = "policy_matrix";
    const LIMIT: u64 = 16384;
    fn apply(
        &mut self,
        signer: &Signer,
        seq: u64,
        kind: &str,
        fields: &[&str],
    ) -> Result<(), MaiaError> {
        match (kind, fields) {
            ("remove", [key, actor, ts]) if id(key) && text(actor, 512) => {
                number(ts)?;
                self.0.remove(*key).ok_or_else(invalid)?;
            }
            ("set", [key, target, pattern, action, reason, actor, ts]) => {
                let target_kind = PolicyTargetKind::parse(target).ok_or_else(invalid)?;
                let decision = PolicyDecision::parse(action).ok_or_else(invalid)?;
                if !id(key)
                    || !text(pattern, 1024)
                    || !text(reason, 1024)
                    || !text(actor, 512)
                    || decision == Allow
                {
                    return Err(invalid());
                }
                // A different pattern could silently narrow coverage. Require explicit removal.
                if let Some(old) = self.0.get(*key) {
                    if old.target_kind != target_kind
                        || old.pattern != *pattern
                        || old.decision > decision
                    {
                        return Err(blocked("cannot weaken or retarget an existing rule"));
                    }
                } else if self.0.len() >= 512 {
                    return Err(MaiaError::new("LIMIT_EXCEEDED", "workspace override limit"));
                }
                let entry_mac = signer.mac(
                    b"wright-policy-matrix-rule-v1",
                    &[
                        &seq.to_be_bytes(),
                        key.as_bytes(),
                        target.as_bytes(),
                        pattern.as_bytes(),
                        action.as_bytes(),
                        reason.as_bytes(),
                        actor.as_bytes(),
                        ts.as_bytes(),
                    ],
                );
                self.0.insert(
                    (*key).into(),
                    WorkspacePolicyOverride {
                        rule_id: (*key).into(),
                        target_kind,
                        pattern: (*pattern).into(),
                        decision,
                        reason: (*reason).into(),
                        created_by: (*actor).into(),
                        epoch_ms: number(ts)?,
                        entry_mac,
                    },
                );
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }
}

// Anchored linear-time two-pointer wildcard matcher ('*' matches any sequence including '/').
fn matches_pattern(pattern: &str, value: &str) -> bool {
    let (p, v) = (pattern.as_bytes(), value.as_bytes());
    let (mut pi, mut vi) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_vi = 0usize;
    while vi < v.len() {
        if pi < p.len() && p[pi] == v[vi] {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_vi = vi;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_vi += 1;
            vi = match_vi;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}
fn excluded(path: &Path) -> bool {
    scan::is_hard_excluded_rel(path, false)
        || scan::is_hard_excluded_rel(path, true)
        || path
            .components()
            .any(|c| scan::is_hard_excluded_file_name(&c.as_os_str().to_string_lossy()))
}
fn file_target(root: &Path, raw: &str) -> Option<String> {
    let path = Path::new(raw);
    let rel = if path.is_absolute() {
        path.strip_prefix(root).ok()?
    } else {
        path
    };
    if raw.contains('\\') || excluded(rel) || rel.components().any(|c| c == Component::ParentDir) {
        return None;
    }
    let (clean, canonical) = scan::resolve_confined_existing_or_target(root, rel.to_str()?).ok()?;
    if clean.is_empty() || excluded(Path::new(&clean)) || canonical != root.join(&clean) {
        return None;
    }
    // The scanner also accepts new files. Reject dangling links in the missing tail.
    for ancestor in canonical.ancestors().take_while(|p| *p != root) {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if !meta.is_symlink() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return None,
        }
    }
    Some(clean)
}

struct Context<'a> {
    root: &'a Path,
    role: ActorRole,
    tier: RdeTier,
    agents: bool,
    halt: bool,
    rules: &'a [WorkspacePolicyOverride],
}
impl Context<'_> {
    fn resolve(
        &self,
        kind: PolicyTargetKind,
        target: &str,
        capability: Option<CapabilityTier>,
    ) -> EffectivePolicyResolution {
        let mut trace = Vec::new();
        let mut step = |scope, rule: &str, decision, detail: &str| {
            trace.push(PolicyTraceStep {
                scope,
                rule_id: rule.into(),
                decision,
                detail: detail.into(),
            })
        };
        let mut normalized = target.to_owned();
        if scan::is_unbounded_workspace_root(self.root) || !self.root.is_dir() {
            step(
                Ring0Invariant,
                "workspace.bounds",
                Deny,
                "bounded workspace required",
            );
        } else if !text(target, 4096) || self.tier.level() > self.role.max_tier().level() {
            step(
                Ring0Invariant,
                "actor.target",
                Deny,
                "invalid target or actor exceeds role ceiling",
            );
        } else {
            match kind {
                RpcMethod => {
                    let required = required_tier_strict(target);
                    match required {
                        None => step(Ring0Invariant, "rbac.unknown", Deny, "unknown RPC method"),
                        Some(t) => step(
                            Ring0Invariant,
                            "rbac.required_tier",
                            if self.tier.at_least(t) { Allow } else { Deny },
                            t.as_str(),
                        ),
                    }
                    if !self.agents
                        && (target.contains("agent")
                            || target.contains("plugin")
                            || target.starts_with("synthesize_")
                            || target.starts_with("swarm_pipeline_"))
                    {
                        step(
                            GlobalPosture,
                            "agents.airgap",
                            Deny,
                            "agent and plugin surfaces disabled",
                        );
                    }
                    if self.halt
                        && (required != Some(RdeTier::Tier0Observe)
                            || matches!(
                                target,
                                "index_workspace_graph"
                                    | "bus_publish_editor_focus"
                                    | "reindex_cancel"
                                    | "mde_twin_simulate"
                            ))
                    {
                        step(
                            GlobalPosture,
                            "sovereignty.halt",
                            Deny,
                            "sovereignty kill-switch active",
                        );
                    }
                }
                FilePath => match file_target(self.root, target) {
                    Some(clean) => {
                        normalized = clean;
                        step(
                            Ring0Invariant,
                            "workspace.confined",
                            Allow,
                            "bounded non-secret path",
                        );
                    }
                    None => step(
                        Ring0Invariant,
                        "workspace.excluded",
                        Deny,
                        "secret, excluded or unconfined path",
                    ),
                },
                ToolCommand => {
                    // A command identifies an executable, not an arbitrary shell expression.
                    let base = Path::new(target)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("");
                    normalized = base.to_owned();
                    let classified = registry::classify_tier(base);
                    let tier = classified.max(capability.unwrap_or(classified));
                    let permitted = required_tier_strict("exec_capability")
                        .is_some_and(|t| self.tier.at_least(t));
                    step(
                        Ring0Invariant,
                        "rbac.exec_capability",
                        if permitted { Allow } else { Deny },
                        "exec_capability RPC tier",
                    );
                    let decision = if base.is_empty()
                        || target.chars().any(char::is_whitespace)
                        || matches!(
                            base.to_ascii_lowercase().as_str(),
                            "rm" | "sudo" | "su" | "doas"
                        ) {
                        Deny
                    } else if tier == CapabilityTier::Tier3Quarantine {
                        AskTier3
                    } else {
                        Allow
                    };
                    step(
                        CapabilityRegistry,
                        "capability.tier",
                        decision,
                        &format!("{tier:?}"),
                    );
                    if self.halt {
                        step(
                            GlobalPosture,
                            "sovereignty.halt",
                            Deny,
                            "tool execution halted",
                        );
                    }
                }
            }
        }
        for rule in self.rules {
            if rule.target_kind == kind
                && (matches_pattern(&rule.pattern, target)
                    || matches_pattern(&rule.pattern, &normalized))
            {
                step(
                    WorkspaceOverride,
                    &rule.rule_id,
                    rule.decision,
                    &rule.reason,
                );
            }
        }
        // Strict comparison preserves the earlier invariant on ties.
        let mut winner = &trace[0];
        for item in &trace[1..] {
            if item.decision > winner.decision {
                winner = item;
            }
        }
        EffectivePolicyResolution {
            target_kind: kind,
            target: target.into(),
            decision: winner.decision,
            winning_scope: winner.scope,
            winning_rule_id: winner.rule_id.clone(),
            reason: winner.detail.clone(),
            trace,
        }
    }
}

/// Explicitly provision the sealed policy-matrix journal store in `<workspace>/.wright`.
/// Runtime reads and writes reject an uninitialized or missing store.
pub fn initialize_policy_matrix_store(ws_root: &Path) -> Result<(), PolicyMatrixError> {
    crate::maia_ir::sealed::provision_journal_named(ws_root, <Rules as Stream>::NAME)
        .map_err(PolicyMatrixError::from)
}

#[derive(Default)]
pub struct PolicyMatrixManager;
impl PolicyMatrixManager {
    pub fn new() -> Self {
        Self
    }
    #[allow(clippy::too_many_arguments)]
    pub fn set_override_with_session(
        &self,
        ws_root: &Path,
        rule_id: &str,
        target_kind: PolicyTargetKind,
        pattern: &str,
        decision: PolicyDecision,
        reason: &str,
        broker: &RbacBroker,
        session_token: Option<&str>,
    ) -> Result<WorkspacePolicyOverride, PolicyMatrixError> {
        operator(broker, session_token)?;
        if decision == Allow {
            return Err(invalid().into());
        }
        Ok(journal::update::<Rules, _>(ws_root, |edit| {
            let actor = operator(broker, session_token)?;
            let (mut rules, _) = edit.append(
                "set",
                &[
                    rule_id,
                    target_kind.as_str(),
                    pattern,
                    decision.as_str(),
                    reason,
                    &actor,
                    &now()?.to_string(),
                ],
            )?;
            rules
                .0
                .remove(rule_id)
                .ok_or_else(|| MaiaError::integrity("missing new override"))
        })?)
    }
    pub fn remove_override_with_session(
        &self,
        ws_root: &Path,
        rule_id: &str,
        broker: &RbacBroker,
        session_token: Option<&str>,
    ) -> Result<bool, PolicyMatrixError> {
        operator(broker, session_token)?;
        if !id(rule_id) {
            return Err(invalid().into());
        }
        Ok(journal::update::<Rules, _>(ws_root, |edit| {
            let actor = operator(broker, session_token)?;
            if !edit.state.0.contains_key(rule_id) {
                return Ok(false);
            }
            edit.append("remove", &[rule_id, &actor, &now()?.to_string()])?;
            Ok(true)
        })?)
    }
    pub fn list_overrides(
        &self,
        ws_root: &Path,
    ) -> Result<(Vec<WorkspacePolicyOverride>, String), PolicyMatrixError> {
        let (rules, anchor) = journal::read::<Rules>(ws_root)?;
        Ok((rules.0.into_values().collect(), anchor))
    }
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_effective(
        &self,
        ws_root: &Path,
        target_kind: PolicyTargetKind,
        target: &str,
        actor_role: ActorRole,
        actor_tier: RdeTier,
        agents_enabled: bool,
        kill_switch_active: bool,
        capability_tier: Option<CapabilityTier>,
    ) -> Result<EffectivePolicyResolution, PolicyMatrixError> {
        let root = fs::canonicalize(ws_root).map_err(MaiaError::from)?;
        let rules = if scan::is_unbounded_workspace_root(&root) || !root.is_dir() {
            Vec::new()
        } else {
            self.list_overrides(&root)?.0
        };
        Ok(Context {
            root: &root,
            role: actor_role,
            tier: actor_tier,
            agents: agents_enabled,
            halt: kill_switch_active,
            rules: &rules,
        }
        .resolve(target_kind, target, capability_tier))
    }
    /// Convenience form for callers without a capability-registry tier
    /// (e.g. the NLS `policy.probe` primitive). Identical to
    /// [`Self::resolve_effective`] with `capability_tier = None`.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve(
        &self,
        ws_root: &Path,
        target_kind: PolicyTargetKind,
        target: &str,
        actor_role: ActorRole,
        actor_tier: RdeTier,
        agents_enabled: bool,
        kill_switch_active: bool,
    ) -> Result<EffectivePolicyResolution, PolicyMatrixError> {
        self.resolve_effective(
            ws_root,
            target_kind,
            target,
            actor_role,
            actor_tier,
            agents_enabled,
            kill_switch_active,
            None,
        )
    }
    pub fn snapshot_posture(
        &self,
        ws_root: &Path,
        actor_role: ActorRole,
        actor_tier: RdeTier,
        agents_enabled: bool,
        kill_switch_active: bool,
    ) -> Result<EffectivePostureSnapshot, PolicyMatrixError> {
        let root = fs::canonicalize(ws_root).map_err(MaiaError::from)?;
        let (overrides, anchor_mac) = self.list_overrides(&root)?;
        let context = Context {
            root: &root,
            role: actor_role,
            tier: actor_tier,
            agents: agents_enabled,
            halt: kill_switch_active,
            rules: &overrides,
        };
        let entries = [
            ("Control", RpcMethod, "ping"),
            ("Workspace", FilePath, "src/main.rs"),
            ("Secrets", FilePath, ".env"),
            ("Agents", RpcMethod, "agent_propose"),
            ("Plugins", RpcMethod, "run_synthesis_plugin"),
            ("Tools", ToolCommand, "rg"),
            ("Quarantine", ToolCommand, "rm"),
            ("Artifacts", RpcMethod, "artifact_review"),
            ("CI/CD", RpcMethod, "cicd_run_start"),
            ("Compliance", RpcMethod, "mde_policy_evaluate"),
            ("Handoff", RpcMethod, "super_system_seal_handoff"),
        ]
        .into_iter()
        .map(|(category, target_kind, target)| {
            let result = context.resolve(target_kind, target, None);
            PolicyPostureEntry {
                category: category.into(),
                target_kind,
                sample_target: target.into(),
                decision: result.decision,
                winning_scope: result.winning_scope,
                reason: result.reason,
            }
        })
        .collect();
        Ok(EffectivePostureSnapshot {
            agents_enabled,
            kill_switch_active,
            actor_role: actor_role.as_str().into(),
            actor_tier: actor_tier.level(),
            anchor_mac,
            overrides,
            entries,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maia_ir::sealed::scratch;
    type Test = Result<(), Box<dyn std::error::Error>>;
    const HUMAN: ActorRole = ActorRole::HumanOperator;
    const COMMIT: RdeTier = RdeTier::Tier3Commit;
    #[test]
    fn hard_constraints_dominate_workspace_rules() -> Test {
        let root = scratch();
        initialize_policy_matrix_store(&root).expect("provision policy matrix store");
        let b = RbacBroker::new();
        let op = b.open_session("op", "HumanOperator", 3, "test", false)?;
        for kind in [FilePath, RpcMethod, ToolCommand] {
            PolicyMatrixManager.set_override_with_session(
                &root,
                kind.as_str(),
                kind,
                "*",
                AskTier3,
                "review",
                &b,
                Some(&op.session_token),
            )?;
        }
        let deny = |kind, target: &str, agents, halt| -> Test {
            let r = PolicyMatrixManager
                .resolve_effective(&root, kind, target, HUMAN, COMMIT, agents, halt, None)?;
            assert_eq!(r.decision, Deny, "{target}");
            assert_ne!(r.winning_scope, WorkspaceOverride);
            Ok(())
        };
        for file in [
            ".env",
            "dir/.env.local",
            ".ssh/config",
            "../outside",
            "/etc/passwd",
        ] {
            deny(FilePath, file, true, false)?;
        }
        for method in [
            "super_system_seal_handoff",
            "mde_policy_evaluate",
            "crud_update",
            "artifact_upsert",
            "quorum_commit",
        ] {
            deny(RpcMethod, method, true, true)?;
        }
        for method in ["agent_propose", "run_synthesis_plugin", "attach_agent"] {
            deny(RpcMethod, method, false, false)?;
        }
        deny(RpcMethod, "unknown", true, false)?;
        deny(ToolCommand, "/usr/bin/rm", true, false)?;
        assert_eq!(
            PolicyMatrixManager
                .resolve_effective(
                    Path::new("/"),
                    RpcMethod,
                    "ping",
                    HUMAN,
                    COMMIT,
                    true,
                    false,
                    None
                )?
                .decision,
            Deny
        );
        assert_eq!(
            PolicyMatrixManager
                .resolve_effective(
                    &root,
                    RpcMethod,
                    "crud_update",
                    HUMAN,
                    RdeTier::Tier1Propose,
                    true,
                    false,
                    None
                )?
                .decision,
            Deny
        );
        Ok(())
    }
    #[test]
    fn tightening_is_order_independent_and_session_bound() -> Test {
        let root = scratch();
        initialize_policy_matrix_store(&root).expect("provision policy matrix store");
        let b = RbacBroker::new();
        let set = |key: &str, decision, token: Option<&str>| {
            PolicyMatrixManager.set_override_with_session(
                &root, key, RpcMethod, "pi*", decision, "review", &b, token,
            )
        };
        let ping = || {
            PolicyMatrixManager
                .resolve_effective(&root, RpcMethod, "ping", HUMAN, COMMIT, true, false, None)
        };
        assert_eq!(ping()?.decision, Allow);
        for role in ["VerifierNode", "HumanOperator"] {
            let low = b.open_session("junior", role, 2, "test", false)?;
            assert_eq!(
                set("a", Deny, Some(&low.session_token)).unwrap_err().code,
                "POLICY_BLOCKED"
            );
        }
        let op = b.open_session("op", "HumanOperator", 3, "test", false)?;
        let token = Some(op.session_token.as_str());
        assert_eq!(set("a", Allow, token).unwrap_err().code, "INVALID_INPUT");
        set("z", AskTier3, token)?;
        assert_eq!(ping()?.decision, AskTier3);
        set("a", Deny, token)?;
        assert!(set("a", AskTier3, token).is_err());
        assert_eq!(ping()?.decision, Deny);
        let snapshot = PolicyMatrixManager.snapshot_posture(&root, HUMAN, COMMIT, true, false)?;
        assert_eq!(snapshot.entries[0].decision, Deny);
        assert_eq!(
            snapshot.anchor_mac,
            PolicyMatrixManager.list_overrides(&root)?.1
        );
        assert!(PolicyMatrixManager.remove_override_with_session(&root, "a", &b, token)?);
        assert_eq!(ping()?.decision, AskTier3);
        assert!(b.revoke_session(&op.session_id).0);
        assert_eq!(
            PolicyMatrixManager
                .remove_override_with_session(&root, "z", &b, token)
                .unwrap_err()
                .code,
            "POLICY_BLOCKED"
        );
        Ok(())
    }
    #[test]
    fn corrupted_or_missing_policy_never_defaults_to_allow() -> Test {
        let b = RbacBroker::new();
        let op = b.open_session("op", "HumanOperator", 3, "test", false)?;
        for fault in ["tamper", "db", "anchor"] {
            let root = scratch();
            initialize_policy_matrix_store(&root).expect("provision policy matrix store");
            PolicyMatrixManager.set_override_with_session(
                &root,
                "a",
                RpcMethod,
                "ping",
                Deny,
                "test",
                &b,
                Some(&op.session_token),
            )?;
            if fault == "tamper" {
                let db = rusqlite::Connection::open(root.join(".wright/policy_matrix.db"))?;
                assert_eq!(db.execute("UPDATE events SET entry_mac='bad'", [])?, 1);
            } else {
                fs::rename(
                    root.join(format!(".wright/policy_matrix.{fault}")),
                    root.join("saved"),
                )?;
            }
            assert_eq!(
                PolicyMatrixManager
                    .resolve_effective(&root, RpcMethod, "ping", HUMAN, COMMIT, true, false, None)
                    .unwrap_err()
                    .code,
                "INTEGRITY_ERROR"
            );
        }
        Ok(())
    }
}
