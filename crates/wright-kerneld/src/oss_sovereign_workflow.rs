//! Multi-Engine Sovereign Workflow & Intent Graph Orchestrator (OSS v5.0).
//!
//! Unifies Natural Language Synthesis (NLS), Adaptive Kinematic Primitives (AKP),
//! Konektika SEI native synthesis, BOUND local tools (`approve_cloud: false`), Linux
//! cgroup v2 governance (`oss_sys_governor`), TENSA/NII immune gating, Maia live
//! compilation, and SaaS.Dex standardized verification into one deterministic,
//! auditable, DAG-validated workflow graph with explicit rollback tokens.
//!
//! Safety invariants:
//! 1. Pure synthesis: no socket is opened, no secret store is touched, and no node
//!    is ever executed by this module. Plans are inert, hash-bound values.
//! 2. Fail-closed input validation: empty or oversized intents, shell
//!    metacharacters, path traversal, sealed secret paths, and NIM/cloud backend
//!    keywords are rejected with a stable machine code.
//! 3. Kill-switch sovereignty: while the kill-switch is active only Tier 0
//!    read-only diagnostics may be planned; any Tier >= 1 node aborts the whole
//!    plan with `ERR_KILL_SWITCH_ACTIVE`.
//! 4. Strict DAG proof: duplicate IDs, missing dependencies, self-dependencies,
//!    cycles, invalid tiers, and graphs above 16 nodes are rejected before any
//!    plan digest is emitted.
//! 5. Deterministic auditability: the 64-hex `plan_blake3` is a canonical,
//!    length-framed digest over the intent, every node field, and the
//!    topological execution order.

use crate::vcs::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Hard bound on a sovereign intent string, in bytes.
pub const SOVEREIGN_MAX_INTENT_BYTES: usize = 1024;
/// Hard bound on the number of nodes in one workflow DAG.
pub const SOVEREIGN_MAX_WORKFLOW_NODES: usize = 16;
/// Hard bound on a workflow node identifier, in bytes.
pub const SOVEREIGN_MAX_NODE_ID_BYTES: usize = 128;
/// Hard bound on a workflow action identifier, in bytes.
pub const SOVEREIGN_MAX_ACTION_BYTES: usize = 256;
/// Highest capability tier a workflow node may require (T0..=T3).
pub const SOVEREIGN_MAX_TIER: u8 = 3;
/// Fixed identifier of the Tier 0 TENSA/NII immune pre-check node.
pub const IMMUNE_PRECHECK_NODE_ID: &str = "n00-tensa-immune-precheck";
/// Fixed identifier of the Tier 0 BOUND local-tool discovery node.
pub const BOUND_DISCOVERY_ACTION: &str = "bound.local_tool_discover";
/// Fixed identifier of the BOUND local-tool invocation node.
pub const BOUND_INVOKE_ACTION: &str = "bound.local_tool_invoke";

// ---------------------------------------------------------------------------
// Sovereign domains
// ---------------------------------------------------------------------------

/// The eight sovereign execution domains unified by the workflow orchestrator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SovereignDomain {
    KernelWorkspace,
    KonektikaSei,
    BoundLocalTool,
    SysCgroupGovernor,
    TensaImmune,
    MaiaRuntime,
    ComputeMesh,
    SaasDexEnterprise,
}

const KERNEL_KEYWORDS: &[&str] = &[
    "kernel",
    "workspace",
    "repo",
    "repository",
    "rustfmt",
    "cargo",
    "git",
    "branch",
    "journal",
    "wright",
    "source",
];

const KONEKTIKA_KEYWORDS: &[&str] = &[
    "konektika",
    "sei",
    "cognitive",
    "developmental",
    "sanctioned",
    "identity",
    "wheatml",
    "manta",
    "ncc",
    "ast feed",
    "memory commit",
    "memory graph",
];

const BOUND_KEYWORDS: &[&str] = &[
    "bound",
    "mcp",
    "local tool",
    "tool router",
    "omni-desktop",
    "desktop tool",
];

const SYS_KEYWORDS: &[&str] = &[
    "cgroup",
    "cgroups",
    "cpuset",
    "thermal",
    "renice",
    "ionice",
    "throttle",
    "quota",
    "cpu",
    "memory pressure",
    "governor",
    "systemd-run",
    "lane a",
    "lane-a",
];

const TENSA_KEYWORDS: &[&str] = &[
    "tensa",
    "immune",
    "nii",
    "sentinel",
    "threat",
    "honeypot",
    "security",
    "defense",
    "decoy",
    "posture",
    "quarantine",
];

const MAIA_KEYWORDS: &[&str] = &["maia", "runtime", "bytecode", "live compilation", "maia ir"];

const MESH_KEYWORDS: &[&str] = &[
    "mesh",
    "compute",
    "worker",
    "scheduler",
    "parallel",
    "cluster",
    "dispatch",
];

const SAASDEX_KEYWORDS: &[&str] = &[
    "saasdex",
    "saas",
    "ledger",
    "invoice",
    "accounting",
    "reconcile",
    "reconciliation",
    "bir",
    "2307",
    "enterprise",
    "postgres",
    "mallard",
    "centavo",
    "double-entry",
];

impl SovereignDomain {
    /// All eight sovereign domains in canonical declaration order.
    pub const ALL: [Self; 8] = [
        Self::KernelWorkspace,
        Self::KonektikaSei,
        Self::BoundLocalTool,
        Self::SysCgroupGovernor,
        Self::TensaImmune,
        Self::MaiaRuntime,
        Self::ComputeMesh,
        Self::SaasDexEnterprise,
    ];

    /// Stable human-readable domain label used in summaries and plan framing.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::KernelWorkspace => "KernelWorkspace",
            Self::KonektikaSei => "KonektikaSei",
            Self::BoundLocalTool => "BoundLocalTool",
            Self::SysCgroupGovernor => "SysCgroupGovernor",
            Self::TensaImmune => "TensaImmune",
            Self::MaiaRuntime => "MaiaRuntime",
            Self::ComputeMesh => "ComputeMesh",
            Self::SaasDexEnterprise => "SaasDexEnterprise",
        }
    }

    /// Lowercase identifier fragment used to build unique node IDs.
    fn slug(self) -> &'static str {
        match self {
            Self::KernelWorkspace => "kernel-workspace",
            Self::KonektikaSei => "konektika-sei",
            Self::BoundLocalTool => "bound-local-tool",
            Self::SysCgroupGovernor => "sys-cgroup-governor",
            Self::TensaImmune => "tensa-immune",
            Self::MaiaRuntime => "maia-runtime",
            Self::ComputeMesh => "compute-mesh",
            Self::SaasDexEnterprise => "saasdex-enterprise",
        }
    }

    /// Domain-selecting keywords scanned in lowercase clauses.
    fn keywords(self) -> &'static [&'static str] {
        match self {
            Self::KernelWorkspace => KERNEL_KEYWORDS,
            Self::KonektikaSei => KONEKTIKA_KEYWORDS,
            Self::BoundLocalTool => BOUND_KEYWORDS,
            Self::SysCgroupGovernor => SYS_KEYWORDS,
            Self::TensaImmune => TENSA_KEYWORDS,
            Self::MaiaRuntime => MAIA_KEYWORDS,
            Self::ComputeMesh => MESH_KEYWORDS,
            Self::SaasDexEnterprise => SAASDEX_KEYWORDS,
        }
    }

    /// Ordered action rules for this domain; every matching rule emits one node.
    fn action_rules(self) -> &'static [ActionRule] {
        match self {
            Self::KernelWorkspace => KERNEL_RULES,
            Self::KonektikaSei => KONEKTIKA_RULES,
            Self::BoundLocalTool => BOUND_RULES,
            Self::SysCgroupGovernor => SYS_RULES,
            Self::TensaImmune => TENSA_RULES,
            Self::MaiaRuntime => MAIA_RULES,
            Self::ComputeMesh => MESH_RULES,
            Self::SaasDexEnterprise => SAASDEX_RULES,
        }
    }

    /// Fallback rule when a clause names the domain but no specific action verb.
    fn default_rule(self) -> ActionRule {
        match self {
            Self::KernelWorkspace => ActionRule {
                triggers: &[],
                action: "kernel.workspace_inspect",
                tier: 0,
                summary: "inspect kernel workspace state read-only",
                rollback: None,
            },
            Self::KonektikaSei => ActionRule {
                triggers: &[],
                action: "konektika.sei_inspect",
                tier: 0,
                summary: "inspect Konektika SEI state read-only",
                rollback: None,
            },
            Self::BoundLocalTool => ActionRule {
                triggers: &[],
                action: BOUND_DISCOVERY_ACTION,
                tier: 0,
                summary: "discover BOUND local tools with approve_cloud: false",
                rollback: None,
            },
            Self::SysCgroupGovernor => ActionRule {
                triggers: &[],
                action: "sys.cgroup_inspect",
                tier: 0,
                summary: "inspect cgroup v2 controllers and thermal state read-only",
                rollback: None,
            },
            Self::TensaImmune => ActionRule {
                triggers: &[],
                action: "tensa.immune_sweep",
                tier: 0,
                summary: "sweep TENSA/NII immune posture read-only",
                rollback: None,
            },
            Self::MaiaRuntime => ActionRule {
                triggers: &[],
                action: "maia.runtime_inspect",
                tier: 0,
                summary: "inspect Maia runtime and sealed IR state read-only",
                rollback: None,
            },
            Self::ComputeMesh => ActionRule {
                triggers: &[],
                action: "mesh.inspect",
                tier: 0,
                summary: "inspect compute mesh health read-only",
                rollback: None,
            },
            Self::SaasDexEnterprise => ActionRule {
                triggers: &[],
                action: "saasdex.verify_ledger",
                tier: 1,
                summary: "verify the SaaS.Dex double-entry ledger hash chain",
                rollback: None,
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Workflow graph types
// ---------------------------------------------------------------------------

/// One node of a sovereign workflow DAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowNode {
    pub node_id: String,
    pub domain: SovereignDomain,
    pub action: String,
    pub required_tier: u8,
    pub depends_on: Vec<String>,
    pub rollback_action: Option<String>,
    pub summary: String,
}

/// A fully validated, hash-bound sovereign workflow plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SovereignWorkflowPlan {
    pub workflow_id: String,
    pub intent: String,
    pub nodes: Vec<WorkflowNode>,
    pub execution_order: Vec<String>,
    pub max_required_tier: u8,
    pub requires_tier3_confirm: bool,
    pub immune_gate_required: bool,
    pub plan_blake3: String,
}

/// Fail-closed workflow error carrying a stable machine code and a human message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowError {
    pub code: String,
    pub message: String,
}

impl WorkflowError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for WorkflowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for WorkflowError {}

fn err(code: &str, message: impl Into<String>) -> WorkflowError {
    WorkflowError::new(code, message)
}

// ---------------------------------------------------------------------------
// Deterministic action rules per domain
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct ActionRule {
    triggers: &'static [&'static str],
    action: &'static str,
    tier: u8,
    summary: &'static str,
    rollback: Option<&'static str>,
}

const KERNEL_RULES: &[ActionRule] = &[
    ActionRule {
        triggers: &["patch", "edit", "write", "mutate", "commit"],
        action: "kernel.workspace_patch",
        tier: 1,
        summary: "patch kernel workspace sources with a staged rollback token",
        rollback: Some("kernel.workspace_restore"),
    },
    ActionRule {
        triggers: &["build", "cargo", "compile"],
        action: "kernel.workspace_build",
        tier: 1,
        summary: "build kernel workspace under capped parallelism",
        rollback: Some("kernel.workspace_clean_build"),
    },
    ActionRule {
        triggers: &["format", "rustfmt"],
        action: "kernel.workspace_format",
        tier: 1,
        summary: "format kernel workspace sources",
        rollback: Some("kernel.workspace_restore_format"),
    },
    ActionRule {
        triggers: &[
            "inspect", "check", "status", "list", "read", "audit", "verify",
        ],
        action: "kernel.workspace_inspect",
        tier: 0,
        summary: "inspect kernel workspace state read-only",
        rollback: None,
    },
];

const KONEKTIKA_RULES: &[ActionRule] = &[
    ActionRule {
        triggers: &["feed", "ingest", "sync", "ast"],
        action: "konektika.sanctioned_ast_feed",
        tier: 1,
        summary: "feed sanctioned AST vectors into Konektika SEI",
        rollback: Some("konektika.ast_feed_rollback"),
    },
    ActionRule {
        triggers: &["memory", "commit", "remember"],
        action: "konektika.memory_commit",
        tier: 2,
        summary: "commit verified memory deltas into Konektika SEI",
        rollback: Some("konektika.memory_restore"),
    },
    ActionRule {
        triggers: &["stage", "developmental"],
        action: "konektika.developmental_stage_inspect",
        tier: 0,
        summary: "inspect Konektika developmental stage read-only",
        rollback: None,
    },
    ActionRule {
        triggers: &[
            "inspect", "status", "query", "read", "check", "verify", "audit",
        ],
        action: "konektika.sei_inspect",
        tier: 0,
        summary: "inspect Konektika SEI state read-only",
        rollback: None,
    },
];

const BOUND_RULES: &[ActionRule] = &[
    ActionRule {
        triggers: &["invoke", "run", "use", "call", "execute"],
        action: BOUND_INVOKE_ACTION,
        tier: 1,
        summary: "invoke BOUND local tool with approve_cloud: false (air-gapped)",
        rollback: Some("bound.local_tool_restore"),
    },
    ActionRule {
        triggers: &["discover", "list", "inspect", "status"],
        action: BOUND_DISCOVERY_ACTION,
        tier: 0,
        summary: "discover BOUND local tools with approve_cloud: false",
        rollback: None,
    },
];

const SYS_RULES: &[ActionRule] = &[
    ActionRule {
        triggers: &["guard", "protect", "lane a", "lane-a"],
        action: "sys.cgroup_lane_a_guard",
        tier: 2,
        summary: "guard the Lane A cgroup slice against throttling",
        rollback: Some("sys.cgroup_lane_a_restore"),
    },
    ActionRule {
        triggers: &["rebalance", "throttle", "tune", "renice", "ionice", "quota"],
        action: "sys.cgroup_rebalance",
        tier: 1,
        summary: "rebalance cgroup v2 weights within thermal caps",
        rollback: Some("sys.cgroup_weights_restore"),
    },
    ActionRule {
        triggers: &["inspect", "status", "read", "probe"],
        action: "sys.cgroup_inspect",
        tier: 0,
        summary: "inspect cgroup v2 controllers and thermal state read-only",
        rollback: None,
    },
];

const TENSA_RULES: &[ActionRule] = &[
    ActionRule {
        triggers: &["quarantine", "isolate", "engage", "halt"],
        action: "tensa.quarantine",
        tier: 3,
        summary: "quarantine an adversarial substrate behind human sovereignty",
        rollback: Some("tensa.quarantine_release"),
    },
    ActionRule {
        triggers: &["tighten", "block", "deny", "harden"],
        action: "tensa.immune_tighten",
        tier: 2,
        summary: "tighten TENSA/NII immune policy with a rollback token",
        rollback: Some("tensa.immune_policy_restore"),
    },
    ActionRule {
        triggers: &[
            "sweep", "scan", "probe", "check", "inspect", "posture", "status", "verify",
        ],
        action: "tensa.immune_sweep",
        tier: 0,
        summary: "sweep TENSA/NII immune posture read-only",
        rollback: None,
    },
];

const MAIA_RULES: &[ActionRule] = &[
    ActionRule {
        triggers: &["compile", "build"],
        action: "maia.compile",
        tier: 1,
        summary: "compile Maia IR to native artifacts under capped parallelism",
        rollback: Some("maia.compile_cache_discard"),
    },
    ActionRule {
        triggers: &["verify", "test", "check"],
        action: "maia.verify",
        tier: 1,
        summary: "verify Maia artifacts against the sealed IR",
        rollback: None,
    },
    ActionRule {
        triggers: &["deploy", "apply", "release"],
        action: "maia.deploy",
        tier: 2,
        summary: "deploy the verified Maia runtime atomically",
        rollback: Some("maia.deploy_rollback"),
    },
    ActionRule {
        triggers: &["inspect", "status", "ir"],
        action: "maia.runtime_inspect",
        tier: 0,
        summary: "inspect Maia runtime and sealed IR state read-only",
        rollback: None,
    },
];

const MESH_RULES: &[ActionRule] = &[
    ActionRule {
        triggers: &["rebalance", "scale", "drain"],
        action: "mesh.rebalance",
        tier: 2,
        summary: "rebalance compute mesh worker assignment",
        rollback: Some("mesh.rebalance_restore"),
    },
    ActionRule {
        triggers: &["dispatch", "schedule", "submit", "run"],
        action: "mesh.schedule",
        tier: 1,
        summary: "schedule a bounded compute mesh job",
        rollback: Some("mesh.schedule_cancel"),
    },
    ActionRule {
        triggers: &["inspect", "status"],
        action: "mesh.inspect",
        tier: 0,
        summary: "inspect compute mesh health read-only",
        rollback: None,
    },
];

const SAASDEX_RULES: &[ActionRule] = &[
    ActionRule {
        triggers: &["post", "invoice", "entry", "write", "commit"],
        action: "saasdex.post_ledger_entry",
        tier: 2,
        summary: "post an exact fixed-point double-entry journal entry",
        rollback: Some("saasdex.ledger_reversal"),
    },
    ActionRule {
        triggers: &["export", "snapshot", "backup"],
        action: "saasdex.ledger_export",
        tier: 1,
        summary: "export a hash-chained ledger snapshot",
        rollback: None,
    },
    ActionRule {
        triggers: &["verify", "reconcile", "audit", "inspect", "check", "report"],
        action: "saasdex.verify_ledger",
        tier: 1,
        summary: "verify the SaaS.Dex double-entry ledger hash chain",
        rollback: None,
    },
];

// ---------------------------------------------------------------------------
// Intent, posture and keyword validation
// ---------------------------------------------------------------------------

const SECRET_MARKERS: &[&str] = &[
    ".env",
    ".secrets.env",
    ".tensa_env",
    "id_rsa",
    "konektika.db",
    ".ssh",
    ".gnupg",
    ".aws",
    ".netrc",
    "konektika_db_env",
    ".redis_password",
];

const FORBIDDEN_BACKEND_TOKENS: &[&str] = &[
    "nim",
    "nvidia",
    "cuda",
    "rocm",
    "openai",
    "anthropic",
    "gemini",
    "gpt",
    "claude",
    "bedrock",
    "vertex",
    "azure",
    "huggingface",
    "ollama",
    "llama",
    "cloud",
    "remote",
    "curl",
    "wget",
    "ssh",
    "scp",
    "http",
    "https",
];

fn has_forbidden_control_chars(value: &str) -> bool {
    value.bytes().any(|byte| {
        byte == 0 || (byte < 0x20 && !matches!(byte, b'\t' | b'\n' | b'\r')) || byte == 0x7F
    }) || value.chars().any(|ch| {
        matches!(
            ch,
            '\u{0085}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
    })
}

fn contains_shell_metacharacters(value: &str) -> bool {
    value.chars().any(|ch| {
        matches!(
            ch,
            '&' | '|'
                | ';'
                | '>'
                | '<'
                | '$'
                | '`'
                | '\\'
                | '('
                | ')'
                | '{'
                | '}'
                | '['
                | ']'
                | '*'
                | '?'
                | '~'
                | '#'
                | '!'
        )
    })
}

fn tokens_of(value: &str) -> impl Iterator<Item = &str> {
    value.split(|ch: char| !ch.is_ascii_alphanumeric())
}

fn validate_intent(intent: &str) -> Result<String, WorkflowError> {
    let trimmed = intent.trim();
    if trimmed.is_empty() {
        return Err(err(
            "ERR_EMPTY_INTENT",
            "sovereign intent must not be empty",
        ));
    }
    if trimmed.len() > SOVEREIGN_MAX_INTENT_BYTES {
        return Err(err(
            "ERR_INTENT_TOO_LARGE",
            format!(
                "sovereign intent is {} bytes, limit is {SOVEREIGN_MAX_INTENT_BYTES}",
                trimmed.len()
            ),
        ));
    }
    if has_forbidden_control_chars(trimmed) {
        return Err(err(
            "ERR_INTENT_CONTROL_CHARS",
            "sovereign intent contains forbidden control characters",
        ));
    }
    if contains_shell_metacharacters(trimmed) {
        return Err(err(
            "ERR_INTENT_SHELL_INJECTION",
            "sovereign intent contains shell metacharacters",
        ));
    }
    if trimmed.contains("..") {
        return Err(err(
            "ERR_INTENT_PATH_TRAVERSAL",
            "sovereign intent contains path traversal '..'",
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    for marker in SECRET_MARKERS {
        if lower.contains(marker) {
            return Err(err(
                "ERR_INTENT_SECRET_PATH",
                format!("sovereign intent references sealed secret path marker '{marker}'"),
            ));
        }
    }
    for token in tokens_of(&lower) {
        if FORBIDDEN_BACKEND_TOKENS.contains(&token) {
            return Err(err(
                "ERR_INTENT_FORBIDDEN_BACKEND",
                format!(
                    "sovereign intent references forbidden NIM/cloud backend keyword '{token}'"
                ),
            ));
        }
    }
    Ok(trimmed.to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ImmunePosture {
    Green,
    Elevated,
    Alerting,
    Critical,
}

impl ImmunePosture {
    fn as_str(self) -> &'static str {
        match self {
            Self::Green => "GREEN",
            Self::Elevated => "ELEVATED",
            Self::Alerting => "ALERTING",
            Self::Critical => "CRITICAL",
        }
    }

    fn requires_gate(self) -> bool {
        matches!(self, Self::Alerting | Self::Critical)
    }
}

fn parse_immune_posture(raw: &str) -> Result<ImmunePosture, WorkflowError> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "GREEN" => Ok(ImmunePosture::Green),
        "ELEVATED" => Ok(ImmunePosture::Elevated),
        "ALERTING" => Ok(ImmunePosture::Alerting),
        "CRITICAL" => Ok(ImmunePosture::Critical),
        other => Err(err(
            "ERR_INVALID_IMMUNE_POSTURE",
            format!("immune posture '{other}' is not one of GREEN, ELEVATED, ALERTING, CRITICAL"),
        )),
    }
}

fn split_intent_clauses(intent: &str) -> Vec<String> {
    let normalized = intent
        .replace('\r', "\n")
        .replace("->", "\n")
        .replace(" and then ", "\n")
        .replace(" then ", "\n")
        .replace(';', "\n")
        .replace(',', "\n");
    normalized
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

fn keyword_matches(haystack_lower: &str, keyword: &str) -> bool {
    if keyword.chars().any(|ch| !ch.is_ascii_alphanumeric()) {
        return haystack_lower.contains(keyword);
    }
    tokens_of(haystack_lower).any(|token| token == keyword)
}

fn select_domain(clause_lower: &str) -> Option<SovereignDomain> {
    let mut best: Option<(usize, SovereignDomain)> = None;
    for domain in SovereignDomain::ALL {
        let score = domain
            .keywords()
            .iter()
            .filter(|keyword| keyword_matches(clause_lower, keyword))
            .count();
        if score == 0 {
            continue;
        }
        match best {
            Some((best_score, _)) if best_score >= score => {}
            _ => best = Some((score, domain)),
        }
    }
    best.map(|(_, domain)| domain)
}

// ---------------------------------------------------------------------------
// Clause to node decomposition
// ---------------------------------------------------------------------------

fn build_clause_nodes(
    domain: SovereignDomain,
    clause_lower: &str,
    start_index: usize,
) -> Vec<WorkflowNode> {
    let mut matched: Vec<ActionRule> = domain
        .action_rules()
        .iter()
        .copied()
        .filter(|rule| {
            rule.triggers
                .iter()
                .any(|trigger| keyword_matches(clause_lower, trigger))
        })
        .collect();
    if matched.is_empty() {
        matched.push(domain.default_rule());
    }
    let mut seen: BTreeSet<&'static str> = BTreeSet::new();
    matched.retain(|rule| seen.insert(rule.action));
    // Read-before-write: lower tiers first, then a stable lexicographic action order.
    matched.sort_by(|left, right| {
        left.tier
            .cmp(&right.tier)
            .then_with(|| left.action.cmp(right.action))
    });
    matched
        .iter()
        .enumerate()
        .map(|(offset, rule)| {
            let node_id = format!("n{:02}-{}", start_index + offset + 1, domain.slug());
            let rollback_action = rule
                .rollback
                .map(|suffix| format!("rollback:{node_id}:{suffix}"));
            WorkflowNode {
                node_id,
                domain,
                action: rule.action.to_string(),
                required_tier: rule.tier,
                depends_on: Vec::new(),
                rollback_action,
                summary: format!("{} {} (Tier T{})", domain.as_str(), rule.summary, rule.tier),
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Strict DAG verification (Kahn's algorithm)
// ---------------------------------------------------------------------------

fn validate_node_id(node_id: &str) -> Result<(), WorkflowError> {
    if node_id.is_empty() {
        return Err(err(
            "ERR_INVALID_NODE_ID",
            "workflow node id must not be empty",
        ));
    }
    if node_id.len() > SOVEREIGN_MAX_NODE_ID_BYTES {
        return Err(err(
            "ERR_INVALID_NODE_ID",
            format!("workflow node id exceeds {SOVEREIGN_MAX_NODE_ID_BYTES} bytes"),
        ));
    }
    if !node_id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(err(
            "ERR_INVALID_NODE_ID",
            format!("workflow node id '{node_id}' contains characters outside [A-Za-z0-9-_.:]"),
        ));
    }
    Ok(())
}

fn validate_action(action: &str) -> Result<(), WorkflowError> {
    if action.trim().is_empty() {
        return Err(err(
            "ERR_EMPTY_ACTION",
            "workflow node action must not be empty",
        ));
    }
    if action.len() > SOVEREIGN_MAX_ACTION_BYTES {
        return Err(err(
            "ERR_INVALID_ACTION",
            format!("workflow node action exceeds {SOVEREIGN_MAX_ACTION_BYTES} bytes"),
        ));
    }
    if action.chars().any(|ch| ch.is_control()) {
        return Err(err(
            "ERR_INVALID_ACTION",
            "workflow node action contains control characters",
        ));
    }
    Ok(())
}

/// Proves the workflow graph is a valid acyclic DAG and returns a deterministic
/// topological execution order.
///
/// Rejects empty graphs, more than 16 nodes, malformed or duplicate node IDs,
/// empty actions, tiers above T3, dependencies on unknown nodes,
/// self-dependencies, and any cycle (detected when Kahn's algorithm drains
/// fewer nodes than the graph contains).
pub fn verify_workflow_dag(nodes: &[WorkflowNode]) -> Result<Vec<String>, WorkflowError> {
    if nodes.is_empty() {
        return Err(err(
            "ERR_EMPTY_WORKFLOW",
            "workflow DAG must contain at least one node",
        ));
    }
    if nodes.len() > SOVEREIGN_MAX_WORKFLOW_NODES {
        return Err(err(
            "ERR_WORKFLOW_TOO_LARGE",
            format!(
                "workflow DAG has {} nodes, limit is {SOVEREIGN_MAX_WORKFLOW_NODES}",
                nodes.len()
            ),
        ));
    }
    let mut index_by_id: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, node) in nodes.iter().enumerate() {
        validate_node_id(&node.node_id)?;
        validate_action(&node.action)?;
        if node.required_tier > SOVEREIGN_MAX_TIER {
            return Err(err(
                "ERR_INVALID_TIER",
                format!(
                    "node '{}' requires Tier T{}, maximum is T{SOVEREIGN_MAX_TIER}",
                    node.node_id, node.required_tier
                ),
            ));
        }
        if index_by_id.insert(node.node_id.as_str(), index).is_some() {
            return Err(err(
                "ERR_DUPLICATE_NODE_ID",
                format!("duplicate workflow node id '{}'", node.node_id),
            ));
        }
    }

    let node_count = nodes.len();
    let mut indegree = vec![0usize; node_count];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); node_count];
    for (index, node) in nodes.iter().enumerate() {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for dependency in &node.depends_on {
            if !seen.insert(dependency.as_str()) {
                continue;
            }
            let Some(&dependency_index) = index_by_id.get(dependency.as_str()) else {
                return Err(err(
                    "ERR_MISSING_DEPENDENCY",
                    format!(
                        "node '{}' depends on unknown node '{}'",
                        node.node_id, dependency
                    ),
                ));
            };
            if dependency_index == index {
                return Err(err(
                    "ERR_WORKFLOW_CYCLE",
                    format!("node '{}' depends on itself", node.node_id),
                ));
            }
            dependents[dependency_index].push(index);
            indegree[index] += 1;
        }
    }

    let mut ready: BTreeSet<usize> = BTreeSet::new();
    for (index, degree) in indegree.iter().enumerate() {
        if *degree == 0 {
            ready.insert(index);
        }
    }
    let mut execution_order = Vec::with_capacity(node_count);
    while let Some(&index) = ready.iter().next() {
        ready.remove(&index);
        execution_order.push(nodes[index].node_id.clone());
        for &dependent in &dependents[index] {
            indegree[dependent] -= 1;
            if indegree[dependent] == 0 {
                ready.insert(dependent);
            }
        }
    }
    if execution_order.len() != node_count {
        let blocked: Vec<&str> = nodes
            .iter()
            .filter(|node| {
                !execution_order
                    .iter()
                    .any(|node_id| node_id == &node.node_id)
            })
            .map(|node| node.node_id.as_str())
            .collect();
        return Err(err(
            "ERR_WORKFLOW_CYCLE",
            format!(
                "cycle detected; {} node(s) unreachable: {}",
                blocked.len(),
                blocked.join(", ")
            ),
        ));
    }
    Ok(execution_order)
}

// ---------------------------------------------------------------------------
// Canonical plan digest
// ---------------------------------------------------------------------------

fn push_framed(buf: &mut Vec<u8>, part: &str) {
    buf.extend_from_slice(&(part.len() as u64).to_le_bytes());
    buf.extend_from_slice(part.as_bytes());
}

fn compute_plan_blake3(
    intent: &str,
    nodes: &[WorkflowNode],
    execution_order: &[String],
    max_required_tier: u8,
    requires_tier3_confirm: bool,
    immune_gate_required: bool,
) -> String {
    let mut buf: Vec<u8> = Vec::with_capacity(2048);
    buf.extend_from_slice(b"wright-oss-sovereign-workflow-v5\0");
    push_framed(&mut buf, intent);
    buf.push(max_required_tier);
    buf.push(u8::from(requires_tier3_confirm));
    buf.push(u8::from(immune_gate_required));
    let mut sorted_nodes: Vec<&WorkflowNode> = nodes.iter().collect();
    sorted_nodes.sort_by(|left, right| left.node_id.cmp(&right.node_id));
    buf.extend_from_slice(&(sorted_nodes.len() as u64).to_le_bytes());
    for node in sorted_nodes {
        push_framed(&mut buf, &node.node_id);
        push_framed(&mut buf, node.domain.as_str());
        push_framed(&mut buf, &node.action);
        buf.push(node.required_tier);
        let mut dependencies: Vec<&str> = node.depends_on.iter().map(String::as_str).collect();
        dependencies.sort_unstable();
        dependencies.dedup();
        buf.extend_from_slice(&(dependencies.len() as u64).to_le_bytes());
        for dependency in dependencies {
            push_framed(&mut buf, dependency);
        }
        match &node.rollback_action {
            Some(rollback) => {
                buf.push(1);
                push_framed(&mut buf, rollback);
            }
            None => buf.push(0),
        }
        push_framed(&mut buf, &node.summary);
    }
    buf.extend_from_slice(&(execution_order.len() as u64).to_le_bytes());
    for node_id in execution_order {
        push_framed(&mut buf, node_id);
    }
    blake3_hex(&buf)
}

fn finalize_plan(
    fixed_workflow_id: Option<&str>,
    intent: &str,
    nodes: Vec<WorkflowNode>,
    immune_gate_required: bool,
) -> Result<SovereignWorkflowPlan, WorkflowError> {
    let execution_order = verify_workflow_dag(&nodes)?;
    let max_required_tier = nodes
        .iter()
        .map(|node| node.required_tier)
        .max()
        .unwrap_or(0);
    let requires_tier3_confirm = max_required_tier >= 3;
    let plan_blake3 = compute_plan_blake3(
        intent,
        &nodes,
        &execution_order,
        max_required_tier,
        requires_tier3_confirm,
        immune_gate_required,
    );
    let workflow_id = match fixed_workflow_id {
        Some(workflow_id) => workflow_id.to_string(),
        None => format!("swf_{}", plan_blake3.chars().take(12).collect::<String>()),
    };
    Ok(SovereignWorkflowPlan {
        workflow_id,
        intent: intent.to_string(),
        nodes,
        execution_order,
        max_required_tier,
        requires_tier3_confirm,
        immune_gate_required,
        plan_blake3,
    })
}

// ---------------------------------------------------------------------------
// Sovereign intent synthesis
// ---------------------------------------------------------------------------

/// Synthesizes a validated sovereign workflow plan from a natural-language
/// intent, the current immune posture, and the sovereignty kill-switch state.
///
/// Multi-clause intents are split on arrows, `then`, semicolons, commas, and
/// newlines, mapped onto the eight sovereign domains, expanded into typed
/// action nodes with rollback tokens, chained into a DAG, gated by a Tier 0
/// TENSA/NII pre-check whenever the posture is `ALERTING` or `CRITICAL`, and
/// sealed with a deterministic 64-hex BLAKE3 plan digest.
pub fn synthesize_sovereign_workflow(
    intent: &str,
    immune_posture: &str,
    kill_switch_active: bool,
) -> Result<SovereignWorkflowPlan, WorkflowError> {
    let intent = validate_intent(intent)?;
    let posture = parse_immune_posture(immune_posture)?;
    let clauses = split_intent_clauses(&intent);
    if clauses.is_empty() {
        return Err(err(
            "ERR_EMPTY_INTENT",
            "sovereign intent produced zero clauses",
        ));
    }

    let mut nodes: Vec<WorkflowNode> = Vec::new();
    for clause in &clauses {
        let clause_lower = clause.to_ascii_lowercase();
        let Some(domain) = select_domain(&clause_lower) else {
            return Err(err(
                "ERR_UNKNOWN_INTENT_DOMAIN",
                format!("clause '{clause}' names no sovereign domain"),
            ));
        };
        nodes.extend(build_clause_nodes(domain, &clause_lower, nodes.len()));
        if nodes.len() > SOVEREIGN_MAX_WORKFLOW_NODES {
            return Err(err(
                "ERR_WORKFLOW_TOO_LARGE",
                format!("intent decomposed into more than {SOVEREIGN_MAX_WORKFLOW_NODES} nodes"),
            ));
        }
    }

    if kill_switch_active {
        if let Some(blocked) = nodes.iter().find(|node| node.required_tier >= 1) {
            return Err(err(
                "ERR_KILL_SWITCH_ACTIVE",
                format!(
                    "kill-switch active: Tier T{} node '{}' ({}) is blocked; only Tier 0 read-only diagnostics are permitted",
                    blocked.required_tier, blocked.node_id, blocked.action
                ),
            ));
        }
    }

    for index in 1..nodes.len() {
        let previous = nodes[index - 1].node_id.clone();
        if !nodes[index]
            .depends_on
            .iter()
            .any(|dependency| dependency == &previous)
        {
            nodes[index].depends_on.push(previous);
        }
    }

    let immune_gate_required = posture.requires_gate();
    if immune_gate_required {
        let precheck_id = IMMUNE_PRECHECK_NODE_ID.to_string();
        for node in nodes.iter_mut() {
            if node.required_tier >= 2
                && !node
                    .depends_on
                    .iter()
                    .any(|dependency| dependency == &precheck_id)
            {
                node.depends_on.push(precheck_id.clone());
            }
        }
        nodes.insert(
            0,
            WorkflowNode {
                node_id: precheck_id.clone(),
                domain: SovereignDomain::TensaImmune,
                action: "tensa.immune_precheck".to_string(),
                required_tier: 0,
                depends_on: Vec::new(),
                rollback_action: None,
                summary: format!(
                    "TensaImmune Tier 0 immune pre-check required by {} posture before high-tier execution (Tier T0)",
                    posture.as_str()
                ),
            },
        );
        if nodes.len() > 1
            && !nodes[1]
                .depends_on
                .iter()
                .any(|dependency| dependency == &precheck_id)
        {
            nodes[1].depends_on.push(precheck_id);
        }
        if nodes.len() > SOVEREIGN_MAX_WORKFLOW_NODES {
            return Err(err(
                "ERR_WORKFLOW_TOO_LARGE",
                format!(
                    "immune pre-check pushed the workflow above {SOVEREIGN_MAX_WORKFLOW_NODES} nodes"
                ),
            ));
        }
    }

    finalize_plan(None, &intent, nodes, immune_gate_required)
}

// ---------------------------------------------------------------------------
// Flagship builtin workflows
// ---------------------------------------------------------------------------

fn builtin_node(
    node_id: &str,
    domain: SovereignDomain,
    action: &str,
    required_tier: u8,
    depends_on: &[&str],
    rollback: Option<&str>,
    summary: &str,
) -> WorkflowNode {
    WorkflowNode {
        node_id: node_id.to_string(),
        domain,
        action: action.to_string(),
        required_tier,
        depends_on: depends_on
            .iter()
            .map(|dependency| dependency.to_string())
            .collect(),
        rollback_action: rollback.map(|suffix| format!("rollback:{node_id}:{suffix}")),
        summary: format!("{} {} (Tier T{})", domain.as_str(), summary, required_tier),
    }
}

/// Returns the four flagship frontier workflows as fully verified plans.
///
/// Every plan passes [`verify_workflow_dag`] and carries a deterministic
/// 64-hex BLAKE3 digest. If a static definition were ever invalid it is
/// skipped rather than panicking; the unit tests assert all four ship.
pub fn builtin_frontier_workflows() -> Vec<SovereignWorkflowPlan> {
    let mut plans: Vec<SovereignWorkflowPlan> = Vec::with_capacity(4);

    if let Ok(plan) = finalize_plan(
        Some("sovereign-morning-sweep"),
        "sweep tensa immune posture then inspect cgroup thermal headroom then rebalance background lanes then inspect konektika sei stage then verify saasdex ledger",
        vec![
            builtin_node(
                "n01-tensa-immune",
                SovereignDomain::TensaImmune,
                "tensa.immune_sweep",
                0,
                &[],
                None,
                "sweep live immune posture across TENSA/NII sentinels",
            ),
            builtin_node(
                "n02-sys-cgroup",
                SovereignDomain::SysCgroupGovernor,
                "sys.cgroup_inspect",
                0,
                &["n01-tensa-immune"],
                None,
                "inspect cgroup v2 thermal and memory headroom",
            ),
            builtin_node(
                "n03-sys-cgroup",
                SovereignDomain::SysCgroupGovernor,
                "sys.cgroup_rebalance",
                1,
                &["n02-sys-cgroup"],
                Some("sys.cgroup_weights_restore"),
                "rebalance background lanes under the thermal cap with Lane A protected",
            ),
            builtin_node(
                "n04-konektika-sei",
                SovereignDomain::KonektikaSei,
                "konektika.sei_inspect",
                0,
                &["n03-sys-cgroup"],
                None,
                "inspect Konektika SEI developmental stage read-only",
            ),
            builtin_node(
                "n05-saasdex-enterprise",
                SovereignDomain::SaasDexEnterprise,
                "saasdex.verify_ledger",
                1,
                &["n04-konektika-sei"],
                None,
                "verify the SaaS.Dex double-entry ledger hash chain",
            ),
        ],
        true,
    ) {
        plans.push(plan);
    }

    if let Ok(plan) = finalize_plan(
        Some("konektika-sanctioned-ast-feed"),
        "sweep tensa immune posture then feed sanctioned ast into konektika sei then inspect konektika sei coherence then commit konektika memory",
        vec![
            builtin_node(
                "n01-tensa-immune",
                SovereignDomain::TensaImmune,
                "tensa.immune_sweep",
                0,
                &[],
                None,
                "sweep immune posture before feeding Konektika",
            ),
            builtin_node(
                "n02-konektika-sei",
                SovereignDomain::KonektikaSei,
                "konektika.sanctioned_ast_feed",
                1,
                &["n01-tensa-immune"],
                Some("konektika.ast_feed_rollback"),
                "feed sanctioned AST vectors into Konektika SEI",
            ),
            builtin_node(
                "n03-konektika-sei",
                SovereignDomain::KonektikaSei,
                "konektika.sei_inspect",
                0,
                &["n02-konektika-sei"],
                None,
                "inspect post-feed SEI coherence read-only",
            ),
            builtin_node(
                "n04-konektika-sei",
                SovereignDomain::KonektikaSei,
                "konektika.memory_commit",
                2,
                &["n03-konektika-sei"],
                Some("konektika.memory_restore"),
                "commit verified memory deltas into Konektika SEI",
            ),
        ],
        true,
    ) {
        plans.push(plan);
    }

    if let Ok(plan) = finalize_plan(
        Some("maia-compile-verify-deploy"),
        "compile maia runtime then verify maia runtime then deploy maia runtime then inspect kernel workspace linkage",
        vec![
            builtin_node(
                "n01-maia-runtime",
                SovereignDomain::MaiaRuntime,
                "maia.compile",
                1,
                &[],
                Some("maia.compile_cache_discard"),
                "compile Maia IR to native artifacts under capped parallelism",
            ),
            builtin_node(
                "n02-maia-runtime",
                SovereignDomain::MaiaRuntime,
                "maia.verify",
                1,
                &["n01-maia-runtime"],
                None,
                "verify Maia artifacts against the sealed IR",
            ),
            builtin_node(
                "n03-maia-runtime",
                SovereignDomain::MaiaRuntime,
                "maia.deploy",
                2,
                &["n02-maia-runtime"],
                Some("maia.deploy_rollback"),
                "deploy the verified Maia runtime atomically",
            ),
            builtin_node(
                "n04-kernel-workspace",
                SovereignDomain::KernelWorkspace,
                "kernel.workspace_inspect",
                0,
                &["n03-maia-runtime"],
                None,
                "inspect kernel workspace linkage read-only",
            ),
        ],
        false,
    ) {
        plans.push(plan);
    }

    if let Ok(plan) = finalize_plan(
        Some("thermal-cgroup-lane-a-guard"),
        "inspect cgroup thermal state then sweep tensa immune posture then guard lane a cgroup then rebalance background cgroup lanes",
        vec![
            builtin_node(
                "n01-sys-cgroup",
                SovereignDomain::SysCgroupGovernor,
                "sys.cgroup_inspect",
                0,
                &[],
                None,
                "inspect cgroup v2 controllers and thermal state",
            ),
            builtin_node(
                "n02-tensa-immune",
                SovereignDomain::TensaImmune,
                "tensa.immune_sweep",
                0,
                &["n01-sys-cgroup"],
                None,
                "sweep immune posture before touching Lane A",
            ),
            builtin_node(
                "n03-sys-cgroup",
                SovereignDomain::SysCgroupGovernor,
                "sys.cgroup_lane_a_guard",
                2,
                &["n02-tensa-immune"],
                Some("sys.cgroup_lane_a_restore"),
                "guard the Lane A slice against throttling and protection bypass",
            ),
            builtin_node(
                "n04-sys-cgroup",
                SovereignDomain::SysCgroupGovernor,
                "sys.cgroup_rebalance",
                1,
                &["n03-sys-cgroup"],
                Some("sys.cgroup_weights_restore"),
                "rebalance residual background lanes after Lane A is sealed",
            ),
        ],
        true,
    ) {
        plans.push(plan);
    }

    plans
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn error_code<T>(result: Result<T, WorkflowError>) -> Option<String> {
        result.err().map(|error| error.code)
    }

    fn domains_of(plan: &SovereignWorkflowPlan) -> BTreeSet<&'static str> {
        plan.nodes.iter().map(|node| node.domain.as_str()).collect()
    }

    fn base_node(node_id: &str) -> WorkflowNode {
        WorkflowNode {
            node_id: node_id.to_string(),
            domain: SovereignDomain::KernelWorkspace,
            action: "kernel.workspace_inspect".to_string(),
            required_tier: 0,
            depends_on: Vec::new(),
            rollback_action: None,
            summary: format!("{node_id} inspect"),
        }
    }

    #[test]
    fn multi_domain_intent_synthesizes_valid_dag() {
        let intent = "feed sanctioned ast into konektika sei then guard lane a cgroup then compile and deploy maia runtime then post saasdex ledger entry";
        let result = synthesize_sovereign_workflow(intent, "GREEN", false);
        assert!(result.is_ok(), "{result:?}");
        if let Ok(plan) = result {
            let domains = domains_of(&plan);
            for expected in [
                "KonektikaSei",
                "SysCgroupGovernor",
                "MaiaRuntime",
                "SaasDexEnterprise",
            ] {
                assert!(
                    domains.contains(expected),
                    "missing {expected}: {domains:?}"
                );
            }
            assert_eq!(plan.execution_order.len(), plan.nodes.len());
            assert_eq!(plan.plan_blake3.len(), 64);
            assert!(plan.plan_blake3.chars().all(|ch| ch.is_ascii_hexdigit()));
            assert!(plan.max_required_tier >= 2, "expected a Tier 2 node");
            assert!(!plan.requires_tier3_confirm);
            assert!(verify_workflow_dag(&plan.nodes).is_ok());
            for node in &plan.nodes {
                for dependency in &node.depends_on {
                    let dependency_pos = plan
                        .execution_order
                        .iter()
                        .position(|node_id| node_id == dependency);
                    let node_pos = plan
                        .execution_order
                        .iter()
                        .position(|node_id| node_id == &node.node_id);
                    assert!(
                        dependency_pos.is_some(),
                        "dependency {dependency} missing from execution order"
                    );
                    assert!(
                        node_pos.is_some(),
                        "node {} missing from execution order",
                        node.node_id
                    );
                    assert!(
                        dependency_pos < node_pos,
                        "dependency {dependency} is not ordered before {}",
                        node.node_id
                    );
                }
            }
        }
    }

    #[test]
    fn cycle_detection_rejects_cyclic_graphs() {
        let mut first = base_node("a");
        first.depends_on = vec!["b".to_string()];
        let mut second = base_node("b");
        second.depends_on = vec!["a".to_string()];
        let cyclic = verify_workflow_dag(&[first.clone(), second.clone()]);
        assert_eq!(
            cyclic.err().as_ref().map(|error| error.code.as_str()),
            Some("ERR_WORKFLOW_CYCLE")
        );
        second.depends_on.clear();
        let acyclic = verify_workflow_dag(&[first, second]);
        assert!(acyclic.is_ok());
        if let Ok(order) = acyclic {
            assert_eq!(order, vec!["b".to_string(), "a".to_string()]);
        }
    }

    #[test]
    fn kill_switch_blocks_mutating_tiers_but_allows_tier_zero() {
        let read_only = synthesize_sovereign_workflow(
            "inspect kernel workspace status then probe tensa immune posture",
            "GREEN",
            true,
        );
        assert!(read_only.is_ok(), "{read_only:?}");
        if let Ok(plan) = read_only {
            assert!(plan.nodes.iter().all(|node| node.required_tier == 0));
            assert_eq!(plan.max_required_tier, 0);
        }
        let blocked =
            synthesize_sovereign_workflow("rebalance cgroup thermal lanes", "GREEN", true);
        assert_eq!(
            error_code(blocked).as_deref(),
            Some("ERR_KILL_SWITCH_ACTIVE")
        );
        let allowed =
            synthesize_sovereign_workflow("rebalance cgroup thermal lanes", "GREEN", false);
        assert!(allowed.is_ok(), "{allowed:?}");
    }

    #[test]
    fn critical_immune_posture_injects_precheck_prerequisite() {
        for posture in ["CRITICAL", "ALERTING"] {
            let result = synthesize_sovereign_workflow("deploy maia runtime", posture, false);
            assert!(result.is_ok(), "{posture}: {result:?}");
            if let Ok(plan) = result {
                assert!(plan.immune_gate_required);
                let precheck = plan
                    .nodes
                    .iter()
                    .find(|node| node.action == "tensa.immune_precheck");
                assert!(precheck.is_some(), "{posture} missing pre-check node");
                if let Some(precheck) = precheck {
                    assert_eq!(precheck.node_id, IMMUNE_PRECHECK_NODE_ID);
                    assert_eq!(precheck.required_tier, 0);
                    assert_eq!(precheck.domain, SovereignDomain::TensaImmune);
                    assert_eq!(
                        plan.execution_order.first().map(String::as_str),
                        Some(IMMUNE_PRECHECK_NODE_ID)
                    );
                    for node in plan.nodes.iter().filter(|node| node.required_tier >= 2) {
                        assert!(
                            node.depends_on.iter().any(|dep| dep == &precheck.node_id),
                            "{} bypasses the immune pre-check",
                            node.node_id
                        );
                    }
                }
            }
        }
        let calm = synthesize_sovereign_workflow("deploy maia runtime", "GREEN", false);
        assert!(calm.is_ok());
        if let Ok(plan) = calm {
            assert!(!plan.immune_gate_required);
            assert!(
                !plan
                    .nodes
                    .iter()
                    .any(|node| node.action == "tensa.immune_precheck")
            );
        }
    }

    #[test]
    fn secret_shell_traversal_and_nim_injection_fail_closed() {
        let cases: [(&str, &str); 6] = [
            ("", "ERR_EMPTY_INTENT"),
            ("open .env", "ERR_INTENT_SECRET_PATH"),
            ("read ../etc/passwd", "ERR_INTENT_PATH_TRAVERSAL"),
            ("run $(rm -rf /)", "ERR_INTENT_SHELL_INJECTION"),
            ("deploy nim cloud model", "ERR_INTENT_FORBIDDEN_BACKEND"),
            ("fetch https://example.com", "ERR_INTENT_FORBIDDEN_BACKEND"),
        ];
        for (intent, expected) in cases {
            let result = synthesize_sovereign_workflow(intent, "GREEN", false);
            assert_eq!(
                error_code(result).as_deref(),
                Some(expected),
                "intent: {intent}"
            );
        }
        let oversized = "a".repeat(SOVEREIGN_MAX_INTENT_BYTES + 1);
        let result = synthesize_sovereign_workflow(&oversized, "GREEN", false);
        assert_eq!(error_code(result).as_deref(), Some("ERR_INTENT_TOO_LARGE"));
        let sealed = synthesize_sovereign_workflow("inspect id_rsa konektika.db", "GREEN", false);
        assert_eq!(
            error_code(sealed).as_deref(),
            Some("ERR_INTENT_SECRET_PATH")
        );
    }

    #[test]
    fn builtin_frontier_workflows_are_valid_and_deterministic() {
        let first = builtin_frontier_workflows();
        let second = builtin_frontier_workflows();
        assert_eq!(
            first.len(),
            4,
            "{:?}",
            first.iter().map(|p| &p.workflow_id).collect::<Vec<_>>()
        );
        assert_eq!(second.len(), 4);
        let expected = [
            "sovereign-morning-sweep",
            "konektika-sanctioned-ast-feed",
            "maia-compile-verify-deploy",
            "thermal-cgroup-lane-a-guard",
        ];
        for (index, plan) in first.iter().enumerate() {
            assert_eq!(plan.workflow_id, expected[index]);
            assert_eq!(plan.plan_blake3.len(), 64);
            assert!(plan.plan_blake3.chars().all(|ch| ch.is_ascii_hexdigit()));
            assert_eq!(plan.execution_order.len(), plan.nodes.len());
            match verify_workflow_dag(&plan.nodes) {
                Ok(order) => assert_eq!(plan.execution_order, order),
                Err(error) => {
                    assert!(false, "{} is invalid: {error}", plan.workflow_id);
                }
            }
            assert_eq!(
                Some(&plan.plan_blake3),
                second.get(index).map(|other| &other.plan_blake3)
            );
        }
    }

    #[test]
    fn structural_dag_validation_rejects_duplicates_missing_tiers_and_oversize() {
        let base = base_node("a");
        let duplicate = [base.clone(), base.clone()];
        assert_eq!(
            error_code(verify_workflow_dag(&duplicate)).as_deref(),
            Some("ERR_DUPLICATE_NODE_ID")
        );

        let mut missing = base.clone();
        missing.node_id = "b".to_string();
        missing.depends_on = vec!["ghost".to_string()];
        assert_eq!(
            error_code(verify_workflow_dag(&[base.clone(), missing])).as_deref(),
            Some("ERR_MISSING_DEPENDENCY")
        );

        let mut bad_tier = base.clone();
        bad_tier.node_id = "c".to_string();
        bad_tier.required_tier = SOVEREIGN_MAX_TIER + 1;
        assert_eq!(
            error_code(verify_workflow_dag(&[bad_tier])).as_deref(),
            Some("ERR_INVALID_TIER")
        );

        let oversize: Vec<WorkflowNode> = (0..=SOVEREIGN_MAX_WORKFLOW_NODES)
            .map(|index| {
                let mut node = base.clone();
                node.node_id = format!("n{index:02}");
                node
            })
            .collect();
        assert_eq!(
            error_code(verify_workflow_dag(&oversize)).as_deref(),
            Some("ERR_WORKFLOW_TOO_LARGE")
        );

        let empty: [WorkflowNode; 0] = [];
        assert_eq!(
            error_code(verify_workflow_dag(&empty)).as_deref(),
            Some("ERR_EMPTY_WORKFLOW")
        );

        let mut self_dep = base.clone();
        self_dep.node_id = "s".to_string();
        self_dep.depends_on = vec!["s".to_string()];
        assert_eq!(
            error_code(verify_workflow_dag(&[self_dep])).as_deref(),
            Some("ERR_WORKFLOW_CYCLE")
        );
    }

    #[test]
    fn tier3_quarantine_sets_confirmation_flag_and_rollback_token() {
        let result =
            synthesize_sovereign_workflow("quarantine compromised tensa decoy", "GREEN", false);
        assert!(result.is_ok(), "{result:?}");
        if let Ok(plan) = result {
            assert_eq!(plan.max_required_tier, 3);
            assert!(plan.requires_tier3_confirm);
            let node = plan.nodes.iter().find(|node| node.required_tier == 3);
            assert!(node.is_some());
            if let Some(node) = node {
                assert_eq!(node.domain, SovereignDomain::TensaImmune);
                assert_eq!(node.action, "tensa.quarantine");
                assert!(node.rollback_action.is_some());
            }
        }
    }

    #[test]
    fn bound_local_tool_nodes_declare_approve_cloud_false() {
        let result = synthesize_sovereign_workflow("invoke bound local tool", "GREEN", false);
        assert!(result.is_ok(), "{result:?}");
        if let Ok(plan) = result {
            let node = plan
                .nodes
                .iter()
                .find(|node| node.domain == SovereignDomain::BoundLocalTool);
            assert!(node.is_some());
            if let Some(node) = node {
                assert_eq!(node.action, BOUND_INVOKE_ACTION);
                assert_eq!(node.required_tier, 1);
                assert!(node.summary.contains("approve_cloud: false"));
                assert!(node.rollback_action.is_some());
            }
        }
    }

    #[test]
    fn plan_hash_is_deterministic_and_intent_sensitive() {
        let intent = "compile maia runtime then verify saasdex ledger reconciliation";
        let first = synthesize_sovereign_workflow(intent, "ELEVATED", false);
        let second = synthesize_sovereign_workflow(intent, "ELEVATED", false);
        let other = synthesize_sovereign_workflow("compile maia runtime", "ELEVATED", false);
        assert!(first.is_ok() && second.is_ok() && other.is_ok());
        match (first, second, other) {
            (Ok(first), Ok(second), Ok(other)) => {
                assert_eq!(first.plan_blake3, second.plan_blake3);
                assert_eq!(first.workflow_id, second.workflow_id);
                assert_ne!(first.plan_blake3, other.plan_blake3);
            }
            _ => {
                assert!(false, "expected all synthesis calls to succeed");
            }
        }
    }

    #[test]
    fn unknown_domain_and_invalid_posture_fail_closed() {
        let vague = synthesize_sovereign_workflow("do something vague", "GREEN", false);
        assert_eq!(
            error_code(vague).as_deref(),
            Some("ERR_UNKNOWN_INTENT_DOMAIN")
        );
        let posture = synthesize_sovereign_workflow("inspect kernel workspace", "AMBER", false);
        assert_eq!(
            error_code(posture).as_deref(),
            Some("ERR_INVALID_IMMUNE_POSTURE")
        );
    }

    #[test]
    fn all_eight_domains_are_reachable_and_labelled() {
        let cases = [
            ("inspect kernel workspace", SovereignDomain::KernelWorkspace),
            ("inspect konektika sei", SovereignDomain::KonektikaSei),
            ("discover bound local tool", SovereignDomain::BoundLocalTool),
            ("inspect cgroup thermal", SovereignDomain::SysCgroupGovernor),
            ("sweep tensa immune posture", SovereignDomain::TensaImmune),
            ("inspect maia runtime", SovereignDomain::MaiaRuntime),
            ("inspect compute mesh", SovereignDomain::ComputeMesh),
            ("verify saasdex ledger", SovereignDomain::SaasDexEnterprise),
        ];
        for (intent, expected) in cases {
            let result = synthesize_sovereign_workflow(intent, "GREEN", false);
            assert!(result.is_ok(), "{intent}: {result:?}");
            if let Ok(plan) = result {
                assert!(
                    plan.nodes.iter().any(|node| node.domain == expected),
                    "{intent} did not map to {}",
                    expected.as_str()
                );
            }
        }
        assert_eq!(SovereignDomain::ALL.len(), 8);
        for domain in SovereignDomain::ALL {
            assert!(!domain.as_str().is_empty());
        }
    }
}
