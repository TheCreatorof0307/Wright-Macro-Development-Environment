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
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};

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
    ".secrets",
    ".tensa_env",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "auth.json",
    "konektika.db",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".key",
    ".pem",
    ".p12",
    ".pfx",
    ".gpg",
    "credentials",
    ".kubeconfig",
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

/// Classification of a validated workflow target path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SovereignTargetKind {
    /// Existing regular file target.
    File,
    /// Existing directory target.
    Directory,
    /// Target does not exist yet (planned creation).
    Absent,
}

/// Conservative protected-path classification: a path is denied if it is protected
/// as either a file target or a directory target, regardless of whether the target
/// currently exists or what kind (if any) is observed on disk.
fn is_protected_workflow_target(relative_path: &Path) -> bool {
    crate::vcs::is_protected_workspace_path(relative_path, false)
        || crate::vcs::is_protected_workspace_path(relative_path, true)
}

/// Validates identity, hardlink count, and safe permissions on an opened target
/// descriptor. Regular files must be owned by the effective UID, have exactly one
/// hard link (rejecting hardlink aliases to protected secrets), and carry no
/// group/other write bits or setuid/setgid special bits. Directories must likewise
/// be euid-owned with safe permissions (directory link counts are inherently > 1).
fn validate_sovereign_target_descriptor(
    meta: &fs::Metadata,
    euid: u32,
) -> Result<(), String> {
    if meta.uid() != euid {
        return Err("workflow target is not owned by the effective uid".to_string());
    }
    if meta.is_file() && meta.nlink() != 1 {
        return Err(format!(
            "workflow target has {} hard links; hardlink aliases are rejected",
            meta.nlink()
        ));
    }
    if (meta.mode() & 0o022) != 0 || (meta.mode() & 0o6000) != 0 {
        return Err(format!(
            "unsafe workflow target mode {:o}; group/other write or special bits are rejected",
            meta.mode() & 0o7777
        ));
    }
    Ok(())
}

/// Verified workspace root and optional `.wright` trust-root directory handles.
#[derive(Debug)]
struct VerifiedWorkspaceDirs {
    canonical_root: PathBuf,
    root_dir: fs::File,
    root_identity: (u64, u64),
    wright_dir: Option<fs::File>,
    wright_identity: Option<(u64, u64)>,
}

impl VerifiedWorkspaceDirs {
    fn open(workspace_root: &Path) -> Result<Self, WorkflowError> {
        let meta = fs::symlink_metadata(workspace_root).map_err(|e| {
            err(
                "ERR_UNSAFE_WORKSPACE_ROOT",
                format!(
                    "workspace root '{}' is not accessible: {e}",
                    workspace_root.display()
                ),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(err(
                "ERR_UNSAFE_WORKSPACE_ROOT",
                format!(
                    "symlinked workspace root rejected: '{}'",
                    workspace_root.display()
                ),
            ));
        }
        if !meta.is_dir() {
            return Err(err(
                "ERR_UNSAFE_WORKSPACE_ROOT",
                format!(
                    "workspace root '{}' is not a directory",
                    workspace_root.display()
                ),
            ));
        }
        let canonical_root = fs::canonicalize(workspace_root).map_err(|e| {
            err(
                "ERR_UNSAFE_WORKSPACE_ROOT",
                format!(
                    "cannot canonicalize workspace root '{}': {e}",
                    workspace_root.display()
                ),
            )
        })?;
        if !canonical_root.is_dir()
            || crate::workspace_scan::is_unbounded_workspace_root(&canonical_root)
        {
            return Err(err(
                "ERR_UNSAFE_WORKSPACE_ROOT",
                format!(
                    "unbounded or non-directory workspace root rejected: '{}'",
                    canonical_root.display()
                ),
            ));
        }
        let root_dir = crate::vcs::open_dir_path_nofollow(&canonical_root).map_err(|e| {
            err(
                "ERR_UNSAFE_WORKSPACE_ROOT",
                format!(
                    "unsafe workspace root path '{}': {e}",
                    canonical_root.display()
                ),
            )
        })?;
        let root_meta = root_dir.metadata().map_err(|e| {
            err(
                "ERR_UNSAFE_WORKSPACE_ROOT",
                format!(
                    "cannot inspect workspace root '{}': {e}",
                    canonical_root.display()
                ),
            )
        })?;
        if !root_meta.is_dir() {
            return Err(err(
                "ERR_UNSAFE_WORKSPACE_ROOT",
                format!(
                    "workspace root '{}' is not a directory",
                    canonical_root.display()
                ),
            ));
        }
        let root_identity = (root_meta.dev(), root_meta.ino());
        // SAFETY: `geteuid` is always safe and thread-safe.
        let euid = unsafe { libc::geteuid() };
        let wright_dir = match crate::vcs::open_file_at_nofollow(
            &root_dir,
            ".wright",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK,
            0,
        ) {
            Ok(dir) => {
                let wmeta = dir.metadata().map_err(|e| {
                    err(
                        "ERR_UNSAFE_WORKSPACE_ROOT",
                        format!(
                            "cannot inspect .wright trust root in '{}': {e}",
                            canonical_root.display()
                        ),
                    )
                })?;
                if !wmeta.is_dir() {
                    return Err(err(
                        "ERR_UNSAFE_WORKSPACE_ROOT",
                        format!("unsafe .wright trust root in '{}'", canonical_root.display()),
                    ));
                }
                if wmeta.uid() != euid {
                    return Err(err(
                        "ERR_UNSAFE_WORKSPACE_ROOT",
                        format!(
                            "foreign-owned .wright trust root in '{}'",
                            canonical_root.display()
                        ),
                    ));
                }
                if (wmeta.mode() & 0o077) != 0 || (wmeta.mode() & 0o6000) != 0 {
                    return Err(err(
                        "ERR_UNSAFE_WORKSPACE_ROOT",
                        format!(
                            "unsafe .wright trust root mode {:o} in '{}' (must be private 0700 and euid-owned)",
                            wmeta.mode() & 0o7777,
                            canonical_root.display()
                        ),
                    ));
                }
                Some(dir)
            }
            Err(crate::vcs::VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(err(
                    "ERR_UNSAFE_WORKSPACE_ROOT",
                    format!(
                        "unsafe .wright trust root in '{}': {e}",
                        canonical_root.display()
                    ),
                ));
            }
        };
        let wright_identity = match &wright_dir {
            Some(dir) => {
                let wmeta = dir.metadata().map_err(|e| {
                    err(
                        "ERR_UNSAFE_WORKSPACE_ROOT",
                        format!("cannot inspect .wright trust root handle: {e}"),
                    )
                })?;
                Some((wmeta.dev(), wmeta.ino()))
            }
            None => None,
        };
        Ok(Self {
            canonical_root,
            root_dir,
            root_identity,
            wright_dir,
            wright_identity,
        })
    }

    fn reverify_wright(&self, euid: u32) -> Result<(), WorkflowError> {
        match (&self.wright_dir, self.wright_identity) {
            (Some(dir), Some((dev, ino))) => {
                let meta = dir.metadata().map_err(|e| {
                    err(
                        "ERR_WORKFLOW_PATH_CHANGED",
                        format!("cannot inspect held .wright trust root: {e}"),
                    )
                })?;
                if !meta.is_dir()
                    || meta.dev() != dev
                    || meta.ino() != ino
                    || meta.uid() != euid
                    || (meta.mode() & 0o077) != 0
                    || (meta.mode() & 0o6000) != 0
                {
                    return Err(err(
                        "ERR_WORKFLOW_PATH_CHANGED",
                        "held .wright trust root changed identity, owner, or mode".to_string(),
                    ));
                }
                let reopened = crate::vcs::open_file_at_nofollow(
                    &self.root_dir,
                    ".wright",
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK,
                    0,
                )
                .map_err(|e| {
                    err(
                        "ERR_WORKFLOW_PATH_CHANGED",
                        format!("held .wright trust root path no longer opens safely: {e}"),
                    )
                })?;
                let rmeta = reopened.metadata().map_err(|e| {
                    err(
                        "ERR_WORKFLOW_PATH_CHANGED",
                        format!("cannot inspect reopened .wright trust root: {e}"),
                    )
                })?;
                if rmeta.dev() != dev || rmeta.ino() != ino {
                    return Err(err(
                        "ERR_WORKFLOW_PATH_CHANGED",
                        "workspace .wright trust root was replaced after validation".to_string(),
                    ));
                }
                Ok(())
            }
            (None, None) => match crate::vcs::open_file_at_nofollow(
                &self.root_dir,
                ".wright",
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK,
                0,
            ) {
                Err(crate::vcs::VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    Ok(())
                }
                Ok(_) => Err(err(
                    "ERR_WORKFLOW_PATH_CHANGED",
                    "workspace .wright trust root appeared after validation".to_string(),
                )),
                Err(e) => Err(err(
                    "ERR_WORKFLOW_PATH_CHANGED",
                    format!("workspace .wright trust root changed after validation: {e}"),
                )),
            },
            _ => Err(err(
                "ERR_WORKFLOW_PATH_CHANGED",
                "inconsistent .wright trust root handle state".to_string(),
            )),
        }
    }
}

/// Fail-closed validation handle for one workspace-confined workflow target.
///
/// Retains the verified root directory descriptor, the optional `.wright` trust-root
/// descriptor, the deepest verified existing ancestor directory descriptor, and the
/// opened target descriptor when the target exists. Call [`Self::reverify`] at
/// operation time before acting on [`Self::absolute_path`].
#[derive(Debug)]
pub struct ConfinedSovereignTarget {
    workspace: VerifiedWorkspaceDirs,
    canonical_target: PathBuf,
    relative_path: PathBuf,
    components: Vec<String>,
    verified_dir: fs::File,
    verified_dir_identity: (u64, u64),
    target_kind: SovereignTargetKind,
    target_handle: Option<fs::File>,
    target_identity: Option<(u64, u64)>,
}

impl ConfinedSovereignTarget {
    /// Canonical, symlink-free workspace root path that was validated.
    pub fn canonical_root(&self) -> &Path {
        &self.workspace.canonical_root
    }

    /// Absolute target path beneath the verified workspace root.
    pub fn absolute_path(&self) -> &Path {
        &self.canonical_target
    }

    /// Cleaned workspace-relative target path used for policy classification.
    pub fn relative_path(&self) -> &Path {
        &self.relative_path
    }

    /// Actual target kind observed during validation.
    pub fn target_kind(&self) -> SovereignTargetKind {
        self.target_kind
    }

    /// Opened verified workspace root directory descriptor.
    pub fn root_dir(&self) -> &fs::File {
        &self.workspace.root_dir
    }

    /// Opened verified `.wright` trust-root directory descriptor when present.
    pub fn wright_dir(&self) -> Option<&fs::File> {
        self.workspace.wright_dir.as_ref()
    }

    /// Opened deepest existing ancestor directory descriptor for the target.
    pub fn parent_dir(&self) -> &fs::File {
        &self.verified_dir
    }

    /// Opened target descriptor when the target exists as a regular file or directory.
    pub fn target_file(&self) -> Option<&fs::File> {
        self.target_handle.as_ref()
    }

    /// Re-verifies every held directory handle, the workspace path binding, `.wright`
    /// owner/mode/identity, the target kind, and the target inode at operation time.
    pub fn reverify(&self) -> Result<(), WorkflowError> {
        let root_meta = self.workspace.root_dir.metadata().map_err(|e| {
            err(
                "ERR_WORKFLOW_PATH_CHANGED",
                format!("cannot inspect held workspace root: {e}"),
            )
        })?;
        if !root_meta.is_dir()
            || (root_meta.dev(), root_meta.ino()) != self.workspace.root_identity
        {
            return Err(err(
                "ERR_WORKFLOW_PATH_CHANGED",
                "workspace root directory handle changed identity".to_string(),
            ));
        }
        let root_proc_path =
            fs::read_link(format!("/proc/self/fd/{}", self.workspace.root_dir.as_raw_fd()))
                .map_err(|e| {
                    err(
                        "ERR_WORKFLOW_PATH_CHANGED",
                        format!("cannot verify workspace root path binding: {e}"),
                    )
                })?;
        if root_proc_path != self.workspace.canonical_root {
            return Err(err(
                "ERR_WORKFLOW_PATH_CHANGED",
                format!(
                    "workspace root path changed from '{}' to '{}'",
                    self.workspace.canonical_root.display(),
                    root_proc_path.display()
                ),
            ));
        }
        // SAFETY: `geteuid` is always safe and thread-safe.
        let euid = unsafe { libc::geteuid() };
        self.workspace.reverify_wright(euid)?;
        let verified_meta = self.verified_dir.metadata().map_err(|e| {
            err(
                "ERR_WORKFLOW_PATH_CHANGED",
                format!("cannot inspect held workflow ancestor directory: {e}"),
            )
        })?;
        if !verified_meta.is_dir()
            || (verified_meta.dev(), verified_meta.ino()) != self.verified_dir_identity
        {
            return Err(err(
                "ERR_WORKFLOW_PATH_CHANGED",
                "verified workflow ancestor directory changed identity".to_string(),
            ));
        }

        let mut cur = self.workspace.root_dir.try_clone().map_err(|e| {
            err(
                "ERR_WORKFLOW_PATH_CHANGED",
                format!("cannot duplicate workspace root descriptor: {e}"),
            )
        })?;
        let mut deepest_identity = self.workspace.root_identity;
        let last_index = self.components.len().saturating_sub(1);
        let mut observed_kind = SovereignTargetKind::Absent;
        let mut observed_identity: Option<(u64, u64)> = None;
        for (index, name) in self.components.iter().enumerate() {
            if index == last_index {
                match crate::vcs::open_file_at_nofollow(
                    &cur,
                    name,
                    libc::O_RDONLY | libc::O_NONBLOCK,
                    0,
                ) {
                    Ok(opened) => {
                        let meta = opened.metadata().map_err(|e| {
                            err(
                                "ERR_WORKFLOW_PATH_CHANGED",
                                format!("cannot inspect reopened workflow target: {e}"),
                            )
                        })?;
                        if meta.is_file() {
                            observed_kind = SovereignTargetKind::File;
                        } else if meta.is_dir() {
                            observed_kind = SovereignTargetKind::Directory;
                        } else {
                            return Err(err(
                                "ERR_WORKFLOW_PATH_CHANGED",
                                "workflow target became a FIFO or special file".to_string(),
                            ));
                        }
                        validate_sovereign_target_descriptor(&meta, euid).map_err(|reason| {
                            err(
                                "ERR_WORKFLOW_PATH_CHANGED",
                                format!("reopened workflow target failed safety checks: {reason}"),
                            )
                        })?;
                        observed_identity = Some((meta.dev(), meta.ino()));
                    }
                    Err(crate::vcs::VcsError::Io(e))
                        if e.kind() == std::io::ErrorKind::NotFound =>
                    {
                        observed_kind = SovereignTargetKind::Absent;
                    }
                    Err(e) => {
                        return Err(err(
                            "ERR_WORKFLOW_PATH_CHANGED",
                            format!("workflow target no longer opens safely: {e}"),
                        ));
                    }
                }
            } else {
                match crate::vcs::open_file_at_nofollow(
                    &cur,
                    name,
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK,
                    0,
                ) {
                    Ok(next) => {
                        let meta = next.metadata().map_err(|e| {
                            err(
                                "ERR_WORKFLOW_PATH_CHANGED",
                                format!("cannot inspect reopened workflow parent: {e}"),
                            )
                        })?;
                        if !meta.is_dir() {
                            return Err(err(
                                "ERR_WORKFLOW_PATH_CHANGED",
                                "workflow parent component is no longer a directory".to_string(),
                            ));
                        }
                        deepest_identity = (meta.dev(), meta.ino());
                        cur = next;
                    }
                    Err(crate::vcs::VcsError::Io(e))
                        if e.kind() == std::io::ErrorKind::NotFound =>
                    {
                        return self.verify_rewalk(
                            SovereignTargetKind::Absent,
                            None,
                            deepest_identity,
                            euid,
                        );
                    }
                    Err(e) => {
                        return Err(err(
                            "ERR_WORKFLOW_PATH_CHANGED",
                            format!("workflow parent component no longer opens safely: {e}"),
                        ));
                    }
                }
            }
        }
        self.verify_rewalk(observed_kind, observed_identity, deepest_identity, euid)
    }

    fn verify_rewalk(
        &self,
        observed_kind: SovereignTargetKind,
        observed_identity: Option<(u64, u64)>,
        deepest_identity: (u64, u64),
        euid: u32,
    ) -> Result<(), WorkflowError> {
        if observed_kind != self.target_kind || observed_identity != self.target_identity {
            return Err(err(
                "ERR_WORKFLOW_PATH_CHANGED",
                "workflow target identity or kind changed after validation".to_string(),
            ));
        }
        if deepest_identity != self.verified_dir_identity {
            return Err(err(
                "ERR_WORKFLOW_PATH_CHANGED",
                "verified workflow ancestor directory changed after validation".to_string(),
            ));
        }
        if is_protected_workflow_target(&self.relative_path) {
            return Err(err(
                "ERR_WORKFLOW_PATH_DENIED",
                "workflow target resolved to a protected path".to_string(),
            ));
        }
        if let Some(handle) = &self.target_handle {
            let meta = handle.metadata().map_err(|e| {
                err(
                    "ERR_WORKFLOW_PATH_CHANGED",
                    format!("cannot inspect held workflow target descriptor: {e}"),
                )
            })?;
            let kind_matches = match observed_kind {
                SovereignTargetKind::File => meta.is_file(),
                SovereignTargetKind::Directory => meta.is_dir(),
                SovereignTargetKind::Absent => false,
            };
            if !kind_matches || Some((meta.dev(), meta.ino())) != self.target_identity {
                return Err(err(
                    "ERR_WORKFLOW_PATH_CHANGED",
                    "held workflow target descriptor changed identity or kind".to_string(),
                ));
            }
            validate_sovereign_target_descriptor(&meta, euid).map_err(|reason| {
                err(
                    "ERR_WORKFLOW_PATH_CHANGED",
                    format!("held workflow target descriptor failed safety checks: {reason}"),
                )
            })?;
        } else if self.target_kind != SovereignTargetKind::Absent {
            return Err(err(
                "ERR_WORKFLOW_PATH_CHANGED",
                "workflow target descriptor missing for existing target".to_string(),
            ));
        }
        Ok(())
    }
}

/// Validates a sovereign workspace root fail-closed: existing non-symlink directory,
/// bounded (not `/`, `$HOME`, `/proc`, `/sys`, `/dev`, `/run`), and `.wright` if present
/// must be an euid-owned private directory (mode 0700; never symlink/FIFO/foreign-owned)
/// verified through opened directory descriptors.
pub fn validate_sovereign_workspace_root(workspace_root: &Path) -> Result<PathBuf, WorkflowError> {
    let workspace = VerifiedWorkspaceDirs::open(workspace_root)?;
    Ok(workspace.canonical_root)
}

/// Validates a workspace-relative sovereign workflow target path fail-closed and
/// returns a handle retaining verified directory descriptors plus the actual target
/// kind (`File`, `Directory`, or `Absent`). Rejects absolute/traversal paths,
/// non-UTF8 components, secret/protected components (using the actual target kind),
/// symlink components, non-directory parents, and FIFO/special-file targets.
pub fn open_confined_sovereign_target(
    workspace_root: &Path,
    rel_path: &str,
) -> Result<ConfinedSovereignTarget, WorkflowError> {
    let workspace = VerifiedWorkspaceDirs::open(workspace_root)?;
    if rel_path.trim().is_empty() || rel_path.contains('\0') {
        return Err(err(
            "ERR_WORKFLOW_PATH_DENIED",
            "workflow target path is empty or invalid",
        ));
    }
    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return Err(err(
            "ERR_WORKFLOW_PATH_DENIED",
            format!("absolute workflow target path rejected: '{rel_path}'"),
        ));
    }
    let mut components: Vec<String> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                let name = part.to_str().ok_or_else(|| {
                    err(
                        "ERR_WORKFLOW_PATH_DENIED",
                        format!("non-UTF8 workflow target path rejected: '{rel_path}'"),
                    )
                })?;
                if name.is_empty() || name == "." || name == ".." || name.contains('/') {
                    return Err(err(
                        "ERR_WORKFLOW_PATH_DENIED",
                        format!("invalid workflow target component rejected: '{rel_path}'"),
                    ));
                }
                components.push(name.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(err(
                    "ERR_WORKFLOW_PATH_DENIED",
                    format!("path traversal rejected: '{rel_path}'"),
                ));
            }
        }
    }
    if components.is_empty() {
        return Err(err(
            "ERR_WORKFLOW_PATH_DENIED",
            "workflow target path resolves to workspace root",
        ));
    }
    let mut relative_path = PathBuf::new();
    for name in &components {
        relative_path.push(name);
    }
    if is_protected_workflow_target(&relative_path) {
        return Err(err(
            "ERR_WORKFLOW_PATH_DENIED",
            format!("secret or protected path denied: '{rel_path}'"),
        ));
    }
    // SAFETY: `geteuid` is always safe and thread-safe.
    let euid = unsafe { libc::geteuid() };
    let mut canonical_target = workspace.canonical_root.clone();
    for name in &components {
        canonical_target.push(name);
    }
    let mut cur_dir = workspace.root_dir.try_clone().map_err(|e| {
        err(
            "ERR_UNSAFE_WORKSPACE_ROOT",
            format!("cannot duplicate workspace root descriptor: {e}"),
        )
    })?;
    let mut verified_dir_identity = workspace.root_identity;
    let mut target_kind = SovereignTargetKind::Absent;
    let mut target_handle: Option<fs::File> = None;
    let mut target_identity: Option<(u64, u64)> = None;
    let last_index = components.len() - 1;
    for (index, name) in components.iter().enumerate() {
        if index == last_index {
            match crate::vcs::open_file_at_nofollow(
                &cur_dir,
                name,
                libc::O_RDONLY | libc::O_NONBLOCK,
                0,
            ) {
                Ok(opened) => {
                    let meta = opened.metadata().map_err(|e| {
                        err(
                            "ERR_WORKFLOW_PATH_DENIED",
                            format!("cannot inspect workflow target '{rel_path}': {e}"),
                        )
                    })?;
                    if meta.is_file() {
                        target_kind = SovereignTargetKind::File;
                    } else if meta.is_dir() {
                        target_kind = SovereignTargetKind::Directory;
                    } else {
                        return Err(err(
                            "ERR_WORKFLOW_PATH_DENIED",
                            format!("FIFO or special-file target rejected: '{rel_path}'"),
                        ));
                    }
                    validate_sovereign_target_descriptor(&meta, euid).map_err(|reason| {
                        err(
                            "ERR_WORKFLOW_PATH_DENIED",
                            format!("unsafe workflow target '{rel_path}': {reason}"),
                        )
                    })?;
                    if is_protected_workflow_target(&relative_path) {
                        return Err(err(
                            "ERR_WORKFLOW_PATH_DENIED",
                            format!("secret or protected path denied: '{rel_path}'"),
                        ));
                    }
                    target_identity = Some((meta.dev(), meta.ino()));
                    target_handle = Some(opened);
                }
                Err(crate::vcs::VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    target_kind = SovereignTargetKind::Absent;
                }
                Err(e) => {
                    return Err(err(
                        "ERR_WORKFLOW_PATH_DENIED",
                        format!("symlink or unsafe workflow target rejected: '{rel_path}': {e}"),
                    ));
                }
            }
        } else {
            match crate::vcs::open_file_at_nofollow(
                &cur_dir,
                name,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK,
                0,
            ) {
                Ok(next) => {
                    let meta = next.metadata().map_err(|e| {
                        err(
                            "ERR_WORKFLOW_PATH_DENIED",
                            format!("cannot inspect workflow parent '{rel_path}': {e}"),
                        )
                    })?;
                    if !meta.is_dir() {
                        return Err(err(
                            "ERR_WORKFLOW_PATH_DENIED",
                            format!("parent component is not a directory: '{rel_path}'"),
                        ));
                    }
                    verified_dir_identity = (meta.dev(), meta.ino());
                    cur_dir = next;
                }
                Err(crate::vcs::VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    target_kind = SovereignTargetKind::Absent;
                    break;
                }
                Err(e) => {
                    return Err(err(
                        "ERR_WORKFLOW_PATH_DENIED",
                        format!(
                            "symlink or unsafe workflow parent component rejected: '{rel_path}': {e}"
                        ),
                    ));
                }
            }
        }
    }
    Ok(ConfinedSovereignTarget {
        workspace,
        canonical_target,
        relative_path,
        components,
        verified_dir: cur_dir,
        verified_dir_identity,
        target_kind,
        target_handle,
        target_identity,
    })
}

/// Validates a workspace-relative sovereign workflow target path fail-closed: rejects
/// absolute/traversal paths, secret/protected components, symlink components,
/// non-directory parents, and FIFO/special-file targets. Prefer
/// [`open_confined_sovereign_target`] when a retained verified directory handle is needed.
pub fn validate_sovereign_target_path(
    workspace_root: &Path,
    rel_path: &str,
) -> Result<PathBuf, WorkflowError> {
    let confined = open_confined_sovereign_target(workspace_root, rel_path)?;
    Ok(confined.absolute_path().to_path_buf())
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

/// Confined variant of [`synthesize_sovereign_workflow`] that validates the workspace
/// root fail-closed (symlinks/foreign `.wright`/unbounded roots/FIFOs rejected) before
/// synthesizing a plan. Prefer this entry point for workspace-bound callers.
pub fn synthesize_sovereign_workflow_confined(
    workspace_root: &Path,
    intent: &str,
    immune_posture: &str,
    kill_switch_active: bool,
) -> Result<SovereignWorkflowPlan, WorkflowError> {
    let _ = validate_sovereign_workspace_root(workspace_root)?;
    synthesize_sovereign_workflow(intent, immune_posture, kill_switch_active)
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
    use std::fs;
    use std::path::{Path, PathBuf};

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

    struct WfScratch {
        root: PathBuf,
    }

    impl WfScratch {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "wright-r2-wf-{tag}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&root).expect("create wf scratch");
            Self { root }
        }
    }

    impl Drop for WfScratch {
        fn drop(&mut self) {
            if self
                .root
                .to_string_lossy()
                .contains("wright-r2-wf-")
            {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    #[test]
    fn workspace_root_and_target_validation_rejects_symlinks_secrets_and_fifos() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let sb = WfScratch::new("paths");
        let root = sb.root.join("ws");
        fs::create_dir_all(root.join(".wright")).unwrap();
        fs::set_permissions(root.join(".wright"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/ok.rs"), "pub fn ok() {}\n").unwrap();

        let canon = validate_sovereign_workspace_root(&root).expect("valid workspace root");
        assert_eq!(canon, fs::canonicalize(&root).unwrap());
        let target = validate_sovereign_target_path(&root, "src/ok.rs").expect("valid target");
        assert!(target.ends_with("src/ok.rs"));
        // Non-existent relative path is allowed for planned creation.
        assert!(validate_sovereign_target_path(&root, "src/planned.rs").is_ok());

        for bad in [
            "../outside.txt",
            "src/../../etc/passwd",
            "/etc/passwd",
        ] {
            let e = validate_sovereign_target_path(&root, bad).unwrap_err();
            assert_eq!(e.code, "ERR_WORKFLOW_PATH_DENIED", "path={bad}");
        }
        for secret in [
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
            "id_rsa",
            "auth.json",
            "credentials.json",
        ] {
            let e = validate_sovereign_target_path(&root, secret).unwrap_err();
            assert_eq!(e.code, "ERR_WORKFLOW_PATH_DENIED", "secret={secret}");
        }

        // Symlink file/dir target components are rejected even when the target is inside root.
        let outside = sb.root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret_marker.txt"), "SYNTHETIC_R2_MARK\n").unwrap();
        symlink(outside.join("secret_marker.txt"), root.join("link.rs")).unwrap();
        assert_eq!(
            validate_sovereign_target_path(&root, "link.rs").unwrap_err().code,
            "ERR_WORKFLOW_PATH_DENIED"
        );
        symlink(&outside, root.join("linkdir")).unwrap();
        assert_eq!(
            validate_sovereign_target_path(&root, "linkdir/x.rs").unwrap_err().code,
            "ERR_WORKFLOW_PATH_DENIED"
        );
        assert_eq!(
            fs::read_to_string(outside.join("secret_marker.txt")).unwrap(),
            "SYNTHETIC_R2_MARK\n"
        );

        // FIFO target is rejected without blocking.
        let fifo_path = root.join("audit.fifo");
        let c_path = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
        // SAFETY: `c_path` is a valid NUL-terminated path string; mkfifo writes no Rust memory.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());
        assert_eq!(
            validate_sovereign_target_path(&root, "audit.fifo").unwrap_err().code,
            "ERR_WORKFLOW_PATH_DENIED"
        );

        // Symlinked .wright root and symlinked workspace root fail closed.
        let ws_bad = sb.root.join("ws_bad_wright");
        fs::create_dir_all(&ws_bad).unwrap();
        symlink(&outside, ws_bad.join(".wright")).unwrap();
        let e = validate_sovereign_workspace_root(&ws_bad).unwrap_err();
        assert_eq!(e.code, "ERR_UNSAFE_WORKSPACE_ROOT");
        assert!(synthesize_sovereign_workflow_confined(
            &root,
            "inspect kernel workspace",
            "GREEN",
            false
        )
        .is_ok());
        assert_eq!(
            synthesize_sovereign_workflow_confined(
                &ws_bad,
                "inspect kernel workspace",
                "GREEN",
                false
            )
            .unwrap_err()
            .code,
            "ERR_UNSAFE_WORKSPACE_ROOT"
        );
        let root_link = sb.root.join("ws_link");
        symlink(&root, &root_link).unwrap();
        assert_eq!(
            validate_sovereign_workspace_root(&root_link).unwrap_err().code,
            "ERR_UNSAFE_WORKSPACE_ROOT"
        );
        // Unbounded root "/" is rejected.
        assert_eq!(
            validate_sovereign_workspace_root(Path::new("/")).unwrap_err().code,
            "ERR_UNSAFE_WORKSPACE_ROOT"
        );

        // Non-directory root is rejected.
        let file_root = sb.root.join("regular_file");
        fs::write(&file_root, "not a dir").unwrap();
        assert_eq!(
            validate_sovereign_workspace_root(&file_root).unwrap_err().code,
            "ERR_UNSAFE_WORKSPACE_ROOT"
        );
        assert_eq!(
            fs::read_to_string(outside.join("secret_marker.txt")).unwrap(),
            "SYNTHETIC_R2_MARK\n"
        );
    }

    #[test]
    fn workspace_validation_rejects_unsafe_wright_modes() {
        use std::os::unix::fs::PermissionsExt;
        let sb = WfScratch::new("wright_mode");
        for mode in [0o755, 0o777, 0o770, 0o705] {
            let root = sb.root.join(format!("ws_{mode:o}"));
            fs::create_dir_all(root.join(".wright")).unwrap();
            fs::set_permissions(root.join(".wright"), fs::Permissions::from_mode(mode)).unwrap();
            let e = validate_sovereign_workspace_root(&root).unwrap_err();
            assert_eq!(e.code, "ERR_UNSAFE_WORKSPACE_ROOT", "mode={mode:o}");
            assert_eq!(
                synthesize_sovereign_workflow_confined(
                    &root,
                    "inspect kernel workspace",
                    "GREEN",
                    false
                )
                .unwrap_err()
                .code,
                "ERR_UNSAFE_WORKSPACE_ROOT",
                "mode={mode:o}"
            );
            assert_eq!(
                validate_sovereign_target_path(&root, "src/ok.rs")
                    .unwrap_err()
                    .code,
                "ERR_UNSAFE_WORKSPACE_ROOT",
                "mode={mode:o}"
            );
        }
        let ok = sb.root.join("ws_ok");
        fs::create_dir_all(ok.join(".wright")).unwrap();
        fs::set_permissions(ok.join(".wright"), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(validate_sovereign_workspace_root(&ok).is_ok());
    }

    #[test]
    fn confined_target_preserves_kind_holds_dirfds_and_reverifies() {
        use std::os::unix::fs::PermissionsExt;
        let sb = WfScratch::new("handle");
        let root = sb.root.join("ws");
        fs::create_dir_all(root.join(".wright")).unwrap();
        fs::set_permissions(root.join(".wright"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/ok.rs"), "pub fn ok() {}\n").unwrap();
        fs::create_dir_all(root.join("target")).unwrap();

        let file = open_confined_sovereign_target(&root, "src/ok.rs").expect("file target");
        assert_eq!(file.target_kind(), SovereignTargetKind::File);
        assert_eq!(file.relative_path(), Path::new("src/ok.rs"));
        assert_eq!(
            file.absolute_path(),
            fs::canonicalize(&root).unwrap().join("src/ok.rs")
        );
        assert!(file.target_file().is_some());
        assert!(file.wright_dir().is_some());
        assert!(file.reverify().is_ok());
        assert!(file.root_dir().metadata().unwrap().is_dir());
        assert!(file.parent_dir().metadata().unwrap().is_dir());

        let dir = open_confined_sovereign_target(&root, "src").expect("dir target");
        assert_eq!(dir.target_kind(), SovereignTargetKind::Directory);
        assert!(dir.target_file().is_some());
        assert!(dir.reverify().is_ok());

        // A final hard-excluded directory name classified with its actual kind is denied.
        assert_eq!(
            open_confined_sovereign_target(&root, "target")
                .unwrap_err()
                .code,
            "ERR_WORKFLOW_PATH_DENIED"
        );

        let planned =
            open_confined_sovereign_target(&root, "src/planned.rs").expect("absent target");
        assert_eq!(planned.target_kind(), SovereignTargetKind::Absent);
        assert!(planned.target_file().is_none());
        assert!(planned.reverify().is_ok());

        // A regular-file parent component is rejected as non-directory.
        assert_eq!(
            open_confined_sovereign_target(&root, "src/ok.rs/child.txt")
                .unwrap_err()
                .code,
            "ERR_WORKFLOW_PATH_DENIED"
        );

        // Operation-time re-verification detects target, trust-root, and parent swaps.
        let detect = open_confined_sovereign_target(&root, "src/ok.rs").expect("detect target");
        assert!(detect.reverify().is_ok());
        fs::write(root.join("src/ok_new.rs"), "pub fn other() {}\n").unwrap();
        fs::rename(root.join("src/ok_new.rs"), root.join("src/ok.rs")).unwrap();
        assert_eq!(
            detect.reverify().unwrap_err().code,
            "ERR_WORKFLOW_PATH_CHANGED"
        );

        let mode_detect =
            open_confined_sovereign_target(&root, "src/ok.rs").expect("mode detect");
        fs::set_permissions(root.join(".wright"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            mode_detect.reverify().unwrap_err().code,
            "ERR_WORKFLOW_PATH_CHANGED"
        );
        fs::set_permissions(root.join(".wright"), fs::Permissions::from_mode(0o700)).unwrap();

        let parent_detect =
            open_confined_sovereign_target(&root, "src/ok.rs").expect("parent detect");
        fs::rename(root.join("src"), root.join("src_moved")).unwrap();
        fs::create_dir(root.join("src")).unwrap();
        fs::write(root.join("src/ok.rs"), "pub fn ok() {}\n").unwrap();
        assert_eq!(
            parent_detect.reverify().unwrap_err().code,
            "ERR_WORKFLOW_PATH_CHANGED"
        );
    }

    #[test]
    fn confined_target_rejects_hardlink_aliases_and_unsafe_modes() {
        use std::os::unix::fs::PermissionsExt;
        let sb = WfScratch::new("hardlink_mode");
        let root = sb.root.join("ws");
        fs::create_dir_all(root.join(".wright")).unwrap();
        fs::set_permissions(root.join(".wright"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join(".env"), "SYNTHETIC_R2B_SECRET=do_not_read\n").unwrap();
        fs::hard_link(root.join(".env"), root.join("innocent.rs")).unwrap();
        assert_eq!(
            open_confined_sovereign_target(&root, "innocent.rs")
                .unwrap_err()
                .code,
            "ERR_WORKFLOW_PATH_DENIED"
        );
        assert_eq!(
            validate_sovereign_target_path(&root, "innocent.rs")
                .unwrap_err()
                .code,
            "ERR_WORKFLOW_PATH_DENIED"
        );
        assert_eq!(
            fs::read_to_string(root.join(".env")).unwrap(),
            "SYNTHETIC_R2B_SECRET=do_not_read\n"
        );

        for (name, mode) in [
            ("world.rs", 0o666),
            ("group.rs", 0o664),
            ("setuid.rs", 0o4755),
        ] {
            let path = root.join("src").join(name);
            fs::write(&path, "pub fn ok() {}\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let rel = format!("src/{name}");
            assert_eq!(
                open_confined_sovereign_target(&root, &rel)
                    .unwrap_err()
                    .code,
                "ERR_WORKFLOW_PATH_DENIED",
                "mode={mode:o}"
            );
            assert_eq!(
                validate_sovereign_target_path(&root, &rel)
                    .unwrap_err()
                    .code,
                "ERR_WORKFLOW_PATH_DENIED",
                "mode={mode:o}"
            );
        }

        let unsafe_dir = root.join("src/unsafe_dir");
        fs::create_dir_all(&unsafe_dir).unwrap();
        fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            open_confined_sovereign_target(&root, "src/unsafe_dir")
                .unwrap_err()
                .code,
            "ERR_WORKFLOW_PATH_DENIED"
        );

        // Operation-time reverify detects mode drift and hardlink introduction.
        let clean_path = root.join("src/clean.rs");
        fs::write(&clean_path, "pub fn clean() {}\n").unwrap();
        let clean = open_confined_sovereign_target(&root, "src/clean.rs").expect("clean target");
        fs::set_permissions(&clean_path, fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            clean.reverify().unwrap_err().code,
            "ERR_WORKFLOW_PATH_CHANGED"
        );
        fs::set_permissions(&clean_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(clean.reverify().is_ok());
        fs::hard_link(&clean_path, root.join("src/clean_alias.rs")).unwrap();
        assert_eq!(
            clean.reverify().unwrap_err().code,
            "ERR_WORKFLOW_PATH_CHANGED"
        );
    }

    #[test]
    fn protected_directory_names_rejected_absent_and_existing() {
        use std::os::unix::fs::PermissionsExt;
        let sb = WfScratch::new("protected_dirs");
        let root = sb.root.join("ws");
        fs::create_dir_all(root.join(".wright")).unwrap();
        fs::set_permissions(root.join(".wright"), fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["target", "node_modules", "build", "dist"] {
            assert_eq!(
                open_confined_sovereign_target(&root, name)
                    .unwrap_err()
                    .code,
                "ERR_WORKFLOW_PATH_DENIED",
                "absent protected directory name={name}"
            );
            assert_eq!(
                validate_sovereign_target_path(&root, name)
                    .unwrap_err()
                    .code,
                "ERR_WORKFLOW_PATH_DENIED",
                "absent protected directory name={name}"
            );
            fs::create_dir_all(root.join(name)).unwrap();
            assert_eq!(
                open_confined_sovereign_target(&root, name)
                    .unwrap_err()
                    .code,
                "ERR_WORKFLOW_PATH_DENIED",
                "existing protected directory name={name}"
            );
            assert_eq!(
                validate_sovereign_target_path(&root, name)
                    .unwrap_err()
                    .code,
                "ERR_WORKFLOW_PATH_DENIED",
                "existing protected directory name={name}"
            );
        }
    }

    #[test]
    fn expanded_secret_markers_fail_closed_in_intents() {
        for intent in [
            "inspect server.pem",
            "inspect auth.json",
            "inspect .kube config",
            "inspect credentials.json",
            "inspect .ssh config",
        ] {
            let e = synthesize_sovereign_workflow(intent, "GREEN", false).unwrap_err();
            assert_eq!(e.code, "ERR_INTENT_SECRET_PATH", "intent={intent}");
        }
        assert!(synthesize_sovereign_workflow("inspect kernel workspace", "GREEN", false).is_ok());
    }
}
