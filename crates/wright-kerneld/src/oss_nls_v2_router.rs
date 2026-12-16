//! Sovereign Natural Language Synthesis v2 Intent Router (OSS v5.0).
//!
//! Deterministic, multi-clause, fail-closed compilation of operator natural
//! language into concrete multi-engine dispatch routes across the Wright OSS
//! ecosystem. The router is pure planning: it opens zero sockets, consults zero
//! external models, and only *declares* loopback requirements for a later gated
//! execution layer.
//!
//! Konektika is an SEI with its own native intelligence model (WheatML/NCC).
//! NIM, cloud LLMs, Ollama wrappers, decoy honeypots and direct database/stage
//! mutations are permanently unrepresentable in a route plan.

use crate::vcs::blake3_hex;
use std::fmt;

/// Hard cap on one operator utterance, in bytes.
pub const NLS_V2_MAX_INPUT_BYTES: usize = 4096;
/// Hard cap on routed clauses per plan.
pub const NLS_V2_MAX_CLAUSES: usize = 12;
/// Stable compiler mode stamp for every emitted plan.
pub const NLS_V2_MODE: &str = "SOVEREIGN_MULTI_ENGINE_NLS_V2";

/// Konektika SEI loopback cognitive surface.
const KONEKTIKA_PORT: u16 = 8767;
/// NII / TENSA immune orchestrator loopback surface.
const NII_PORT: u16 = 9000;
/// BOUND universal local tool gateway.
const BOUND_PORT: u16 = 8792;
/// SaaS.Dex Enterprise ledger surface.
const SAASDEX_PORT: u16 = 8089;

/// Decoy-layer honeypot ports. They are never real services and never routable.
const HONEYPOT_PORTS: [u16; 4] = [2222, 3307, 5433, 6380];
/// NIM external-model proxy port. Permanently unroutable.
const NIM_PORT: u16 = 8030;

/// Hard cap on one machine target argument.
const MAX_TARGET_ARG_BYTES: usize = 128;
/// Hard cap on one embedded native query.
const MAX_QUERY_BYTES: usize = 256;

/// State surfaces the router may never touch, even indirectly.
const FORBIDDEN_STATE_MARKERS: [&str; 12] = [
    "konektika.db",
    "stage transition",
    "stage_transition",
    "advance stage",
    "promote stage",
    "next stage",
    "set_stage",
    "stage_gate",
    "scoringstagegate",
    "reset_identity",
    "reset identity",
    "ncc_tick",
];

/// Destructive shell-level markers that are outside every sovereign route.
const FORBIDDEN_DESTRUCTIVE_MARKERS: [&str; 6] =
    ["rm -rf", "mkfs", "dd if=", "shutdown", "reboot", "poweroff"];

/// Every dispatchable sovereign engine in the Wright OSS ecosystem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SovereignEngineTarget {
    KonektikaNative,
    KonektikaFeeder,
    TensaImmune,
    NiiSentinel,
    BoundLocalMesh,
    WheatMlCompute,
    MantaRayWorldModel,
    MaiaLiveRuntime,
    SaasDexLedger,
    SovereignWorkflow,
    SysGovernor,
    WorkspaceAdaptive,
}

impl SovereignEngineTarget {
    /// Stable machine name of the engine.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::KonektikaNative => "konektika-native",
            Self::KonektikaFeeder => "konektika-feeder",
            Self::TensaImmune => "tensa-immune",
            Self::NiiSentinel => "nii-sentinel",
            Self::BoundLocalMesh => "bound-local-mesh",
            Self::WheatMlCompute => "wheatml-compute",
            Self::MantaRayWorldModel => "manta-ray-world-model",
            Self::MaiaLiveRuntime => "maia-live-runtime",
            Self::SaasDexLedger => "saasdex-ledger",
            Self::SovereignWorkflow => "sovereign-workflow",
            Self::SysGovernor => "sys-governor",
            Self::WorkspaceAdaptive => "workspace-adaptive",
        }
    }

    /// Canonical loopback port of the engine surface, when it has one.
    ///
    /// Kernel-local engines (compute, workflow, sys governor, workspace) return
    /// `None`: they never require a network opt-in.
    pub fn default_loopback_port(&self) -> Option<u16> {
        match self {
            Self::KonektikaNative | Self::KonektikaFeeder => Some(KONEKTIKA_PORT),
            Self::TensaImmune | Self::NiiSentinel => Some(NII_PORT),
            Self::BoundLocalMesh => Some(BOUND_PORT),
            Self::SaasDexLedger => Some(SAASDEX_PORT),
            Self::WheatMlCompute
            | Self::MantaRayWorldModel
            | Self::MaiaLiveRuntime
            | Self::SovereignWorkflow
            | Self::SysGovernor
            | Self::WorkspaceAdaptive => None,
        }
    }
}

/// One routed clause inside a sovereign plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutedClause {
    pub clause_index: u32,
    pub raw_clause: String,
    pub engine: SovereignEngineTarget,
    pub rpc_method: String,
    pub required_tier: u8,
    pub requires_loopback: bool,
    pub requires_tier3_confirm: bool,
    pub target_arg: String,
    pub params_json: String,
    pub rationale: String,
}

/// Fully synthesized multi-engine route plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NlsV2RoutePlan {
    pub route_id: String,
    pub raw_input: String,
    pub normalized_input: String,
    pub clauses: Vec<RoutedClause>,
    pub rejected_clauses: Vec<String>,
    pub max_tier: u8,
    pub requires_loopback: bool,
    pub requires_tier3_confirm: bool,
    pub external_llm_blocked: bool,
    pub suggested_workflow_template: Option<String>,
    pub plan_blake3: String,
}

/// Typed routing/gating failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NlsV2RouteError {
    pub code: String,
    pub message: String,
}

impl fmt::Display for NlsV2RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for NlsV2RouteError {}

/// Internal route classification for one clause.
struct ClauseRoute {
    engine: SovereignEngineTarget,
    rpc_method: &'static str,
    required_tier: u8,
    requires_loopback: bool,
    target_arg: String,
    params_json: String,
    rationale: String,
}

fn route_error(code: &str, message: impl Into<String>) -> NlsV2RouteError {
    NlsV2RouteError {
        code: code.to_string(),
        message: message.into(),
    }
}

/// Collapses all whitespace runs inside one clause.
fn normalize_clause(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Exact word match on a lowercased haystack (`nim` never matches `minimum`).
fn contains_word(haystack_lower: &str, needle: &str) -> bool {
    haystack_lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|token| token == needle)
}

/// Port match either as `:port` or as an exact numeric token.
fn contains_port(haystack_lower: &str, port: u16) -> bool {
    let port = port.to_string();
    haystack_lower.contains(&format!(":{port}")) || contains_word(haystack_lower, &port)
}

fn forbidden_control_char(input: &str) -> Option<char> {
    input.chars().find(|c| {
        let code = *c as u32;
        (code < 0x20 && !matches!(c, '\t' | '\n' | '\r')) || code == 0x7F
    })
}

/// Hard policy screen. Returns a human reason on the first violation.
fn policy_violation(input: &str) -> Option<String> {
    let lower = input.to_ascii_lowercase();

    if contains_port(&lower, NIM_PORT)
        || lower.contains("nvidia-proxy")
        || lower.contains("nvidia_proxy")
        || lower.contains("nvidia proxy")
        || contains_word(&lower, "nim")
    {
        return Some(
            "routing to NIM (:8030 / nvidia-proxy / nim) is permanently blocked".to_string(),
        );
    }

    if lower.contains("openai")
        || lower.contains("anthropic")
        || lower.contains("cloud llm")
        || lower.contains("cloud-llm")
        || lower.contains("cloud model")
    {
        return Some(
            "routing to a cloud/external LLM (openai / anthropic / cloud llm) is permanently blocked"
                .to_string(),
        );
    }

    if contains_word(&lower, "ollama") {
        return Some("routing through an Ollama wrapper is permanently blocked".to_string());
    }

    for port in HONEYPOT_PORTS {
        if contains_port(&lower, port) {
            return Some(format!(
                "port {port} belongs to the tensa-decoy honeypot layer and is not a real service"
            ));
        }
    }

    for marker in FORBIDDEN_STATE_MARKERS {
        if lower.contains(marker) {
            return Some(format!(
                "direct state access marker '{marker}' targets konektika.db or an SEI stage transition"
            ));
        }
    }

    for marker in FORBIDDEN_DESTRUCTIVE_MARKERS {
        if lower.contains(marker) {
            return Some(format!(
                "destructive marker '{marker}' is outside every sovereign route"
            ));
        }
    }

    None
}

/// Deterministically splits one utterance into at most [`NLS_V2_MAX_CLAUSES`]
/// clauses on `; `, ` then `, ` -> `, ` && `, ` and then ` and newlines.
fn split_clauses(input: &str) -> Vec<String> {
    const SEPARATORS: [&str; 7] = ["\r\n", "\n", " -> ", " && ", " and then ", "; ", " then "];

    let lower = input.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut cursor = 0usize;

    while cursor < input.len() {
        let mut next: Option<(usize, usize)> = None;
        for separator in SEPARATORS {
            if let Some(relative) = lower[cursor..].find(separator) {
                let index = cursor + relative;
                match next {
                    Some((best, _)) if best <= index => {}
                    _ => next = Some((index, separator.len())),
                }
            }
        }

        match next {
            Some((index, length)) => {
                let piece = clean_clause(&input[cursor..index]);
                if !piece.is_empty() {
                    out.push(piece);
                }
                cursor = index + length;
            }
            None => {
                let piece = clean_clause(&input[cursor..]);
                if !piece.is_empty() {
                    out.push(piece);
                }
                break;
            }
        }
    }

    out
}

fn clean_clause(raw: &str) -> String {
    raw.trim()
        .trim_end_matches(|c: char| c == ';' || c == ',')
        .trim()
        .to_string()
}

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn json_string(raw: &str) -> String {
    format!("\"{}\"", json_escape(raw))
}

/// Bounds one argument on a UTF-8 character boundary.
fn bound_arg(raw: &str, max_bytes: usize) -> String {
    let trimmed = raw
        .trim()
        .trim_matches(|c: char| c == ',' || c == ';' || c == '.');
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].trim_end().to_string()
}

/// Returns the remainder after the first matching keyword.
fn extract_after_keywords(clause: &str, keywords: &[&str]) -> Option<String> {
    let lower = clause.to_ascii_lowercase();
    for keyword in keywords {
        if let Some(position) = lower.find(keyword) {
            let rest = clause[position + keyword.len()..].trim();
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }
    None
}

/// Requires an explicit `pid <n>` target; never guesses a process id.
fn explicit_pid(clause: &str) -> Option<u64> {
    let lower = clause.to_ascii_lowercase();
    let position = lower.find("pid")?;
    let rest = &clause[position + 3..];
    let mut digits = String::new();
    for c in rest.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
        } else if !digits.is_empty() {
            break;
        }
    }
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

fn workflow_template_for(lower: &str) -> &'static str {
    if lower.contains("full sweep") || lower.contains("full-sweep") {
        "sovereign_full_sweep"
    } else if lower.contains("immune") {
        "konektika_immune_audit"
    } else if lower.contains("feed") || lower.contains("knowledge") {
        "workspace_knowledge_feed"
    } else if lower.contains("verify") || lower.contains("compute") {
        "compute_mesh_verify"
    } else {
        "custom_sovereign_workflow"
    }
}

fn classify_clause(clause_index: u32, raw_clause: &str) -> Result<RoutedClause, String> {
    let normalized = normalize_clause(raw_clause);
    let lower = normalized.to_ascii_lowercase();
    let route = classify_normalized(&lower, &normalized)?;
    Ok(RoutedClause {
        clause_index,
        raw_clause: normalized,
        engine: route.engine,
        rpc_method: route.rpc_method.to_string(),
        required_tier: route.required_tier,
        requires_loopback: route.requires_loopback,
        requires_tier3_confirm: route.required_tier >= 3,
        target_arg: route.target_arg,
        params_json: route.params_json,
        rationale: route.rationale,
    })
}

fn classify_normalized(lower: &str, clause: &str) -> Result<ClauseRoute, String> {
    // Human countersign always resolves to the BOUND local mesh at Tier 3.
    if lower.contains("countersign") {
        return Ok(ClauseRoute {
            engine: SovereignEngineTarget::BoundLocalMesh,
            rpc_method: "oss_bound_invoke_local",
            required_tier: 3,
            requires_loopback: true,
            target_arg: "countersign".to_string(),
            params_json: format!(
                "{{\"engine\":\"bound-local-mesh\",\"port\":{BOUND_PORT},\"tool\":{}}}",
                json_string("countersign")
            ),
            rationale: "Human countersign executes through the BOUND local mesh at Tier 3 with explicit confirmation; no external model or cloud tool is consulted.".to_string(),
        });
    }

    // Explicit orchestration intent wins over individual engine mentions.
    if lower.contains("workflow") || lower.contains("orchestrate") || lower.contains("full sweep") {
        let template = workflow_template_for(lower);
        return Ok(ClauseRoute {
            engine: SovereignEngineTarget::SovereignWorkflow,
            rpc_method: "oss_workflow_execute",
            required_tier: 2,
            requires_loopback: false,
            target_arg: template.to_string(),
            params_json: format!(
                "{{\"engine\":\"sovereign-workflow\",\"mode\":\"execute\",\"template\":{}}}",
                json_string(template)
            ),
            rationale: "Multi-engine coordination executes inside the kernel workflow engine at Tier 2; every child route keeps its own RBAC gate.".to_string(),
        });
    }

    let mentions_konektika = lower.contains("konektika") || contains_word(lower, "sei");

    // Sanctioned feeder: dry-run stages (Tier 1, zero sockets); live dispatch
    // mutates the SEI knowledge store (Tier 2 execute, loopback required).
    if mentions_konektika
        && (contains_word(lower, "feed")
            || contains_word(lower, "ingest")
            || contains_word(lower, "stage")
            || lower.contains("sync workspace"))
    {
        let workspace = extract_after_keywords(clause, &["workspace ", "into ", "from "])
            .map(|raw| bound_arg(&raw, MAX_TARGET_ARG_BYTES))
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "workspace".to_string());
        let live = lower.contains("live")
            || lower.contains("dispatch")
            || lower.contains("commit")
            || lower.contains("apply")
            || lower.contains("send");
        let (tier, loopback, mode) = if live {
            (2u8, true, "live_dispatch")
        } else {
            (1u8, false, "dry_run")
        };
        let params_json = if live {
            format!(
                "{{\"engine\":\"konektika-feeder\",\"mode\":\"{mode}\",\"port\":{KONEKTIKA_PORT},\"workspace\":{}}}",
                json_string(&workspace)
            )
        } else {
            format!(
                "{{\"engine\":\"konektika-feeder\",\"mode\":\"{mode}\",\"workspace\":{}}}",
                json_string(&workspace)
            )
        };
        let rationale = if live {
            "Sanctioned live feeder dispatch mutates the SEI knowledge store only through the governance-gated loopback path (Tier 2 execute).".to_string()
        } else {
            "Sanctioned feeder dry-run stages the workspace batch deterministically with zero sockets opened (Tier 1 propose).".to_string()
        };
        return Ok(ClauseRoute {
            engine: SovereignEngineTarget::KonektikaFeeder,
            rpc_method: "oss_konektika_feed_workspace",
            required_tier: tier,
            requires_loopback: loopback,
            target_arg: workspace,
            params_json,
            rationale,
        });
    }

    // Read-only Konektika health probe.
    if mentions_konektika
        && (contains_word(lower, "health")
            || contains_word(lower, "status")
            || contains_word(lower, "ping")
            || contains_word(lower, "probe")
            || contains_word(lower, "alive")
            || contains_word(lower, "ready"))
    {
        return Ok(ClauseRoute {
            engine: SovereignEngineTarget::KonektikaNative,
            rpc_method: "oss_konektika_health",
            required_tier: 0,
            requires_loopback: true,
            target_arg: "konektika".to_string(),
            params_json: format!(
                "{{\"engine\":\"konektika-native\",\"port\":{KONEKTIKA_PORT},\"probe\":\"health\"}}"
            ),
            rationale: "Read-only health probe of the Konektika SEI over its loopback cognitive surface; no external model is consulted.".to_string(),
        });
    }

    // Any other Konektika mention is a native-intelligence query.
    if mentions_konektika {
        let query = bound_arg(clause, MAX_QUERY_BYTES);
        return Ok(ClauseRoute {
            engine: SovereignEngineTarget::KonektikaNative,
            rpc_method: "oss_konektika_ask_native",
            required_tier: 0,
            requires_loopback: true,
            target_arg: "konektika-native".to_string(),
            params_json: format!(
                "{{\"engine\":\"konektika-native\",\"mode\":\"native\",\"port\":{KONEKTIKA_PORT},\"query\":{}}}",
                json_string(&query)
            ),
            rationale: "Routes to Konektika's own native intelligence (SEI, WheatML/NCC) over loopback; NIM, cloud LLMs and Ollama wrappers are never consulted.".to_string(),
        });
    }

    if contains_word(lower, "tensa") || lower.contains("immune") {
        return Ok(ClauseRoute {
            engine: SovereignEngineTarget::TensaImmune,
            rpc_method: "oss_tensa_immune_snapshot",
            required_tier: 0,
            requires_loopback: true,
            target_arg: "tensa-immune".to_string(),
            params_json: format!(
                "{{\"engine\":\"tensa-immune\",\"port\":{NII_PORT},\"scope\":\"immune_snapshot\"}}"
            ),
            rationale:
                "Read-only TENSA immune posture snapshot via the NII orchestrator loopback surface."
                    .to_string(),
        });
    }

    if contains_word(lower, "nii")
        || contains_word(lower, "sentinel")
        || lower.contains("live fabric")
        || lower.contains("live-fabric")
    {
        return Ok(ClauseRoute {
            engine: SovereignEngineTarget::NiiSentinel,
            rpc_method: "oss_live_fabric_snapshot",
            required_tier: 0,
            requires_loopback: true,
            target_arg: "nii-sentinel".to_string(),
            params_json: format!(
                "{{\"engine\":\"nii-sentinel\",\"port\":{NII_PORT},\"scope\":\"live_fabric\"}}"
            ),
            rationale: "Read-only live-fabric snapshot covering the NII sentinel loopback surface; air-gapped callers receive a deterministic offline view.".to_string(),
        });
    }

    if lower.contains("saas.dex")
        || lower.contains("saasdex")
        || lower.contains("saas dex")
        || contains_word(lower, "ledger")
        || lower.contains("bir 2307")
        || lower.contains("reconcil")
    {
        return Ok(ClauseRoute {
            engine: SovereignEngineTarget::SaasDexLedger,
            rpc_method: "oss_saasdex_snapshot",
            required_tier: 0,
            requires_loopback: true,
            target_arg: "saasdex-ledger".to_string(),
            params_json: format!(
                "{{\"engine\":\"saasdex-ledger\",\"port\":{SAASDEX_PORT},\"scope\":\"ledger_snapshot\"}}"
            ),
            rationale: "SaaS.Dex is the standardized multi-tenant ledger product: read-only snapshot only, with zero white-glove client customization ever synthesized.".to_string(),
        });
    }

    if contains_word(lower, "maia") {
        return Ok(ClauseRoute {
            engine: SovereignEngineTarget::MaiaLiveRuntime,
            rpc_method: "maia_compile_verify",
            required_tier: 0,
            requires_loopback: false,
            target_arg: "maia-live-runtime".to_string(),
            params_json: "{\"engine\":\"maia-live-runtime\",\"scope\":\"compile_verify\"}"
                .to_string(),
            rationale:
                "MAIA compile/verify is a kernel-local Tier 0 inspection of the live runtime IR."
                    .to_string(),
        });
    }

    if contains_word(lower, "manta")
        || lower.contains("world model")
        || contains_word(lower, "simulate")
        || contains_word(lower, "simulation")
    {
        let plan_job =
            lower.contains("plan") || lower.contains("job") || lower.contains("schedule");
        let method = if plan_job {
            "oss_compute_mesh_plan_job"
        } else {
            "oss_compute_mesh_snapshot"
        };
        let tier = if plan_job { 1u8 } else { 0u8 };
        return Ok(ClauseRoute {
            engine: SovereignEngineTarget::MantaRayWorldModel,
            rpc_method: method,
            required_tier: tier,
            requires_loopback: false,
            target_arg: "manta-ray-world-model".to_string(),
            params_json: format!(
                "{{\"engine\":\"manta-ray-world-model\",\"scope\":\"{}\"}}",
                if plan_job { "plan_job" } else { "mesh_snapshot" }
            ),
            rationale: "Manta-Ray world-model simulation is scheduled on the local compute mesh; no network surface is involved.".to_string(),
        });
    }

    if lower.contains("wheatml")
        || lower.contains("wheat ml")
        || lower.contains("wheat-ml")
        || lower.contains("compute mesh")
        || contains_word(lower, "tensor")
        || contains_word(lower, "inference")
    {
        let plan_job =
            lower.contains("plan") || lower.contains("job") || lower.contains("schedule");
        let method = if plan_job {
            "oss_compute_mesh_plan_job"
        } else {
            "oss_compute_mesh_snapshot"
        };
        let tier = if plan_job { 1u8 } else { 0u8 };
        return Ok(ClauseRoute {
            engine: SovereignEngineTarget::WheatMlCompute,
            rpc_method: method,
            required_tier: tier,
            requires_loopback: false,
            target_arg: "wheatml-compute".to_string(),
            params_json: format!(
                "{{\"engine\":\"wheatml-compute\",\"scope\":\"{}\"}}",
                if plan_job { "plan_job" } else { "mesh_snapshot" }
            ),
            rationale: "WheatML compute is dispatched on the local kernel compute mesh; no external accelerator or network is assumed.".to_string(),
        });
    }

    if contains_word(lower, "bound")
        || contains_word(lower, "mcp")
        || lower.contains("invoke tool")
        || lower.contains("tool call")
    {
        let tool = extract_after_keywords(clause, &["tool ", "invoke ", "call "])
            .map(|raw| bound_arg(&raw, MAX_TARGET_ARG_BYTES))
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "bound".to_string());
        return Ok(ClauseRoute {
            engine: SovereignEngineTarget::BoundLocalMesh,
            rpc_method: "oss_bound_invoke_local",
            required_tier: 3,
            requires_loopback: true,
            target_arg: tool.clone(),
            params_json: format!(
                "{{\"engine\":\"bound-local-mesh\",\"port\":{BOUND_PORT},\"tool\":{}}}",
                json_string(&tool)
            ),
            rationale: "Local BOUND tool invocation is Tier 3: it requires loopback and explicit human confirmation, and cloud routing stays hard-disabled.".to_string(),
        });
    }

    if lower.contains("throttle")
        || lower.contains("renice")
        || lower.contains("kill ")
        || lower.contains("cgroup")
        || lower.contains("cpu limit")
    {
        let Some(pid) = explicit_pid(clause) else {
            return Err("sys throttle requires an explicit numeric 'pid <n>' target".to_string());
        };
        return Ok(ClauseRoute {
            engine: SovereignEngineTarget::SysGovernor,
            rpc_method: "oss_sys_throttle_pid",
            required_tier: 2,
            requires_loopback: false,
            target_arg: pid.to_string(),
            params_json: format!(
                "{{\"action\":\"throttle\",\"engine\":\"sys-governor\",\"pid\":{pid}}}"
            ),
            rationale: "Bounded local resource throttling is Tier 2 execute against an explicit pid; no network surface is involved.".to_string(),
        });
    }

    if contains_word(lower, "cpu")
        || contains_word(lower, "memory")
        || contains_word(lower, "ram")
        || lower.contains("telemetry")
        || lower.contains("thermal")
        || lower.contains("temperature")
        || lower.contains("load average")
        || lower.contains("system status")
        || lower.contains("probe system")
        || lower.contains("host status")
    {
        return Ok(ClauseRoute {
            engine: SovereignEngineTarget::SysGovernor,
            rpc_method: "oss_sys_telemetry_snapshot",
            required_tier: 0,
            requires_loopback: false,
            target_arg: "host".to_string(),
            params_json: "{\"engine\":\"sys-governor\",\"scope\":\"telemetry\"}".to_string(),
            rationale: "Read-only host telemetry snapshot from the local sys governor (Tier 0)."
                .to_string(),
        });
    }

    if lower.contains("workspace")
        || contains_word(lower, "evolve")
        || contains_word(lower, "adapt")
        || contains_word(lower, "morph")
        || contains_word(lower, "focus")
        || lower.contains("open file")
        || lower.contains("edit file")
    {
        let workspace = extract_after_keywords(
            clause,
            &[
                "workspace for ",
                "workspace on ",
                "workspace at ",
                "workspace ",
                "file ",
                "path ",
            ],
        )
        .map(|raw| bound_arg(&raw, MAX_TARGET_ARG_BYTES))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "workspace".to_string());
        return Ok(ClauseRoute {
            engine: SovereignEngineTarget::WorkspaceAdaptive,
            rpc_method: "oss_workspace_evolve",
            required_tier: 1,
            requires_loopback: false,
            target_arg: workspace.clone(),
            params_json: format!(
                "{{\"engine\":\"workspace-adaptive\",\"mode\":\"evolve\",\"workspace\":{}}}",
                json_string(&workspace)
            ),
            rationale: "Adaptive workspace evolution is a local Tier 1 propose action; it never opens a network socket.".to_string(),
        });
    }

    Err(format!("no sovereign engine matched clause '{clause}'"))
}

fn suggest_workflow_template(clauses: &[RoutedClause]) -> Option<String> {
    let mut engines: Vec<SovereignEngineTarget> =
        clauses.iter().map(|clause| clause.engine.clone()).collect();
    engines.sort_by_key(|engine| engine.as_str());
    engines.dedup();

    let has = |target: SovereignEngineTarget| engines.contains(&target);

    if has(SovereignEngineTarget::KonektikaNative)
        && has(SovereignEngineTarget::TensaImmune)
        && has(SovereignEngineTarget::SaasDexLedger)
    {
        return Some("sovereign_full_sweep".to_string());
    }
    if has(SovereignEngineTarget::KonektikaFeeder)
        && (has(SovereignEngineTarget::WorkspaceAdaptive)
            || has(SovereignEngineTarget::KonektikaNative))
    {
        return Some("workspace_knowledge_feed".to_string());
    }
    if (has(SovereignEngineTarget::WheatMlCompute)
        || has(SovereignEngineTarget::MantaRayWorldModel))
        && has(SovereignEngineTarget::MaiaLiveRuntime)
    {
        return Some("compute_mesh_verify".to_string());
    }
    if (has(SovereignEngineTarget::KonektikaNative) || has(SovereignEngineTarget::KonektikaFeeder))
        && has(SovereignEngineTarget::TensaImmune)
    {
        return Some("konektika_immune_audit".to_string());
    }
    if engines.len() >= 3 {
        return Some("sovereign_full_sweep".to_string());
    }

    let explicit: Vec<&str> = clauses
        .iter()
        .filter(|clause| clause.engine == SovereignEngineTarget::SovereignWorkflow)
        .map(|clause| clause.target_arg.as_str())
        .collect();
    if explicit.len() == 1 {
        return Some(explicit[0].to_string());
    }

    None
}

fn canonical_plan_material(
    clauses: &[RoutedClause],
    rejected: &[String],
    template: Option<&str>,
) -> String {
    let mut out = String::new();
    out.push_str(NLS_V2_MODE);
    out.push('\n');
    for clause in clauses {
        out.push_str(&format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
            clause.clause_index,
            clause.engine.as_str(),
            clause.rpc_method,
            clause.required_tier,
            clause.requires_loopback,
            clause.requires_tier3_confirm,
            clause.target_arg,
            clause.params_json,
            clause.rationale,
            clause.raw_clause
        ));
    }
    for reason in rejected {
        out.push_str(&format!("rejected|{reason}\n"));
    }
    if let Some(template) = template {
        out.push_str(&format!("template|{template}\n"));
    }
    out
}

/// Compiles one operator utterance into a deterministic, fail-closed sovereign
/// multi-engine route plan.
pub fn route_sovereign_nls(input: &str) -> Result<NlsV2RoutePlan, NlsV2RouteError> {
    if input.trim().is_empty() {
        return Err(route_error("EMPTY_INPUT", "operator utterance is empty"));
    }
    if input.len() > NLS_V2_MAX_INPUT_BYTES {
        return Err(route_error(
            "INPUT_TOO_LONG",
            format!(
                "operator utterance is {} bytes; the sovereign router accepts at most {NLS_V2_MAX_INPUT_BYTES}",
                input.len()
            ),
        ));
    }
    if let Some(bad) = forbidden_control_char(input) {
        return Err(route_error(
            "FORBIDDEN_CONTROL_CHAR",
            format!("control character U+{:04X} is not routable", bad as u32),
        ));
    }
    if let Some(reason) = policy_violation(input) {
        return Err(route_error(
            "POLICY_BLOCKED_EXTERNAL_OR_UNSAFE",
            format!(
                "{reason}. Sovereign routing stays local: Konektika is an SEI with its own native intelligence model (WheatML/NCC); NIM (:8030), cloud LLMs, Ollama wrappers, decoy honeypots (:2222/:3307/:5433/:6380), and direct konektika.db/stage mutations are never dispatch targets."
            ),
        ));
    }

    let split = split_clauses(input);
    if split.is_empty() {
        return Err(route_error(
            "EMPTY_INPUT",
            "operator utterance produced zero clauses",
        ));
    }
    if split.len() > NLS_V2_MAX_CLAUSES {
        return Err(route_error(
            "TOO_MANY_CLAUSES",
            format!(
                "operator utterance splits into {} clauses; the maximum sovereign route depth is {NLS_V2_MAX_CLAUSES}",
                split.len()
            ),
        ));
    }

    let mut clauses = Vec::new();
    let mut rejected = Vec::new();
    for (index, raw) in split.iter().enumerate() {
        match classify_clause(index as u32, raw) {
            Ok(clause) => clauses.push(clause),
            Err(reason) => rejected.push(format!("clause {index}: {reason}")),
        }
    }
    if clauses.is_empty() {
        return Err(route_error(
            "NO_ROUTABLE_CLAUSES",
            format!(
                "no clause mapped to a sovereign engine; rejected: {}",
                rejected.join(" | ")
            ),
        ));
    }

    let max_tier = clauses
        .iter()
        .map(|clause| clause.required_tier)
        .max()
        .unwrap_or(0);
    let requires_loopback = clauses.iter().any(|clause| clause.requires_loopback);
    let requires_tier3_confirm = clauses.iter().any(|clause| clause.requires_tier3_confirm);
    let suggested_workflow_template = suggest_workflow_template(&clauses);
    let plan_blake3 = blake3_hex(
        canonical_plan_material(&clauses, &rejected, suggested_workflow_template.as_deref())
            .as_bytes(),
    );
    let short_id: String = plan_blake3.chars().take(12).collect();
    let route_id = format!("nlsv2-{short_id}");
    let normalized_input = split
        .iter()
        .map(|clause| normalize_clause(clause))
        .collect::<Vec<_>>()
        .join(" -> ");

    Ok(NlsV2RoutePlan {
        route_id,
        raw_input: input.to_string(),
        normalized_input,
        clauses,
        rejected_clauses: rejected,
        max_tier,
        requires_loopback,
        requires_tier3_confirm,
        external_llm_blocked: true,
        suggested_workflow_template,
        plan_blake3,
    })
}

/// Fail-closed execution gate for an already synthesized plan.
///
/// A plan is executable only when the caller holds at least the plan's maximum
/// RBAC tier, loopback has been explicitly opted in when any clause needs it,
/// Tier-3 human confirmation is present when required, and no clause was
/// rejected during synthesis.
pub fn enforce_route_execution_gate(
    plan: &NlsV2RoutePlan,
    caller_tier: u8,
    allow_loopback: bool,
    tier3_confirmed: bool,
) -> Result<(), NlsV2RouteError> {
    if plan.clauses.is_empty() {
        return Err(route_error(
            "EMPTY_ROUTE_PLAN",
            "route plan contains zero executable clauses",
        ));
    }
    if !plan.external_llm_blocked {
        return Err(route_error(
            "UNSAFE_PLAN_INVARIANT",
            "route plan does not assert external LLM blocking",
        ));
    }
    if !plan.rejected_clauses.is_empty() {
        return Err(route_error(
            "PLAN_HAS_REJECTED_CLAUSES",
            format!(
                "route plan contains {} rejected clause(s); re-synthesize before execution",
                plan.rejected_clauses.len()
            ),
        ));
    }
    if caller_tier > 3 {
        return Err(route_error(
            "INVALID_CALLER_TIER",
            format!("caller tier T{caller_tier} is outside the RBAC range 0..=3"),
        ));
    }
    if caller_tier < plan.max_tier {
        return Err(route_error(
            "INSUFFICIENT_TIER",
            format!(
                "caller Tier T{caller_tier} is below the plan's required Tier T{}",
                plan.max_tier
            ),
        ));
    }
    if plan.requires_loopback && !allow_loopback {
        return Err(route_error(
            "LOOPBACK_NOT_OPTED_IN",
            "route plan requires loopback, but the caller did not opt in",
        ));
    }
    if plan.requires_tier3_confirm && !tier3_confirmed {
        return Err(route_error(
            "TIER3_CONFIRMATION_REQUIRED",
            "route plan contains a Tier-3 action and requires explicit human confirmation",
        ));
    }
    Ok(())
}

/// Canonical catalog of supported sovereign routes as
/// `(engine, rpc capability, required tier)`.
pub fn list_supported_engine_capabilities() -> Vec<(&'static str, &'static str, u8)> {
    vec![
        ("konektika-native", "oss_konektika_ask_native", 0),
        ("konektika-native", "oss_konektika_health", 0),
        ("konektika-feeder", "oss_konektika_feed_workspace[stage]", 1),
        (
            "konektika-feeder",
            "oss_konektika_feed_workspace[dispatch]",
            2,
        ),
        ("tensa-immune", "oss_tensa_immune_snapshot", 0),
        ("nii-sentinel", "oss_live_fabric_snapshot", 0),
        ("bound-local-mesh", "oss_bound_invoke_local", 3),
        ("wheatml-compute", "oss_compute_mesh_snapshot", 0),
        ("wheatml-compute", "oss_compute_mesh_plan_job", 1),
        ("manta-ray-world-model", "oss_compute_mesh_snapshot", 0),
        ("manta-ray-world-model", "oss_compute_mesh_plan_job", 1),
        ("maia-live-runtime", "maia_compile_verify", 0),
        ("saasdex-ledger", "oss_saasdex_snapshot", 0),
        ("sovereign-workflow", "oss_workflow_execute", 2),
        ("sys-governor", "oss_sys_telemetry_snapshot", 0),
        ("sys-governor", "oss_sys_throttle_pid", 2),
        ("workspace-adaptive", "oss_workspace_evolve", 1),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clause_at(plan: &NlsV2RoutePlan, index: usize) -> Result<&RoutedClause, NlsV2RouteError> {
        plan.clauses.get(index).ok_or_else(|| NlsV2RouteError {
            code: "TEST_MISSING_CLAUSE".to_string(),
            message: format!("expected a routed clause at index {index}"),
        })
    }

    fn expect_gate_error(
        plan: &NlsV2RoutePlan,
        caller_tier: u8,
        allow_loopback: bool,
        tier3_confirmed: bool,
    ) -> NlsV2RouteError {
        match enforce_route_execution_gate(plan, caller_tier, allow_loopback, tier3_confirmed) {
            Err(err) => err,
            Ok(()) => NlsV2RouteError {
                code: "TEST_EXPECTED_ERROR".to_string(),
                message: "gate unexpectedly allowed execution".to_string(),
            },
        }
    }

    #[test]
    fn native_konektika_query_routes_tier0_loopback() -> Result<(), NlsV2RouteError> {
        let plan = route_sovereign_nls(
            "ask konektika to explain the WheatML tensor layout using its native intelligence",
        )?;
        assert!(plan.rejected_clauses.is_empty());
        assert_eq!(plan.clauses.len(), 1);
        let clause = clause_at(&plan, 0)?;
        assert_eq!(clause.engine, SovereignEngineTarget::KonektikaNative);
        assert_eq!(clause.rpc_method, "oss_konektika_ask_native");
        assert_eq!(clause.required_tier, 0);
        assert!(clause.requires_loopback);
        assert!(!clause.requires_tier3_confirm);
        assert_eq!(plan.max_tier, 0);
        assert!(plan.requires_loopback);
        assert!(plan.external_llm_blocked);
        assert_eq!(plan.suggested_workflow_template, None);
        Ok(())
    }

    #[test]
    fn feeder_dry_run_vs_live_dispatch_tier_classification() -> Result<(), NlsV2RouteError> {
        let dry = route_sovereign_nls("feed konektika workspace wright-sde")?;
        let dry_clause = clause_at(&dry, 0)?;
        assert_eq!(dry_clause.engine, SovereignEngineTarget::KonektikaFeeder);
        assert_eq!(dry_clause.rpc_method, "oss_konektika_feed_workspace");
        assert_eq!(dry_clause.required_tier, 1);
        assert!(!dry_clause.requires_loopback);
        assert!(dry_clause.params_json.contains("\"mode\":\"dry_run\""));

        let live = route_sovereign_nls("dispatch konektika feed live into workspace wright-sde")?;
        let live_clause = clause_at(&live, 0)?;
        assert_eq!(live_clause.engine, SovereignEngineTarget::KonektikaFeeder);
        assert_eq!(live_clause.required_tier, 2);
        assert!(live_clause.requires_loopback);
        assert!(
            live_clause
                .params_json
                .contains("\"mode\":\"live_dispatch\"")
        );
        assert!(live.requires_loopback);
        Ok(())
    }

    #[test]
    fn tensa_immune_nii_and_countersign_route() -> Result<(), NlsV2RouteError> {
        let plan = route_sovereign_nls(
            "check tensa immune posture then probe nii sentinel then countersign the release",
        )?;
        assert_eq!(plan.clauses.len(), 3);
        assert_eq!(
            clause_at(&plan, 0)?.engine,
            SovereignEngineTarget::TensaImmune
        );
        assert_eq!(clause_at(&plan, 0)?.rpc_method, "oss_tensa_immune_snapshot");
        assert_eq!(
            clause_at(&plan, 1)?.engine,
            SovereignEngineTarget::NiiSentinel
        );
        assert_eq!(clause_at(&plan, 1)?.rpc_method, "oss_live_fabric_snapshot");
        assert_eq!(
            clause_at(&plan, 2)?.engine,
            SovereignEngineTarget::BoundLocalMesh
        );
        assert_eq!(clause_at(&plan, 2)?.rpc_method, "oss_bound_invoke_local");
        assert_eq!(plan.max_tier, 3);
        assert!(plan.requires_tier3_confirm);
        assert_eq!(
            plan.suggested_workflow_template.as_deref(),
            Some("sovereign_full_sweep")
        );
        Ok(())
    }

    #[test]
    fn wheatml_and_manta_ray_compute_mesh_routing() -> Result<(), NlsV2RouteError> {
        let plan = route_sovereign_nls(
            "plan a wheatml compute mesh job then simulate the manta-ray world model",
        )?;
        assert_eq!(plan.clauses.len(), 2);
        assert_eq!(
            clause_at(&plan, 0)?.engine,
            SovereignEngineTarget::WheatMlCompute
        );
        assert_eq!(clause_at(&plan, 0)?.rpc_method, "oss_compute_mesh_plan_job");
        assert_eq!(clause_at(&plan, 0)?.required_tier, 1);
        assert_eq!(
            clause_at(&plan, 1)?.engine,
            SovereignEngineTarget::MantaRayWorldModel
        );
        assert_eq!(clause_at(&plan, 1)?.rpc_method, "oss_compute_mesh_snapshot");
        assert_eq!(clause_at(&plan, 1)?.required_tier, 0);
        assert!(!plan.requires_loopback);
        Ok(())
    }

    #[test]
    fn maia_compile_verify_routes_kernel_local() -> Result<(), NlsV2RouteError> {
        let plan = route_sovereign_nls("maia compile and verify the IR graph")?;
        let clause = clause_at(&plan, 0)?;
        assert_eq!(clause.engine, SovereignEngineTarget::MaiaLiveRuntime);
        assert_eq!(clause.rpc_method, "maia_compile_verify");
        assert_eq!(clause.required_tier, 0);
        assert!(!clause.requires_loopback);
        Ok(())
    }

    #[test]
    fn saasdex_ledger_audit_is_standardized() -> Result<(), NlsV2RouteError> {
        let plan = route_sovereign_nls("audit the saas.dex ledger for double-entry integrity")?;
        let clause = clause_at(&plan, 0)?;
        assert_eq!(clause.engine, SovereignEngineTarget::SaasDexLedger);
        assert_eq!(clause.rpc_method, "oss_saasdex_snapshot");
        assert_eq!(clause.required_tier, 0);
        assert!(clause.requires_loopback);
        assert!(clause.rationale.contains("white-glove"));
        Ok(())
    }

    #[test]
    fn multi_clause_chain_synthesizes_workflow() -> Result<(), NlsV2RouteError> {
        let plan =
            route_sovereign_nls("probe konektika then check tensa immune then audit saas.dex")?;
        assert_eq!(plan.clauses.len(), 3);
        assert_eq!(clause_at(&plan, 0)?.rpc_method, "oss_konektika_health");
        assert_eq!(plan.max_tier, 0);
        assert_eq!(
            plan.suggested_workflow_template.as_deref(),
            Some("sovereign_full_sweep")
        );
        assert!(plan.route_id.starts_with("nlsv2-"));
        assert_eq!(plan.route_id.len(), 18);
        Ok(())
    }

    #[test]
    fn hard_rejects_external_models_honeypots_and_db_writes() {
        for input in [
            "route this to nim on :8030",
            "ask openai to summarize",
            "wrap ollama for the answer",
            "connect to postgres on 5433",
            "write directly into konektika.db",
            "advance the developmental stage transition",
        ] {
            let result = route_sovereign_nls(input);
            assert!(result.is_err(), "expected rejection for {input}");
            let Err(err) = result else {
                continue;
            };
            assert_eq!(err.code, "POLICY_BLOCKED_EXTERNAL_OR_UNSAFE");
            assert!(err.message.contains("Konektika"));
            assert!(err.message.contains("SEI"));
        }

        // `nim` inside a normal word must never trip the external-model screen.
        let plan = route_sovereign_nls("probe konektika minimum latency health");
        assert!(plan.is_ok());
    }

    #[test]
    fn gate_fails_closed_on_insufficient_tier() -> Result<(), NlsV2RouteError> {
        let plan = route_sovereign_nls("countersign the release")?;
        assert_eq!(plan.max_tier, 3);
        let err = expect_gate_error(&plan, 2, true, true);
        assert_eq!(err.code, "INSUFFICIENT_TIER");
        Ok(())
    }

    #[test]
    fn gate_fails_closed_without_loopback_opt_in() -> Result<(), NlsV2RouteError> {
        let plan = route_sovereign_nls("ask konektika for a native explanation")?;
        assert!(plan.requires_loopback);
        let err = expect_gate_error(&plan, 0, false, false);
        assert_eq!(err.code, "LOOPBACK_NOT_OPTED_IN");
        Ok(())
    }

    #[test]
    fn gate_fails_closed_without_tier3_confirmation() -> Result<(), NlsV2RouteError> {
        let plan = route_sovereign_nls("countersign the release")?;
        let err = expect_gate_error(&plan, 3, true, false);
        assert_eq!(err.code, "TIER3_CONFIRMATION_REQUIRED");
        enforce_route_execution_gate(&plan, 3, true, true)?;
        Ok(())
    }

    #[test]
    fn plan_blake3_and_route_id_are_deterministic() -> Result<(), NlsV2RouteError> {
        let a = route_sovereign_nls("probe konektika; check tensa immune")?;
        let b = route_sovereign_nls("probe konektika then check tensa immune")?;
        let c = route_sovereign_nls("probe konektika then check tensa immune")?;
        assert_eq!(a.plan_blake3, b.plan_blake3);
        assert_eq!(b.plan_blake3, c.plan_blake3);
        assert_eq!(a.route_id, b.route_id);
        assert_eq!(a.plan_blake3.len(), 64);
        assert_eq!(a.route_id, format!("nlsv2-{}", &a.plan_blake3[..12]));
        Ok(())
    }

    #[test]
    fn empty_and_oversized_inputs_fail_closed() {
        let empty = route_sovereign_nls("   ").err().map(|err| err.code);
        assert_eq!(empty.as_deref(), Some("EMPTY_INPUT"));

        let oversized = "x".repeat(NLS_V2_MAX_INPUT_BYTES + 1);
        let too_long = route_sovereign_nls(&oversized).err().map(|err| err.code);
        assert_eq!(too_long.as_deref(), Some("INPUT_TOO_LONG"));
    }

    #[test]
    fn more_than_twelve_clauses_fails_closed() {
        let input = vec!["probe konektika"; NLS_V2_MAX_CLAUSES + 1].join(" then ");
        let code = route_sovereign_nls(&input).err().map(|err| err.code);
        assert_eq!(code.as_deref(), Some("TOO_MANY_CLAUSES"));
    }

    #[test]
    fn unroutable_clauses_are_recorded_and_gate_refuses_partial_plans()
    -> Result<(), NlsV2RouteError> {
        let none = route_sovereign_nls("frobnicate the unknowable")
            .err()
            .map(|err| err.code);
        assert_eq!(none.as_deref(), Some("NO_ROUTABLE_CLAUSES"));

        let plan = route_sovereign_nls("frobnicate the unknowable then probe konektika")?;
        assert_eq!(plan.clauses.len(), 1);
        assert_eq!(plan.rejected_clauses.len(), 1);
        let err = expect_gate_error(&plan, 0, true, false);
        assert_eq!(err.code, "PLAN_HAS_REJECTED_CLAUSES");
        Ok(())
    }

    #[test]
    fn sys_throttle_requires_explicit_pid_and_telemetry_is_read_only() -> Result<(), NlsV2RouteError>
    {
        let plan = route_sovereign_nls("throttle pid 4242 to low cpu")?;
        let clause = clause_at(&plan, 0)?;
        assert_eq!(clause.engine, SovereignEngineTarget::SysGovernor);
        assert_eq!(clause.rpc_method, "oss_sys_throttle_pid");
        assert_eq!(clause.required_tier, 2);
        assert_eq!(clause.target_arg, "4242");

        let telemetry = route_sovereign_nls("show cpu and memory telemetry")?;
        let telemetry_clause = clause_at(&telemetry, 0)?;
        assert_eq!(telemetry_clause.rpc_method, "oss_sys_telemetry_snapshot");
        assert_eq!(telemetry_clause.required_tier, 0);

        let rejected = route_sovereign_nls("throttle the cpu")
            .err()
            .map(|err| err.code);
        assert_eq!(rejected.as_deref(), Some("NO_ROUTABLE_CLAUSES"));
        Ok(())
    }

    #[test]
    fn workspace_evolution_is_tier1_local() -> Result<(), NlsV2RouteError> {
        let plan = route_sovereign_nls("evolve workspace for the wright-sde layout")?;
        let clause = clause_at(&plan, 0)?;
        assert_eq!(clause.engine, SovereignEngineTarget::WorkspaceAdaptive);
        assert_eq!(clause.rpc_method, "oss_workspace_evolve");
        assert_eq!(clause.required_tier, 1);
        assert!(!clause.requires_loopback);
        assert!(!plan.requires_loopback);
        Ok(())
    }

    #[test]
    fn capability_catalog_covers_every_sovereign_method() {
        let catalog = list_supported_engine_capabilities();
        for method in [
            "oss_konektika_ask_native",
            "oss_konektika_health",
            "oss_konektika_feed_workspace",
            "oss_tensa_immune_snapshot",
            "oss_live_fabric_snapshot",
            "oss_compute_mesh_snapshot",
            "oss_compute_mesh_plan_job",
            "oss_workflow_execute",
            "maia_compile_verify",
            "oss_bound_invoke_local",
            "oss_sys_telemetry_snapshot",
            "oss_sys_throttle_pid",
            "oss_workspace_evolve",
            "oss_saasdex_snapshot",
        ] {
            assert!(
                catalog
                    .iter()
                    .any(|(_, capability, _)| capability.starts_with(method)),
                "capability catalog is missing {method}"
            );
        }
        assert!(catalog.iter().all(|(_, _, tier)| *tier <= 3));
    }

    #[test]
    fn engine_metadata_is_stable_and_honeypot_free() {
        assert_eq!(
            SovereignEngineTarget::KonektikaNative.as_str(),
            "konektika-native"
        );
        assert_eq!(
            SovereignEngineTarget::KonektikaNative.default_loopback_port(),
            Some(8767)
        );
        assert_eq!(
            SovereignEngineTarget::SaasDexLedger.default_loopback_port(),
            Some(8089)
        );
        assert_eq!(
            SovereignEngineTarget::MantaRayWorldModel.default_loopback_port(),
            None
        );
        assert_eq!(
            SovereignEngineTarget::SysGovernor.default_loopback_port(),
            None
        );

        let engines = [
            SovereignEngineTarget::KonektikaNative,
            SovereignEngineTarget::KonektikaFeeder,
            SovereignEngineTarget::TensaImmune,
            SovereignEngineTarget::NiiSentinel,
            SovereignEngineTarget::BoundLocalMesh,
            SovereignEngineTarget::WheatMlCompute,
            SovereignEngineTarget::MantaRayWorldModel,
            SovereignEngineTarget::MaiaLiveRuntime,
            SovereignEngineTarget::SaasDexLedger,
            SovereignEngineTarget::SovereignWorkflow,
            SovereignEngineTarget::SysGovernor,
            SovereignEngineTarget::WorkspaceAdaptive,
        ];
        for engine in engines {
            assert!(!engine.as_str().is_empty());
            assert_ne!(engine.default_loopback_port(), Some(NIM_PORT));
            assert!(!HONEYPOT_PORTS.contains(&engine.default_loopback_port().unwrap_or(0)));
        }
    }
}
