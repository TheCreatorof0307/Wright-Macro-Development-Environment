//! M30 Operational Super System/s (OSS v5.0) Natural Language Sequence (NLS) Intent Compiler.
//!
//! Compiles bounded, untrusted natural-language operator sequences into a deterministic,
//! hash-sealed [`NlsSequencePlan`] of canonical primitive steps across the five
//! [`KinematicDomain`]s, then enforces a tiered sovereignty gate ([`enforce_plan_gate`])
//! before any step may execute.
//!
//! Design invariants:
//! - Air-gapped deterministic compilation (`AIRGAP_DETERMINISTIC_NLS`): no network or model
//!   round-trips, so identical input always yields identical `plan_id` and `plan_blake3`.
//! - Fail-closed: injection tokens, path traversal, control bytes, oversized input, or
//!   unrecognized intents land in [`NlsSequencePlan::rejected_clauses`] (never executed),
//!   and the gate refuses any plan that carries a rejected clause.
//! - No shell: this module only classifies intent; it never spawns a process.

use crate::vcs::blake3_hex;
use std::fmt;

/// Maximum accepted raw sequence length in bytes.
const MAX_SEQUENCE_BYTES: usize = 4096;
/// Maximum number of executable clauses (and therefore steps) per sequence.
const MAX_STEPS: usize = 16;
/// Deterministic compiler mode used when no local NMI is consulted.
const MODE_AIRGAP_DETERMINISTIC: &str = "AIRGAP_DETERMINISTIC_NLS";
/// Prefix for plan identifiers.
const PLAN_ID_PREFIX: &str = "nls_";
/// Domain separation tag for the canonical plan hash.
const PLAN_HASH_TAG: &[u8] = b"wright-oss-nls-plan-v1";

/// The five kinematic domains an intent can be compiled into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KinematicDomain {
    /// Desktop, workspace, layout, and artifact manipulation.
    Workspace,
    /// Host CPU, thermal, and resource scheduling.
    Compute,
    /// Firmware fleet deployment and fault/tamper drills.
    Firmware,
    /// Policy overrides, sentinel sweeps, and the kill switch.
    Security,
    /// Substrate probing and operator self-model introspection.
    Intelligence,
}

impl KinematicDomain {
    /// Stable canonical name used in hashes, receipts, and telemetry.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Workspace => "Workspace",
            Self::Compute => "Compute",
            Self::Firmware => "Firmware",
            Self::Security => "Security",
            Self::Intelligence => "Intelligence",
        }
    }
}

/// One compiled primitive step of an [`NlsSequencePlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NlsStep {
    /// Zero-based position of this step within the plan.
    pub step_index: u32,
    /// Normalized natural-language clause this step was compiled from.
    pub clause: String,
    /// Canonical primitive action ID (for example `"workspace.open_file"`).
    pub primitive_id: String,
    /// Kinematic domain the primitive belongs to.
    pub domain: KinematicDomain,
    /// Minimum actor tier: `0` Observe, `1` Propose, `2` Execute, `3` Human Commit/Sovereignty.
    pub required_tier: u8,
    /// Whether the primitive can be undone without residual state.
    pub reversible: bool,
    /// Human-readable description of the compiled action.
    pub summary: String,
    /// Sanitized primary target argument.
    pub target_arg: String,
    /// Sanitized secondary parameter argument.
    pub param_arg: String,
}

/// Deterministic, hash-sealed compilation of one natural-language sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NlsSequencePlan {
    /// Stable plan identifier: `nls_<12-hex-blake3>`.
    pub plan_id: String,
    /// Raw operator input, preserved verbatim for receipts.
    pub raw_sequence: String,
    /// Canonical whitespace-normalized clause sequence joined by `" then "`.
    pub normalized_sequence: String,
    /// `"AIRGAP_DETERMINISTIC_NLS"` or `"LOCAL_NMI_ASSISTED"`.
    pub compiler_mode: String,
    /// Highest [`NlsStep::required_tier`] across accepted steps (`0` when empty).
    pub max_required_tier: u8,
    /// Whether the plan contains a tier-3 step that needs explicit sovereignty confirmation.
    pub requires_tier3_confirm: bool,
    /// 64-char hex BLAKE3 over canonical length-prefixed plan fields.
    pub plan_blake3: String,
    /// Accepted steps in clause order.
    pub steps: Vec<NlsStep>,
    /// Clauses rejected for injection, traversal, bounds, or unrecognized intent.
    pub rejected_clauses: Vec<String>,
    /// Human-readable compilation rationale.
    pub rationale: String,
}

/// Outcome of executing (or refusing) one [`NlsStep`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NlsStepOutcome {
    /// Index of the step this outcome refers to.
    pub step_index: u32,
    /// Canonical primitive action ID that was attempted.
    pub primitive_id: String,
    /// One of `"EXECUTED"`, `"BLOCKED_TIER3_CONFIRM"`, `"SKIPPED"`, or `"ERROR"`.
    pub status: String,
    /// Human-readable execution detail or refusal reason.
    pub detail: String,
}

/// Fail-closed NLS compilation or gate error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NlsError(pub String);

impl fmt::Display for NlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NLS_ERROR: {}", self.0)
    }
}

impl std::error::Error for NlsError {}

/// Compiles a bounded natural-language sequence into a deterministic [`NlsSequencePlan`].
///
/// Input is rejected outright when empty, larger than 4096 bytes, or containing NUL or
/// ASCII control bytes other than tab/newline/carriage-return. Individual clauses are then
/// decomposed, mapped to canonical primitives, and sanitized; any clause that is
/// unrecognized or carries injection/path-traversal tokens is recorded in
/// [`NlsSequencePlan::rejected_clauses`] and never becomes a step.
pub fn compile_nls_sequence(input: &str) -> Result<NlsSequencePlan, NlsError> {
    validate_sequence_input(input)?;

    let mut parts: Vec<String> = input.split('\n').map(|line| line.to_string()).collect();
    for separator in [";", "->"] {
        parts = parts
            .into_iter()
            .flat_map(|part| split_all_ci(&part, separator))
            .collect();
    }
    parts = parts
        .into_iter()
        .flat_map(|part| split_word_ci(&part, "then"))
        .collect();
    parts = parts
        .into_iter()
        .flat_map(|part| smart_and_split(&part))
        .collect();

    let clauses: Vec<String> = parts
        .iter()
        .map(|part| trim_conjunction(&normalize_clause(part)))
        .filter(|clause| !clause.is_empty())
        .collect();
    if clauses.len() > MAX_STEPS {
        return Err(NlsError(format!(
            "sequence exceeds {MAX_STEPS} clause bound ({} clauses found)",
            clauses.len()
        )));
    }
    if clauses.is_empty() {
        return Err(NlsError(
            "sequence contains no executable clauses".to_string(),
        ));
    }

    let mut steps: Vec<NlsStep> = Vec::new();
    let mut rejected_clauses: Vec<String> = Vec::new();
    for clause in &clauses {
        let intent = match map_clause(clause) {
            Ok(intent) => intent,
            Err(_) => {
                rejected_clauses.push(clause.clone());
                continue;
            }
        };
        let sanitized_args = sanitize_arg(&intent.target_arg)
            .and_then(|target| sanitize_arg(&intent.param_arg).map(|param| (target, param)));
        let (target_arg, param_arg) = match sanitized_args {
            Ok(args) => args,
            Err(_) => {
                rejected_clauses.push(clause.clone());
                continue;
            }
        };
        let step_index = u32::try_from(steps.len())
            .map_err(|_| NlsError("NLS step index overflow".to_string()))?;
        steps.push(NlsStep {
            step_index,
            clause: clause.clone(),
            primitive_id: intent.primitive_id.to_string(),
            domain: intent.domain,
            required_tier: intent.required_tier,
            reversible: intent.reversible,
            summary: intent.summary,
            target_arg,
            param_arg,
        });
    }

    let normalized_sequence = clauses.join(" then ");
    let compiler_mode = MODE_AIRGAP_DETERMINISTIC.to_string();
    let max_required_tier = steps
        .iter()
        .map(|step| step.required_tier)
        .max()
        .map_or(0, |t| t);
    let requires_tier3_confirm = max_required_tier >= 3;
    let plan_blake3 = compute_plan_hash(
        input,
        &normalized_sequence,
        &compiler_mode,
        max_required_tier,
        requires_tier3_confirm,
        &steps,
        &rejected_clauses,
    );
    let plan_id = format!("{PLAN_ID_PREFIX}{}", hex12(normalized_sequence.as_bytes()));
    let domains: std::collections::BTreeSet<&str> =
        steps.iter().map(|step| step.domain.as_str()).collect();
    let rationale = format!(
        "Deterministic NLS compilation: {} accepted step(s) across {} domain(s), {} rejected clause(s); max tier {} (tier-3 confirmation {}).",
        steps.len(),
        domains.len(),
        rejected_clauses.len(),
        max_required_tier,
        if requires_tier3_confirm {
            "required"
        } else {
            "not required"
        },
    );

    Ok(NlsSequencePlan {
        plan_id,
        raw_sequence: input.to_string(),
        normalized_sequence,
        compiler_mode,
        max_required_tier,
        requires_tier3_confirm,
        plan_blake3,
        steps,
        rejected_clauses,
        rationale,
    })
}

/// Enforces the sovereignty gate for a compiled plan before any step may execute.
///
/// Fails closed when the plan carries any rejected clause, has no executable steps, when
/// `actor_tier` is below [`NlsSequencePlan::max_required_tier`], or when a tier-3 plan was
/// not explicitly confirmed via `confirm_tier3`.
pub fn enforce_plan_gate(
    plan: &NlsSequencePlan,
    actor_tier: u8,
    confirm_tier3: bool,
) -> Result<(), NlsError> {
    if !plan.rejected_clauses.is_empty() {
        return Err(NlsError(format!(
            "plan {} contains {} rejected clause(s); refusing to execute",
            plan.plan_id,
            plan.rejected_clauses.len()
        )));
    }
    if plan.steps.is_empty() {
        return Err(NlsError(format!(
            "plan {} has no executable steps",
            plan.plan_id
        )));
    }
    if actor_tier < plan.max_required_tier {
        return Err(NlsError(format!(
            "actor tier {actor_tier} below required tier {} for plan {}",
            plan.max_required_tier, plan.plan_id
        )));
    }
    if plan.requires_tier3_confirm && !confirm_tier3 {
        return Err(NlsError(format!(
            "plan {} requires explicit tier-3 sovereignty confirmation",
            plan.plan_id
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Bounds validation and clause decomposition
// ---------------------------------------------------------------------------

fn validate_sequence_input(input: &str) -> Result<(), NlsError> {
    if input.is_empty() {
        return Err(NlsError("empty NLS sequence".to_string()));
    }
    if input.len() > MAX_SEQUENCE_BYTES {
        return Err(NlsError(format!(
            "NLS sequence exceeds {MAX_SEQUENCE_BYTES} byte bound ({} bytes)",
            input.len()
        )));
    }
    for byte in input.bytes() {
        if byte == 0 {
            return Err(NlsError("NLS sequence contains a NUL byte".to_string()));
        }
        if (byte < 0x20 && byte != b'\t' && byte != b'\n' && byte != b'\r') || byte == 0x7f {
            return Err(NlsError(format!(
                "NLS sequence contains forbidden control byte 0x{byte:02x}"
            )));
        }
    }
    Ok(())
}

/// Case-insensitive ASCII substring search that preserves byte offsets.
fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let hay = haystack.as_bytes();
    let pat = needle.as_bytes();
    if pat.is_empty() || hay.len() < pat.len() {
        return None;
    }
    let last = hay.len() - pat.len();
    (0..=last).find(|&i| hay[i..i + pat.len()].eq_ignore_ascii_case(pat))
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Case-insensitive whole-word search (word boundary on both sides).
fn find_word_ci(haystack: &str, word: &str) -> Option<usize> {
    let hay = haystack.as_bytes();
    let pat = word.as_bytes();
    if pat.is_empty() || hay.len() < pat.len() {
        return None;
    }
    for i in 0..=hay.len() - pat.len() {
        if !hay[i..i + pat.len()].eq_ignore_ascii_case(pat) {
            continue;
        }
        let before_ok = i == 0 || !is_word_byte(hay[i - 1]);
        let after_ok = i + pat.len() == hay.len() || !is_word_byte(hay[i + pat.len()]);
        if before_ok && after_ok {
            return Some(i);
        }
    }
    None
}

fn split_all_ci(segment: &str, separator: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = segment;
    while let Some(index) = find_ascii_ci(rest, separator) {
        out.push(rest[..index].to_string());
        rest = &rest[index + separator.len()..];
    }
    out.push(rest.to_string());
    out
}

fn split_word_ci(segment: &str, word: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = segment;
    while let Some(index) = find_word_ci(rest, word) {
        out.push(rest[..index].to_string());
        rest = &rest[index + word.len()..];
    }
    out.push(rest.to_string());
    out
}

/// Splits on `" and "` only when the right-hand side opens with an action verb, so
/// `"check thermals and deploy clean firmware"` yields two clauses while
/// `"search foo and bar"` stays a single query.
fn smart_and_split(segment: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = segment;
    loop {
        let mut split_at = None;
        let mut cursor = 0usize;
        while let Some(relative) = find_word_ci(&rest[cursor..], "and") {
            let index = cursor + relative;
            let right = rest[index + 3..].trim_start();
            if starts_with_action_verb(right) {
                split_at = Some(index);
                break;
            }
            cursor = index + 3;
        }
        match split_at {
            Some(index) => {
                out.push(rest[..index].to_string());
                rest = &rest[index + 3..];
            }
            None => {
                out.push(rest.to_string());
                break;
            }
        }
    }
    out
}

fn starts_with_action_verb(text: &str) -> bool {
    let Some(first) = text.split_whitespace().next() else {
        return false;
    };
    let word = first
        .trim_matches(|c: char| !c.is_ascii_alphanumeric())
        .to_ascii_lowercase();
    matches!(
        word.as_str(),
        "open"
            | "search"
            | "evolve"
            | "restore"
            | "reset"
            | "switch"
            | "create"
            | "list"
            | "find"
            | "probe"
            | "deny"
            | "block"
            | "engage"
            | "trip"
            | "disarm"
            | "release"
            | "check"
            | "rebalance"
            | "optimize"
            | "deploy"
            | "adapt"
            | "cap"
            | "tamper"
            | "rollback"
            | "simulate"
            | "show"
            | "what"
            | "run"
            | "security"
            | "sentinel"
            | "immune"
            | "kill"
            | "audit"
            | "recover"
            | "tighten"
            | "inspect"
    )
}

fn normalize_clause(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Removes leftover conjunctions such as the `and` in `"a and then b"`.
fn trim_conjunction(raw: &str) -> String {
    let mut text = raw.trim();
    loop {
        let lower = text.to_ascii_lowercase();
        if lower.starts_with("and ") {
            text = &text[4..];
            continue;
        }
        if lower.ends_with(" and") && text.len() >= 4 {
            text = text[..text.len() - 4].trim_end();
            continue;
        }
        break;
    }
    text.to_string()
}

// ---------------------------------------------------------------------------
// Intent mapping
// ---------------------------------------------------------------------------

struct MappedIntent {
    primitive_id: &'static str,
    domain: KinematicDomain,
    required_tier: u8,
    reversible: bool,
    target_arg: String,
    param_arg: String,
    summary: String,
}

fn mapped(
    primitive_id: &'static str,
    domain: KinematicDomain,
    required_tier: u8,
    reversible: bool,
    target_arg: String,
    param_arg: &str,
    summary: String,
) -> MappedIntent {
    MappedIntent {
        primitive_id,
        domain,
        required_tier,
        reversible,
        target_arg,
        param_arg: param_arg.to_string(),
        summary,
    }
}

/// Maps one normalized clause to a canonical primitive, extracting its target.
///
/// Matching is order-sensitive: specific or safety-critical intents (kill switch,
/// tier-3 policy overrides) are recognized before broader verbs, and anything that is
/// not recognized returns `Err` so the caller can record it as a rejected clause.
fn map_clause(clause: &str) -> Result<MappedIntent, String> {
    let lower = clause.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|token| !token.is_empty())
        .collect();
    let word = |w: &str| {
        tokens.iter().copied().any(|token| {
            token == w
                || (token.len() == w.len() + 1 && token.ends_with('s') && &token[..w.len()] == w)
        })
    };
    let phrase = |p: &str| lower.contains(p);

    // Security kill switch: sovereignty-critical, defaults to ENGAGE (fail-safe).
    if word("killswitch") || (word("kill") && word("switch")) {
        if word("disarm") || word("release") || word("disable") || word("deactivate") {
            return Ok(mapped(
                "security.killswitch_disarm",
                KinematicDomain::Security,
                3,
                true,
                String::new(),
                "disarm",
                "Disarm security kill switch".to_string(),
            ));
        }
        return Ok(mapped(
            "security.killswitch_engage",
            KinematicDomain::Security,
            3,
            false,
            String::new(),
            "engage",
            "Engage security kill switch".to_string(),
        ));
    }

    // Operator self-model introspection.
    if phrase("operator model")
        || phrase("show model")
        || phrase("what have you learned")
        || phrase("learned model")
    {
        return Ok(mapped(
            "operator.show_model",
            KinematicDomain::Intelligence,
            0,
            true,
            String::new(),
            "model",
            "Show operator model".to_string(),
        ));
    }

    // Workspace artifacts.
    if word("artifact") {
        if word("create") || word("make") || word("new") {
            let mut target = clean_target(tail_after(clause, &lower, "artifact "));
            if target.is_empty() {
                target = clean_target(tail_after(clause, &lower, "create "));
            }
            if target.is_empty() {
                return Err("artifact.create requires a title".to_string());
            }
            return Ok(mapped(
                "artifact.create",
                KinematicDomain::Workspace,
                1,
                false,
                target.clone(),
                "create",
                format!("Create artifact '{target}'"),
            ));
        }
        if word("list") || word("show") {
            return Ok(mapped(
                "artifact.list",
                KinematicDomain::Workspace,
                0,
                true,
                String::new(),
                "list",
                "List workspace artifacts".to_string(),
            ));
        }
    }

    // Tool discovery.
    if word("tool") && (word("find") || word("search") || word("discover") || word("list")) {
        let mut target = clean_target(tail_after(clause, &lower, "tools "));
        if target.is_empty() {
            target = clean_target(tail_after(clause, &lower, "tool "));
        }
        if target.is_empty() {
            target = clean_target(tail_after(clause, &lower, "find "));
        }
        if target.is_empty() {
            target = "all".to_string();
        }
        return Ok(mapped(
            "tools.search",
            KinematicDomain::Intelligence,
            0,
            true,
            target.clone(),
            "tools",
            format!("Search tools for '{target}'"),
        ));
    }

    // Workspace layout evolution.
    if word("evolve") && (word("desktop") || word("workspace") || word("layout")) {
        let explicit = clean_target(tail_after(clause, &lower, "for "));
        // No explicit context evolves to the dominant one. Explicit words are
        // resolved the same way operator signals are classified, so "for
        // firmware audit" selects FirmwareAndOss; unknown text is kept as-is
        // and still fails closed at execution time.
        let target = if explicit.is_empty() {
            String::new()
        } else {
            crate::oss_adaptive_env::resolve_context_hint(&explicit)
                .map(|ctx| ctx.as_str().to_string())
                .unwrap_or(explicit)
        };
        let summary = if target.is_empty() {
            "Evolve workspace layout to the dominant context".to_string()
        } else {
            format!("Evolve workspace layout for '{target}'")
        };
        return Ok(mapped(
            "workspace.evolve_layout",
            KinematicDomain::Workspace,
            1,
            true,
            target,
            "evolve",
            summary,
        ));
    }

    // Workspace layout restore.
    if word("layout") && (word("restore") || word("reset")) {
        return Ok(mapped(
            "workspace.restore_layout",
            KinematicDomain::Workspace,
            1,
            true,
            "layout".to_string(),
            "restore",
            "Restore previous workspace layout".to_string(),
        ));
    }

    // Modality switching.
    if word("modality") || (word("switch") && word("modal")) {
        let mut target = clean_target(tail_after(clause, &lower, " to "));
        if target.is_empty() {
            target = clean_target(tail_after(clause, &lower, "modality "));
        }
        if target.is_empty() {
            return Err("workspace.switch_modality requires a modality".to_string());
        }
        return Ok(mapped(
            "workspace.switch_modality",
            KinematicDomain::Workspace,
            1,
            true,
            target.clone(),
            "switch",
            format!("Switch modality to '{target}'"),
        ));
    }

    // Open a workspace file.
    if word("open") {
        let target = clean_target(tail_after(clause, &lower, "open "));
        if target.is_empty() {
            return Err("workspace.open_file requires a file".to_string());
        }
        return Ok(mapped(
            "workspace.open_file",
            KinematicDomain::Workspace,
            0,
            true,
            target.clone(),
            "read",
            format!("Open workspace file '{target}'"),
        ));
    }

    // Search the workspace.
    if word("search") {
        let target = clean_target(tail_after(clause, &lower, "search "));
        if target.is_empty() {
            return Err("workspace.search requires a query".to_string());
        }
        return Ok(mapped(
            "workspace.search",
            KinematicDomain::Workspace,
            0,
            true,
            target.clone(),
            "workspace",
            format!("Search workspace for '{target}'"),
        ));
    }

    // Tighten a policy override (tier-3 sovereignty).
    if word("deny") || word("block") || (word("policy") && (word("tighten") || word("override"))) {
        let mut target = clean_target(tail_after(clause, &lower, "deny "));
        if target.is_empty() {
            target = clean_target(tail_after(clause, &lower, "block "));
        }
        if target.is_empty() {
            target = clean_target(tail_after(clause, &lower, "policy "));
        }
        if target.is_empty() {
            return Err("policy.tighten_override requires a target".to_string());
        }
        return Ok(mapped(
            "policy.tighten_override",
            KinematicDomain::Security,
            3,
            false,
            target.clone(),
            "tighten",
            format!("Tighten policy override on '{target}'"),
        ));
    }

    // Probe policy state.
    if word("policy") && (word("probe") || word("check") || word("inspect") || word("status")) {
        let raw = tail_after(clause, &lower, "policy ").trim();
        let raw_lower = raw.to_ascii_lowercase();
        let raw = if raw_lower.starts_with("probe ") {
            &raw[6..]
        } else {
            raw
        };
        let mut target = clean_target(raw);
        if target.is_empty() {
            target = "all".to_string();
        }
        return Ok(mapped(
            "policy.probe",
            KinematicDomain::Security,
            0,
            true,
            target.clone(),
            "probe",
            format!("Probe policy state for '{target}'"),
        ));
    }

    // Tamper-response drill.
    if word("tamper") {
        let mut target = clean_target(tail_after(clause, &lower, " on "));
        if target.is_empty() {
            target = "auto".to_string();
        }
        return Ok(mapped(
            "firmware.drill_tamper",
            KinematicDomain::Firmware,
            2,
            true,
            target.clone(),
            "tamper",
            format!("Drill tamper-attack response on '{target}'"),
        ));
    }

    // Capability-fault / rollback drill.
    if (word("cap") && word("fault"))
        || (word("capability") && word("drill"))
        || (word("rollback") && word("drill"))
    {
        let mut target = clean_target(tail_after(clause, &lower, " on "));
        if target.is_empty() {
            target = "auto".to_string();
        }
        return Ok(mapped(
            "firmware.drill_cap_fault",
            KinematicDomain::Firmware,
            2,
            true,
            target.clone(),
            "cap_fault",
            format!("Drill capability-fault rollback on '{target}'"),
        ));
    }

    // Adapt and deploy firmware.
    if word("firmware") && word("adapt") {
        let mut target = clean_target(tail_after(clause, &lower, " to "));
        if target.is_empty() {
            target = "auto".to_string();
        }
        return Ok(mapped(
            "firmware.adapt_and_deploy",
            KinematicDomain::Firmware,
            2,
            false,
            target.clone(),
            "adapt",
            format!("Adapt and deploy firmware to '{target}'"),
        ));
    }

    // Clean firmware deployment.
    if word("firmware") && (word("deploy") || word("flash") || word("install")) {
        let mut target = clean_target(tail_after(clause, &lower, " to "));
        if target.is_empty() {
            target = "auto".to_string();
        }
        return Ok(mapped(
            "firmware.deploy_clean",
            KinematicDomain::Firmware,
            2,
            false,
            target.clone(),
            "clean",
            format!("Deploy clean firmware to '{target}'"),
        ));
    }

    // Firmware fleet targets.
    if (word("list") && (word("target") || word("fleet"))) || (word("firmware") && word("fleet")) {
        return Ok(mapped(
            "firmware.list_targets",
            KinematicDomain::Firmware,
            0,
            true,
            String::new(),
            "targets",
            "List firmware fleet targets".to_string(),
        ));
    }

    // Digital-twin shock simulation.
    if word("shock") || (word("simulate") && word("node")) {
        let target = clean_target(tail_after(clause, &lower, " on "));
        if target.is_empty() {
            return Err("mde.twin_shock requires a node".to_string());
        }
        return Ok(mapped(
            "mde.twin_shock",
            KinematicDomain::Compute,
            1,
            true,
            target.clone(),
            "shock",
            format!("Simulate shock on digital twin '{target}'"),
        ));
    }

    // Security sentinel sweep.
    if word("sentinel")
        || (word("immune") && word("check"))
        || (word("security") && (word("sweep") || word("scan") || word("check")))
    {
        return Ok(mapped(
            "security.sentinel_sweep",
            KinematicDomain::Security,
            0,
            true,
            String::new(),
            "sweep",
            "Run security sentinel sweep".to_string(),
        ));
    }

    // Thermal audit (must precede resource rebalance so "thermal audit" is not
    // swallowed by the "check thermals" rebalance heuristic).
    if (word("thermal") || word("temperature"))
        && (word("audit") || word("status") || word("report"))
    {
        return Ok(mapped(
            "compute.thermal_audit",
            KinematicDomain::Compute,
            0,
            true,
            "host".to_string(),
            "audit",
            "Audit host thermals".to_string(),
        ));
    }

    // Resource rebalance / optimization.
    if word("rebalance")
        || word("optimize")
        || (word("check") && (word("thermal") || word("temperature")))
        || (word("resource") && word("balance"))
    {
        return Ok(mapped(
            "compute.rebalance_resources",
            KinematicDomain::Compute,
            1,
            true,
            "host".to_string(),
            "rebalance",
            "Rebalance compute resources on host".to_string(),
        ));
    }

    // Intelligence substrate probing.
    if word("substrate")
        || word("konektika")
        || word("tensa")
        || (word("probe") && word("intelligence"))
    {
        let mut target = clean_target(tail_after(clause, &lower, "probe "));
        if target.is_empty() {
            target = clean_target(tail_after(clause, &lower, "substrates "));
        }
        if target.is_empty() {
            target = "all".to_string();
        }
        return Ok(mapped(
            "intelligence.probe_substrates",
            KinematicDomain::Intelligence,
            0,
            true,
            target.clone(),
            "probe",
            format!("Probe intelligence substrates: '{target}'"),
        ));
    }

    // Fleet listing fallback.
    if word("fleet") {
        return Ok(mapped(
            "firmware.list_targets",
            KinematicDomain::Firmware,
            0,
            true,
            String::new(),
            "targets",
            "List firmware fleet targets".to_string(),
        ));
    }

    Err("unrecognized NLS intent".to_string())
}

// ---------------------------------------------------------------------------
// Argument extraction and sanitization
// ---------------------------------------------------------------------------

/// Returns the text following `marker` in `original`, using the same-length lowercase
/// copy for case-insensitive matching so byte offsets stay aligned.
fn tail_after<'a>(original: &'a str, lower: &str, marker: &str) -> &'a str {
    match find_ascii_ci(lower, marker) {
        Some(index) => &original[index + marker.len()..],
        None => "",
    }
}

/// Strips leading determiners and prepositions from a freshly extracted argument.
fn clean_target(raw: &str) -> String {
    let mut text = raw.trim();
    loop {
        let lower = text.to_ascii_lowercase();
        let mut stripped = false;
        for filler in [
            "the ", "a ", "an ", "file ", "for ", "to ", "on ", "at ", "target ",
        ] {
            if lower.starts_with(filler) {
                text = &text[filler.len()..];
                stripped = true;
                break;
            }
        }
        if !stripped {
            break;
        }
    }
    text.trim().to_string()
}

/// Rejects control characters, path traversal, and shell metacharacters in an extracted
/// argument; trailing punctuation is stripped only after the rejection checks.
fn sanitize_arg(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("argument contains control characters".to_string());
    }
    if trimmed.contains("..") {
        return Err("argument contains path traversal '..'".to_string());
    }
    for bad in [';', '|', '&', '$', '`', '>', '<'] {
        if trimmed.contains(bad) {
            return Err(format!("argument contains shell metacharacter '{bad}'"));
        }
    }
    Ok(trimmed
        .trim_end_matches(|c: char| {
            matches!(
                c,
                '.' | ',' | ';' | ':' | '!' | '?' | '"' | '\'' | ')' | ']'
            )
        })
        .trim()
        .to_string())
}

// ---------------------------------------------------------------------------
// Canonical plan hashing
// ---------------------------------------------------------------------------

fn hex12(data: &[u8]) -> String {
    blake3_hex(data).chars().take(12).collect()
}

fn push_field(buffer: &mut Vec<u8>, field: &str) {
    buffer.extend_from_slice(&(field.len() as u64).to_le_bytes());
    buffer.extend_from_slice(field.as_bytes());
}

#[allow(clippy::too_many_arguments)]
fn compute_plan_hash(
    raw_sequence: &str,
    normalized_sequence: &str,
    compiler_mode: &str,
    max_required_tier: u8,
    requires_tier3_confirm: bool,
    steps: &[NlsStep],
    rejected_clauses: &[String],
) -> String {
    let mut buffer: Vec<u8> = Vec::new();
    buffer.extend_from_slice(PLAN_HASH_TAG);
    push_field(&mut buffer, raw_sequence);
    push_field(&mut buffer, normalized_sequence);
    push_field(&mut buffer, compiler_mode);
    buffer.push(max_required_tier);
    buffer.push(u8::from(requires_tier3_confirm));
    buffer.extend_from_slice(&(steps.len() as u64).to_le_bytes());
    for step in steps {
        buffer.extend_from_slice(&step.step_index.to_le_bytes());
        push_field(&mut buffer, &step.clause);
        push_field(&mut buffer, &step.primitive_id);
        push_field(&mut buffer, step.domain.as_str());
        buffer.push(step.required_tier);
        buffer.push(u8::from(step.reversible));
        push_field(&mut buffer, &step.summary);
        push_field(&mut buffer, &step.target_arg);
        push_field(&mut buffer, &step.param_arg);
    }
    buffer.extend_from_slice(&(rejected_clauses.len() as u64).to_le_bytes());
    for rejected in rejected_clauses {
        push_field(&mut buffer, rejected);
    }
    blake3_hex(&buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile_ok(input: &str) -> NlsSequencePlan {
        match compile_nls_sequence(input) {
            Ok(plan) => plan,
            Err(error) => panic!("expected successful compilation of '{input}', got {error}"),
        }
    }

    #[test]
    fn decomposes_multi_clause_sequence_in_order() {
        let plan = compile_ok(
            "open src/main.rs then check thermals and evolve desktop for gaming -> deploy clean firmware to node-7; run sentinel sweep",
        );
        assert!(
            plan.rejected_clauses.is_empty(),
            "{:?}",
            plan.rejected_clauses
        );
        let ids: Vec<&str> = plan
            .steps
            .iter()
            .map(|step| step.primitive_id.as_str())
            .collect();
        assert_eq!(
            ids,
            vec![
                "workspace.open_file",
                "compute.rebalance_resources",
                "workspace.evolve_layout",
                "firmware.deploy_clean",
                "security.sentinel_sweep",
            ]
        );
        assert_eq!(plan.steps[0].target_arg, "src/main.rs");
        assert_eq!(plan.steps[2].target_arg, "gaming");
        assert_eq!(plan.steps[3].target_arg, "node-7");
        assert_eq!(plan.steps[1].domain, KinematicDomain::Compute);
        assert_eq!(plan.steps[3].domain, KinematicDomain::Firmware);
        assert_eq!(plan.steps[4].domain, KinematicDomain::Security);
        assert_eq!(plan.max_required_tier, 2);
        assert!(!plan.requires_tier3_confirm);
        assert!(plan.steps.iter().all(|step| step.step_index < 5));
        assert_eq!(plan.steps[4].step_index, 4);
    }

    #[test]
    fn plan_hash_is_deterministic_and_sealed() {
        let first = compile_ok("open notes.md then deploy clean firmware to node-1");
        let second = compile_ok("open notes.md then deploy clean firmware to node-1");
        let other = compile_ok("open notes.md then deploy clean firmware to node-2");
        assert_eq!(first.plan_blake3, second.plan_blake3);
        assert_eq!(first.plan_id, second.plan_id);
        assert_ne!(first.plan_blake3, other.plan_blake3);
        assert_eq!(first.plan_blake3.len(), 64);
        assert!(first.plan_blake3.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(first.plan_id.starts_with("nls_"));
        assert_eq!(first.plan_id.len(), 16);
        assert_eq!(first.compiler_mode, "AIRGAP_DETERMINISTIC_NLS");
    }

    #[test]
    fn tier3_gate_blocks_killswitch_without_confirmation() {
        let plan = compile_ok("engage kill switch");
        assert_eq!(plan.max_required_tier, 3);
        assert!(plan.requires_tier3_confirm);
        assert!(enforce_plan_gate(&plan, 2, false).is_err());
        assert!(enforce_plan_gate(&plan, 2, true).is_err());
        assert!(enforce_plan_gate(&plan, 3, false).is_err());
        assert!(enforce_plan_gate(&plan, 3, true).is_ok());
    }

    #[test]
    fn tier3_gate_blocks_policy_deny_override() {
        let plan = compile_ok("deny outbound traffic");
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].primitive_id, "policy.tighten_override");
        assert_eq!(plan.steps[0].required_tier, 3);
        assert_eq!(plan.steps[0].target_arg, "outbound traffic");
        assert!(enforce_plan_gate(&plan, 3, false).is_err());
        assert!(enforce_plan_gate(&plan, 2, true).is_err());
        assert!(enforce_plan_gate(&plan, 3, true).is_ok());
    }

    #[test]
    fn tier2_gate_requires_execute_tier_but_not_confirmation() {
        let plan = compile_ok("deploy clean firmware");
        assert_eq!(plan.max_required_tier, 2);
        assert!(!plan.requires_tier3_confirm);
        assert_eq!(plan.steps[0].target_arg, "auto");
        assert!(enforce_plan_gate(&plan, 1, false).is_err());
        assert!(enforce_plan_gate(&plan, 2, false).is_ok());
    }

    #[test]
    fn rejects_shell_injection_and_fails_closed() {
        let payloads = [
            "open $(rm -rf /)",
            "search foo && bar",
            "open `whoami`",
            "open notes.md | tee /tmp/x",
            "search data > /tmp/out",
        ];
        for payload in payloads {
            let plan = compile_ok(payload);
            assert!(
                !plan.rejected_clauses.is_empty(),
                "payload must be rejected: {payload}"
            );
            assert!(
                plan.steps.is_empty(),
                "payload must yield no step: {payload}"
            );
            assert!(
                enforce_plan_gate(&plan, 3, true).is_err(),
                "gate must fail closed for: {payload}"
            );
        }
    }

    #[test]
    fn rejects_path_traversal_targets() {
        for payload in ["open ../../etc/passwd", "search ../secrets"] {
            let plan = compile_ok(payload);
            assert!(!plan.rejected_clauses.is_empty(), "{payload}");
            assert!(plan.steps.is_empty(), "{payload}");
            assert!(enforce_plan_gate(&plan, 3, true).is_err(), "{payload}");
        }
    }

    #[test]
    fn enforces_length_step_and_control_bounds() {
        assert!(compile_nls_sequence("").is_err());
        let oversized = "a".repeat(MAX_SEQUENCE_BYTES + 1);
        assert!(compile_nls_sequence(&oversized).is_err());
        assert!(compile_nls_sequence("open\u{0}notes.md").is_err());
        assert!(compile_nls_sequence("open\u{1}notes.md").is_err());

        let sixteen = (0..MAX_STEPS)
            .map(|i| format!("open file{i}.txt"))
            .collect::<Vec<_>>()
            .join(" then ");
        let plan = compile_ok(&sixteen);
        assert_eq!(plan.steps.len(), MAX_STEPS);

        let seventeen = (0..MAX_STEPS + 1)
            .map(|i| format!("open file{i}.txt"))
            .collect::<Vec<_>>()
            .join(" then ");
        assert!(compile_nls_sequence(&seventeen).is_err());
    }

    #[test]
    fn rejects_unrecognized_gibberish_clause() {
        let plan = compile_ok("frobnicate the quantum banana");
        assert!(plan.steps.is_empty());
        assert_eq!(plan.rejected_clauses.len(), 1);
        assert!(enforce_plan_gate(&plan, 3, true).is_err());
    }

    #[test]
    fn normalizes_whitespace_and_separators() {
        let plan = compile_ok("  open    notes.md \n\n search   rust  ");
        assert_eq!(plan.steps.len(), 2);
        assert_eq!(plan.normalized_sequence, "open notes.md then search rust");
    }

    #[test]
    fn smart_and_only_splits_before_action_verbs() {
        let plan = compile_ok("search foo and bar");
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].primitive_id, "workspace.search");
        assert_eq!(plan.steps[0].target_arg, "foo and bar");
    }

    #[test]
    fn maps_operator_self_model_queries() {
        let plan = compile_ok("what have you learned");
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].primitive_id, "operator.show_model");
        assert_eq!(plan.steps[0].required_tier, 0);
    }

    #[test]
    fn evolve_targets_resolve_to_context_identifiers() {
        // Free operator words resolve through the same classifier used for
        // signals, so execution never receives an unparseable context name.
        let plan = compile_ok("evolve workspace for firmware audit");
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].primitive_id, "workspace.evolve_layout");
        assert_eq!(plan.steps[0].target_arg, "FirmwareAndOss");

        // Without an explicit context the dominant one is used.
        let plan = compile_ok("evolve desktop");
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].primitive_id, "workspace.evolve_layout");
        assert!(plan.steps[0].target_arg.is_empty());
    }

    #[test]
    fn all_canonical_primitives_are_reachable() {
        let sequence_a = "open notes.md then search rust async then evolve desktop for focus then restore layout then switch modality to voice then create artifact quarterly report then list artifacts then probe policy sandbox then deny outbound traffic then find tools json parser then rebalance resources then thermal audit";
        let sequence_b = "deploy clean firmware to node-3 then adapt firmware then cap fault drill then tamper drill then list targets then simulate shock on node-5 then run sentinel sweep then engage kill switch then disarm kill switch then probe substrates then show operator model";

        let mut seen = std::collections::BTreeSet::new();
        for plan in [compile_ok(sequence_a), compile_ok(sequence_b)] {
            assert!(
                plan.rejected_clauses.is_empty(),
                "{:?}",
                plan.rejected_clauses
            );
            for step in &plan.steps {
                seen.insert(step.primitive_id.clone());
            }
        }

        let expected: std::collections::BTreeSet<String> = [
            "workspace.open_file",
            "workspace.search",
            "workspace.evolve_layout",
            "workspace.restore_layout",
            "workspace.switch_modality",
            "artifact.create",
            "artifact.list",
            "policy.probe",
            "policy.tighten_override",
            "tools.search",
            "compute.rebalance_resources",
            "compute.thermal_audit",
            "firmware.deploy_clean",
            "firmware.adapt_and_deploy",
            "firmware.drill_cap_fault",
            "firmware.drill_tamper",
            "firmware.list_targets",
            "mde.twin_shock",
            "security.sentinel_sweep",
            "security.killswitch_engage",
            "security.killswitch_disarm",
            "intelligence.probe_substrates",
            "operator.show_model",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert_eq!(seen, expected);
    }

    #[test]
    fn kinematic_domain_strings_are_stable() {
        assert_eq!(KinematicDomain::Workspace.as_str(), "Workspace");
        assert_eq!(KinematicDomain::Compute.as_str(), "Compute");
        assert_eq!(KinematicDomain::Firmware.as_str(), "Firmware");
        assert_eq!(KinematicDomain::Security.as_str(), "Security");
        assert_eq!(KinematicDomain::Intelligence.as_str(), "Intelligence");
    }

    #[test]
    fn step_outcome_shape_is_constructible() {
        let outcome = NlsStepOutcome {
            step_index: 0,
            primitive_id: "workspace.open_file".to_string(),
            status: "EXECUTED".to_string(),
            detail: "opened notes.md".to_string(),
        };
        assert_eq!(outcome.status, "EXECUTED");
        assert_eq!(outcome.step_index, 0);
    }
}
