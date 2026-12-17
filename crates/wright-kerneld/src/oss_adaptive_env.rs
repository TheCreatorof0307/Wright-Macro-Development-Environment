//! M30 OSS v5.0 Sovereign Operator Model & Evolving Desktop Environment Engine.
//!
//! The machine learns about M entirely on the local machine: every operator
//! signal (`file_open`, `panel_focus`, `nls_intent`, `tool_run`,
//! `firmware_drill`, `security_audit`, `mde_action`) is folded into an integer,
//! fixed-point preference vector over the five [`OperationalContext`] modes.
//! Nothing is ever sent off-device, and every layout evolution is reversible
//! through [`revert_last_evolution`]. Observation is passive: it never steals
//! focus, and the `DeepFlowFocus` layout yields every side panel to the editor.
//!
//! All state is persisted through [`crate::flight_recorder::journal`], the
//! sealed SQLite + keyed-BLAKE3 journal shared by the other Wright engines. The
//! three logical tables - `operator_context_weights`, `operator_signals`
//! (bounded ring of 512) and `operator_evolutions` (bounded ring of 128) - are
//! reduced from that authenticated event log; the sealed store deliberately
//! permits no other physical schema. Its external anchor is bound to the
//! workspace root and the machine key, so a tampered row or a database
//! transplanted from another workspace fails closed with `INTEGRITY_ERROR`
//! before any state is trusted. Files are private (`0700` directory, `0600`
//! database, lock and anchor).

use crate::flight_recorder::journal::{self, Stream, id, invalid, now, number, text};
use crate::maia_ir::MaiaError as Error;
use crate::maia_ir::sealed::Signer;
use crate::vcs::blake3_hex;
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::path::Path;

/// Sealed stream name; also names `<workspace>/.wright/oss_operator_model.db`.
pub const ADAPTIVE_ENV_STREAM: &str = "oss_operator_model";

/// A layout is only accepted when the editor/workspace keeps this share.
pub const MIN_CENTER_PCT: u8 = 58;

/// Recent signals retained in the authenticated ring.
const SIGNAL_RING: usize = 512;
/// Applied evolutions retained in the authenticated ring.
const EVOLUTION_RING: usize = 128;
/// Total authenticated journal events retained before failing closed.
const JOURNAL_LIMIT: u64 = 32_768;

const MAX_SIGNAL_KIND_LEN: usize = 64;
const MAX_SUBJECT_LEN: usize = 512;
const MAX_PREWARM: usize = 3;
const MAX_PREWARM_LEN: usize = 128;
const MAX_RATIONALE_LEN: usize = 200;
const MAX_HOOK_FAILURE_LEN: usize = 512;
const MAX_TOP_TOOLS: usize = 8;
const MAX_RECENT_INTENTS: usize = 8;
/// A single observation can never describe more than one day of activity.
const MAX_DURATION_MS: u64 = 24 * 60 * 60 * 1_000;

const WEIGHT_MAX: u32 = 1_000;
/// Base evidence for one observation.
const SIGNAL_BASE_GAIN: u32 = 6;
/// Extra evidence for long sessions, capped so one spike cannot hijack.
const SIGNAL_DURATION_GAIN_CAP: u32 = 24;
/// Milliseconds of activity per extra evidence point.
const SIGNAL_DURATION_STEP_MS: u64 = 500;
/// Competing contexts fade by 1% per observation.
const OTHER_DECAY_PER_MILLE: u32 = 990;
/// A rejected evolution keeps only 75% of the context weight.
const REJECT_DECAY_PER_MILLE: u32 = 750;

/// The five operating modes the desktop environment can morph into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationalContext {
    /// Kernel, compiler and workspace-graph work.
    SystemsKernel,
    /// Firmware drills, QEMU targets and OSS handoff images.
    FirmwareAndOss,
    /// Policy, sentinel, audit and defence work.
    SecurityAndAudit,
    /// MDE twin, federation, compliance and artifact work.
    MacroFederation,
    /// Uninterrupted deep editor flow.
    DeepFlowFocus,
}

impl OperationalContext {
    /// Canonical iteration order; also the deterministic tie-break order.
    pub const ALL: [Self; 5] = [
        Self::SystemsKernel,
        Self::FirmwareAndOss,
        Self::SecurityAndAudit,
        Self::MacroFederation,
        Self::DeepFlowFocus,
    ];

    /// Stable identifier used in the journal and every public record.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SystemsKernel => "SystemsKernel",
            Self::FirmwareAndOss => "FirmwareAndOss",
            Self::SecurityAndAudit => "SecurityAndAudit",
            Self::MacroFederation => "MacroFederation",
            Self::DeepFlowFocus => "DeepFlowFocus",
        }
    }

    /// Parse an exact identifier; anything else is rejected.
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "SystemsKernel" => Some(Self::SystemsKernel),
            "FirmwareAndOss" => Some(Self::FirmwareAndOss),
            "SecurityAndAudit" => Some(Self::SecurityAndAudit),
            "MacroFederation" => Some(Self::MacroFederation),
            "DeepFlowFocus" => Some(Self::DeepFlowFocus),
            _ => None,
        }
    }

    /// Golden-ratio layout seed for this context.
    fn layout_seed(self) -> LayoutSeed {
        match self {
            Self::SystemsKernel => LayoutSeed {
                left: 19,
                right: 19,
                bottom: 26,
                left_panel: "panel.explorer",
                bottom_panel: "panel.terminal",
                right_panel: "panel.graph",
                prewarm: ["cargo", "target/", "panel.terminal"],
                rationale: "Kernel build surface: explorer, terminal and dependency graph stay live around the golden-ratio editor.",
            },
            Self::FirmwareAndOss => LayoutSeed {
                left: 17,
                right: 21,
                bottom: 30,
                left_panel: "panel.ast",
                bottom_panel: "panel.oss",
                right_panel: "panel.pipeline",
                prewarm: ["panel.oss", "qemu-system-x86_64", "panel.pipeline"],
                rationale: "Firmware and OSS drill: QEMU telemetry, AST and the OTA pipeline are promoted beside the workspace.",
            },
            Self::SecurityAndAudit => LayoutSeed {
                left: 21,
                right: 17,
                bottom: 28,
                left_panel: "panel.ast",
                bottom_panel: "panel.policy",
                right_panel: "panel.vcs",
                prewarm: ["panel.policy", "tensa-s", "panel.vcs"],
                rationale: "Audit posture: policy matrix, sentinel receipts and signed VCS evidence surround the editor.",
            },
            Self::MacroFederation => LayoutSeed {
                left: 18,
                right: 20,
                bottom: 24,
                left_panel: "panel.explorer",
                bottom_panel: "panel.artifacts",
                right_panel: "panel.mde",
                prewarm: ["panel.mde", "panel.artifacts", "compliance"],
                rationale: "Federation view: the MDE twin, artifacts and compliance evidence span peers without crowding focus.",
            },
            Self::DeepFlowFocus => LayoutSeed {
                left: 0,
                right: 0,
                bottom: 18,
                left_panel: "panel.ast",
                bottom_panel: "panel.terminal",
                right_panel: "panel.graph",
                prewarm: ["editor", "panel.terminal", "zen"],
                rationale: "Deep flow: every side panel yields to the editor and nothing interrupts active focus.",
            },
        }
    }
}

/// Private static description of one context's layout.
struct LayoutSeed {
    left: u8,
    right: u8,
    bottom: u8,
    left_panel: &'static str,
    bottom_panel: &'static str,
    right_panel: &'static str,
    prewarm: [&'static str; 3],
    rationale: &'static str,
}

/// A complete, replayable description of one desktop layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutMorphSpec {
    pub context: String,
    pub left_pct: u8,
    pub center_pct: u8,
    pub right_pct: u8,
    pub bottom_pct: u8,
    pub primary_left_panel: String,
    pub primary_bottom_panel: String,
    pub primary_right_panel: String,
    pub prewarm_targets: Vec<String>,
    pub rationale: String,
}

impl LayoutMorphSpec {
    /// The structural invariants every persisted morph must satisfy.
    fn is_valid(&self) -> bool {
        OperationalContext::from_str_opt(&self.context).is_some()
            && u16::from(self.left_pct) + u16::from(self.center_pct) + u16::from(self.right_pct)
                == 100
            && self.center_pct >= MIN_CENTER_PCT
            && self.bottom_pct <= 60
            && id(&self.primary_left_panel)
            && id(&self.primary_bottom_panel)
            && id(&self.primary_right_panel)
            && self.prewarm_targets.len() <= MAX_PREWARM
            && self
                .prewarm_targets
                .iter()
                .all(|target| text(target, MAX_PREWARM_LEN))
            && text(&self.rationale, MAX_RATIONALE_LEN)
    }
}

/// Fixed-point score of one context; no floating point anywhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextScore {
    pub context: String,
    /// Preference in `0..=1000` milli-units.
    pub weight_milli: u32,
    pub observations: u64,
    pub accepts: u64,
    pub rejects: u64,
}

/// The complete learned view of M at one authenticated journal head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorModelSnapshot {
    pub dominant_context: String,
    pub confidence_pct: u8,
    pub total_observations: u64,
    pub evolutions_applied: u64,
    pub evolutions_reverted: u64,
    pub anchor_mac: String,
    pub scores: Vec<ContextScore>,
    pub recommended_morph: LayoutMorphSpec,
    pub top_tools: Vec<String>,
    pub recent_intents: Vec<String>,
}

/// One applied (and possibly reverted) layout evolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvolutionRecord {
    pub evolution_id: String,
    pub context: String,
    pub previous_context: String,
    pub morph: LayoutMorphSpec,
    pub applied_epoch_ms: u64,
    pub reverted: bool,
    pub entry_mac: String,
}

/// Fail-closed engine error; codes mirror the sealed journal vocabulary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptiveEnvError(pub String);

impl AdaptiveEnvError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self(format!("{code}: {}", message.into()))
    }

    /// Leading machine code, e.g. `INTEGRITY_ERROR` or `INVALID_ARGUMENT`.
    pub fn code(&self) -> &str {
        self.0
            .split_once(':')
            .map_or(self.0.as_str(), |(code, _)| code)
    }
}

impl fmt::Display for AdaptiveEnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AdaptiveEnvError {}

impl From<Error> for AdaptiveEnvError {
    fn from(e: Error) -> Self {
        Self(format!("{}: {}", e.code, e.message))
    }
}

/// One retained observation, used only to derive tools and intents.
struct SignalRecord {
    kind: String,
    subject: String,
    epoch_ms: u64,
}

/// A durable two-phase evolution intent awaiting hook confirmation.
#[derive(Clone)]
enum PendingEvolution {
    Apply {
        record: EvolutionRecord,
        /// Durable marker set when the hook failed after the external ledger
        /// may have been mutated (or after its anchor became unverifiable).
        hook_failure: Option<String>,
    },
    Revert {
        evolution_id: String,
        hook_failure: Option<String>,
    },
}

/// Durable pending reconciliation view exposed to operators and reconcilers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingEvolutionReconciliation {
    /// `"apply"` or `"revert"`.
    pub action: String,
    pub evolution_id: String,
    /// Hook failure detail recorded when hook error left the external ledger
    /// outcome ambiguous; `None` when only confirmation persistence failed.
    pub hook_failure: Option<String>,
}

/// Authenticated accumulator for one context.
#[derive(Clone, Debug, Default)]
struct ContextWeight {
    weight_milli: u32,
    observations: u64,
    accepts: u64,
    rejects: u64,
}

/// The full reducer state: the three logical tables plus their counters.
#[derive(Default)]
struct OperatorModel {
    /// Logical table `operator_context_weights`.
    weights: BTreeMap<String, ContextWeight>,
    /// Logical table `operator_signals`, a bounded ring.
    signals: VecDeque<SignalRecord>,
    /// Logical table `operator_evolutions`, a bounded ring.
    evolutions: VecDeque<EvolutionRecord>,
    total_observations: u64,
    evolutions_applied: u64,
    evolutions_reverted: u64,
    /// At most one authenticated intent may be in flight.
    pending: Option<PendingEvolution>,
}

impl OperatorModel {
    fn weight_milli(&self, context: OperationalContext) -> u32 {
        self.weights
            .get(context.as_str())
            .map_or(0, |weight| weight.weight_milli)
    }

    /// Highest-weight context; ties break in [`OperationalContext::ALL`] order.
    fn dominant(&self) -> OperationalContext {
        let mut best = OperationalContext::SystemsKernel;
        let mut best_weight = 0;
        for context in OperationalContext::ALL {
            let weight = self.weight_milli(context);
            if weight > best_weight {
                best_weight = weight;
                best = context;
            }
        }
        best
    }

    fn confidence_pct(&self) -> u8 {
        let total: u32 = OperationalContext::ALL
            .iter()
            .map(|context| self.weight_milli(*context))
            .sum();
        if total == 0 {
            return 0;
        }
        let leader: u32 = OperationalContext::ALL
            .iter()
            .map(|context| self.weight_milli(*context))
            .max()
            .unwrap_or(0);
        u8::try_from(leader.saturating_mul(100) / total)
            .unwrap_or(100)
            .min(100)
    }

    /// Most frequent tools/paths in the retained window, ties by recency.
    fn top_tools(&self) -> Vec<String> {
        let mut counts: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
        for signal in &self.signals {
            if matches!(
                signal.kind.as_str(),
                "tool_run" | "file_open" | "panel_focus"
            ) {
                let entry = counts.entry(signal.subject.as_str()).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(1);
                entry.1 = signal.epoch_ms;
            }
        }
        let mut ranked: Vec<(&str, (u64, u64))> = counts.into_iter().collect();
        ranked.sort_by(|a, b| {
            b.1.0
                .cmp(&a.1.0)
                .then(b.1.1.cmp(&a.1.1))
                .then(a.0.cmp(b.0))
        });
        ranked
            .into_iter()
            .take(MAX_TOP_TOOLS)
            .map(|(name, _)| name.to_owned())
            .collect()
    }

    /// Latest distinct natural-language intents, newest first.
    fn recent_intents(&self) -> Vec<String> {
        let mut intents: Vec<String> = Vec::new();
        for signal in self.signals.iter().rev() {
            if signal.kind == "nls_intent" && !intents.iter().any(|i| i == &signal.subject) {
                intents.push(signal.subject.clone());
                if intents.len() == MAX_RECENT_INTENTS {
                    break;
                }
            }
        }
        intents
    }

    /// Fold one observation into the fixed-point model.
    fn record_signal(
        &mut self,
        context: OperationalContext,
        kind: &str,
        subject: &str,
        duration_ms: u64,
        epoch_ms: u64,
    ) {
        if self.signals.len() == SIGNAL_RING {
            self.signals.pop_front();
        }
        self.signals.push_back(SignalRecord {
            kind: kind.to_owned(),
            subject: subject.to_owned(),
            epoch_ms,
        });
        self.total_observations = self.total_observations.saturating_add(1);

        let duration_gain = u32::try_from(duration_ms / SIGNAL_DURATION_STEP_MS)
            .unwrap_or(u32::MAX)
            .min(SIGNAL_DURATION_GAIN_CAP);
        let gain = SIGNAL_BASE_GAIN.saturating_add(duration_gain);

        let name = context.as_str();
        self.weights.entry(name.to_owned()).or_default();
        for (context_name, weight) in &mut self.weights {
            if context_name.as_str() == name {
                weight.weight_milli =
                    weight.weight_milli.saturating_add(gain).min(WEIGHT_MAX);
                weight.observations = weight.observations.saturating_add(1);
            } else {
                weight.weight_milli =
                    weight.weight_milli.saturating_mul(OTHER_DECAY_PER_MILLE) / 1_000;
            }
        }
    }

    fn ensure_no_pending(&self) -> Result<(), Error> {
        if self.pending.is_some() {
            return Err(Error::integrity(
                "unresolved evolution intent requires reconciliation",
            ));
        }
        Ok(())
    }

    fn commit_evolution(&mut self, record: EvolutionRecord) -> Result<(), Error> {
        if self
            .evolutions
            .iter()
            .any(|existing| existing.evolution_id == record.evolution_id)
        {
            return Err(journal::blocked("evolution ID already recorded"));
        }
        if self.evolutions.len() == EVOLUTION_RING {
            self.evolutions.pop_front();
        }
        let weight = self.weights.entry(record.context.clone()).or_default();
        weight.accepts = weight.accepts.saturating_add(1);
        self.evolutions.push_back(record);
        self.evolutions_applied = self.evolutions_applied.saturating_add(1);
        Ok(())
    }

    fn commit_revert(&mut self, signer: &Signer, evolution_id: &str) -> Result<(), Error> {
        let position = self
            .evolutions
            .iter()
            .rposition(|record| record.evolution_id == evolution_id && !record.reverted)
            .ok_or_else(|| Error::integrity("missing pending revert target"))?;
        let mut record = self
            .evolutions
            .get(position)
            .cloned()
            .ok_or_else(|| Error::integrity("missing evolution record"))?;
        record.reverted = true;
        record.entry_mac = seal_evolution(signer, &record);
        self.evolutions[position] = record.clone();
        self.evolutions_reverted = self.evolutions_reverted.saturating_add(1);
        let weight = self.weights.entry(record.context).or_default();
        weight.weight_milli =
            weight.weight_milli.saturating_mul(REJECT_DECAY_PER_MILLE) / 1_000;
        weight.rejects = weight.rejects.saturating_add(1);
        Ok(())
    }

    /// Immutable projection used by every public read path.
    fn snapshot(&self, anchor_mac: String) -> OperatorModelSnapshot {
        let dominant = self.dominant();
        let top_tools = self.top_tools();
        OperatorModelSnapshot {
            dominant_context: dominant.as_str().to_owned(),
            confidence_pct: self.confidence_pct(),
            total_observations: self.total_observations,
            evolutions_applied: self.evolutions_applied,
            evolutions_reverted: self.evolutions_reverted,
            anchor_mac,
            scores: OperationalContext::ALL
                .iter()
                .map(|context| {
                    let weight = self.weights.get(context.as_str());
                    ContextScore {
                        context: context.as_str().to_owned(),
                        weight_milli: weight.map_or(0, |w| w.weight_milli),
                        observations: weight.map_or(0, |w| w.observations),
                        accepts: weight.map_or(0, |w| w.accepts),
                        rejects: weight.map_or(0, |w| w.rejects),
                    }
                })
                .collect(),
            recommended_morph: layout_for_context(dominant, &top_tools),
            top_tools,
            recent_intents: self.recent_intents(),
        }
    }
}

/// Seal one evolution record with the workspace- and machine-bound key.
fn seal_evolution(signer: &Signer, record: &EvolutionRecord) -> String {
    let left = record.morph.left_pct.to_string();
    let center = record.morph.center_pct.to_string();
    let right = record.morph.right_pct.to_string();
    let bottom = record.morph.bottom_pct.to_string();
    let prewarm = record.morph.prewarm_targets.join(",");
    signer.mac(
        b"wright-oss-adaptive-env-v5",
        &[
            record.evolution_id.as_bytes(),
            record.context.as_bytes(),
            record.previous_context.as_bytes(),
            left.as_bytes(),
            center.as_bytes(),
            right.as_bytes(),
            bottom.as_bytes(),
            record.morph.primary_left_panel.as_bytes(),
            record.morph.primary_bottom_panel.as_bytes(),
            record.morph.primary_right_panel.as_bytes(),
            prewarm.as_bytes(),
            record.morph.rationale.as_bytes(),
            &record.applied_epoch_ms.to_be_bytes(),
            &[u8::from(record.reverted)],
        ],
    )
}

fn valid_signal_kind(kind: &str) -> bool {
    kind.len() <= MAX_SIGNAL_KIND_LEN
        && kind
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && kind.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.')
        })
}

/// Map one signal onto the operating context it exercises.
///
/// Explicit drill kinds win first; otherwise the subject's markers are
/// matched from most specific (firmware, security, federation, focus) to the
/// neutral systems/editor default.
fn classify_signal(signal_kind: &str, subject: &str) -> OperationalContext {
    classify_signal_opt(signal_kind, subject).unwrap_or(OperationalContext::SystemsKernel)
}

/// Map an explicit context hint (an exact identifier or free operator words
/// such as "firmware audit") to a known context without guessing a default.
pub fn resolve_context_hint(raw: &str) -> Option<OperationalContext> {
    let trimmed = raw.trim();
    OperationalContext::from_str_opt(trimmed)
        .or_else(|| classify_signal_opt("context_hint", trimmed))
}

fn classify_signal_opt(signal_kind: &str, subject: &str) -> Option<OperationalContext> {
    match signal_kind {
        "firmware_drill" => return Some(OperationalContext::FirmwareAndOss),
        "security_audit" => return Some(OperationalContext::SecurityAndAudit),
        "mde_action" => return Some(OperationalContext::MacroFederation),
        _ => {}
    }
    let subject = subject.to_ascii_lowercase();
    let has = |needle: &str| subject.contains(needle);
    if has(".elf")
        || has("wros")
        || has("qemu")
        || has("firmware")
        || has("panel.oss")
        || has("uboot")
        || has("openocd")
    {
        return Some(OperationalContext::FirmwareAndOss);
    }
    if has("policy")
        || has("sentinel")
        || has("killswitch")
        || has("kill-switch")
        || has("audit")
        || has("tensa")
        || has("crowdsec")
        || has("decoy")
    {
        return Some(OperationalContext::SecurityAndAudit);
    }
    if has("twin")
        || has("federation")
        || has("compliance")
        || has("panel.mde")
        || has("artifact")
        || has("mde")
    {
        return Some(OperationalContext::MacroFederation);
    }
    if has("zen")
        || has("focus")
        || has("editor_long_session")
        || has("deepflow")
        || has("deep-flow")
    {
        return Some(OperationalContext::DeepFlowFocus);
    }
    None
}

fn parse_prewarm(raw: &str) -> Result<Vec<String>, Error> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut targets: Vec<String> = Vec::new();
    for item in raw.split(',') {
        if targets.len() == MAX_PREWARM
            || !text(item, MAX_PREWARM_LEN)
            || targets.iter().any(|target| target.as_str() == item)
        {
            return Err(invalid("invalid prewarm target list"));
        }
        targets.push(item.to_owned());
    }
    Ok(targets)
}

fn evolve_fields(
    evolution_id: &str,
    context: OperationalContext,
    previous: OperationalContext,
    morph: &LayoutMorphSpec,
    epoch_ms: u64,
) -> Vec<String> {
    vec![
        evolution_id.to_owned(),
        context.as_str().to_owned(),
        previous.as_str().to_owned(),
        morph.left_pct.to_string(),
        morph.center_pct.to_string(),
        morph.right_pct.to_string(),
        morph.bottom_pct.to_string(),
        morph.primary_left_panel.clone(),
        morph.primary_bottom_panel.clone(),
        morph.primary_right_panel.clone(),
        morph.prewarm_targets.join(","),
        morph.rationale.clone(),
        epoch_ms.to_string(),
    ]
}

fn evolution_id(
    context: OperationalContext,
    previous: OperationalContext,
    epoch_ms: u64,
    serial: u64,
    morph: &LayoutMorphSpec,
) -> String {
    let material = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        context.as_str(),
        previous.as_str(),
        epoch_ms,
        serial,
        morph.left_pct,
        morph.center_pct,
        morph.right_pct
    );
    let digest = blake3_hex(material.as_bytes());
    let short: String = digest.chars().take(16).collect();
    format!("evo-{serial}-{short}")
}

fn parse_evolution_record(signer: &Signer, fields: &[&str]) -> Result<EvolutionRecord, Error> {
    let [
        evolution_id,
        context,
        previous,
        left,
        center,
        right,
        bottom,
        left_panel,
        bottom_panel,
        right_panel,
        prewarm,
        rationale,
        epoch,
    ] = fields
    else {
        return Err(invalid("invalid evolution fields"));
    };
    if !id(evolution_id) {
        return Err(invalid("invalid evolution ID"));
    }
    let context = OperationalContext::from_str_opt(context)
        .ok_or_else(|| invalid("unknown operational context"))?;
    let previous_context = OperationalContext::from_str_opt(previous)
        .ok_or_else(|| invalid("unknown previous context"))?;
    let pct = |raw: &str| -> Result<u8, Error> {
        u8::try_from(number(raw)?).map_err(|_| invalid("layout percentage out of range"))
    };
    let morph = LayoutMorphSpec {
        context: context.as_str().to_owned(),
        left_pct: pct(left)?,
        center_pct: pct(center)?,
        right_pct: pct(right)?,
        bottom_pct: pct(bottom)?,
        primary_left_panel: (*left_panel).to_owned(),
        primary_bottom_panel: (*bottom_panel).to_owned(),
        primary_right_panel: (*right_panel).to_owned(),
        prewarm_targets: parse_prewarm(prewarm)?,
        rationale: (*rationale).to_owned(),
    };
    if !morph.is_valid() {
        return Err(invalid("invalid layout morph specification"));
    }
    let applied_epoch_ms = number(epoch)?;
    let mut record = EvolutionRecord {
        evolution_id: (*evolution_id).to_owned(),
        context: context.as_str().to_owned(),
        previous_context: previous_context.as_str().to_owned(),
        morph,
        applied_epoch_ms,
        reverted: false,
        entry_mac: String::new(),
    };
    record.entry_mac = seal_evolution(signer, &record);
    Ok(record)
}

fn restored_view(
    signer: &Signer,
    stored: &EvolutionRecord,
    top_tools: &[String],
) -> Result<EvolutionRecord, Error> {
    let restored = OperationalContext::from_str_opt(&stored.previous_context)
        .ok_or_else(|| Error::integrity("stored evolution has invalid previous context"))?;
    let mut view = stored.clone();
    view.context = stored.previous_context.clone();
    view.previous_context = stored.context.clone();
    view.morph = layout_for_context(restored, top_tools);
    view.reverted = true;
    view.entry_mac = seal_evolution(signer, &view);
    Ok(view)
}

impl Stream for OperatorModel {
    const NAME: &'static str = ADAPTIVE_ENV_STREAM;
    const LIMIT: u64 = JOURNAL_LIMIT;

    fn apply(
        &mut self,
        signer: &Signer,
        _seq: u64,
        kind: &str,
        fields: &[&str],
    ) -> Result<(), Error> {
        let resolves_or_annotates_pending = matches!(
            kind,
            "evolve_confirm"
                | "evolve_abort"
                | "evolve_hook_failed"
                | "revert_confirm"
                | "revert_abort"
                | "revert_hook_failed"
        );
        if self.pending.is_some() && !resolves_or_annotates_pending {
            return Err(Error::integrity(
                "unresolved evolution intent requires reconciliation",
            ));
        }
        match (kind, fields) {
            ("signal", [signal_kind, subject, duration, context, epoch]) => {
                if !valid_signal_kind(signal_kind) || !text(subject, MAX_SUBJECT_LEN) {
                    return Err(invalid("invalid operator signal fields"));
                }
                let duration_ms = number(duration)?;
                if duration_ms > MAX_DURATION_MS {
                    return Err(invalid("operator signal duration out of bounds"));
                }
                let context = OperationalContext::from_str_opt(context)
                    .ok_or_else(|| invalid("unknown operational context"))?;
                let epoch_ms = number(epoch)?;
                self.record_signal(context, signal_kind, subject, duration_ms, epoch_ms);
                Ok(())
            }
            ("evolve", fields) => {
                // Legacy authenticated journals (pre-v5) recorded only
                // (evolution_id, context, epoch_ms). Their entry MACs already
                // bind the exact legacy payload; reconstruct the deterministic
                // view from the authenticated context and retained signals.
                let record = if fields.len() == 13 {
                    parse_evolution_record(signer, fields)?
                } else if let [evolution_id, context, epoch] = fields {
                    if !id(evolution_id) {
                        return Err(invalid("invalid evolution ID"));
                    }
                    let context = OperationalContext::from_str_opt(context)
                        .ok_or_else(|| invalid("unknown operational context"))?;
                    let applied_epoch_ms = number(epoch)?;
                    let previous = self.dominant();
                    let morph = layout_for_context(context, &self.top_tools());
                    let mut record = EvolutionRecord {
                        evolution_id: (*evolution_id).to_owned(),
                        context: context.as_str().to_owned(),
                        previous_context: previous.as_str().to_owned(),
                        morph,
                        applied_epoch_ms,
                        reverted: false,
                        entry_mac: String::new(),
                    };
                    record.entry_mac = seal_evolution(signer, &record);
                    record
                } else {
                    return Err(invalid("invalid evolution fields"));
                };
                self.commit_evolution(record)
            }
            ("evolve_intent", fields) => {
                let record = parse_evolution_record(signer, fields)?;
                if self
                    .evolutions
                    .iter()
                    .any(|existing| existing.evolution_id == record.evolution_id)
                {
                    return Err(journal::blocked("evolution ID already recorded"));
                }
                self.pending = Some(PendingEvolution::Apply {
                    record,
                    hook_failure: None,
                });
                Ok(())
            }
            ("evolve_confirm", [evolution_id]) => {
                if !id(evolution_id) {
                    return Err(invalid("invalid evolution ID"));
                }
                let Some(PendingEvolution::Apply { record, .. }) = self.pending.take() else {
                    return Err(Error::integrity("missing pending evolve intent"));
                };
                if record.evolution_id != *evolution_id {
                    return Err(Error::integrity("mismatched evolve confirmation"));
                }
                self.commit_evolution(record)
            }
            ("evolve_abort", [evolution_id]) => {
                if !id(evolution_id) {
                    return Err(invalid("invalid evolution ID"));
                }
                match self.pending.take() {
                    Some(PendingEvolution::Apply { record, .. })
                        if record.evolution_id == *evolution_id =>
                    {
                        Ok(())
                    }
                    _ => Err(Error::integrity("missing matching evolve intent to abort")),
                }
            }
            ("evolve_hook_failed", [evolution_id, reason]) => {
                if !id(evolution_id) {
                    return Err(invalid("invalid evolution ID"));
                }
                if !text(reason, MAX_HOOK_FAILURE_LEN) {
                    return Err(invalid("invalid evolve hook failure detail"));
                }
                match self.pending.as_mut() {
                    Some(PendingEvolution::Apply {
                        record,
                        hook_failure,
                    }) if record.evolution_id == *evolution_id => {
                        if hook_failure.is_some() {
                            return Err(Error::integrity(
                                "evolve hook failure already recorded",
                            ));
                        }
                        *hook_failure = Some((*reason).to_owned());
                        Ok(())
                    }
                    _ => Err(Error::integrity(
                        "missing matching evolve intent for hook failure",
                    )),
                }
            }
            ("revert_intent", [evolution_id, epoch]) => {
                if !id(evolution_id) {
                    return Err(invalid("invalid evolution ID"));
                }
                let _reverted_epoch_ms = number(epoch)?;
                if !self
                    .evolutions
                    .iter()
                    .any(|record| record.evolution_id == *evolution_id && !record.reverted)
                {
                    return Err(Error::new(
                        "NOT_FOUND",
                        "no un-reverted evolution with that ID",
                    ));
                }
                self.pending = Some(PendingEvolution::Revert {
                    evolution_id: (*evolution_id).to_owned(),
                    hook_failure: None,
                });
                Ok(())
            }
            ("revert_confirm", [evolution_id]) => {
                if !id(evolution_id) {
                    return Err(invalid("invalid evolution ID"));
                }
                let Some(PendingEvolution::Revert {
                    evolution_id: pending_id,
                    ..
                }) = self.pending.take()
                else {
                    return Err(Error::integrity("missing pending revert intent"));
                };
                if pending_id != *evolution_id {
                    return Err(Error::integrity("mismatched revert confirmation"));
                }
                self.commit_revert(signer, evolution_id)
            }
            ("revert_abort", [evolution_id]) => {
                if !id(evolution_id) {
                    return Err(invalid("invalid evolution ID"));
                }
                match self.pending.take() {
                    Some(PendingEvolution::Revert {
                        evolution_id: pending_id,
                        ..
                    }) if pending_id == *evolution_id => Ok(()),
                    _ => Err(Error::integrity("missing matching revert intent to abort")),
                }
            }
            ("revert_hook_failed", [evolution_id, reason]) => {
                if !id(evolution_id) {
                    return Err(invalid("invalid evolution ID"));
                }
                if !text(reason, MAX_HOOK_FAILURE_LEN) {
                    return Err(invalid("invalid revert hook failure detail"));
                }
                match self.pending.as_mut() {
                    Some(PendingEvolution::Revert {
                        evolution_id: pending_id,
                        hook_failure,
                    }) if pending_id == *evolution_id => {
                        if hook_failure.is_some() {
                            return Err(Error::integrity(
                                "revert hook failure already recorded",
                            ));
                        }
                        *hook_failure = Some((*reason).to_owned());
                        Ok(())
                    }
                    _ => Err(Error::integrity(
                        "missing matching revert intent for hook failure",
                    )),
                }
            }
            ("revert", [evolution_id, epoch]) => {
                if !id(evolution_id) {
                    return Err(invalid("invalid evolution ID"));
                }
                let _reverted_epoch_ms = number(epoch)?;
                let position = self
                    .evolutions
                    .iter()
                    .rposition(|record| {
                        record.evolution_id == *evolution_id && !record.reverted
                    })
                    .ok_or_else(|| Error::new("NOT_FOUND", "no un-reverted evolution with that ID"))?;
                let mut record = self
                    .evolutions
                    .get(position)
                    .cloned()
                    .ok_or_else(|| Error::integrity("missing evolution record"))?;
                record.reverted = true;
                record.entry_mac = seal_evolution(signer, &record);
                self.evolutions[position] = record.clone();
                self.evolutions_reverted = self.evolutions_reverted.saturating_add(1);
                let weight = self.weights.entry(record.context).or_default();
                weight.weight_milli =
                    weight.weight_milli.saturating_mul(REJECT_DECAY_PER_MILLE) / 1_000;
                weight.rejects = weight.rejects.saturating_add(1);
                Ok(())
            }
            ("revert", [epoch]) => {
                // Legacy authenticated journals recorded only the revert epoch;
                // the target is the most recent un-reverted retained evolution.
                let _reverted_epoch_ms = number(epoch)?;
                let evolution_id = self
                    .evolutions
                    .iter()
                    .rev()
                    .find(|record| !record.reverted)
                    .map(|record| record.evolution_id.clone())
                    .ok_or_else(|| {
                        Error::new("NOT_FOUND", "no un-reverted evolution to revert")
                    })?;
                self.commit_revert(signer, &evolution_id)
            }
            _ => Err(invalid("unknown operator model event")),
        }
    }
}

fn bound_sides(left: u8, right: u8) -> (u8, u8) {
    let budget = 100u16 - u16::from(MIN_CENTER_PCT);
    let left = u16::from(left).min(budget);
    let right = u16::from(right).min(budget - left);
    (u8::try_from(left).unwrap_or(0), u8::try_from(right).unwrap_or(0))
}

/// Deterministic Golden-Ratio layout for a context.
///
/// The centre always keeps at least [`MIN_CENTER_PCT`]; prewarm targets are
/// the context's own defaults followed by the most-used tools, de-duplicated
/// and capped at three so nothing is warmed off the critical path twice.
pub fn layout_for_context(context: OperationalContext, top_tools: &[String]) -> LayoutMorphSpec {
    let seed = context.layout_seed();
    let (left_pct, right_pct) = bound_sides(seed.left, seed.right);
    let center_pct = 100u8
        .saturating_sub(left_pct)
        .saturating_sub(right_pct);
    let mut prewarm_targets: Vec<String> = Vec::with_capacity(MAX_PREWARM);
    for candidate in seed
        .prewarm
        .iter()
        .copied()
        .chain(top_tools.iter().map(String::as_str))
    {
        if prewarm_targets.len() == MAX_PREWARM {
            break;
        }
        if text(candidate, MAX_PREWARM_LEN)
            && !candidate.contains(',')
            && !prewarm_targets
                .iter()
                .any(|target| target.as_str() == candidate)
        {
            prewarm_targets.push(candidate.to_owned());
        }
    }
    LayoutMorphSpec {
        context: context.as_str().to_owned(),
        left_pct,
        center_pct,
        right_pct,
        bottom_pct: seed.bottom,
        primary_left_panel: seed.left_panel.to_owned(),
        primary_bottom_panel: seed.bottom_panel.to_owned(),
        primary_right_panel: seed.right_panel.to_owned(),
        prewarm_targets,
        rationale: seed.rationale.to_owned(),
    }
}

/// Explicitly provision the sealed operator-model store in `<workspace>/.wright`.
/// Runtime reads and writes never create this store implicitly.
pub fn initialize_operator_model_store(workspace_root: &Path) -> Result<(), AdaptiveEnvError> {
    crate::maia_ir::sealed::provision_journal_named(workspace_root, ADAPTIVE_ENV_STREAM)
        .map_err(AdaptiveEnvError::from)
}

/// Record one operator signal and return the refreshed authenticated model.
pub fn observe_signal(
    workspace_root: &Path,
    signal_kind: &str,
    subject: &str,
    duration_ms: u64,
) -> Result<OperatorModelSnapshot, AdaptiveEnvError> {
    if !valid_signal_kind(signal_kind) {
        return Err(AdaptiveEnvError::new(
            "INVALID_ARGUMENT",
            "signal_kind must be 1..=64 lowercase ASCII identifier bytes",
        ));
    }
    if !text(subject, MAX_SUBJECT_LEN) {
        return Err(AdaptiveEnvError::new(
            "INVALID_ARGUMENT",
            "subject must be trimmed, non-empty, control-free and at most 512 bytes",
        ));
    }
    if duration_ms > MAX_DURATION_MS {
        return Err(AdaptiveEnvError::new(
            "INVALID_ARGUMENT",
            "duration_ms exceeds one day",
        ));
    }
    let context = classify_signal(signal_kind, subject);
    Ok(journal::update::<OperatorModel, _>(workspace_root, |edit| {
        edit.state.ensure_no_pending()?;
        let epoch_ms = now()?.to_string();
        let duration = duration_ms.to_string();
        let (model, anchor) = edit.append(
            "signal",
            &[signal_kind, subject, &duration, context.as_str(), &epoch_ms],
        )?;
        Ok(model.snapshot(anchor))
    })?)
}

/// Read the current model without mutating it.
pub fn snapshot_model(
    workspace_root: &Path,
) -> Result<OperatorModelSnapshot, AdaptiveEnvError> {
    let (model, anchor) = journal::read::<OperatorModel>(workspace_root)?;
    model.ensure_no_pending()?;
    Ok(model.snapshot(anchor))
}

/// Fail closed before mutating the operator model if the execution ledger is
/// uninitialized or fails its anchor/MAC verification (for example after tamper).
/// Returns the verified ledger anchor so a hook error can be checked against it.
fn preflight_kinematic_ledger(workspace_root: &Path) -> Result<String, AdaptiveEnvError> {
    crate::oss_kinematics::list_kinematic_executions(workspace_root, 1)
        .map(|snapshot| snapshot.anchor_mac)
        .map_err(|e| AdaptiveEnvError(e.0))
}

fn hook_failure_detail(raw: &str) -> String {
    let collapsed: String = raw
        .chars()
        .map(|ch| if ch.is_control() || ch.is_whitespace() { ' ' } else { ch })
        .collect();
    let trimmed = collapsed.trim();
    let mut detail = if trimmed.is_empty() {
        "hook failed without detail".to_owned()
    } else {
        trimmed.to_owned()
    };
    if detail.len() > MAX_HOOK_FAILURE_LEN {
        let mut end = MAX_HOOK_FAILURE_LEN;
        while !detail.is_char_boundary(end) {
            end -= 1;
        }
        detail.truncate(end);
    }
    let detail = detail.trim_end().to_owned();
    if detail.is_empty() {
        "hook failed without detail".to_owned()
    } else {
        detail
    }
}

/// Resolve a hook error without assuming distributed atomicity.
///
/// If the verified external ledger anchor is unchanged, the durable abort event
/// can be appended safely. If the anchor changed or can no longer be verified,
/// the pending intent is retained and annotated with a durable hook-failure
/// marker so every read/write stays fail-closed until explicit reconciliation.
#[allow(clippy::too_many_arguments)]
fn reconcile_after_hook_failure(
    workspace_root: &Path,
    ledger_anchor_before: &str,
    action: &str,
    abort_event: &str,
    marker_event: &str,
    evolution_id: &str,
    original: Error,
) -> AdaptiveEnvError {
    let ledger_anchor_after =
        crate::oss_kinematics::list_kinematic_executions(workspace_root, 1)
            .map(|snapshot| snapshot.anchor_mac);
    let external_ledger_unchanged = matches!(
        ledger_anchor_after,
        Ok(ref anchor_after) if anchor_after.as_str() == ledger_anchor_before
    );
    if external_ledger_unchanged {
        return match journal::update::<OperatorModel, _>(workspace_root, |edit| {
            edit.append(abort_event, &[evolution_id])?;
            Ok(())
        }) {
            Ok(()) => AdaptiveEnvError::from(original),
            Err(abort_err) => AdaptiveEnvError::from(Error::integrity(format!(
                "{action} hook failed ({original}) and abort failed ({abort_err}); pending intent requires reconciliation"
            ))),
        };
    }
    let reason = hook_failure_detail(&original.to_string());
    let marker = journal::update::<OperatorModel, _>(workspace_root, |edit| {
        edit.append(marker_event, &[evolution_id, &reason])?;
        Ok(())
    });
    match marker {
        Ok(()) => AdaptiveEnvError::new(
            original.code,
            format!(
                "{}; {action} hook failed after the external ledger may have been mutated; durable pending intent requires explicit reconciliation via reconcile_pending_evolution",
                original.message
            ),
        ),
        Err(marker_err) => AdaptiveEnvError::from(Error::integrity(format!(
            "{action} hook failed ({original}) and reconciliation marker persistence failed ({marker_err}); durable pending intent remains and requires reconciliation"
        ))),
    }
}

fn hook_failure(raw: String) -> Error {
    let trimmed = raw.trim();
    let (code, message) = match trimmed.split_once(':') {
        Some((code, message)) if !code.trim().is_empty() => (code.trim(), message.trim()),
        _ => ("INTEGRITY_ERROR", trimmed),
    };
    let message = if message.is_empty() {
        trimmed.to_owned()
    } else {
        message.to_owned()
    };
    match code {
        "INTEGRITY_ERROR" => Error::integrity(message),
        "POLICY_BLOCKED" => Error::new("POLICY_BLOCKED", message),
        "INVALID_ARGUMENT" | "INVALID_INPUT" => Error::new("INVALID_ARGUMENT", message),
        "IO_ERROR" => Error::new("IO_ERROR", message),
        "LIMIT_EXCEEDED" => Error::new("LIMIT_EXCEEDED", message),
        _ => Error::integrity(trimmed),
    }
}

/// Apply a layout evolution for the dominant or an explicit context.
pub fn apply_evolution(
    workspace_root: &Path,
    explicit_context: Option<&str>,
) -> Result<EvolutionRecord, AdaptiveEnvError> {
    apply_evolution_with_hook(workspace_root, explicit_context, |_| Ok(()))
}

/// Apply a layout evolution using a durable two-phase intent/confirm protocol.
///
/// Phase 1 persists an `evolve_intent` journal event without changing visible
/// model state. Phase 2 invokes `hook`. Phase 3 persists `evolve_confirm`
/// when the hook succeeds.
///
/// Exact guarantees: the hook cannot run unless the intent is durable. On a hook
/// error, the kinematic ledger anchor is re-verified: if it is unchanged, a
/// durable `evolve_abort` is appended and the visible model state is unchanged
/// (although the authenticated journal anchor advances). If the external ledger
/// anchor changed or cannot be verified, a durable `evolve_hook_failed` marker
/// is recorded and the pending intent is retained, so reads and writes fail
/// closed with `INTEGRITY_ERROR` until explicit
/// [`reconcile_pending_evolution`] confirms or aborts it. If the confirmation
/// phase fails after hook success, the pending intent likewise fails closed
/// until explicit reconciliation.
///
/// This is not distributed atomic commit: after a hook error with a changed or
/// unverifiable external ledger, or a crash between hook success and confirming
/// phase 3, the external outcome is ambiguous and must be resolved explicitly by
/// the operator/reconciler. Mutations outside the kinematic ledger are not
/// observable here and must not be assumed to be rolled back.
pub fn apply_evolution_with_hook<F>(
    workspace_root: &Path,
    explicit_context: Option<&str>,
    hook: F,
) -> Result<EvolutionRecord, AdaptiveEnvError>
where
    F: FnOnce(&EvolutionRecord) -> Result<(), String>,
{
    let explicit = match explicit_context {
        Some(raw) => Some(OperationalContext::from_str_opt(raw).ok_or_else(|| {
            AdaptiveEnvError::new(
                "INVALID_ARGUMENT",
                format!("unknown operational context '{raw}'"),
            )
        })?),
        None => None,
    };
    let ledger_anchor_before = preflight_kinematic_ledger(workspace_root)?;
    let record = journal::update::<OperatorModel, _>(workspace_root, |edit| {
        edit.state.ensure_no_pending()?;
        let previous = edit.state.dominant();
        let chosen = explicit.unwrap_or(previous);
        let morph = layout_for_context(chosen, &edit.state.top_tools());
        let epoch_ms = now()?;
        let serial = edit.state.evolutions_applied.saturating_add(1);
        let evolution_id = evolution_id(chosen, previous, epoch_ms, serial, &morph);
        let fields = evolve_fields(&evolution_id, chosen, previous, &morph, epoch_ms);
        let refs: Vec<&str> = fields.iter().map(String::as_str).collect();
        let (model, _) = edit.append("evolve_intent", &refs)?;
        match model.pending {
            Some(PendingEvolution::Apply { record, .. }) => Ok(record),
            _ => Err(Error::integrity("missing staged evolve intent")),
        }
    })?;
    if let Err(raw) = hook(&record) {
        let original = hook_failure(raw);
        return Err(reconcile_after_hook_failure(
            workspace_root,
            &ledger_anchor_before,
            "apply",
            "evolve_abort",
            "evolve_hook_failed",
            &record.evolution_id,
            original,
        ));
    }
    let id = record.evolution_id.clone();
    match journal::update::<OperatorModel, _>(workspace_root, |edit| {
        let (_, _) = edit.append("evolve_confirm", &[&id])?;
        Ok(())
    }) {
        Ok(()) => Ok(record),
        Err(err) => {
            if let Ok((model, _)) = journal::read::<OperatorModel>(workspace_root)
                && model.pending.is_none()
                && model
                    .evolutions
                    .iter()
                    .any(|existing| existing.evolution_id == record.evolution_id)
            {
                return Ok(record);
            }
            Err(AdaptiveEnvError::from(err))
        }
    }
}

/// Revert the most recent un-reverted evolution.
///
/// The rejected context keeps only 75% of its weight and gains one `reject`,
/// so the correction genuinely teaches the model. The returned record is the
/// restored view: `context` is the prior context, `previous_context` is the
/// reverted one, and `morph` is the restored layout.
pub fn revert_last_evolution(
    workspace_root: &Path,
) -> Result<EvolutionRecord, AdaptiveEnvError> {
    revert_last_evolution_with_hook(workspace_root, |_| Ok(()))
}

/// Revert the most recent un-reverted evolution using the same durable
/// two-phase intent/confirm protocol as [`apply_evolution_with_hook`].
///
/// A hook error with a verified-unchanged kinematic ledger anchor is followed
/// by a durable `revert_abort`, leaving the evolution un-reverted and no weight
/// decay or `reject` counter applied. A hook error whose external ledger anchor
/// changed or cannot be verified records a durable `revert_hook_failed` marker
/// and retains the pending intent, so reads/writes fail closed until explicit
/// [`reconcile_pending_evolution`]. If confirmation fails after hook success,
/// the pending intent fails closed for explicit reconciliation; crash-window
/// outcome ambiguity is the same as for apply and is resolved explicitly, never
/// silently. This is not distributed atomic commit.
pub fn revert_last_evolution_with_hook<F>(
    workspace_root: &Path,
    hook: F,
) -> Result<EvolutionRecord, AdaptiveEnvError>
where
    F: FnOnce(&EvolutionRecord) -> Result<(), String>,
{
    let ledger_anchor_before = preflight_kinematic_ledger(workspace_root)?;
    let (evolution_id, view) = journal::update::<OperatorModel, _>(workspace_root, |edit| {
        edit.state.ensure_no_pending()?;
        let stored = edit
            .state
            .evolutions
            .iter()
            .rev()
            .find(|record| !record.reverted)
            .cloned()
            .ok_or_else(|| Error::new("NOT_FOUND", "no applied evolution to revert"))?;
        let view = restored_view(edit.signer, &stored, &edit.state.top_tools())?;
        let epoch_ms = now()?.to_string();
        let (_, _) = edit.append("revert_intent", &[&stored.evolution_id, &epoch_ms])?;
        Ok((stored.evolution_id, view))
    })?;
    if let Err(raw) = hook(&view) {
        let original = hook_failure(raw);
        return Err(reconcile_after_hook_failure(
            workspace_root,
            &ledger_anchor_before,
            "revert",
            "revert_abort",
            "revert_hook_failed",
            &evolution_id,
            original,
        ));
    }
    match journal::update::<OperatorModel, _>(workspace_root, |edit| {
        let (_, _) = edit.append("revert_confirm", &[&evolution_id])?;
        Ok(())
    }) {
        Ok(()) => Ok(view),
        Err(err) => {
            if let Ok((model, _)) = journal::read::<OperatorModel>(workspace_root)
                && model.pending.is_none()
                && model
                    .evolutions
                    .iter()
                    .any(|record| record.evolution_id == evolution_id && record.reverted)
            {
                return Ok(view);
            }
            Err(AdaptiveEnvError::from(err))
        }
    }
}

/// Explicitly confirm (`confirm = true`) or abort (`confirm = false`) a durable
/// pending evolution intent after a hook error with possible external ledger
/// mutation, a crash, or a failed confirmation phase. The caller must inspect
/// the external durable store and choose the outcome that matches it; this
/// function never guesses, never re-runs the original hook, and never rolls back
/// or mutates the external ledger.
pub fn reconcile_pending_evolution(
    workspace_root: &Path,
    confirm: bool,
) -> Result<(), AdaptiveEnvError> {
    let _ledger_anchor_before = preflight_kinematic_ledger(workspace_root)?;
    Ok(journal::update::<OperatorModel, _>(workspace_root, |edit| {
        let pending = edit.state.pending.clone().ok_or_else(|| {
            Error::new("NOT_FOUND", "no pending evolution intent to reconcile")
        })?;
        match (pending, confirm) {
            (PendingEvolution::Apply { record, .. }, true) => {
                let id = record.evolution_id;
                edit.append("evolve_confirm", &[&id])?;
                Ok(())
            }
            (PendingEvolution::Apply { record, .. }, false) => {
                let id = record.evolution_id;
                edit.append("evolve_abort", &[&id])?;
                Ok(())
            }
            (PendingEvolution::Revert { evolution_id, .. }, true) => {
                edit.append("revert_confirm", &[&evolution_id])?;
                Ok(())
            }
            (PendingEvolution::Revert { evolution_id, .. }, false) => {
                edit.append("revert_abort", &[&evolution_id])?;
                Ok(())
            }
        }
    })?)
}

/// Read the durable pending reconciliation marker, if any, without mutating or
/// resolving it. Reads fail closed on a tampered or uninitialized store; this
/// query exists so an operator can inspect why normal reads/writes are blocked.
pub fn pending_evolution_reconciliation(
    workspace_root: &Path,
) -> Result<Option<PendingEvolutionReconciliation>, AdaptiveEnvError> {
    let (model, _) = journal::read::<OperatorModel>(workspace_root)?;
    Ok(model.pending.map(|pending| match pending {
        PendingEvolution::Apply {
            record,
            hook_failure,
        } => PendingEvolutionReconciliation {
            action: "apply".to_owned(),
            evolution_id: record.evolution_id,
            hook_failure,
        },
        PendingEvolution::Revert {
            evolution_id,
            hook_failure,
        } => PendingEvolutionReconciliation {
            action: "revert".to_owned(),
            evolution_id,
            hook_failure,
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maia_ir::sealed::scratch;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn score(snapshot: &OperatorModelSnapshot, context: &str) -> ContextScore {
        snapshot
            .scores
            .iter()
            .find(|score| score.context == context)
            .cloned()
            .expect("context score present")
    }

    fn init_model(root: &Path) {
        initialize_operator_model_store(root).expect("provision operator model store");
    }

    fn init_all(root: &Path) {
        init_model(root);
        crate::maia_ir::sealed::provision_journal_named(root, "oss_kinematics")
            .expect("provision kinematic ledger");
    }

    #[test]
    fn firmware_drill_signals_converge_to_firmware_and_oss() {
        let root = scratch();
        init_model(&root);
        let mut last = None;
        for index in 0..12 {
            let subject = if index % 2 == 0 {
                "wright-oss.elf"
            } else {
                "qemu-system-x86_64"
            };
            last = Some(
                observe_signal(&root, "firmware_drill", subject, 1_500)
                    .expect("observe firmware drill"),
            );
        }
        let snapshot = last.expect("signals observed");
        assert_eq!(
            snapshot.dominant_context,
            OperationalContext::FirmwareAndOss.as_str()
        );
        assert_eq!(snapshot.total_observations, 12);
        assert!(snapshot.confidence_pct >= 50);
        let firmware = score(&snapshot, "FirmwareAndOss");
        assert_eq!(firmware.observations, 12);
        assert!(firmware.weight_milli > 0 && firmware.weight_milli <= WEIGHT_MAX);
        assert_eq!(snapshot.recommended_morph.context, "FirmwareAndOss");
        assert!(snapshot.recommended_morph.center_pct >= MIN_CENTER_PCT);
        assert_eq!(
            snapshot.recommended_morph.prewarm_targets[0],
            "panel.oss"
        );
    }

    #[test]
    fn sentinel_policy_signals_shift_dominant_context_to_security() {
        let root = scratch();
        init_model(&root);
        for _ in 0..12 {
            observe_signal(&root, "firmware_drill", "qemu.elf", 800).expect("seed firmware");
        }
        let before = snapshot_model(&root).expect("before");
        assert_eq!(
            before.dominant_context,
            OperationalContext::FirmwareAndOss.as_str()
        );
        for _ in 0..12 {
            observe_signal(&root, "security_audit", "sentinel.policy", 800)
                .expect("observe audit");
        }
        let after = snapshot_model(&root).expect("after");
        assert_eq!(
            after.dominant_context,
            OperationalContext::SecurityAndAudit.as_str()
        );
        assert!(score(&after, "SecurityAndAudit").weight_milli > score(&after, "FirmwareAndOss").weight_milli);
    }

    #[test]
    fn apply_then_revert_restores_prior_context_and_decays_rejected_weight() {
        let root = scratch();
        init_all(&root);
        for _ in 0..6 {
            observe_signal(&root, "firmware_drill", "wros.elf", 1_000).expect("firmware");
        }
        for _ in 0..3 {
            observe_signal(&root, "nls_intent", "zen focus", 500).expect("focus");
        }
        let before = snapshot_model(&root).expect("before apply");
        assert_eq!(
            before.dominant_context,
            OperationalContext::FirmwareAndOss.as_str()
        );
        let focus_before = score(&before, "DeepFlowFocus").weight_milli;
        let applied = apply_evolution(&root, Some("DeepFlowFocus")).expect("apply override");
        assert_eq!(applied.context, "DeepFlowFocus");
        assert_eq!(applied.previous_context, "FirmwareAndOss");
        assert!(!applied.reverted);
        assert!(applied.morph.center_pct >= MIN_CENTER_PCT);

        let after_apply = snapshot_model(&root).expect("after apply");
        assert_eq!(after_apply.evolutions_applied, 1);
        assert_eq!(score(&after_apply, "DeepFlowFocus").accepts, 1);
        assert_eq!(score(&after_apply, "DeepFlowFocus").weight_milli, focus_before);

        let reverted = revert_last_evolution(&root).expect("revert");
        assert!(reverted.reverted);
        assert_eq!(reverted.context, "FirmwareAndOss");
        assert_eq!(reverted.previous_context, "DeepFlowFocus");
        assert_eq!(reverted.morph.context, "FirmwareAndOss");
        assert!(reverted.morph.center_pct >= MIN_CENTER_PCT);

        let after_revert = snapshot_model(&root).expect("after revert");
        assert_eq!(after_revert.evolutions_reverted, 1);
        let focus_after = score(&after_revert, "DeepFlowFocus");
        assert_eq!(
            focus_after.weight_milli,
            focus_before.saturating_mul(REJECT_DECAY_PER_MILLE) / 1_000
        );
        assert_eq!(focus_after.rejects, 1);

        assert!(revert_last_evolution(&root).is_err());
    }

    #[test]
    fn explicit_override_morphs_and_respects_center_floor() {
        let root = scratch();
        init_all(&root);
        let record = apply_evolution(&root, Some("SecurityAndAudit")).expect("explicit morph");
        assert_eq!(record.context, "SecurityAndAudit");
        assert_eq!(record.previous_context, "SystemsKernel");
        assert!(record.morph.center_pct >= MIN_CENTER_PCT);
        assert_eq!(
            u16::from(record.morph.left_pct)
                + u16::from(record.morph.center_pct)
                + u16::from(record.morph.right_pct),
            100
        );
        assert!(!record.entry_mac.is_empty());

        let err = apply_evolution(&root, Some("NotAContext")).expect_err("invalid context");
        assert_eq!(err.code(), "INVALID_ARGUMENT");

        for context in OperationalContext::ALL {
            let spec = layout_for_context(context, &["cargo".to_owned()]);
            assert_eq!(spec.context, context.as_str());
            assert!(spec.center_pct >= MIN_CENTER_PCT);
            assert_eq!(
                u16::from(spec.left_pct) + u16::from(spec.center_pct) + u16::from(spec.right_pct),
                100
            );
            assert!((18..=34).contains(&spec.bottom_pct));
            assert!(!spec.prewarm_targets.is_empty());
            assert!(spec.prewarm_targets.len() <= MAX_PREWARM);
            assert!(spec.rationale.len() <= MAX_RATIONALE_LEN);
        }
        assert_eq!(
            layout_for_context(OperationalContext::DeepFlowFocus, &[]).center_pct,
            100
        );
    }

    #[test]
    fn tampered_sqlite_row_fails_closed() {
        let root = scratch();
        init_model(&root);
        observe_signal(&root, "file_open", "src/lib.rs", 250).expect("seed signal");
        let db = rusqlite::Connection::open(root.join(".wright/oss_operator_model.db"))
            .expect("open sealed db");
        assert_eq!(
            db.execute("UPDATE events SET entry_mac='corrupt' WHERE seq=1", [])
                .expect("tamper row"),
            1
        );
        drop(db);
        let err = snapshot_model(&root).expect_err("tamper must fail closed");
        assert_eq!(err.code(), "INTEGRITY_ERROR");
    }

    #[test]
    fn cross_workspace_transplant_fails_closed() {
        let workspace_a = scratch();
        let workspace_b = scratch();
        init_model(&workspace_a);
        init_model(&workspace_b);
        observe_signal(&workspace_a, "firmware_drill", "qemu.elf", 1_000).expect("seed A");
        let target_dir = workspace_b.join(".wright");
        for name in ["oss_operator_model.db", "oss_operator_model.anchor"] {
            let destination = target_dir.join(name);
            fs::copy(workspace_a.join(".wright").join(name), &destination).expect("copy state");
            fs::set_permissions(&destination, fs::Permissions::from_mode(0o600))
                .expect("private file");
        }
        let err = snapshot_model(&workspace_b).expect_err("transplant must fail closed");
        assert_eq!(err.code(), "INTEGRITY_ERROR");
    }

    #[test]
    fn rejects_invalid_signal_kinds_and_oversized_payloads() {
        let root = scratch();
        assert!(observe_signal(&root, "", "src/lib.rs", 10).is_err());
        assert!(observe_signal(&root, "File Open", "src/lib.rs", 10).is_err());
        assert!(observe_signal(&root, "file_open", "", 10).is_err());
        assert!(observe_signal(&root, "file_open", "bad\nsubject", 10).is_err());
        assert!(
            observe_signal(&root, "file_open", &"a".repeat(MAX_SUBJECT_LEN + 1), 10).is_err()
        );
        assert!(
            observe_signal(&root, &"a".repeat(MAX_SIGNAL_KIND_LEN + 1), "src/lib.rs", 10).is_err()
        );
        assert!(observe_signal(&root, "file_open", "src/lib.rs", MAX_DURATION_MS + 1).is_err());
        assert!(!root.join(".wright").exists());
        assert_eq!(
            snapshot_model(&root)
                .expect_err("uninitialized store must fail closed")
                .code(),
            "INTEGRITY_ERROR"
        );
        assert!(!root.join(".wright").exists());
        init_model(&root);
        let snapshot = snapshot_model(&root).expect("empty snapshot");
        assert_eq!(snapshot.total_observations, 0);
    }

    #[test]
    fn missing_operator_model_store_fails_closed_without_recreation() {
        let root = scratch();
        assert_eq!(
            snapshot_model(&root)
                .expect_err("uninitialized read")
                .code(),
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            observe_signal(&root, "file_open", "src/lib.rs", 10)
                .expect_err("uninitialized write")
                .code(),
            "INTEGRITY_ERROR"
        );
        assert!(!root.join(".wright").exists());

        init_model(&root);
        observe_signal(&root, "file_open", "src/lib.rs", 10).expect("seed signal");
        let dir = root.join(".wright");
        let held_dir = scratch();
        fs::rename(&dir, held_dir.join(".wright")).expect("remove all state");
        assert_eq!(
            snapshot_model(&root)
                .expect_err("deleted .wright read")
                .code(),
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            observe_signal(&root, "file_open", "src/lib.rs", 10)
                .expect_err("deleted .wright write")
                .code(),
            "INTEGRITY_ERROR"
        );
        assert!(!dir.exists());
        fs::rename(held_dir.join(".wright"), &dir).expect("restore .wright");

        let held_files = scratch();
        let mut moved = Vec::new();
        for entry in fs::read_dir(&dir).expect("read .wright") {
            let entry = entry.expect("dir entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            fs::rename(dir.join(&name), held_files.join(&name)).expect("move runtime file");
            moved.push(name);
        }
        assert!(!moved.is_empty());
        assert_eq!(
            snapshot_model(&root)
                .expect_err("missing all files read")
                .code(),
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            observe_signal(&root, "file_open", "src/lib.rs", 10)
                .expect_err("missing all files write")
                .code(),
            "INTEGRITY_ERROR"
        );
        assert_eq!(fs::read_dir(&dir).expect("empty dir").count(), 0);
        for name in &moved {
            fs::rename(held_files.join(name), dir.join(name)).expect("restore runtime file");
        }
        assert!(snapshot_model(&root).is_ok());

        let marker = dir.join("oss_operator_model.initialized");
        fs::rename(&marker, held_files.join("marker")).expect("remove marker");
        assert_eq!(
            snapshot_model(&root)
                .expect_err("missing provisioning marker")
                .code(),
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            observe_signal(&root, "file_open", "src/lib.rs", 10)
                .expect_err("write without provisioning marker")
                .code(),
            "INTEGRITY_ERROR"
        );
        assert!(!marker.exists());
        // Re-provisioning is explicit. It cannot silently recreate state.
        initialize_operator_model_store(&root).expect("explicit recovery");
        assert!(snapshot_model(&root).is_ok());
    }

    #[test]
    fn signal_and_evolution_rings_stay_bounded() {
        let root = scratch();
        init_all(&root);
        for _ in 0..(SIGNAL_RING + 8) {
            observe_signal(&root, "tool_run", "cargo check", 100).expect("signal");
        }
        for index in 0..(EVOLUTION_RING + 4) {
            let context = if index % 2 == 0 {
                "SystemsKernel"
            } else {
                "FirmwareAndOss"
            };
            apply_evolution(&root, Some(context)).expect("evolve");
        }
        let (model, _) = journal::read::<OperatorModel>(&root).expect("read model");
        assert_eq!(model.signals.len(), SIGNAL_RING);
        assert_eq!(model.evolutions.len(), EVOLUTION_RING);
        assert_eq!(
            model.total_observations,
            u64::try_from(SIGNAL_RING + 8).expect("bounded")
        );
        assert_eq!(
            model.evolutions_applied,
            u64::try_from(EVOLUTION_RING + 4).expect("bounded")
        );
    }

    #[test]
    fn context_hints_resolve_exact_names_and_operator_words() {
        assert_eq!(
            resolve_context_hint("FirmwareAndOss"),
            Some(OperationalContext::FirmwareAndOss)
        );
        assert_eq!(
            resolve_context_hint("firmware audit"),
            Some(OperationalContext::FirmwareAndOss)
        );
        assert_eq!(
            resolve_context_hint("deep flow focus"),
            Some(OperationalContext::DeepFlowFocus)
        );
        // Unknown text never guesses a default context.
        assert_eq!(resolve_context_hint("zzzz not a context"), None);
    }
}

#[cfg(test)]
mod ledger_hook_tests {
    use super::*;
    use crate::maia_ir::sealed::scratch;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn init_model(root: &Path) {
        initialize_operator_model_store(root).expect("provision operator model store");
    }

    fn init_all(root: &Path) {
        initialize_operator_model_store(root).expect("provision operator model store");
        crate::maia_ir::sealed::provision_journal_named(root, "oss_kinematics")
            .expect("provision kinematic ledger");
    }

    fn assert_same_visible_model(
        after: &OperatorModelSnapshot,
        before: &OperatorModelSnapshot,
    ) {
        assert_eq!(after.dominant_context, before.dominant_context);
        assert_eq!(after.confidence_pct, before.confidence_pct);
        assert_eq!(after.total_observations, before.total_observations);
        assert_eq!(after.evolutions_applied, before.evolutions_applied);
        assert_eq!(after.evolutions_reverted, before.evolutions_reverted);
        assert_eq!(after.scores, before.scores);
        assert_eq!(after.recommended_morph, before.recommended_morph);
        assert_eq!(after.top_tools, before.top_tools);
        assert_eq!(after.recent_intents, before.recent_intents);
    }

    #[test]
    fn failed_ledger_hook_with_unchanged_ledger_aborts_after_verification() {
        let root = scratch();
        init_all(&root);
        observe_signal(&root, "firmware_drill", "qemu.elf", 800).expect("seed signal");
        let before = snapshot_model(&root).expect("before");
        let err = apply_evolution_with_hook(&root, Some("SecurityAndAudit"), |_evo| {
            Err("INTEGRITY_ERROR: journal sequence, bound or MAC mismatch".to_string())
        })
        .expect_err("failed ledger hook must abort evolve");
        assert_eq!(err.code(), "INTEGRITY_ERROR", "{err:?}");
        let after = snapshot_model(&root).expect("after");
        assert_same_visible_model(&after, &before);
        assert_eq!(after.evolutions_applied, before.evolutions_applied);
        assert_ne!(
            after.anchor_mac, before.anchor_mac,
            "intent and abort events are journaled, but visible model is unchanged"
        );
        let (model, _) = journal::read::<OperatorModel>(&root).expect("read model");
        assert!(model.pending.is_none(), "failed hook must clear pending intent");
        assert!(model.evolutions.is_empty(), "no evolution record may be persisted");
        assert_eq!(score_accepts(&after, "SecurityAndAudit"), 0);
    }

    #[test]
    fn successful_ledger_hook_receives_record_and_commits_once() {
        let root = scratch();
        init_all(&root);
        observe_signal(&root, "firmware_drill", "qemu.elf", 800).expect("seed signal");
        let mut seen = None;
        let record = apply_evolution_with_hook(&root, Some("SecurityAndAudit"), |evo| {
            seen = Some(evo.clone());
            Ok(())
        })
        .expect("hook success");
        assert_eq!(seen.as_ref(), Some(&record));
        let snap = snapshot_model(&root).expect("snapshot");
        assert_eq!(snap.evolutions_applied, 1);
        assert_eq!(score_accepts(&snap, "SecurityAndAudit"), 1);
        let (model, _) = journal::read::<OperatorModel>(&root).expect("read model");
        assert!(model.pending.is_none());
        assert_eq!(model.evolutions.len(), 1);
        assert_eq!(model.evolutions[0], record);
    }

    #[test]
    fn failed_revert_hook_with_unchanged_ledger_aborts_after_verification() {
        let root = scratch();
        init_all(&root);
        observe_signal(&root, "firmware_drill", "qemu.elf", 800).expect("seed signal");
        let applied = apply_evolution(&root, Some("SecurityAndAudit")).expect("apply");
        let before = snapshot_model(&root).expect("before revert");
        let err = revert_last_evolution_with_hook(&root, |_rev| {
            Err("INTEGRITY_ERROR: database differs from its external anchor".to_string())
        })
        .expect_err("failed ledger hook must abort revert");
        assert_eq!(err.code(), "INTEGRITY_ERROR", "{err:?}");
        let after = snapshot_model(&root).expect("after");
        assert_same_visible_model(&after, &before);
        assert_eq!(after.evolutions_reverted, 0);
        assert_ne!(after.anchor_mac, before.anchor_mac);
        let (model, _) = journal::read::<OperatorModel>(&root).expect("read model");
        assert!(model.pending.is_none(), "failed hook must clear pending intent");
        assert_eq!(model.evolutions.len(), 1);
        assert_eq!(model.evolutions[0], applied);
        assert!(!model.evolutions[0].reverted);
        assert_eq!(model.evolutions_reverted, 0);

        // A later successful hook still reverts cleanly.
        let mut seen = None;
        let reverted = revert_last_evolution_with_hook(&root, |rev| {
            seen = Some(rev.clone());
            Ok(())
        })
        .expect("successful revert");
        assert_eq!(seen.as_ref(), Some(&reverted));
        let final_snap = snapshot_model(&root).expect("final");
        assert_eq!(final_snap.evolutions_reverted, 1);
        assert_eq!(score_rejects(&final_snap, "SecurityAndAudit"), 1);
    }

    #[test]
    fn hook_error_after_partial_ledger_mutation_survives_restart_and_confirm_reconciles() {
        let root = scratch();
        init_all(&root);
        observe_signal(&root, "firmware_drill", "qemu.elf", 800).expect("seed signal");
        let before = snapshot_model(&root).expect("before");
        let err = apply_evolution_with_hook(&root, Some("SecurityAndAudit"), |evo| {
            crate::oss_kinematics::record_kinematic_execution(
                &root,
                "workspace.evolve_layout",
                "Workspace",
                "operator",
                true,
                &evo.previous_context,
                &evo.context,
                "APPLIED",
                "partial external ledger mutation before hook failure",
            )
            .expect("mutate external ledger before failing");
            Err("INTEGRITY_ERROR: simulated post-mutation hook failure".to_string())
        })
        .expect_err("hook failure must surface");
        assert_eq!(err.code(), "INTEGRITY_ERROR", "{err:?}");
        assert!(err.0.contains("reconciliation"), "{err:?}");

        let ledger = crate::oss_kinematics::list_kinematic_executions(&root, 10)
            .expect("external ledger remains readable");
        assert_eq!(ledger.total_executions, 1);
        assert_eq!(ledger.records[0].status, "APPLIED");

        // Simulate restart: explicit provisioning verification and a fresh
        // replay both observe the durable pending marker and fail closed.
        initialize_operator_model_store(&root).expect("verified restart reopen");
        assert_eq!(
            snapshot_model(&root)
                .expect_err("pending apply blocks reads after restart")
                .code(),
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            observe_signal(&root, "file_open", "src/lib.rs", 10)
                .expect_err("pending apply blocks writes after restart")
                .code(),
            "INTEGRITY_ERROR"
        );
        let pending = pending_evolution_reconciliation(&root)
            .expect("read pending reconciliation marker")
            .expect("pending marker survives restart");
        assert_eq!(pending.action, "apply");
        assert!(pending
            .hook_failure
            .as_deref()
            .is_some_and(|detail| detail.contains("simulated post-mutation hook failure")));
        let (model, _) = journal::read::<OperatorModel>(&root).expect("replay model");
        assert!(model.evolutions.is_empty());
        assert_eq!(model.evolutions_applied, 0);

        // Operator aligns the model with the durable external APPLIED entry.
        reconcile_pending_evolution(&root, true).expect("confirm pending apply");
        let after = snapshot_model(&root).expect("after reconciliation");
        assert_eq!(after.evolutions_applied, before.evolutions_applied + 1);
        assert_eq!(score_accepts(&after, "SecurityAndAudit"), 1);
        assert!(
            pending_evolution_reconciliation(&root)
                .expect("read reconciliation state")
                .is_none()
        );
        let ledger_after = crate::oss_kinematics::list_kinematic_executions(&root, 10)
            .expect("external ledger after reconciliation");
        assert_eq!(ledger_after.total_executions, 1);
        assert_eq!(ledger_after.records[0].status, "APPLIED");
    }

    #[test]
    fn revert_hook_error_after_partial_ledger_mutation_survives_restart_and_confirm_reconciles() {
        let root = scratch();
        init_all(&root);
        observe_signal(&root, "firmware_drill", "qemu.elf", 800).expect("seed signal");
        let applied = apply_evolution(&root, Some("SecurityAndAudit")).expect("apply");
        let before = snapshot_model(&root).expect("before revert");
        assert_eq!(before.evolutions_reverted, 0);
        let err = revert_last_evolution_with_hook(&root, |rev| {
            crate::oss_kinematics::record_kinematic_execution(
                &root,
                "workspace.restore_layout",
                "Workspace",
                "operator",
                true,
                &rev.context,
                &rev.morph.context,
                "ROLLED_BACK",
                "partial external ledger revert before hook failure",
            )
            .expect("mutate external ledger before failing revert");
            Err("IO_ERROR: simulated post-mutation revert failure".to_string())
        })
        .expect_err("revert hook failure must surface");
        assert_eq!(err.code(), "IO_ERROR", "{err:?}");
        assert!(err.0.contains("reconciliation"), "{err:?}");
        let ledger = crate::oss_kinematics::list_kinematic_executions(&root, 10)
            .expect("external ledger remains readable");
        assert_eq!(ledger.total_executions, 1);
        assert_eq!(ledger.records[0].status, "ROLLED_BACK");

        initialize_operator_model_store(&root).expect("verified restart reopen");
        assert_eq!(
            snapshot_model(&root)
                .expect_err("pending revert blocks reads after restart")
                .code(),
            "INTEGRITY_ERROR"
        );
        let pending = pending_evolution_reconciliation(&root)
            .expect("read pending reconciliation marker")
            .expect("pending revert marker survives restart");
        assert_eq!(pending.action, "revert");
        assert_eq!(pending.evolution_id, applied.evolution_id);
        assert!(pending
            .hook_failure
            .as_deref()
            .is_some_and(|detail| detail.contains("simulated post-mutation revert failure")));
        let (model, _) = journal::read::<OperatorModel>(&root).expect("replay model");
        assert_eq!(model.evolutions[0], applied);
        assert!(!model.evolutions[0].reverted);
        assert_eq!(model.evolutions_reverted, 0);

        reconcile_pending_evolution(&root, true).expect("confirm pending revert");
        let after = snapshot_model(&root).expect("after revert reconciliation");
        assert_eq!(after.evolutions_applied, 1);
        assert_eq!(after.evolutions_reverted, 1);
        assert_eq!(score_rejects(&after, "SecurityAndAudit"), 1);
        assert!(
            pending_evolution_reconciliation(&root)
                .expect("read reconciliation state")
                .is_none()
        );
    }

    #[test]
    fn hook_error_after_partial_ledger_mutation_with_failed_marker_persistence_keeps_pending() {
        let root = scratch();
        init_all(&root);
        observe_signal(&root, "firmware_drill", "qemu.elf", 800).expect("seed signal");
        let before = snapshot_model(&root).expect("before");
        let err = apply_evolution_with_hook(&root, Some("SecurityAndAudit"), |evo| {
            crate::oss_kinematics::record_kinematic_execution(
                &root,
                "workspace.evolve_layout",
                "Workspace",
                "operator",
                true,
                &evo.previous_context,
                &evo.context,
                "APPLIED",
                "partial external ledger mutation before forced marker failure",
            )
            .expect("mutate external ledger");
            crate::maia_ir::sealed::fail_next_commit();
            Err("INTEGRITY_ERROR: hook failed after mutation".to_string())
        })
        .expect_err("hook failure with marker persistence failure");
        assert_eq!(err.code(), "INTEGRITY_ERROR", "{err:?}");
        assert!(err.0.contains("requires reconciliation"), "{err:?}");

        let ledger = crate::oss_kinematics::list_kinematic_executions(&root, 10)
            .expect("external ledger remains readable");
        assert_eq!(ledger.total_executions, 1);
        assert_eq!(ledger.records[0].status, "APPLIED");
        assert_eq!(
            snapshot_model(&root)
                .expect_err("pending intent still blocks reads")
                .code(),
            "INTEGRITY_ERROR"
        );
        let pending = pending_evolution_reconciliation(&root)
            .expect("read pending reconciliation marker")
            .expect("phase-1 pending intent survives marker failure");
        assert_eq!(pending.action, "apply");
        assert!(
            pending.hook_failure.is_none(),
            "forced commit failure rolls back only the marker event"
        );

        reconcile_pending_evolution(&root, false).expect("abort pending apply");
        let after = snapshot_model(&root).expect("after abort");
        assert_same_visible_model(&after, &before);
        assert_eq!(after.evolutions_applied, 0);
        assert!(
            pending_evolution_reconciliation(&root)
                .expect("read reconciliation state")
                .is_none()
        );
    }

    #[test]
    fn hook_success_then_forced_confirm_failure_blocks_and_reconciles() {
        let root = scratch();
        init_all(&root);
        observe_signal(&root, "firmware_drill", "qemu.elf", 800).expect("seed signal");
        let before = snapshot_model(&root).expect("before");
        let mut calls = 0u32;
        let err = apply_evolution_with_hook(&root, Some("SecurityAndAudit"), |_evo| {
            calls += 1;
            crate::maia_ir::sealed::fail_next_commit();
            Ok(())
        })
        .expect_err("forced confirm failure after hook success");
        assert_eq!(err.code(), "IO_ERROR", "{err:?}");
        assert_eq!(calls, 1, "hook runs exactly once");
        assert_eq!(
            snapshot_model(&root)
                .expect_err("pending intent must fail closed")
                .code(),
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            observe_signal(&root, "file_open", "src/lib.rs", 10)
                .expect_err("pending intent blocks writes")
                .code(),
            "INTEGRITY_ERROR"
        );
        let (model, _) = journal::read::<OperatorModel>(&root).expect("pending model");
        assert!(model.pending.is_some());
        assert!(model.evolutions.is_empty());
        assert_eq!(model.evolutions_applied, 0);

        reconcile_pending_evolution(&root, true).expect("confirm pending apply");
        let after = snapshot_model(&root).expect("after reconciliation");
        assert_eq!(after.evolutions_applied, before.evolutions_applied + 1);
        assert_eq!(score_accepts(&after, "SecurityAndAudit"), 1);
        let (model, _) = journal::read::<OperatorModel>(&root).expect("final model");
        assert!(model.pending.is_none());
        assert_eq!(model.evolutions.len(), 1);
        assert_eq!(
            reconcile_pending_evolution(&root, true)
                .expect_err("no pending intent left")
                .code(),
            "NOT_FOUND"
        );
    }

    #[test]
    fn hook_success_then_forced_revert_confirm_failure_reconciles() {
        let root = scratch();
        init_all(&root);
        observe_signal(&root, "firmware_drill", "qemu.elf", 800).expect("seed signal");
        let applied = apply_evolution(&root, Some("SecurityAndAudit")).expect("apply");
        let mut calls = 0u32;
        let err = revert_last_evolution_with_hook(&root, |_rev| {
            calls += 1;
            crate::maia_ir::sealed::fail_next_commit();
            Ok(())
        })
        .expect_err("forced revert confirmation failure after hook success");
        assert_eq!(err.code(), "IO_ERROR", "{err:?}");
        assert_eq!(calls, 1);
        assert_eq!(
            snapshot_model(&root)
                .expect_err("pending revert must fail closed")
                .code(),
            "INTEGRITY_ERROR"
        );
        let (model, _) = journal::read::<OperatorModel>(&root).expect("pending model");
        assert!(model.pending.is_some());
        assert_eq!(model.evolutions[0], applied);
        assert!(!model.evolutions[0].reverted);
        assert_eq!(model.evolutions_reverted, 0);

        reconcile_pending_evolution(&root, true).expect("confirm pending revert");
        let after = snapshot_model(&root).expect("after reconciliation");
        assert_eq!(after.evolutions_reverted, 1);
        assert_eq!(score_rejects(&after, "SecurityAndAudit"), 1);
        let (model, _) = journal::read::<OperatorModel>(&root).expect("final model");
        assert!(model.pending.is_none());
        assert!(model.evolutions[0].reverted);
    }

    #[test]
    fn pending_intent_abort_reconciliation_leaves_model_unapplied() {
        let root = scratch();
        init_all(&root);
        observe_signal(&root, "firmware_drill", "qemu.elf", 800).expect("seed signal");
        let before = snapshot_model(&root).expect("before");
        apply_evolution_with_hook(&root, Some("SecurityAndAudit"), |_evo| {
            crate::maia_ir::sealed::fail_next_commit();
            Ok(())
        })
        .expect_err("forced confirm failure");
        reconcile_pending_evolution(&root, false).expect("abort pending apply");
        let after = snapshot_model(&root).expect("after abort");
        assert_same_visible_model(&after, &before);
        assert_eq!(after.evolutions_applied, 0);
        assert_eq!(score_accepts(&after, "SecurityAndAudit"), 0);
        let (model, _) = journal::read::<OperatorModel>(&root).expect("final model");
        assert!(model.pending.is_none());
        assert!(model.evolutions.is_empty());
    }

    #[test]
    fn tampered_kinematic_ledger_blocks_evolve_and_revert_before_mutation() {
        let root = scratch();
        init_all(&root);
        observe_signal(&root, "firmware_drill", "qemu.elf", 800).expect("seed signal");
        crate::oss_kinematics::record_kinematic_execution(
            &root,
            "workspace.evolve_layout",
            "Workspace",
            "operator",
            true,
            "SystemsKernel",
            "SystemsKernel",
            "APPLIED",
            "seed ledger",
        )
        .expect("seed kinematic ledger");
        let applied = apply_evolution(&root, Some("SecurityAndAudit")).expect("clean evolve");
        let before = snapshot_model(&root).expect("before tamper");
        {
            let db = rusqlite::Connection::open(root.join(".wright/oss_kinematics.db"))
                .expect("open kinematic ledger");
            assert_eq!(
                db.execute("UPDATE events SET fields=x'00' WHERE seq=1", [])
                    .expect("tamper ledger"),
                1
            );
        }
        let err = apply_evolution(&root, Some("FirmwareAndOss"))
            .expect_err("tampered ledger must block evolve");
        assert_eq!(err.code(), "INTEGRITY_ERROR", "{err:?}");
        let after = snapshot_model(&root).expect("after blocked evolve");
        assert_eq!(after, before, "operator model must be unchanged when ledger preflight fails");
        assert_eq!(after.evolutions_applied, 1);

        let err = revert_last_evolution(&root).expect_err("tampered ledger must block revert");
        assert_eq!(err.code(), "INTEGRITY_ERROR", "{err:?}");
        let after_revert_block = snapshot_model(&root).expect("after blocked revert");
        assert_eq!(after_revert_block, before);
        let (model, _) = journal::read::<OperatorModel>(&root).expect("read model");
        assert_eq!(model.evolutions.len(), 1);
        assert_eq!(model.evolutions[0], applied);
        assert_eq!(model.evolutions_reverted, 0);
    }

    #[test]
    fn legacy_three_field_evolve_and_one_field_revert_replay_authenticated() {
        let root = scratch();
        init_model(&root);
        let signer = crate::maia_ir::sealed::signer_for_test(&root, ADAPTIVE_ENV_STREAM)
            .expect("test signer");
        let evolve_fields = ["evo_1_1797408731645", "SystemsKernel", "1797408731645"];
        let revert_fields = ["1797408734333"];
        let evolve_data = crate::maia_ir::sealed::frame(
            &evolve_fields.iter().map(|s| s.as_bytes()).collect::<Vec<_>>(),
        );
        let sequence1 = 1u64.to_be_bytes();
        let mac1 = signer.mac(
            b"wright-journal-entry-v1",
            &[b"", &sequence1, b"evolve", &evolve_data],
        );
        let revert_data = crate::maia_ir::sealed::frame(
            &revert_fields.iter().map(|s| s.as_bytes()).collect::<Vec<_>>(),
        );
        let sequence2 = 2u64.to_be_bytes();
        let mac2 = signer.mac(
            b"wright-journal-entry-v1",
            &[mac1.as_bytes(), &sequence2, b"revert", &revert_data],
        );
        {
            let db = rusqlite::Connection::open(root.join(".wright/oss_operator_model.db"))
                .expect("open operator model db");
            db.execute(
                "INSERT INTO events(seq,kind,fields,entry_mac) VALUES(1,'evolve',?1,?2)",
                rusqlite::params![evolve_data, mac1],
            )
            .expect("insert legacy evolve");
            db.execute(
                "INSERT INTO events(seq,kind,fields,entry_mac) VALUES(2,'revert',?1,?2)",
                rusqlite::params![revert_data, mac2],
            )
            .expect("insert legacy revert");
        }
        let anchor = signer.mac(
            b"wright-journal-anchor-v1",
            &[&2u64.to_be_bytes(), mac2.as_bytes()],
        );
        let anchor_path = root.join(".wright/oss_operator_model.anchor");
        fs::write(&anchor_path, anchor).expect("write legacy anchor");
        fs::set_permissions(&anchor_path, fs::Permissions::from_mode(0o600))
            .expect("anchor mode");

        let snapshot = snapshot_model(&root).expect("legacy journal replays");
        assert_eq!(snapshot.evolutions_applied, 1);
        assert_eq!(snapshot.evolutions_reverted, 1);
        let (model, _) = journal::read::<OperatorModel>(&root).expect("read replayed model");
        assert_eq!(model.evolutions.len(), 1);
        assert!(model.evolutions[0].reverted);
        assert_eq!(model.evolutions[0].evolution_id, "evo_1_1797408731645");
    }

    fn score_accepts(snapshot: &OperatorModelSnapshot, context: &str) -> u64 {
        snapshot
            .scores
            .iter()
            .find(|score| score.context == context)
            .map_or(0, |score| score.accepts)
    }

    fn score_rejects(snapshot: &OperatorModelSnapshot, context: &str) -> u64 {
        snapshot
            .scores
            .iter()
            .find(|score| score.context == context)
            .map_or(0, |score| score.rejects)
    }
}
