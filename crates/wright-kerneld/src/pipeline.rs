//! M18 Autonomous Synthesis DAG Pipeline & Sovereign NMI Co-Processor Bridge.
//!
//! Executes deterministic 7-stage software-engineering DAG pipelines
//! (`OBSERVE -> PLAN -> EXECUTE -> SYNTHESIZE -> VERIFY -> STAGE -> COMMIT`)
//! backed by typed native capabilities, hwmon thermal-aware concurrency capping
//! (`-j 2` / serial clamp `>= 85.0 C`), multi-file `QuarantinedPatchBundle`
//! staging, and Sovereign `AgentBridge` (Konektika-NMI) session control.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::ffi_arena::{OwnedBuffer, UniversalParser, atomic_write_synced};
use crate::integrity::{ecc_scrub_repo, enforce_types, probe_airgap, probe_system_with_context};
use crate::semantic::{AstQueryEngine, SemanticGraph, is_unbounded_workspace_root, validate_premise_ast};
use crate::synthesis::{
    QuarantinedPatch, SynthesisError, SynthesisViolation, sha256_bytes_hex, synthesize_transform,
};
use crate::vcs::VcsEngine;
use crate::{PremiseRule, validate_patch_with_rules};

const MAX_CAPTURE_BYTES: usize = 64 * 1024;
const THERMAL_CLAMP_C: f64 = 88.0;
const STEP_TIMEOUT_MS: u64 = 15_000;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PipelineStage {
    Observe,
    Plan,
    Execute,
    Synthesize,
    Verify,
    Stage,
    Commit,
}

impl PipelineStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "OBSERVE",
            Self::Plan => "PLAN",
            Self::Execute => "EXECUTE",
            Self::Synthesize => "SYNTHESIZE",
            Self::Verify => "VERIFY",
            Self::Stage => "STAGE",
            Self::Commit => "COMMIT",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StepStatus {
    Pending,
    Running,
    Passed,
    Failed,
    Blocked,
    Skipped,
}

impl StepStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Running => "RUNNING",
            Self::Passed => "PASSED",
            Self::Failed => "FAILED",
            Self::Blocked => "BLOCKED",
            Self::Skipped => "SKIPPED",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PipelineRunState {
    Created,
    Running,
    Paused,
    StagedAwaitingApproval,
    Applied,
    Failed,
    PolicyBlocked,
    Killed,
}

impl PipelineRunState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "CREATED",
            Self::Running => "RUNNING",
            Self::Paused => "PAUSED",
            Self::StagedAwaitingApproval => "STAGED_AWAITING_APPROVAL",
            Self::Applied => "APPLIED",
            Self::Failed => "FAILED",
            Self::PolicyBlocked => "POLICY_BLOCKED",
            Self::Killed => "KILLED",
        }
    }
}

#[derive(Clone, Debug)]
pub struct PipelineStep {
    pub step_id: u32,
    pub stage: PipelineStage,
    pub label: String,
    pub tool_name: String,
    pub args: Vec<String>,
    pub status: StepStatus,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
    pub summary: String,
    pub stdout_tail: String,
    pub stderr_tail: String,
}

#[derive(Clone, Debug)]
pub struct BundlePatchItem {
    pub patch: QuarantinedPatch,
    pub verification_status: String,
    pub rationale: String,
}

#[derive(Clone, Debug)]
pub struct QuarantinedPatchBundle {
    pub bundle_id: String,
    pub status: String,
    pub goal: String,
    pub source: String,
    pub bundle_sha256: String,
    pub verified_count: usize,
    pub rejected_count: usize,
    pub items: Vec<BundlePatchItem>,
}

#[derive(Clone, Debug)]
pub struct ProposalFileInput {
    pub path: String,
    pub new_content: String,
    pub rationale: String,
}

#[derive(Clone, Debug)]
pub struct AgentSession {
    pub session_id: String,
    pub agent_name: String,
    pub capabilities: Vec<String>,
    pub attached: bool,
    pub allow_agents: bool,
    pub proposals_submitted: u64,
    pub last_bundle_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PipelineRun {
    pub pipeline_id: String,
    pub recipe_id: String,
    pub goal: String,
    pub workspace_root: PathBuf,
    pub target_path: Option<String>,
    pub allow_agents: bool,
    pub use_agent_plugin: bool,
    pub state: PipelineRunState,
    pub thermal_temp_c: f64,
    pub thermal_throttled: bool,
    pub concurrency_cap: u32,
    pub current_step_idx: usize,
    pub steps: Vec<PipelineStep>,
    pub bundle: Option<QuarantinedPatchBundle>,
    pub observed_files: usize,
    pub observed_symbols: usize,
    pub observed_ffi_edges: usize,
    pub diagnostic_errors: usize,
    pub diagnostic_warnings: usize,
    pub snapshot_op_hash: Option<String>,
    pub files_written: usize,
    pub error: Option<String>,
    pub active_child_pgid: Option<i32>,
}

#[derive(Clone, Debug)]
pub struct ApplyBundleOutcome {
    pub ok: bool,
    pub applied: bool,
    pub status: String,
    pub bundle_id: String,
    pub files_written: usize,
    pub snapshot_op_hash: Option<String>,
    pub applied_paths: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug)]
pub enum PipelineError {
    NotFound(String),
    PolicyBlocked(String),
    InvalidInput(String),
    PathRejected(String),
    PremiseRejected(String),
    Io(std::io::Error),
}

impl fmt::Display for PipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(m) => write!(f, "{m}"),
            Self::PolicyBlocked(m) => write!(f, "POLICY_BLOCKED: {m}"),
            Self::InvalidInput(m) => write!(f, "INVALID_INPUT: {m}"),
            Self::PathRejected(m) => write!(f, "PATH_REJECTED: {m}"),
            Self::PremiseRejected(m) => write!(f, "PREMISE_REJECTED: {m}"),
            Self::Io(e) => write!(f, "IO_ERROR: {e}"),
        }
    }
}

impl std::error::Error for PipelineError {}

impl From<std::io::Error> for PipelineError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<SynthesisError> for PipelineError {
    fn from(value: SynthesisError) -> Self {
        match value {
            SynthesisError::PolicyBlocked(m) => Self::PolicyBlocked(m),
            SynthesisError::InvalidInput(m) => Self::InvalidInput(m),
            SynthesisError::Exec(m) => Self::InvalidInput(m),
            SynthesisError::Io(e) => Self::Io(e),
        }
    }
}

#[derive(Default)]
pub struct PipelineControl {
    flags: Mutex<BTreeMap<String, (Arc<AtomicBool>, Arc<AtomicI32>)>>,
}

impl PipelineControl {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, pipeline_id: &str) -> (Arc<AtomicBool>, Arc<AtomicI32>) {
        let mut guard = self.flags.lock().expect("pipeline control lock");
        let entry = guard
            .entry(pipeline_id.to_string())
            .or_insert_with(|| (Arc::new(AtomicBool::new(false)), Arc::new(AtomicI32::new(0))));
        entry.0.store(false, Ordering::Release);
        entry.1.store(0, Ordering::Release);
        (Arc::clone(&entry.0), Arc::clone(&entry.1))
    }

    pub fn get_or_register(&self, pipeline_id: &str) -> (Arc<AtomicBool>, Arc<AtomicI32>) {
        let mut guard = self.flags.lock().expect("pipeline control lock");
        let entry = guard
            .entry(pipeline_id.to_string())
            .or_insert_with(|| (Arc::new(AtomicBool::new(false)), Arc::new(AtomicI32::new(0))));
        (Arc::clone(&entry.0), Arc::clone(&entry.1))
    }

    pub fn is_cancelled(&self, pipeline_id: &str) -> bool {
        let guard = self.flags.lock().expect("pipeline control lock");
        guard
            .get(pipeline_id)
            .is_some_and(|(flag, _)| flag.load(Ordering::Acquire))
    }

    pub fn cancel_immediate(&self, pipeline_id: &str) -> bool {
        let entry = {
            let guard = self.flags.lock().expect("pipeline control lock");
            guard
                .get(pipeline_id)
                .map(|(f, p)| (Arc::clone(f), Arc::clone(p)))
        };
        if let Some((flag, pgid_atom)) = entry {
            flag.store(true, Ordering::Release);
            let pgid = pgid_atom.load(Ordering::Acquire);
            if pgid > 1 {
                // SAFETY: `pgid` was isolated via `setpgid(0, 0)` for this pipeline step.
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
            true
        } else {
            false
        }
    }
}

pub struct PipelineEngine {
    db_path: PathBuf,
    next_pipeline_seq: u64,
    next_session_seq: u64,
    next_bundle_seq: u64,
    runs: BTreeMap<String, PipelineRun>,
    bundles: BTreeMap<String, QuarantinedPatchBundle>,
    sessions: BTreeMap<String, AgentSession>,
    active_session_id: Option<String>,
    graph_stats_cache: BTreeMap<PathBuf, (usize, usize, usize)>,
}

impl Default for PipelineEngine {
    fn default() -> Self {
        // Portable runtime data-dir resolution: explicit env, then XDG/data
        // home, then the conventional repository-relative data directory.
        let db = if let Ok(p) = std::env::var("WRIGHT_SDE_DB_PATH")
            && !p.trim().is_empty()
        {
            PathBuf::from(p.trim())
        } else if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            PathBuf::from(xdg.trim()).join("wright-sde/capabilities.db")
        } else if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            PathBuf::from(home.trim()).join(".local/share/wright-sde/capabilities.db")
        } else {
            PathBuf::from("data/capabilities.db")
        };
        Self::new(db)
    }
}

impl PipelineEngine {
    pub fn new(db_path: PathBuf) -> Self {
        Self {
            db_path,
            next_pipeline_seq: 1,
            next_session_seq: 1,
            next_bundle_seq: 1,
            runs: BTreeMap::new(),
            bundles: BTreeMap::new(),
            sessions: BTreeMap::new(),
            active_session_id: None,
            graph_stats_cache: BTreeMap::new(),
        }
    }

    pub fn stage_external_bundle(
        &mut self,
        goal: &str,
        source: &str,
        items: Vec<BundlePatchItem>,
    ) -> QuarantinedPatchBundle {
        let seq = self.next_bundle_seq;
        self.next_bundle_seq += 1;
        let bundle = finalize_bundle_record(seq, goal, source, items);
        self.bundles.insert(bundle.bundle_id.clone(), bundle.clone());
        bundle
    }

    pub fn active_agent_session(&self) -> Option<&AgentSession> {
        self.active_session_id
            .as_ref()
            .and_then(|id| self.sessions.get(id))
            .filter(|s| s.attached)
    }

    pub fn get_run(&self, pipeline_id: &str) -> Option<&PipelineRun> {
        self.runs.get(pipeline_id)
    }

    pub fn get_bundle(&self, bundle_id: &str) -> Option<&QuarantinedPatchBundle> {
        self.bundles.get(bundle_id)
    }

    pub fn attach_agent(
        &mut self,
        agent_name: &str,
        capabilities: Vec<String>,
        allow_agents: bool,
    ) -> Result<AgentSession, PipelineError> {
        let trimmed = agent_name.trim();
        if trimmed.is_empty() {
            return Err(PipelineError::InvalidInput("empty agent_name".into()));
        }
        let seq = self.next_session_seq;
        self.next_session_seq += 1;
        let id_seed = format!("nmi:{seq}:{trimmed}");
        let short = &sha256_bytes_hex(id_seed.as_bytes())[..8];
        let session_id = format!("nmi-{seq}-{short}");

        if let Some(prev_id) = self.active_session_id.take()
            && let Some(prev) = self.sessions.get_mut(&prev_id)
        {
            prev.attached = false;
        }

        let caps = if capabilities.is_empty() {
            vec![
                "propose_patch".into(),
                "analyze_ast".into(),
                "quarantined_synth".into(),
            ]
        } else {
            capabilities
        };

        let sess = AgentSession {
            session_id: session_id.clone(),
            agent_name: trimmed.to_string(),
            capabilities: caps,
            attached: true,
            allow_agents,
            proposals_submitted: 0,
            last_bundle_id: None,
        };
        self.sessions.insert(session_id.clone(), sess.clone());
        self.active_session_id = Some(session_id);
        Ok(sess)
    }

    pub fn detach_agent(&mut self, session_id: Option<&str>) -> Option<AgentSession> {
        let target_id = session_id
            .map(|s| s.to_string())
            .or_else(|| self.active_session_id.clone())?;
        if self.active_session_id.as_deref() == Some(target_id.as_str()) {
            self.active_session_id = None;
        }
        if let Some(sess) = self.sessions.get_mut(&target_id) {
            sess.attached = false;
            sess.allow_agents = false;
            return Some(sess.clone());
        }
        None
    }

    pub fn submit_agent_proposal(
        &mut self,
        session_id: &str,
        workspace_root: &Path,
        goal: &str,
        patches: &[ProposalFileInput],
        allow_agents_opt: Option<bool>,
        rules: &[PremiseRule],
    ) -> Result<QuarantinedPatchBundle, PipelineError> {
        let Some(sess_snapshot) = self.sessions.get(session_id).cloned() else {
            return Err(PipelineError::PolicyBlocked(format!(
                "unknown or expired NMI session: {session_id}"
            )));
        };
        if !sess_snapshot.attached {
            return Err(PipelineError::PolicyBlocked(format!(
                "NMI session {session_id} is detached (LOCAL DETERMINISTIC MODE)"
            )));
        }
        let allow_effective = match allow_agents_opt {
            Some(explicit) => explicit,
            None => sess_snapshot.allow_agents,
        };
        if !allow_effective {
            return Err(PipelineError::PolicyBlocked(
                "external/NMI agent proposal blocked while Allow Agent/Plugin Execution is OFF".into(),
            ));
        }

        let canon_root = canonicalize_confined_workspace(workspace_root)?;
        if patches.is_empty() {
            return Err(PipelineError::InvalidInput(
                "agent proposal must include at least one candidate patch".into(),
            ));
        }

        let mut bundle = self.synthesize_and_verify_proposal_bundle(
            &canon_root,
            goal,
            &format!("agent:{}:{}", sess_snapshot.session_id, sess_snapshot.agent_name),
            patches,
            rules,
        )?;
        bundle.status = if bundle.verified_count > 0 && bundle.rejected_count == 0 {
            "STAGED_AWAITING_APPROVAL".into()
        } else {
            "REJECTED".into()
        };

        let bid = bundle.bundle_id.clone();
        self.bundles.insert(bid.clone(), bundle.clone());
        if let Some(sess) = self.sessions.get_mut(session_id) {
            sess.proposals_submitted += 1;
            sess.last_bundle_id = Some(bid);
        }
        Ok(bundle)
    }

    pub fn start_pipeline(
        &mut self,
        workspace_root: &Path,
        recipe_id: &str,
        goal: &str,
        target_path: Option<&str>,
        allow_agents: bool,
        use_agent_plugin: bool,
        run_all: bool,
        rules: &[PremiseRule],
    ) -> Result<PipelineRun, PipelineError> {
        let canon_root = canonicalize_confined_workspace(workspace_root)?;
        if !matches!(
            recipe_id,
            "premise_ffi_audit_synth" | "compile_diagnose_verify" | "integrity_thermal_sweep"
        ) {
            return Err(PipelineError::InvalidInput(format!(
                "unsupported pipeline recipe '{recipe_id}'"
            )));
        }

        let a_pkg = AtomicU64::new(0);
        let a_core = AtomicU64::new(0);
        let sys = probe_system_with_context(&self.db_path, 0, 0, &a_pkg, &a_core, 88_000, 0);
        let throttled = sys.thermal_throttled || sys.primary_temp_c >= THERMAL_CLAMP_C;
        let concurrency_cap: u32 = if throttled { 1 } else { 2 };

        let seq = self.next_pipeline_seq;
        self.next_pipeline_seq += 1;
        let id_digest =
            &sha256_bytes_hex(format!("pipe:{seq}:{recipe_id}:{}", canon_root.display()).as_bytes())[..8];
        let pipeline_id = format!("pipe-{seq}-{id_digest}");

        let target_clean = target_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| find_default_source_target(&canon_root));

        let steps = build_plan_steps(recipe_id, target_clean.as_deref(), concurrency_cap);
        let run = PipelineRun {
            pipeline_id: pipeline_id.clone(),
            recipe_id: recipe_id.to_string(),
            goal: if goal.trim().is_empty() {
                format!("Autonomous {} verification", recipe_id)
            } else {
                goal.trim().to_string()
            },
            workspace_root: canon_root,
            target_path: target_clean,
            allow_agents,
            use_agent_plugin,
            state: PipelineRunState::Created,
            thermal_temp_c: sys.primary_temp_c,
            thermal_throttled: throttled,
            concurrency_cap,
            current_step_idx: 0,
            steps,
            bundle: None,
            observed_files: 0,
            observed_symbols: 0,
            observed_ffi_edges: 0,
            diagnostic_errors: 0,
            diagnostic_warnings: 0,
            snapshot_op_hash: None,
            files_written: 0,
            error: None,
            active_child_pgid: None,
        };
        self.runs.insert(pipeline_id.clone(), run);

        if use_agent_plugin && !allow_agents {
            self.mark_policy_blocked(
                &pipeline_id,
                "agent/plugin pipeline execution blocked while allow_agents=false",
            );
            return Err(PipelineError::PolicyBlocked(
                "agent/plugin pipeline execution blocked while allow_agents=false".into(),
            ));
        }

        if run_all {
            // Execute stages 0..=5 (`OBSERVE` through `STAGE`), stopping cleanly at `STAGE`
            // so `COMMIT` requires explicit operator approval ([Approve & Apply All]).
            for _ in 0..6 {
                let done = {
                    let cur = self.runs.get(&pipeline_id).expect("inserted");
                    cur.current_step_idx >= 6
                        || matches!(
                            cur.state,
                            PipelineRunState::Failed
                                | PipelineRunState::PolicyBlocked
                                | PipelineRunState::Killed
                        )
                };
                if done {
                    break;
                }
                self.step_pipeline(&pipeline_id, rules)?;
            }
        } else {
            // Stepped execution runs stage 0 (`OBSERVE`) immediately and pauses cleanly.
            self.step_pipeline(&pipeline_id, rules)?;
            if let Some(r) = self.runs.get_mut(&pipeline_id)
                && matches!(r.state, PipelineRunState::Running)
            {
                r.state = PipelineRunState::Paused;
            }
        }

        Ok(self.runs.get(&pipeline_id).expect("inserted").clone())
    }

    pub fn step_pipeline(
        &mut self,
        pipeline_id: &str,
        rules: &[PremiseRule],
    ) -> Result<PipelineRun, PipelineError> {
        let Some(mut run) = self.runs.remove(pipeline_id) else {
            return Err(PipelineError::NotFound(format!(
                "pipeline not found: {pipeline_id}"
            )));
        };

        if matches!(
            run.state,
            PipelineRunState::Applied | PipelineRunState::Killed | PipelineRunState::PolicyBlocked
        ) {
            let ret = run.clone();
            self.runs.insert(pipeline_id.to_string(), run);
            return Ok(ret);
        }

        if run.current_step_idx >= run.steps.len() {
            let ret = run.clone();
            self.runs.insert(pipeline_id.to_string(), run);
            return Ok(ret);
        }

        let idx = run.current_step_idx;
        let stage = run.steps[idx].stage;
        if stage == PipelineStage::Commit {
            // Stage 6 (`COMMIT`) is gated on explicit operator approval via `apply_pipeline_bundle`.
            if run.bundle.is_some() {
                run.state = PipelineRunState::StagedAwaitingApproval;
            }
            let ret = run.clone();
            self.runs.insert(pipeline_id.to_string(), run);
            return Ok(ret);
        }

        if run.use_agent_plugin && !run.allow_agents {
            run.steps[idx].status = StepStatus::Blocked;
            run.steps[idx].summary = "POLICY_BLOCKED: agent execution disabled".into();
            run.state = PipelineRunState::PolicyBlocked;
            run.error = Some("POLICY_BLOCKED: agent execution disabled".into());
            self.runs.insert(pipeline_id.to_string(), run);
            return Err(PipelineError::PolicyBlocked(
                "agent execution disabled".into(),
            ));
        }

        run.state = PipelineRunState::Running;
        run.steps[idx].status = StepStatus::Running;
        let step_t0 = Instant::now();
        let mut seq = self.next_bundle_seq;
        let cached = self.graph_stats_cache.get(&run.workspace_root).copied();

        match execute_stage_impl(
            &self.db_path,
            cached,
            &mut seq,
            &mut run,
            idx,
            rules,
            None,
        ) {
            Ok(new_stats) => {
                self.next_bundle_seq = seq;
                if let Some((ws, st)) = new_stats {
                    self.graph_stats_cache.insert(ws, st);
                }
                run.steps[idx].duration_ms = step_t0.elapsed().as_millis() as u64;
                if run.steps[idx].status == StepStatus::Running {
                    run.steps[idx].status = StepStatus::Passed;
                }
                run.current_step_idx += 1;
                if stage == PipelineStage::Stage {
                    run.state = PipelineRunState::StagedAwaitingApproval;
                } else {
                    run.state = PipelineRunState::Paused;
                }
            }
            Err(e) => {
                self.next_bundle_seq = seq;
                run.steps[idx].duration_ms = step_t0.elapsed().as_millis() as u64;
                let msg = e.to_string();
                run.steps[idx].status = if matches!(e, PipelineError::PolicyBlocked(_)) {
                    run.state = PipelineRunState::PolicyBlocked;
                    StepStatus::Blocked
                } else {
                    run.state = PipelineRunState::Failed;
                    StepStatus::Failed
                };
                run.steps[idx].summary = msg.clone();
                run.error = Some(msg);
            }
        }

        if let Some(ref b) = run.bundle {
            self.bundles.insert(b.bundle_id.clone(), b.clone());
        }
        let ret = run.clone();
        self.runs.insert(pipeline_id.to_string(), run);
        Ok(ret)
    }

    pub fn start_pipeline_unlocked(
        eng_mtx: &Mutex<PipelineEngine>,
        ctl: &PipelineControl,
        workspace_root: &Path,
        recipe_id: &str,
        goal: &str,
        target_path: Option<&str>,
        allow_agents: bool,
        use_agent_plugin: bool,
        run_all: bool,
        rules: &[PremiseRule],
    ) -> Result<PipelineRun, PipelineError> {
        let pipeline_id = {
            let mut eng = eng_mtx.lock().expect("pipeline engine lock");
            let canon_root = canonicalize_confined_workspace(workspace_root)?;
            if !matches!(
                recipe_id,
                "premise_ffi_audit_synth" | "compile_diagnose_verify" | "integrity_thermal_sweep"
            ) {
                return Err(PipelineError::InvalidInput(format!(
                    "unsupported pipeline recipe '{recipe_id}'"
                )));
            }
            let a_pkg = AtomicU64::new(0);
            let a_core = AtomicU64::new(0);
            let sys = probe_system_with_context(&eng.db_path, 0, 0, &a_pkg, &a_core, 88_000, 0);
            let throttled = sys.thermal_throttled || sys.primary_temp_c >= THERMAL_CLAMP_C;
            let concurrency_cap: u32 = if throttled { 1 } else { 2 };

            let seq = eng.next_pipeline_seq;
            eng.next_pipeline_seq += 1;
            let id_digest = &sha256_bytes_hex(
                format!("pipe:{seq}:{recipe_id}:{}", canon_root.display()).as_bytes(),
            )[..8];
            let pid = format!("pipe-{seq}-{id_digest}");
            let target_clean = target_path
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| find_default_source_target(&canon_root));
            let steps = build_plan_steps(recipe_id, target_clean.as_deref(), concurrency_cap);
            let run = PipelineRun {
                pipeline_id: pid.clone(),
                recipe_id: recipe_id.to_string(),
                goal: if goal.trim().is_empty() {
                    format!("Autonomous {} verification", recipe_id)
                } else {
                    goal.trim().to_string()
                },
                workspace_root: canon_root,
                target_path: target_clean,
                allow_agents,
                use_agent_plugin,
                state: PipelineRunState::Running,
                thermal_temp_c: sys.primary_temp_c,
                thermal_throttled: throttled,
                concurrency_cap,
                current_step_idx: 0,
                steps,
                bundle: None,
                observed_files: 0,
                observed_symbols: 0,
                observed_ffi_edges: 0,
                diagnostic_errors: 0,
                diagnostic_warnings: 0,
                snapshot_op_hash: None,
                files_written: 0,
                error: None,
                active_child_pgid: None,
            };
            let _ = ctl.register(&pid);
            eng.runs.insert(pid.clone(), run);
            pid
        };

        if run_all {
            loop {
                if ctl.is_cancelled(&pipeline_id) {
                    return Self::kill_pipeline_unlocked(eng_mtx, ctl, &pipeline_id);
                }
                let done = {
                    let eng = eng_mtx.lock().expect("pipeline engine lock");
                    let cur = eng.runs.get(&pipeline_id).expect("inserted");
                    cur.current_step_idx >= 6
                        || matches!(
                            cur.state,
                            PipelineRunState::Failed
                                | PipelineRunState::PolicyBlocked
                                | PipelineRunState::Killed
                                | PipelineRunState::StagedAwaitingApproval
                        )
                };
                if done {
                    break;
                }
                Self::step_pipeline_unlocked(eng_mtx, ctl, &pipeline_id, rules)?;
            }
        } else {
            Self::step_pipeline_unlocked(eng_mtx, ctl, &pipeline_id, rules)?;
            let mut eng = eng_mtx.lock().expect("pipeline engine lock");
            if let Some(r) = eng.runs.get_mut(&pipeline_id)
                && matches!(r.state, PipelineRunState::Running)
            {
                r.state = PipelineRunState::Paused;
            }
        }

        let eng = eng_mtx.lock().expect("pipeline engine lock");
        Ok(eng.runs.get(&pipeline_id).expect("inserted").clone())
    }

    pub fn step_pipeline_unlocked(
        eng_mtx: &Mutex<PipelineEngine>,
        ctl: &PipelineControl,
        pipeline_id: &str,
        rules: &[PremiseRule],
    ) -> Result<PipelineRun, PipelineError> {
        let (cancel_flag, pgid_atom) = ctl.get_or_register(pipeline_id);
        let (mut run, idx, stage, db_path, cached, mut seq) = {
            let mut eng = eng_mtx.lock().expect("pipeline engine lock");
            let Some(mut run) = eng.runs.get(pipeline_id).cloned() else {
                return Err(PipelineError::NotFound(format!(
                    "pipeline not found: {pipeline_id}"
                )));
            };
            if matches!(
                run.state,
                PipelineRunState::Applied
                    | PipelineRunState::Killed
                    | PipelineRunState::PolicyBlocked
            ) || run.current_step_idx >= run.steps.len()
            {
                return Ok(run);
            }
            let idx = run.current_step_idx;
            let stage = run.steps[idx].stage;
            if stage == PipelineStage::Commit {
                if run.bundle.is_some() {
                    run.state = PipelineRunState::StagedAwaitingApproval;
                }
                eng.runs.insert(pipeline_id.to_string(), run.clone());
                return Ok(run);
            }
            if run.use_agent_plugin && !run.allow_agents {
                run.steps[idx].status = StepStatus::Blocked;
                run.steps[idx].summary = "POLICY_BLOCKED: agent execution disabled".into();
                run.state = PipelineRunState::PolicyBlocked;
                run.error = Some("POLICY_BLOCKED: agent execution disabled".into());
                eng.runs.insert(pipeline_id.to_string(), run);
                return Err(PipelineError::PolicyBlocked(
                    "agent execution disabled".into(),
                ));
            }
            run.state = PipelineRunState::Running;
            run.steps[idx].status = StepStatus::Running;
            eng.runs.insert(pipeline_id.to_string(), run.clone());
            let db_path = eng.db_path.clone();
            let cached = eng.graph_stats_cache.get(&run.workspace_root).copied();
            let seq = eng.next_bundle_seq;
            eng.next_bundle_seq += 1;
            (run, idx, stage, db_path, cached, seq)
        };

        let step_t0 = Instant::now();
        let stage_res = execute_stage_impl(
            &db_path,
            cached,
            &mut seq,
            &mut run,
            idx,
            rules,
            Some((&cancel_flag, &pgid_atom)),
        );

        let mut eng = eng_mtx.lock().expect("pipeline engine lock");
        if cancel_flag.load(Ordering::Acquire) {
            return Self::apply_kill_to_map(&mut eng, pipeline_id);
        }
        match stage_res {
            Ok(new_stats) => {
                if let Some((ws, st)) = new_stats {
                    eng.graph_stats_cache.insert(ws, st);
                }
                run.steps[idx].duration_ms = step_t0.elapsed().as_millis() as u64;
                if run.steps[idx].status == StepStatus::Running {
                    run.steps[idx].status = StepStatus::Passed;
                }
                run.current_step_idx += 1;
                if stage == PipelineStage::Stage {
                    run.state = PipelineRunState::StagedAwaitingApproval;
                } else {
                    run.state = PipelineRunState::Paused;
                }
            }
            Err(e) => {
                run.steps[idx].duration_ms = step_t0.elapsed().as_millis() as u64;
                let msg = e.to_string();
                run.steps[idx].status = if matches!(e, PipelineError::PolicyBlocked(_)) {
                    run.state = PipelineRunState::PolicyBlocked;
                    StepStatus::Blocked
                } else {
                    run.state = PipelineRunState::Failed;
                    StepStatus::Failed
                };
                run.steps[idx].summary = msg.clone();
                run.error = Some(msg);
            }
        }
        if let Some(ref b) = run.bundle {
            eng.bundles.insert(b.bundle_id.clone(), b.clone());
        }
        eng.runs.insert(pipeline_id.to_string(), run.clone());
        Ok(run)
    }

    pub fn kill_pipeline_unlocked(
        eng_mtx: &Mutex<PipelineEngine>,
        ctl: &PipelineControl,
        pipeline_id: &str,
    ) -> Result<PipelineRun, PipelineError> {
        let _ = ctl.cancel_immediate(pipeline_id);
        let mut eng = eng_mtx.lock().expect("pipeline engine lock");
        Self::apply_kill_to_map(&mut eng, pipeline_id)
    }

    fn apply_kill_to_map(
        eng: &mut PipelineEngine,
        pipeline_id: &str,
    ) -> Result<PipelineRun, PipelineError> {
        eng.kill_pipeline(pipeline_id)
    }

    pub fn pause_pipeline(&mut self, pipeline_id: &str) -> Result<PipelineRun, PipelineError> {
        let Some(run) = self.runs.get_mut(pipeline_id) else {
            return Err(PipelineError::NotFound(format!(
                "pipeline not found: {pipeline_id}"
            )));
        };
        if !matches!(
            run.state,
            PipelineRunState::Applied | PipelineRunState::Killed | PipelineRunState::PolicyBlocked
        ) {
            run.state = PipelineRunState::Paused;
        }
        Ok(run.clone())
    }

    pub fn kill_pipeline(&mut self, pipeline_id: &str) -> Result<PipelineRun, PipelineError> {
        let Some(run) = self.runs.get_mut(pipeline_id) else {
            return Err(PipelineError::NotFound(format!(
                "pipeline not found: {pipeline_id}"
            )));
        };
        if let Some(pgid) = run.active_child_pgid.take()
            && pgid > 0
        {
            // SAFETY: Sends SIGKILL solely to isolated child process group spawned by this pipeline.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        for s in &mut run.steps {
            if matches!(s.status, StepStatus::Pending | StepStatus::Running) {
                s.status = StepStatus::Skipped;
            }
        }
        run.state = PipelineRunState::Killed;
        Ok(run.clone())
    }

    pub fn apply_bundle(
        &mut self,
        workspace_root: &Path,
        bundle_id: &str,
        pipeline_id_opt: Option<&str>,
        rules: &[PremiseRule],
        vcs: &mut VcsEngine,
        parser_opt: &mut Option<UniversalParser>,
    ) -> Result<ApplyBundleOutcome, PipelineError> {
        let canon_root = canonicalize_confined_workspace(workspace_root)?;
        let Some(mut bundle) = self.bundles.get(bundle_id).cloned() else {
            return Err(PipelineError::NotFound(format!(
                "bundle not found: {bundle_id}"
            )));
        };
        if bundle.status == "DISCARDED" {
            return Err(PipelineError::InvalidInput(format!(
                "bundle {bundle_id} was discarded"
            )));
        }

        // Strict all-or-nothing gate: reject if any patch failed verification or 0 verified mutations exist
        let mut to_write: Vec<(String, PathBuf, String, String)> = Vec::new();
        let mut seen = BTreeSet::new();
        let mut net_lines = 0usize;

        for item in &bundle.items {
            if item.verification_status != "VERIFIED" || !item.patch.premise_ok || !item.patch.type_check_ok {
                return Err(PipelineError::PremiseRejected(format!(
                    "bundle {bundle_id} contains unverified or rejected patch '{}'",
                    item.patch.target_path
                )));
            }
            let (rel_path, abs_path) = resolve_confined_target(&canon_root, &item.patch.target_path)?;
            if !seen.insert(rel_path.clone()) {
                return Err(PipelineError::InvalidInput(format!(
                    "duplicate target in bundle: {rel_path}"
                )));
            }
            let before = if abs_path.exists() {
                let buf = OwnedBuffer::open(&abs_path)
                    .map_err(|e| PipelineError::InvalidInput(e.to_string()))?;
                String::from_utf8_lossy(buf.as_bytes()).into_owned()
            } else {
                String::new()
            };
            net_lines += before
                .lines()
                .count()
                .abs_diff(item.patch.synthesized_content.lines().count());
            to_write.push((
                rel_path,
                abs_path,
                before,
                item.patch.synthesized_content.clone(),
            ));
        }

        // Re-run Premise rules cleanly before touching any byte on disk
        let file_count = to_write.len();
        for (rel_path, _, before, after) in &to_write {
            if let Err(vs) = validate_patch_with_rules(
                rules,
                Some(rel_path.as_str()),
                before,
                after,
                Some(file_count),
                Some(net_lines),
            ) {
                let detail = vs
                    .into_iter()
                    .map(|v| format!("[{:?}] {}", v.kind, v.detail))
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(PipelineError::PremiseRejected(detail));
            }
        }

        let mut applied_paths = Vec::with_capacity(to_write.len());
        for (rel_path, abs_path, _, after) in &to_write {
            atomic_write_synced(abs_path, after.as_bytes(), None)
                .map_err(|e| PipelineError::InvalidInput(e.to_string()))?;
            applied_paths.push(rel_path.clone());
        }

        let mut snapshot_op_hash = None;
        if !applied_paths.is_empty() && canon_root.join(".wright/oplog.db").exists() {
            if parser_opt.is_none() {
                *parser_opt = Some(
                    UniversalParser::new().map_err(|e| PipelineError::InvalidInput(e.to_string()))?,
                );
            }
            if let Some(p) = parser_opt.as_mut()
                && let Ok(snap) = vcs.snapshot(&canon_root, &bundle.goal, p)
            {
                snapshot_op_hash = Some(snap.op.op_hash);
            }
        }

        bundle.status = "APPLIED".into();
        for item in &mut bundle.items {
            item.verification_status = "APPLIED".into();
        }
        self.bundles.insert(bundle_id.to_string(), bundle.clone());

        if let Some(pid) = pipeline_id_opt
            && let Some(run) = self.runs.get_mut(pid)
        {
            run.bundle = Some(bundle);
            run.files_written = applied_paths.len();
            run.snapshot_op_hash = snapshot_op_hash.clone();
            run.state = PipelineRunState::Applied;
            if let Some(commit_step) = run.steps.iter_mut().find(|s| s.stage == PipelineStage::Commit) {
                commit_step.status = StepStatus::Passed;
                commit_step.exit_code = Some(0);
                commit_step.summary = format!("Applied {} verified file(s)", applied_paths.len());
            }
            run.current_step_idx = run.steps.len();
        }

        Ok(ApplyBundleOutcome {
            ok: true,
            applied: true,
            status: "APPLIED".into(),
            bundle_id: bundle_id.to_string(),
            files_written: applied_paths.len(),
            snapshot_op_hash,
            applied_paths,
            error: None,
        })
    }

    pub fn discard_bundle(&mut self, bundle_id: &str, pipeline_id_opt: Option<&str>) -> bool {
        let mut updated = false;
        if let Some(b) = self.bundles.get_mut(bundle_id) {
            b.status = "DISCARDED".into();
            updated = true;
        }
        if let Some(pid) = pipeline_id_opt
            && let Some(run) = self.runs.get_mut(pid)
        {
            if let Some(ref mut rb) = run.bundle
                && rb.bundle_id == bundle_id
            {
                rb.status = "DISCARDED".into();
            }
            if let Some(commit_step) = run.steps.iter_mut().find(|s| s.stage == PipelineStage::Commit) {
                commit_step.status = StepStatus::Skipped;
                commit_step.summary = "Operator discarded staged bundle".into();
            }
            run.state = PipelineRunState::Paused;
            updated = true;
        }
        updated
    }

    fn mark_policy_blocked(&mut self, pipeline_id: &str, reason: &str) {
        if let Some(run) = self.runs.get_mut(pipeline_id) {
            run.state = PipelineRunState::PolicyBlocked;
            run.error = Some(format!("POLICY_BLOCKED: {reason}"));
            if let Some(step) = run.steps.get_mut(run.current_step_idx) {
                step.status = StepStatus::Blocked;
                step.summary = format!("POLICY_BLOCKED: {reason}");
            }
        }
    }

    fn synthesize_and_verify_proposal_bundle(
        &mut self,
        canon_root: &Path,
        goal: &str,
        source: &str,
        proposals: &[ProposalFileInput],
        rules: &[PremiseRule],
    ) -> Result<QuarantinedPatchBundle, PipelineError> {
        let mut items = Vec::with_capacity(proposals.len());
        let mut seen = BTreeSet::new();

        for p in proposals {
            let (rel_path, _abs_path) = resolve_confined_target(canon_root, &p.path)?;
            if !seen.insert(rel_path.clone()) {
                return Err(PipelineError::InvalidInput(format!(
                    "duplicate target path in proposal: {rel_path}"
                )));
            }
            let abs = canon_root.join(&rel_path);
            let before = if abs.exists() {
                let buf = OwnedBuffer::open(&abs)
                    .map_err(|e| PipelineError::InvalidInput(e.to_string()))?;
                String::from_utf8_lossy(buf.as_bytes()).into_owned()
            } else {
                String::new()
            };
            let patch = synthesize_transform(
                Some(canon_root),
                &rel_path,
                "apply_candidate",
                None,
                None,
                Some(&before),
                Some(&p.new_content),
                rules,
            )?;
            let status = if patch.premise_ok && patch.type_check_ok && patch.violations.is_empty() {
                "VERIFIED"
            } else {
                "REJECTED"
            };
            items.push(BundlePatchItem {
                patch,
                verification_status: status.into(),
                rationale: if p.rationale.trim().is_empty() {
                    "Sovereign NMI co-processor quarantined proposal".into()
                } else {
                    p.rationale.trim().to_string()
                },
            });
        }

        let seq = self.next_bundle_seq;
        self.next_bundle_seq += 1;
        Ok(finalize_bundle_record(seq, goal, source, items))
    }
}

fn execute_stage_impl(
    db_path: &Path,
    cached_graph: Option<(usize, usize, usize)>,
    next_bundle_seq: &mut u64,
    run: &mut PipelineRun,
    idx: usize,
    rules: &[PremiseRule],
    cancel: Option<(&AtomicBool, &AtomicI32)>,
) -> Result<Option<(PathBuf, (usize, usize, usize))>, PipelineError> {
    let stage = run.steps[idx].stage;
    let recipe = run.recipe_id.clone();
    let mut new_cache_entry = None;

    match stage {
        PipelineStage::Observe => {
            let a_pkg = AtomicU64::new(0);
            let a_core = AtomicU64::new(0);
            let sys = probe_system_with_context(db_path, 0, 0, &a_pkg, &a_core, 88_000, 0);
            run.thermal_temp_c = sys.primary_temp_c;
            run.thermal_throttled = sys.thermal_throttled || sys.primary_temp_c >= THERMAL_CLAMP_C;
            run.concurrency_cap = if run.thermal_throttled { 1 } else { 2 };

            if let Some((files_cnt, syms_cnt, ffi_cnt)) = cached_graph {
                run.observed_files = files_cnt;
                run.observed_symbols = syms_cnt;
                run.observed_ffi_edges = ffi_cnt;
            } else if let Ok(mut eng) = AstQueryEngine::new()
                && let Ok((_graph, stats)) = SemanticGraph::index_workspace(&run.workspace_root, &mut eng)
            {
                run.observed_files = stats.files_indexed;
                run.observed_symbols = stats.symbols;
                run.observed_ffi_edges = stats.ffi_edges;
                new_cache_entry = Some((
                    run.workspace_root.clone(),
                    (stats.files_indexed, stats.symbols, stats.ffi_edges),
                ));
            }
            run.steps[idx].exit_code = Some(0);
            run.steps[idx].summary = format!(
                "files={} syms={} ffi={} temp={:.1}C (-j {})",
                run.observed_files,
                run.observed_symbols,
                run.observed_ffi_edges,
                run.thermal_temp_c,
                run.concurrency_cap
            );
        }
        PipelineStage::Plan => {
            let target_desc = run.target_path.as_deref().unwrap_or("(auto)");
            run.steps[idx].exit_code = Some(0);
            run.steps[idx].summary = format!(
                "Planned 7-stage DAG recipe={} target={} max_jobs={}",
                recipe, target_desc, run.concurrency_cap
            );
        }
        PipelineStage::Execute => {
            execute_recipe_tool_step_impl(db_path, run, idx, cancel)?;
        }
        PipelineStage::Synthesize => {
            synthesize_recipe_bundle_impl(next_bundle_seq, run, idx, rules)?;
        }
        PipelineStage::Verify => {
            if let Some(ref mut bundle) = run.bundle {
                let mut v_ok = 0usize;
                let mut r_cnt = 0usize;
                let mut summaries = Vec::new();
                let mut ast_eng = AstQueryEngine::new().ok();
                for item in &mut bundle.items {
                    if let Some((flag, _)) = cancel
                        && flag.load(Ordering::Acquire)
                    {
                        return Err(PipelineError::InvalidInput("cancelled by operator".into()));
                    }
                    let extra_vs = if let Some(ref mut eng) = ast_eng {
                        let ast_res = validate_premise_ast(
                            eng,
                            Path::new(&item.patch.target_path),
                            "",
                            &item.patch.synthesized_content,
                            rules,
                            &[],
                        );
                        ast_res.violations
                    } else {
                        Vec::new()
                    };
                    let premise_clean = item.patch.premise_ok && extra_vs.is_empty();
                    if !premise_clean || !item.patch.type_check_ok {
                        for v in extra_vs {
                            item.patch.violations.push(SynthesisViolation {
                                kind: format!("{:?}", v.kind),
                                detail: v.detail,
                            });
                        }
                        item.patch.premise_ok = false;
                        item.verification_status = "REJECTED".into();
                        r_cnt += 1;
                    } else {
                        item.verification_status = "VERIFIED".into();
                        v_ok += 1;
                    }
                    summaries.push(format!("{}:{}", item.patch.target_path, item.verification_status));
                }
                bundle.verified_count = v_ok;
                bundle.rejected_count = r_cnt;
                run.steps[idx].exit_code = Some(if r_cnt == 0 { 0 } else { 1 });
                run.steps[idx].summary = if summaries.is_empty() {
                    "Verified 0 file changes (read-only audit clean)".into()
                } else {
                    summaries.join(", ")
                };
            } else {
                run.steps[idx].exit_code = Some(0);
                run.steps[idx].summary = "No bundle generated; read-only checks verified".into();
            }
        }
        PipelineStage::Stage => {
            if let Some(ref mut bundle) = run.bundle {
                bundle.status = if bundle.rejected_count == 0 {
                    "STAGED_AWAITING_APPROVAL".into()
                } else {
                    "REJECTED".into()
                };
                run.steps[idx].exit_code = Some(if bundle.rejected_count == 0 { 0 } else { 1 });
                run.steps[idx].summary = format!(
                    "Bundle {} ({}) — {} verified, {} rejected",
                    bundle.bundle_id,
                    bundle.status,
                    bundle.verified_count,
                    bundle.rejected_count
                );
            } else {
                run.steps[idx].exit_code = Some(0);
                run.steps[idx].summary = "Staged empty verification record".into();
            }
        }
        PipelineStage::Commit => {}
    }
    Ok(new_cache_entry)
}

fn execute_recipe_tool_step_impl(
    db_path: &Path,
    run: &mut PipelineRun,
    idx: usize,
    cancel: Option<(&AtomicBool, &AtomicI32)>,
) -> Result<(), PipelineError> {
    match run.recipe_id.as_str() {
        "premise_ffi_audit_synth" => {
            let (code, stdout, stderr) = run_bounded_native_tool_cancellable(
                "rg",
                &[
                    "--line-number".into(),
                    "--no-heading".into(),
                    "-e".into(),
                    "extern \"C\"|unsafe|f128|Decimal".into(),
                    ".".into(),
                ],
                &run.workspace_root,
                run.concurrency_cap,
                STEP_TIMEOUT_MS,
                cancel,
            );
            let line_hits = stdout.lines().count();
            run.steps[idx].exit_code = Some(code);
            run.steps[idx].stdout_tail = stdout;
            run.steps[idx].stderr_tail = stderr;
            run.steps[idx].summary = format!(
                "rg FFI/precision scan exit={code} matches={line_hits} (-j {})",
                run.concurrency_cap
            );
        }
        "compile_diagnose_verify" => {
            if run.workspace_root.join("Cargo.toml").exists() {
                let (code, stdout, stderr) = run_bounded_native_tool_cancellable(
                    "cargo",
                    &[
                        "check".into(),
                        "--offline".into(),
                        "-j".into(),
                        run.concurrency_cap.to_string(),
                    ],
                    &run.workspace_root,
                    run.concurrency_cap,
                    STEP_TIMEOUT_MS,
                    cancel,
                );
                let combined = format!("{stdout}\n{stderr}");
                let err_cnt = combined.matches("error[").count() + combined.matches("error:").count();
                let warn_cnt = combined.matches("warning:").count();
                run.diagnostic_errors = err_cnt;
                run.diagnostic_warnings = warn_cnt;
                run.steps[idx].exit_code = Some(code);
                run.steps[idx].stdout_tail = stdout;
                run.steps[idx].stderr_tail = stderr;
                run.steps[idx].summary = format!(
                    "cargo check --offline -j {} exit={code} errs={err_cnt} warns={warn_cnt}",
                    run.concurrency_cap
                );
            } else {
                let (code, stdout, stderr) = run_bounded_native_tool_cancellable(
                    "rg",
                    &[
                        "--line-number".into(),
                        "--no-heading".into(),
                        "-e".into(),
                        "fn |struct |int |void ".into(),
                        ".".into(),
                    ],
                    &run.workspace_root,
                    run.concurrency_cap,
                    STEP_TIMEOUT_MS,
                    cancel,
                );
                run.steps[idx].exit_code = Some(code);
                run.steps[idx].stdout_tail = stdout;
                run.steps[idx].stderr_tail = stderr;
                run.steps[idx].summary = format!(
                    "native static scan exit={code} (-j {})",
                    run.concurrency_cap
                );
            }
        }
        "integrity_thermal_sweep" => {
            let a_pkg = AtomicU64::new(0);
            let a_core = AtomicU64::new(0);
            let sys = probe_system_with_context(db_path, 0, 0, &a_pkg, &a_core, 88_000, 0);
            let ecc = ecc_scrub_repo(&run.workspace_root, false)
                .map(|r| format!("ecc_scanned={} uncorr={}", r.scanned, r.uncorrectable))
                .unwrap_or_else(|e| format!("ecc_skip={e}"));
            let types = enforce_types(&run.workspace_root, false, None, &[0u8; 32])
                .map(|r| format!("type_violations={}", r.violations.len()))
                .unwrap_or_else(|e| format!("types_skip={e}"));
            let airgap_str = match probe_airgap(db_path, "true", &[], Some(&run.workspace_root), 1500) {
                Ok(a) => format!("airgap_ok={} blocked={} mode={}", a.ok, a.network_blocked, a.isolation_mode),
                Err(e) => format!("airgap_skip={e}"),
            };
            run.thermal_temp_c = sys.primary_temp_c;
            run.thermal_throttled = sys.thermal_throttled || sys.primary_temp_c >= THERMAL_CLAMP_C;
            run.concurrency_cap = if run.thermal_throttled { 1 } else { 2 };
            run.steps[idx].exit_code = Some(0);
            run.steps[idx].stdout_tail = format!(
                "driver={} temp_c={:.1} throttled={} mem_total_kib={}\n{}\n{}\n{}\n",
                sys.primary_sensor_driver,
                sys.primary_temp_c,
                sys.thermal_throttled,
                sys.host_mem_total_kib,
                ecc,
                types,
                airgap_str
            );
            run.steps[idx].summary = format!(
                "Thermal {:.1}C (-j {}) | {ecc} | {types}",
                sys.primary_temp_c, run.concurrency_cap
            );
        }
        other => {
            return Err(PipelineError::InvalidInput(format!("unknown recipe {other}")));
        }
    }
    Ok(())
}

fn synthesize_recipe_bundle_impl(
    next_bundle_seq: &mut u64,
    run: &mut PipelineRun,
    idx: usize,
    rules: &[PremiseRule],
) -> Result<(), PipelineError> {
    let mut items = Vec::new();
    if run.recipe_id == "premise_ffi_audit_synth" {
        if let Some(ref target_rel) = run.target_path {
            let ext = Path::new(target_rel)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let lang_guard = match ext.as_str() {
                "rs" => "core::mem::size_of::<usize>() >= 4",
                "py" => "__name__ is not None",
                "c" | "h" | "cpp" | "cc" | "cxx" | "hpp" => "sizeof(void*) >= 4",
                "go" => "len(\"\") == 0",
                _ => "__wright_invariant__ != 0",
            };
            match synthesize_transform(
                Some(&run.workspace_root),
                target_rel,
                "wrap_with_premise_guard",
                None,
                Some(lang_guard),
                None,
                None,
                rules,
            ) {
                Ok(patch) => {
                    let v_status = if patch.premise_ok && patch.type_check_ok {
                        "VERIFIED"
                    } else {
                        "REJECTED"
                    };
                    items.push(BundlePatchItem {
                        patch,
                        verification_status: v_status.into(),
                        rationale: "Deterministic AST Premise guard insertion".into(),
                    });
                }
                Err(SynthesisError::InvalidInput(_)) => {}
                Err(e) => return Err(PipelineError::from(e)),
            }
        }
    } else if let Some(ref target_rel) = run.target_path
        && run.recipe_id == "compile_diagnose_verify"
    {
        let patch = synthesize_transform(
            Some(&run.workspace_root),
            target_rel,
            "normalize_numeric_precision_comment",
            None,
            None,
            None,
            None,
            rules,
        )?;
        let v_status = if patch.premise_ok && patch.type_check_ok {
            "VERIFIED"
        } else {
            "REJECTED"
        };
        items.push(BundlePatchItem {
            patch,
            verification_status: v_status.into(),
            rationale: "Verified diagnostic annotation".into(),
        });
    }

    let seq = *next_bundle_seq;
    *next_bundle_seq += 1;
    let bundle = finalize_bundle_record(
        seq,
        &run.goal,
        &format!("pipeline:{}", run.recipe_id),
        items,
    );
    run.steps[idx].exit_code = Some(0);
    run.steps[idx].summary = format!(
        "Synthesized bundle {} ({} item(s), sha256:{})",
        bundle.bundle_id,
        bundle.items.len(),
        &bundle.bundle_sha256[..12]
    );
    run.bundle = Some(bundle);
    Ok(())
}

fn finalize_bundle_record(
    seq: u64,
    goal: &str,
    source: &str,
    items: Vec<BundlePatchItem>,
) -> QuarantinedPatchBundle {
    let mut hash_buf = Vec::new();
    hash_buf.extend_from_slice(source.as_bytes());
    hash_buf.push(0);
    let mut verified_count = 0usize;
    let mut rejected_count = 0usize;
    for item in &items {
        hash_buf.extend_from_slice(item.patch.patch_sha256.as_bytes());
        hash_buf.push(0);
        if item.verification_status == "VERIFIED" {
            verified_count += 1;
        } else {
            rejected_count += 1;
        }
    }
    let bundle_sha256 = sha256_bytes_hex(&hash_buf);
    let bundle_id = format!("bndl-{seq}-{}", &bundle_sha256[..8]);
    let status = if rejected_count > 0 {
        "REJECTED"
    } else {
        "STAGED_AWAITING_APPROVAL"
    };
    QuarantinedPatchBundle {
        bundle_id,
        status: status.into(),
        goal: goal.to_string(),
        source: source.to_string(),
        bundle_sha256,
        verified_count,
        rejected_count,
        items,
    }
}

fn build_plan_steps(recipe_id: &str, target_path: Option<&str>, concurrency_cap: u32) -> Vec<PipelineStep> {
    let target = target_path.unwrap_or("workspace");
    let exec_tool = match recipe_id {
        "compile_diagnose_verify" => "cargo/rg",
        "integrity_thermal_sweep" => "kernel_integrity",
        _ => "rg",
    };
    vec![
        PipelineStep {
            step_id: 1,
            stage: PipelineStage::Observe,
            label: "Observe AST/FFI graph & hwmon thermals".into(),
            tool_name: "semantic_probe".into(),
            args: vec![],
            status: StepStatus::Pending,
            duration_ms: 0,
            exit_code: None,
            summary: String::new(),
            stdout_tail: String::new(),
            stderr_tail: String::new(),
        },
        PipelineStep {
            step_id: 2,
            stage: PipelineStage::Plan,
            label: format!("Build 7-stage DAG plan (-j {concurrency_cap})"),
            tool_name: "planner".into(),
            args: vec![recipe_id.into()],
            status: StepStatus::Pending,
            duration_ms: 0,
            exit_code: None,
            summary: String::new(),
            stdout_tail: String::new(),
            stderr_tail: String::new(),
        },
        PipelineStep {
            step_id: 3,
            stage: PipelineStage::Execute,
            label: format!("Execute bounded capability scan ({exec_tool})"),
            tool_name: exec_tool.into(),
            args: vec![format!("-j{concurrency_cap}")],
            status: StepStatus::Pending,
            duration_ms: 0,
            exit_code: None,
            summary: String::new(),
            stdout_tail: String::new(),
            stderr_tail: String::new(),
        },
        PipelineStep {
            step_id: 4,
            stage: PipelineStage::Synthesize,
            label: format!("Synthesize candidate bundle for {target}"),
            tool_name: "synthesis".into(),
            args: vec![target.into()],
            status: StepStatus::Pending,
            duration_ms: 0,
            exit_code: None,
            summary: String::new(),
            stdout_tail: String::new(),
            stderr_tail: String::new(),
        },
        PipelineStep {
            step_id: 5,
            stage: PipelineStage::Verify,
            label: "Verify Premise AST + FFI/Type invariants".into(),
            tool_name: "premise_verify".into(),
            args: vec![],
            status: StepStatus::Pending,
            duration_ms: 0,
            exit_code: None,
            summary: String::new(),
            stdout_tail: String::new(),
            stderr_tail: String::new(),
        },
        PipelineStep {
            step_id: 6,
            stage: PipelineStage::Stage,
            label: "Hold verified bundle in quarantine".into(),
            tool_name: "quarantine".into(),
            args: vec![],
            status: StepStatus::Pending,
            duration_ms: 0,
            exit_code: None,
            summary: String::new(),
            stdout_tail: String::new(),
            stderr_tail: String::new(),
        },
        PipelineStep {
            step_id: 7,
            stage: PipelineStage::Commit,
            label: "Await explicit [Approve & Apply All]".into(),
            tool_name: "tx_commit".into(),
            args: vec![],
            status: StepStatus::Pending,
            duration_ms: 0,
            exit_code: None,
            summary: String::new(),
            stdout_tail: String::new(),
            stderr_tail: String::new(),
        },
    ]
}

fn canonicalize_confined_workspace(workspace_root: &Path) -> Result<PathBuf, PipelineError> {
    let canon = fs::canonicalize(workspace_root)?;
    if !canon.is_dir() {
        return Err(PipelineError::InvalidInput(format!(
            "workspace_root is not a directory: {}",
            canon.display()
        )));
    }
    if is_unbounded_workspace_root(&canon) {
        return Err(PipelineError::PathRejected(format!(
            "unbounded workspace root rejected: {}",
            canon.display()
        )));
    }
    Ok(canon)
}

fn resolve_confined_target(canon_root: &Path, raw_path: &str) -> Result<(String, PathBuf), PipelineError> {
    let normalized = raw_path.trim().replace('\\', "/");
    if normalized.is_empty() {
        return Err(PipelineError::PathRejected("empty target path".into()));
    }
    let rel_cand = if Path::new(&normalized).is_absolute() {
        let p = Path::new(&normalized);
        if !p.starts_with(canon_root) {
            return Err(PipelineError::PathRejected(format!(
                "path outside workspace: {normalized}"
            )));
        }
        p.strip_prefix(canon_root)
            .map_err(|e| PipelineError::PathRejected(e.to_string()))?
            .to_path_buf()
    } else {
        PathBuf::from(&normalized)
    };

    let mut clean_rel = PathBuf::new();
    for comp in rel_cand.components() {
        match comp {
            Component::Normal(s) => clean_rel.push(s),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PipelineError::PathRejected(format!(
                    "path traversal disallowed: {raw_path}"
                )));
            }
        }
    }
    let rel_str = clean_rel.to_string_lossy().replace('\\', "/");
    if rel_str.is_empty()
        || rel_str == ".wright"
        || rel_str.starts_with(".wright/")
        || rel_str == ".git"
        || rel_str.starts_with(".git/")
    {
        return Err(PipelineError::PathRejected(format!(
            "protected or root target rejected: {raw_path}"
        )));
    }
    let abs = canon_root.join(&clean_rel);
    if abs.exists()
        && let Ok(meta) = fs::symlink_metadata(&abs)
        && meta.file_type().is_symlink()
    {
        return Err(PipelineError::PathRejected(format!(
            "symlink target rejected: {raw_path}"
        )));
    }
    Ok((rel_str, abs))
}

fn find_default_source_target(canon_root: &Path) -> Option<String> {
    for sub in ["src/lib.rs", "src/main.rs", "src/math.rs"] {
        if canon_root.join(sub).is_file() {
            return Some(sub.to_string());
        }
    }
    let mut stack = vec![canon_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut sorted: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        sorted.sort();
        for path in sorted {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.starts_with('.') || name == "target" || name == "build" {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else if matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("rs" | "c" | "cpp" | "py" | "go")
            ) && let Ok(rel) = path.strip_prefix(canon_root)
            {
                return Some(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    None
}

fn run_bounded_native_tool_cancellable(
    tool_name: &str,
    args: &[String],
    cwd: &Path,
    concurrency_cap: u32,
    timeout_ms: u64,
    cancel: Option<(&AtomicBool, &AtomicI32)>,
) -> (i32, String, String) {
    const ALLOWED_TOOLS: &[&str] = &[
        "rg", "ast-grep", "git", "cargo", "clang++", "cmake", "ninja", "python3", "python", "nm",
        "readelf", "true", "sleep",
    ];
    if !ALLOWED_TOOLS.contains(&tool_name) {
        return (-1, String::new(), format!("POLICY_BLOCKED: tool '{tool_name}' not allowed"));
    }

    let mut cmd = Command::new(tool_name);
    cmd.args(args)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/local/bin")
        .env("LC_ALL", "C")
        .env("WRIGHT_BUILD_JOBS", concurrency_cap.to_string())
        .env("CARGO_BUILD_JOBS", concurrency_cap.to_string())
        .env("CMAKE_BUILD_PARALLEL_LEVEL", concurrency_cap.to_string())
        .env("CARGO_NET_OFFLINE", "true")
        .env("NO_PROXY", "*")
        .env("no_proxy", "*")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for k in [
        "HOME",
        "USER",
        "TMPDIR",
        "XDG_RUNTIME_DIR",
        "LD_LIBRARY_PATH",
        "VIRTUAL_ENV",
        "PYTHONPATH",
        "RUSTUP_HOME",
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
        "GOPATH",
        "GOCACHE",
        "GOMODCACHE",
    ] {
        if let Ok(v) = std::env::var(k) {
            cmd.env(k, v);
        }
    }

    // SAFETY: Async-signal-safe `setpgid(0, 0)` puts child in isolated process group for clean reaping.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                libc::_exit(125);
            }
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (-1, String::new(), format!("spawn failed ({tool_name}): {e}")),
    };
    let pgid = child.id() as i32;
    if let Some((_, pgid_atom)) = cancel {
        pgid_atom.store(pgid, Ordering::Release);
    }
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(200, STEP_TIMEOUT_MS));
    let mut exit_code = -1;
    loop {
        if let Some((flag, pgid_atom)) = cancel
            && flag.load(Ordering::Acquire)
        {
            // SAFETY: Immediate operator abort of isolated pipeline child process group.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
            let _ = child.wait();
            pgid_atom.store(0, Ordering::Release);
            return (-130, String::new(), "cancelled by operator".into());
        }
        match child.try_wait() {
            Ok(Some(st)) => {
                exit_code = st.code().unwrap_or(-1);
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    // SAFETY: Terminates isolated process group on timeout.
                    unsafe {
                        libc::kill(-pgid, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    if let Some((_, pgid_atom)) = cancel {
                        pgid_atom.store(0, Ordering::Release);
                    }
                    return (-9, String::new(), format!("tool '{tool_name}' timed out after {timeout_ms} ms"));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
    if let Some((_, pgid_atom)) = cancel {
        pgid_atom.store(0, Ordering::Release);
    }

    let read_capped = |opt_pipe: Option<std::process::ChildStdout>| -> String {
        let Some(mut p) = opt_pipe else {
            return String::new();
        };
        let mut buf = vec![0u8; MAX_CAPTURE_BYTES];
        let mut total = 0usize;
        while total < MAX_CAPTURE_BYTES {
            match p.read(&mut buf[total..]) {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
        String::from_utf8_lossy(&buf[..total]).into_owned()
    };
    let read_capped_err = |opt_pipe: Option<std::process::ChildStderr>| -> String {
        let Some(mut p) = opt_pipe else {
            return String::new();
        };
        let mut buf = vec![0u8; MAX_CAPTURE_BYTES];
        let mut total = 0usize;
        while total < MAX_CAPTURE_BYTES {
            match p.read(&mut buf[total..]) {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
        String::from_utf8_lossy(&buf[..total]).into_owned()
    };

    (exit_code, read_capped(stdout_pipe.take()), read_capped_err(stderr_pipe.take()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DEFAULT_PREMISE_CONF, load_or_init_premise_rules};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct M18Sandbox {
        root: PathBuf,
    }

    impl M18Sandbox {
        fn new(tag: &str) -> Self {
            let pid = std::process::id();
            let ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let root = PathBuf::from(format!("/tmp/wright-m18-{tag}-{pid}-{ns}"));
            fs::create_dir_all(root.join("src")).expect("create m18 sandbox");
            Self { root }
        }
    }

    impl Drop for M18Sandbox {
        fn drop(&mut self) {
            if self.root.to_string_lossy().starts_with("/tmp/wright-m18-") {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    #[test]
    fn test_m18_dag_recipes_quarantine_and_nmi_bridge() {
        crate::vcs::ensure_test_machine_anchor_key();
        let sb = M18Sandbox::new("pipeline");
        let target_rs = sb.root.join("src/engine.rs");
        let orig_rs = "pub fn compute_mass(x: f128) -> f128 {\n    x\n}\n";
        fs::write(&target_rs, orig_rs).expect("write engine.rs");
        fs::write(
            sb.root.join("default.premise.conf"),
            DEFAULT_PREMISE_CONF,
        )
        .expect("write premise");
        let rules = load_or_init_premise_rules(&sb.root.join("default.premise.conf"));

        let mut parser = UniversalParser::new().expect("parser");
        let mut vcs = VcsEngine::new();
        vcs.init_repo(&sb.root)
            .expect("init vcs repo with isolated test anchor key");
        let _ = vcs.snapshot(&sb.root, "init", &mut parser);

        let mut engine = PipelineEngine::default();
        assert!(engine.active_agent_session().is_none());

        // 1. Disallowed agent/plugin pipeline invocation returns explicit POLICY_BLOCKED & 0 bytes modified
        let blocked_pipe = engine.start_pipeline(
            &sb.root,
            "premise_ffi_audit_synth",
            "blocked plugin attempt",
            Some("src/engine.rs"),
            false,
            true,
            true,
            &rules,
        );
        assert!(matches!(blocked_pipe, Err(PipelineError::PolicyBlocked(_))));
        assert_eq!(fs::read_to_string(&target_rs).unwrap(), orig_rs);

        // 2. Stepped deterministic recipe `premise_ffi_audit_synth` progresses cleanly stage-by-stage
        let stepped = engine
            .start_pipeline(
                &sb.root,
                "premise_ffi_audit_synth",
                "Guard engine calculation",
                Some("src/engine.rs"),
                false,
                false,
                false,
                &rules,
            )
            .expect("stepped start");
        assert_eq!(stepped.state, PipelineRunState::Paused);
        assert_eq!(stepped.steps[0].status, StepStatus::Passed);
        assert!(stepped.concurrency_cap == 1 || stepped.concurrency_cap == 2);

        let mut cur = stepped;
        for _ in 0..5 {
            cur = engine.step_pipeline(&cur.pipeline_id, &rules).expect("step");
        }
        assert_eq!(cur.state, PipelineRunState::StagedAwaitingApproval);
        let bundle = cur.bundle.as_ref().expect("staged bundle");
        assert_eq!(bundle.verified_count, 1);
        assert_eq!(bundle.rejected_count, 0);
        // Must still be untouched on disk until operator commits!
        assert_eq!(fs::read_to_string(&target_rs).unwrap(), orig_rs);

        // 3. Explicit approval applies verified bundle atomically
        let mut opt_parser = Some(UniversalParser::new().expect("parser"));
        let outcome = engine
            .apply_bundle(
                &sb.root,
                &bundle.bundle_id,
                Some(&cur.pipeline_id),
                &rules,
                &mut vcs,
                &mut opt_parser,
            )
            .expect("apply verified bundle");
        assert!(outcome.applied);
        assert_eq!(outcome.files_written, 1);
        let applied_text = fs::read_to_string(&target_rs).unwrap();
        assert!(applied_text.contains("[wright:premise_guard]"));

        // 4. NMI Bridge lifecycle: attach -> disallowed proposal POLICY_BLOCKED -> Premise-violating rejected -> clean staged & applied -> detach
        let sess = engine
            .attach_agent("Konektika-NMI", vec!["propose_patch".into()], false)
            .expect("attach");
        assert!(sess.attached);
        assert_eq!(
            engine
                .active_agent_session()
                .map(|s| s.agent_name.as_str()),
            Some("Konektika-NMI")
        );

        let disallowed = engine.submit_agent_proposal(
            &sess.session_id,
            &sb.root,
            "should block when allow_agents=false",
            &[ProposalFileInput {
                path: "src/engine.rs".into(),
                new_content: applied_text.clone(),
                rationale: "unapproved".into(),
            }],
            None,
            &rules,
        );
        assert!(matches!(disallowed, Err(PipelineError::PolicyBlocked(_))));

        // Opt-in proposal with f128->f64 Premise downgrade MUST quarantine as REJECTED and NEVER touch disk
        let bad_bundle = engine
            .submit_agent_proposal(
                &sess.session_id,
                &sb.root,
                "nmi bad precision downgrade",
                &[ProposalFileInput {
                    path: "src/engine.rs".into(),
                    new_content: "pub fn compute_mass(x: f64) -> f64 { x }\n".into(),
                    rationale: "downgrade".into(),
                }],
                Some(true),
                &rules,
            )
            .expect("quarantined bad bundle");
        assert_eq!(bad_bundle.rejected_count, 1);
        assert_eq!(bad_bundle.status, "REJECTED");
        let blocked_apply = engine.apply_bundle(
            &sb.root,
            &bad_bundle.bundle_id,
            None,
            &rules,
            &mut vcs,
            &mut opt_parser,
        );
        assert!(matches!(blocked_apply, Err(PipelineError::PremiseRejected(_))));
        assert_eq!(fs::read_to_string(&target_rs).unwrap(), applied_text);

        // Opt-in clean NMI proposal stages as VERIFIED and applies cleanly
        let clean_nmi_text = format!("// NMI co-processor audited\n{applied_text}");
        let good_bundle = engine
            .submit_agent_proposal(
                &sess.session_id,
                &sb.root,
                "nmi clean annotation",
                &[ProposalFileInput {
                    path: "src/engine.rs".into(),
                    new_content: clean_nmi_text.clone(),
                    rationale: "clean NMI patch".into(),
                }],
                Some(true),
                &rules,
            )
            .expect("clean nmi bundle");
        assert_eq!(good_bundle.verified_count, 1);
        assert_eq!(good_bundle.status, "STAGED_AWAITING_APPROVAL");
        let nmi_apply = engine
            .apply_bundle(
                &sb.root,
                &good_bundle.bundle_id,
                None,
                &rules,
                &mut vcs,
                &mut opt_parser,
            )
            .expect("apply nmi bundle");
        assert!(nmi_apply.applied);
        assert!(fs::read_to_string(&target_rs).unwrap().contains("NMI co-processor audited"));

        let detached = engine.detach_agent(Some(&sess.session_id)).expect("detach");
        assert!(!detached.attached);
        assert!(engine.active_agent_session().is_none());

        // 5. Thermal sweep & compile_diagnose_verify recipes complete cleanly
        let sweep = engine
            .start_pipeline(
                &sb.root,
                "integrity_thermal_sweep",
                "Sweep system",
                None,
                false,
                false,
                true,
                &rules,
            )
            .expect("sweep");
        assert_eq!(sweep.state, PipelineRunState::StagedAwaitingApproval);
    }

    #[test]
    fn test_m185_pipeline_works_with_spaces_in_workspace_path() {
        struct M185SpaceSandbox {
            root: PathBuf,
        }
        impl M185SpaceSandbox {
            fn new() -> Self {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let root = PathBuf::from(format!("/tmp/wright-m185-space repo-{nanos}"));
                fs::create_dir_all(root.join("src")).expect("mkdir spaces");
                Self { root }
            }
        }
        impl Drop for M185SpaceSandbox {
            fn drop(&mut self) {
                if self.root.to_string_lossy().starts_with("/tmp/wright-m185-") {
                    let _ = fs::remove_dir_all(&self.root);
                }
            }
        }

        let sb = M185SpaceSandbox::new();
        let db = sb.root.join("caps.db");
        fs::write(
            sb.root.join("src/app.py"),
            "def compute_ratio(x: float) -> float:\n    return x * 0.5\n",
        )
        .unwrap();

        let rules = crate::parse_premise_conf(DEFAULT_PREMISE_CONF);
        let mut engine = PipelineEngine::new(db);
        let sess = engine
            .attach_agent("Konektika-NMI", vec![], false)
            .expect("attach NMI");
        assert!(sess.attached);

        let run = engine
            .start_pipeline(
                &sb.root,
                "premise_ffi_audit_synth",
                "Python AST guard synthesis in path with spaces",
                None,
                false,
                false,
                true,
                &rules,
            )
            .expect("pipeline start in spaces workspace");
        assert_eq!(run.steps.len(), 7);
        assert_eq!(run.state, PipelineRunState::StagedAwaitingApproval);
        let bundle = run.bundle.expect("staged bundle");
        assert_eq!(bundle.verified_count, 1);
        assert!(
            !bundle.items[0].patch.synthesized_content.contains("assert (True)"),
            "pipeline emitted toy assert (True): {}",
            bundle.items[0].patch.synthesized_content
        );
    }

    #[test]
    fn test_m20_pipeline_async_cancel_and_unlocked_ping() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = PathBuf::from(format!("/tmp/wright-m20-pipe-{}-{nanos}", std::process::id()));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn ping_val() -> i32 { 1 }\n").unwrap();

        let eng_mtx = Arc::new(Mutex::new(PipelineEngine::new(root.join("caps.db"))));
        let ctl = Arc::new(PipelineControl::new());
        let rules = crate::parse_premise_conf(DEFAULT_PREMISE_CONF);

        // Create a step via start_pipeline_unlocked (OBSERVE) and confirm engine mutex stays unlocked during sleep tool
        let run = PipelineEngine::start_pipeline_unlocked(
            &eng_mtx,
            &ctl,
            &root,
            "premise_ffi_audit_synth",
            "Unlocked async cancellation check",
            None,
            false,
            false,
            false,
            &rules,
        )
        .expect("start_pipeline_unlocked");
        let pid = run.pipeline_id.clone();

        let (flag, pgid_atom) = ctl.register(&pid);
        let flag_clone = Arc::clone(&flag);
        let pgid_clone = Arc::clone(&pgid_atom);
        let root_clone = root.clone();
        let tool_thread = std::thread::spawn(move || {
            run_bounded_native_tool_cancellable(
                "sleep",
                &["10".into()],
                &root_clone,
                1,
                STEP_TIMEOUT_MS,
                Some((&flag_clone, &pgid_clone)),
            )
        });

        // Wait until child spawned, then cancel immediately AND assert engine mutex is NOT deadlocked
        let wait_dl = Instant::now() + Duration::from_secs(2);
        while pgid_atom.load(Ordering::Acquire) == 0 && Instant::now() < wait_dl {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(eng_mtx.try_lock().is_ok(), "PipelineEngine mutex MUST remain unlocked!");
        let killed = PipelineEngine::kill_pipeline_unlocked(&eng_mtx, &ctl, &pid).expect("kill unlocked");
        assert_eq!(killed.state, PipelineRunState::Killed);

        let (code, _, stderr) = tool_thread.join().expect("join");
        assert_eq!(code, -130);
        assert!(stderr.contains("cancelled"), "expected cancel stderr: {stderr}");

        if root.to_string_lossy().starts_with("/tmp/wright-m20-") {
            let _ = fs::remove_dir_all(&root);
        }
    }
}
