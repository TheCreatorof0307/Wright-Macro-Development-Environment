//! Multi-Actor SwarmPipeline DAG Orchestrator & Runaway Worker Containment (M24 v2.4.0).
//!
//! Executes declarative multi-actor DAGs (`SwarmDagSpec`) validated by Kahn's topological sort
//! (rejecting cycles immediately with `DAG_CYCLE_ERROR`), consulting Ring 1 Module C's
//! Combinatorial Thermal/Load Optimizer (`dT/dt`) on every dispatch wave while honoring Ring 0's
//! hard `ResourceLease` ceilings. Non-human workers that submit Premise-poisoned edits
//! (`f128 -> f64`) or hit `>= 2` consecutive failures/timeouts are immediately auto-contained:
//! RBAC non-human sessions revoked, poisoned overlays discarded, `AnomalyAlert` published, and
//! `0` canonical disk bytes mutated.

use crate::quorum::{QuorumKind, QuorumManager};
use crate::rbac::ActorRole;
use crate::resource_lease::{ExecutionLane, ResourceLeaseManager};
use crate::ring1_core::{OptimizerTaskHint, Ring1Core};
use crate::supervisor::JobSupervisor;
use crate::swarm_vcs::SwarmVcsManager;
use crate::wire::MsgValue;
use crate::workspace_scan::is_unbounded_workspace_root;
use crate::wright_bus::{BusTopic, WrightBus};
use rusqlite::{Connection, OpenFlags, params};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::fs;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const SWARM_PIPELINE_MAX_TASKS: usize = 64;
pub const SWARM_PIPELINE_MAX_RETRIES: u8 = 2;
pub const SWARM_PIPELINE_FAILURE_CONTAIN_THRESHOLD: u32 = 2;
pub const SWARM_PIPELINE_DEFAULT_SHELL_TIMEOUT_MS: u64 = 15_000;

static SWARM_RUN_SEQ: AtomicU64 = AtomicU64::new(1);

pub type SwarmWorkerContainFn = Arc<dyn Fn(&str, &str) -> usize + Send + Sync>;

#[derive(Clone, Debug)]
pub enum SwarmTaskKind {
    OverlayEdit {
        rel_path: String,
        content: String,
    },
    VerifyPremise {
        rel_paths: Vec<String>,
    },
    ShellStage {
        command: String,
        args: Vec<String>,
        timeout_ms: u64,
    },
    MergeQuorum {
        required_m: u8,
        eligible_n: u8,
        require_human_signer: bool,
        summary: String,
    },
}

impl SwarmTaskKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OverlayEdit { .. } => "OverlayEdit",
            Self::VerifyPremise { .. } => "VerifyPremise",
            Self::ShellStage { .. } => "ShellStage",
            Self::MergeQuorum { .. } => "MergeQuorum",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SwarmTaskSpec {
    pub task_id: String,
    pub name: String,
    pub actor_id: String,
    pub role: ActorRole,
    pub kind: SwarmTaskKind,
    pub depends_on: Vec<String>,
    pub estimated_cost_ms: u64,
    pub thermal_weight: u8, // 1 = cool/verify, 2 = normal, 3 = heavy
    pub max_retries: u8,    // <= 2
}

#[derive(Clone, Debug)]
pub struct SwarmDagSpec {
    pub name: String,
    pub tasks: Vec<SwarmTaskSpec>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SwarmTaskState {
    Pending,
    Running,
    Passed,
    Failed,
    Contained,
    Skipped,
    Cancelled,
}

impl SwarmTaskState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Running => "RUNNING",
            Self::Passed => "PASSED",
            Self::Failed => "FAILED",
            Self::Contained => "CONTAINED",
            Self::Skipped => "SKIPPED",
            Self::Cancelled => "CANCELLED",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Passed | Self::Failed | Self::Contained | Self::Skipped | Self::Cancelled
        )
    }
}

#[derive(Clone, Debug)]
pub struct SwarmTaskRecord {
    pub task_id: String,
    pub name: String,
    pub actor_id: String,
    pub role: ActorRole,
    pub kind: String,
    pub thermal_weight: u8,
    pub state: SwarmTaskState,
    pub attempts: u32,
    pub overlay_id: Option<String>,
    pub quorum_proposal_id: Option<String>,
    pub detail: String,
    pub duration_ms: u64,
    pub depends_on: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct SwarmPipelineRunSnapshot {
    pub run_id: String,
    pub workspace_root: String,
    pub name: String,
    pub caller_actor: String,
    pub status: String, // RUNNING | PASSED | PASSED_WITH_CONTAINMENT | FAILED | CANCELLED
    pub optimizer_regime: String,
    pub effective_concurrency: u8,
    pub dispatch_order: Vec<String>,
    pub quorum_proposal_id: Option<String>,
    pub contained_actors: Vec<String>,
    pub revoked_sessions_total: u64,
    pub created_epoch_ms: u64,
    pub finished_epoch_ms: Option<u64>,
    pub tasks: Vec<SwarmTaskRecord>,
}

#[derive(Clone, Debug)]
pub struct SwarmPipelineError {
    pub code: String,
    pub message: String,
}

impl SwarmPipelineError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
        }
    }
}

impl fmt::Display for SwarmPipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for SwarmPipelineError {}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Validates a `SwarmDagSpec` via Kahn's topological sort and computes longest remaining
/// critical-path depth for every task. Rejects cycles immediately with `DAG_CYCLE_ERROR`.
pub fn validate_swarm_dag(
    spec: &SwarmDagSpec,
) -> Result<(Vec<String>, HashMap<String, u32>), SwarmPipelineError> {
    if spec.tasks.is_empty() {
        return Err(SwarmPipelineError::new(
            "INVALID_ARG",
            "SwarmDagSpec must contain at least one task",
        ));
    }
    if spec.tasks.len() > SWARM_PIPELINE_MAX_TASKS {
        return Err(SwarmPipelineError::new(
            "INVALID_ARG",
            format!("SwarmDagSpec exceeds max {} tasks", SWARM_PIPELINE_MAX_TASKS),
        ));
    }

    let mut index_by_id: HashMap<&str, usize> = HashMap::with_capacity(spec.tasks.len());
    for (idx, t) in spec.tasks.iter().enumerate() {
        if t.task_id.trim().is_empty() {
            return Err(SwarmPipelineError::new("INVALID_ARG", "task_id must not be empty"));
        }
        if index_by_id.insert(t.task_id.as_str(), idx).is_some() {
            return Err(SwarmPipelineError::new(
                "INVALID_ARG",
                format!("duplicate task_id '{}'", t.task_id),
            ));
        }
    }

    let n = spec.tasks.len();
    let mut indegree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, t) in spec.tasks.iter().enumerate() {
        let mut seen_deps = BTreeSet::new();
        for dep in &t.depends_on {
            if !seen_deps.insert(dep.as_str()) {
                continue;
            }
            let Some(&dep_idx) = index_by_id.get(dep.as_str()) else {
                return Err(SwarmPipelineError::new(
                    "INVALID_ARG",
                    format!("task '{}' depends on unknown task '{}'", t.task_id, dep),
                ));
            };
            if dep_idx == idx {
                return Err(SwarmPipelineError::new(
                    "DAG_CYCLE_ERROR",
                    format!("self-dependency cycle detected on task '{}'", t.task_id),
                ));
            }
            dependents[dep_idx].push(idx);
            indegree[idx] += 1;
        }
    }

    let mut q: VecDeque<usize> = VecDeque::new();
    for (idx, &deg) in indegree.iter().enumerate() {
        if deg == 0 {
            q.push_back(idx);
        }
    }

    let mut topo_indices: Vec<usize> = Vec::with_capacity(n);
    while let Some(u) = q.pop_front() {
        topo_indices.push(u);
        for &v in &dependents[u] {
            indegree[v] -= 1;
            if indegree[v] == 0 {
                q.push_back(v);
            }
        }
    }

    if topo_indices.len() != n {
        return Err(SwarmPipelineError::new(
            "DAG_CYCLE_ERROR",
            "cycle detected in SwarmDagSpec task dependencies",
        ));
    }

    // Bottom-up longest remaining critical-path depth (number of hops to sink)
    let mut depth = vec![1u32; n];
    for &u in topo_indices.iter().rev() {
        let mut best_child = 0u32;
        for &v in &dependents[u] {
            best_child = best_child.max(depth[v]);
        }
        depth[u] = 1u32.saturating_add(best_child);
    }

    let topo_ids: Vec<String> = topo_indices
        .iter()
        .map(|&i| spec.tasks[i].task_id.clone())
        .collect();
    let mut depth_map = HashMap::with_capacity(n);
    for (idx, t) in spec.tasks.iter().enumerate() {
        depth_map.insert(t.task_id.clone(), depth[idx]);
    }
    Ok((topo_ids, depth_map))
}

fn open_pipeline_db(canon_root: &Path) -> Result<Connection, SwarmPipelineError> {
    let wright_dir = canon_root.join(".wright");
    fs::create_dir_all(&wright_dir)
        .map_err(|e| SwarmPipelineError::new("IO_ERROR", format!("create .wright dir failed: {e}")))?;
    let db_path = wright_dir.join("swarm_pipeline.db");
    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
    )
    .map_err(|e| SwarmPipelineError::new("IO_ERROR", format!("open swarm_pipeline.db failed: {e}")))?;
    let _ = conn.busy_timeout(Duration::from_millis(2000));
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=FULL;
         CREATE TABLE IF NOT EXISTS swarm_pipeline_runs (
             run_id TEXT PRIMARY KEY,
             workspace_root TEXT NOT NULL,
             name TEXT NOT NULL,
             caller_actor TEXT NOT NULL,
             status TEXT NOT NULL,
             optimizer_regime TEXT NOT NULL,
             effective_concurrency INTEGER NOT NULL,
             quorum_proposal_id TEXT,
             contained_actors TEXT NOT NULL,
             revoked_sessions_total INTEGER NOT NULL,
             created_epoch_ms INTEGER NOT NULL,
             finished_epoch_ms INTEGER
         );
         CREATE TABLE IF NOT EXISTS swarm_pipeline_tasks (
             run_id TEXT NOT NULL,
             task_id TEXT NOT NULL,
             name TEXT NOT NULL,
             actor_id TEXT NOT NULL,
             role TEXT NOT NULL,
             kind TEXT NOT NULL,
             thermal_weight INTEGER NOT NULL,
             state TEXT NOT NULL,
             attempts INTEGER NOT NULL,
             overlay_id TEXT,
             quorum_proposal_id TEXT,
             detail TEXT NOT NULL,
             duration_ms INTEGER NOT NULL,
             PRIMARY KEY (run_id, task_id)
         );",
    )
    .map_err(|e| {
        SwarmPipelineError::new("IO_ERROR", format!("init swarm_pipeline.db schema failed: {e}"))
    })?;
    let check: String = conn
        .query_row("PRAGMA quick_check;", [], |r| r.get(0))
        .unwrap_or_else(|_| "error".to_string());
    if !check.eq_ignore_ascii_case("ok") {
        return Err(SwarmPipelineError::new(
            "INTEGRITY_ERROR",
            format!("swarm_pipeline.db quick_check failed: {check}"),
        ));
    }
    Ok(conn)
}

fn persist_pipeline_snapshot(canon_root: &Path, snap: &SwarmPipelineRunSnapshot) {
    if !canon_root.is_dir() {
        return;
    }
    let Ok(conn) = open_pipeline_db(canon_root) else {
        return;
    };
    let contained_csv = snap.contained_actors.join(",");
    let _ = conn.execute(
        "INSERT OR REPLACE INTO swarm_pipeline_runs
         (run_id, workspace_root, name, caller_actor, status, optimizer_regime,
          effective_concurrency, quorum_proposal_id, contained_actors,
          revoked_sessions_total, created_epoch_ms, finished_epoch_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        params![
            snap.run_id,
            snap.workspace_root,
            snap.name,
            snap.caller_actor,
            snap.status,
            snap.optimizer_regime,
            i64::from(snap.effective_concurrency),
            snap.quorum_proposal_id,
            contained_csv,
            snap.revoked_sessions_total as i64,
            snap.created_epoch_ms as i64,
            snap.finished_epoch_ms.map(|v| v as i64),
        ],
    );
    for t in &snap.tasks {
        let _ = conn.execute(
            "INSERT OR REPLACE INTO swarm_pipeline_tasks
             (run_id, task_id, name, actor_id, role, kind, thermal_weight, state,
              attempts, overlay_id, quorum_proposal_id, detail, duration_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![
                snap.run_id,
                t.task_id,
                t.name,
                t.actor_id,
                t.role.as_str(),
                t.kind,
                i64::from(t.thermal_weight),
                t.state.as_str(),
                i64::from(t.attempts),
                t.overlay_id,
                t.quorum_proposal_id,
                t.detail,
                t.duration_ms as i64,
            ],
        );
    }
}

struct ActiveSwarmRun {
    snapshot: Mutex<SwarmPipelineRunSnapshot>,
    cancel_requested: AtomicBool,
}

enum TaskExecOutcome {
    Passed {
        overlay_id: Option<String>,
        quorum_proposal_id: Option<String>,
        detail: String,
        attempts: u32,
        duration_ms: u64,
    },
    Failed {
        premise_poisoned: bool,
        attempts: u32,
        consecutive_failures: u32,
        detail: String,
        duration_ms: u64,
    },
    Cancelled {
        attempts: u32,
        detail: String,
        duration_ms: u64,
    },
}

const MAX_RETAINED_SWARM_RUNS: usize = 64;

pub struct SwarmPipelineManager {
    bus: Arc<WrightBus>,
    leases: Arc<ResourceLeaseManager>,
    ring1: Arc<Ring1Core>,
    swarm_vcs: Arc<SwarmVcsManager>,
    quorum: Arc<QuorumManager>,
    supervisor: Arc<JobSupervisor>,
    contain_worker: SwarmWorkerContainFn,
    runs: Mutex<BTreeMap<String, Arc<ActiveSwarmRun>>>,
    workers: Mutex<Vec<(Arc<AtomicBool>, JoinHandle<()>)>>,
    lock_poison_recoveries: AtomicU64,
}

impl SwarmPipelineManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        bus: Arc<WrightBus>,
        leases: Arc<ResourceLeaseManager>,
        ring1: Arc<Ring1Core>,
        swarm_vcs: Arc<SwarmVcsManager>,
        quorum: Arc<QuorumManager>,
        supervisor: Arc<JobSupervisor>,
        contain_worker: SwarmWorkerContainFn,
    ) -> Arc<Self> {
        Arc::new(Self {
            bus,
            leases,
            ring1,
            swarm_vcs,
            quorum,
            supervisor,
            contain_worker,
            runs: Mutex::new(BTreeMap::new()),
            workers: Mutex::new(Vec::new()),
            lock_poison_recoveries: AtomicU64::new(0),
        })
    }

    fn reap_finished_workers_and_prune_runs(&self) {
        let mut to_join: Vec<JoinHandle<()>> = Vec::new();
        {
            let mut workers = self.lock_or(&self.workers);
            let mut keep = Vec::with_capacity(workers.len());
            for (done, jh) in workers.drain(..) {
                if done.load(Ordering::Acquire) {
                    to_join.push(jh);
                } else {
                    keep.push((done, jh));
                }
            }
            *workers = keep;
        }
        for jh in to_join {
            let _ = jh.join();
        }
        let mut runs = self.lock_or(&self.runs);
        if runs.len() > MAX_RETAINED_SWARM_RUNS {
            let mut terminal: Vec<(u64, String)> = runs
                .iter()
                .filter_map(|(id, active)| {
                    let snap = self.lock_or(&active.snapshot);
                    if snap.finished_epoch_ms.is_some() {
                        Some((snap.created_epoch_ms, id.clone()))
                    } else {
                        None
                    }
                })
                .collect();
            terminal.sort_by_key(|(ts, _)| *ts);
            let excess = runs.len().saturating_sub(MAX_RETAINED_SWARM_RUNS);
            for (_, id) in terminal.into_iter().take(excess) {
                runs.remove(&id);
            }
        }
    }

    fn lock_or<'a, T>(&self, m: &'a Mutex<T>) -> std::sync::MutexGuard<'a, T> {
        m.lock().unwrap_or_else(|e| {
            self.lock_poison_recoveries.fetch_add(1, Ordering::Relaxed);
            e.into_inner()
        })
    }

    /// Runs a multi-actor `SwarmDagSpec` synchronously (or asynchronously when `async_mode == true`).
    /// Validates Kahn's topological sort first so cyclic DAGs fail immediately with `DAG_CYCLE_ERROR`
    /// and 0 tasks spawned.
    pub fn start_run(
        self: &Arc<Self>,
        workspace_root: &Path,
        spec: SwarmDagSpec,
        caller_actor: &str,
        async_mode: bool,
    ) -> Result<SwarmPipelineRunSnapshot, SwarmPipelineError> {
        let canon_root = fs::canonicalize(workspace_root).map_err(|e| {
            SwarmPipelineError::new("POLICY_BLOCKED", format!("invalid workspace root: {e}"))
        })?;
        if !canon_root.is_dir() || is_unbounded_workspace_root(&canon_root) {
            return Err(SwarmPipelineError::new(
                "POLICY_BLOCKED",
                "unbounded or non-directory workspace root rejected",
            ));
        }

        let (_topo, depth_map) = validate_swarm_dag(&spec)?;
        let now = epoch_ms();
        let seq = SWARM_RUN_SEQ.fetch_add(1, Ordering::AcqRel);
        let run_id = format!("sp_{now}_{seq}");
        let initial_tasks: Vec<SwarmTaskRecord> = spec
            .tasks
            .iter()
            .map(|t| SwarmTaskRecord {
                task_id: t.task_id.clone(),
                name: if t.name.is_empty() {
                    t.task_id.clone()
                } else {
                    t.name.clone()
                },
                actor_id: t.actor_id.clone(),
                role: t.role,
                kind: t.kind.as_str().to_string(),
                thermal_weight: t.thermal_weight.clamp(1, 3),
                state: SwarmTaskState::Pending,
                attempts: 0,
                overlay_id: None,
                quorum_proposal_id: None,
                detail: String::new(),
                duration_ms: 0,
                depends_on: t.depends_on.clone(),
            })
            .collect();

        let initial_snap = SwarmPipelineRunSnapshot {
            run_id: run_id.clone(),
            workspace_root: canon_root.to_string_lossy().into_owned(),
            name: if spec.name.trim().is_empty() {
                "swarm-dag".to_string()
            } else {
                spec.name.trim().to_string()
            },
            caller_actor: caller_actor.to_string(),
            status: "RUNNING".to_string(),
            optimizer_regime: "NOMINAL".to_string(),
            effective_concurrency: 1,
            dispatch_order: Vec::new(),
            quorum_proposal_id: None,
            contained_actors: Vec::new(),
            revoked_sessions_total: 0,
            created_epoch_ms: now,
            finished_epoch_ms: None,
            tasks: initial_tasks,
        };

        self.reap_finished_workers_and_prune_runs();
        let active = Arc::new(ActiveSwarmRun {
            snapshot: Mutex::new(initial_snap.clone()),
            cancel_requested: AtomicBool::new(false),
        });
        self.lock_or(&self.runs)
            .insert(run_id.clone(), Arc::clone(&active));

        let _ = self.bus.publish(
            BusTopic::SwarmPipelineEvent,
            caller_actor,
            format!(
                "started SwarmPipeline {run_id} '{}' ({} task(s))",
                initial_snap.name,
                spec.tasks.len()
            ),
            MsgValue::Map(vec![
                (MsgValue::Str("action".into()), MsgValue::Str("start".into())),
                (MsgValue::Str("run_id".into()), MsgValue::Str(run_id.clone())),
                (MsgValue::Str("status".into()), MsgValue::Str("RUNNING".into())),
                (
                    MsgValue::Str("task_count".into()),
                    MsgValue::Uint(spec.tasks.len() as u64),
                ),
            ]),
        );

        if async_mode {
            let mgr = Arc::clone(self);
            let root_cl = canon_root;
            let active_cl = Arc::clone(&active);
            let run_id_cl = run_id.clone();
            let caller_cl = caller_actor.to_string();
            let done_flag = Arc::new(AtomicBool::new(false));
            let done_cl = Arc::clone(&done_flag);
            let jh = thread::Builder::new()
                .name(format!("swarm-dag-{seq}"))
                .spawn(move || {
                    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        mgr.execute_dag_blocking(&root_cl, spec, depth_map, &active_cl);
                    }));
                    if let Err(payload) = caught {
                        let reason = if let Some(s) = payload.downcast_ref::<&str>() {
                            (*s).to_string()
                        } else if let Some(s) = payload.downcast_ref::<String>() {
                            s.clone()
                        } else {
                            "non-string panic payload".to_string()
                        };
                        let failed_snap = {
                            let mut snap = mgr.lock_or(&active_cl.snapshot);
                            snap.status = "FAILED".to_string();
                            snap.finished_epoch_ms = Some(epoch_ms());
                            for t in &mut snap.tasks {
                                if matches!(t.state, SwarmTaskState::Pending | SwarmTaskState::Running) {
                                    t.state = SwarmTaskState::Failed;
                                    t.detail = format!("OUTER_DAG_PANICKED: {reason}");
                                }
                            }
                            snap.clone()
                        };
                        persist_pipeline_snapshot(&root_cl, &failed_snap);
                        let _ = mgr.bus.publish(
                            BusTopic::SwarmPipelineEvent,
                            &caller_cl,
                            format!("SwarmPipeline {run_id_cl} FAILED (OUTER_DAG_PANICKED: {reason})"),
                            MsgValue::Map(vec![
                                (MsgValue::Str("action".into()), MsgValue::Str("finish".into())),
                                (MsgValue::Str("run_id".into()), MsgValue::Str(run_id_cl)),
                                (MsgValue::Str("status".into()), MsgValue::Str("FAILED".into())),
                            ]),
                        );
                    }
                    done_cl.store(true, Ordering::Release);
                })
                .map_err(|e| {
                    SwarmPipelineError::new("IO_ERROR", format!("spawn swarm worker failed: {e}"))
                })?;
            self.lock_or(&self.workers).push((done_flag, jh));
            Ok(initial_snap)
        } else {
            self.execute_dag_blocking(&canon_root, spec, depth_map, &active);
            let final_snap = self.lock_or(&active.snapshot).clone();
            Ok(final_snap)
        }
    }

    pub fn get_status(&self, run_id: &str) -> Option<SwarmPipelineRunSnapshot> {
        let active = self.lock_or(&self.runs).get(run_id).cloned()?;
        let snap = self.lock_or(&active.snapshot).clone();
        Some(snap)
    }

    pub fn list_runs(&self, workspace_root: Option<&Path>) -> Vec<SwarmPipelineRunSnapshot> {
        let filter_root = workspace_root
            .and_then(|p| fs::canonicalize(p).ok())
            .map(|p| p.to_string_lossy().into_owned());
        let handles: Vec<Arc<ActiveSwarmRun>> = self.lock_or(&self.runs).values().cloned().collect();
        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            let snap = self.lock_or(&h.snapshot).clone();
            if filter_root
                .as_ref()
                .is_none_or(|fr| snap.workspace_root == *fr)
            {
                out.push(snap);
            }
        }
        out.sort_by(|a, b| {
            a.created_epoch_ms
                .cmp(&b.created_epoch_ms)
                .then_with(|| a.run_id.cmp(&b.run_id))
        });
        out
    }

    pub fn cancel_run(&self, run_id: &str, caller_actor: &str) -> Result<String, SwarmPipelineError> {
        let active = self
            .lock_or(&self.runs)
            .get(run_id)
            .cloned()
            .ok_or_else(|| {
                SwarmPipelineError::new("NOT_FOUND", format!("swarm pipeline run not found: {run_id}"))
            })?;
        active.cancel_requested.store(true, Ordering::Release);
        let status = {
            let mut snap = self.lock_or(&active.snapshot);
            if snap.status == "RUNNING" {
                snap.status = "CANCELLED".to_string();
                snap.finished_epoch_ms = Some(epoch_ms());
                for t in &mut snap.tasks {
                    if !t.state.is_terminal() {
                        t.state = SwarmTaskState::Cancelled;
                        t.detail = "cancelled by operator".to_string();
                    }
                }
            }
            snap.status.clone()
        };
        let _ = self.bus.publish(
            BusTopic::SwarmPipelineEvent,
            caller_actor,
            format!("cancelled SwarmPipeline {run_id}"),
            MsgValue::Map(vec![
                (MsgValue::Str("action".into()), MsgValue::Str("cancel".into())),
                (MsgValue::Str("run_id".into()), MsgValue::Str(run_id.to_string())),
                (MsgValue::Str("status".into()), MsgValue::Str(status.clone())),
            ]),
        );
        Ok(status)
    }

    /// Clean teardown on daemon shutdown: marks running runs cancelled, joins worker threads,
    /// and never writes ghost DB files into removed temporary directories.
    pub fn shutdown_all(&self) {
        let active_handles: Vec<Arc<ActiveSwarmRun>> =
            self.lock_or(&self.runs).values().cloned().collect();
        for h in &active_handles {
            h.cancel_requested.store(true, Ordering::Release);
        }
        let handles: Vec<(Arc<AtomicBool>, JoinHandle<()>)> =
            self.lock_or(&self.workers).drain(..).collect();
        for (_, jh) in handles {
            let _ = jh.join();
        }
        self.lock_or(&self.runs).clear();
    }

    fn execute_dag_blocking(
        &self,
        canon_root: &Path,
        spec: SwarmDagSpec,
        depth_map: HashMap<String, u32>,
        active: &Arc<ActiveSwarmRun>,
    ) {
        let task_by_id: HashMap<String, SwarmTaskSpec> = spec
            .tasks
            .iter()
            .cloned()
            .map(|t| (t.task_id.clone(), t))
            .collect();
        let mut states: HashMap<String, SwarmTaskState> = spec
            .tasks
            .iter()
            .map(|t| (t.task_id.clone(), SwarmTaskState::Pending))
            .collect();
        let mut actor_overlays: HashMap<String, String> = HashMap::new();
        let mut actor_fail_streaks: HashMap<String, u32> = HashMap::new();
        let mut contained_actors: BTreeSet<String> = BTreeSet::new();
        let mut clean_overlay_ids: Vec<String> = Vec::new();
        let mut dispatch_order: Vec<String> = Vec::new();
        let mut quorum_proposal_id: Option<String> = None;
        let mut revoked_sessions_total = 0u64;
        let mut last_regime = "NOMINAL".to_string();
        let mut last_conc = 1u8;

        let run_id = self.lock_or(&active.snapshot).run_id.clone();
        let caller_actor = self.lock_or(&active.snapshot).caller_actor.clone();

        loop {
            if active.cancel_requested.load(Ordering::Acquire) {
                for (tid, st) in &mut states {
                    if !st.is_terminal() {
                        *st = SwarmTaskState::Cancelled;
                        self.update_task_record(active, tid, |r| {
                            r.state = SwarmTaskState::Cancelled;
                            r.detail = "cancelled".to_string();
                        });
                    }
                }
                break;
            }

            // Skip tasks whose actor is already contained or whose non-quarantined upstream failed
            let mut progressed_skips = true;
            while progressed_skips {
                progressed_skips = false;
                for t in &spec.tasks {
                    if states.get(&t.task_id).copied() != Some(SwarmTaskState::Pending) {
                        continue;
                    }
                    if contained_actors.contains(&t.actor_id) {
                        states.insert(t.task_id.clone(), SwarmTaskState::Contained);
                        self.update_task_record(active, &t.task_id, |r| {
                            r.state = SwarmTaskState::Contained;
                            r.detail = format!("actor '{}' previously contained", t.actor_id);
                        });
                        progressed_skips = true;
                        continue;
                    }
                    let is_merge = matches!(t.kind, SwarmTaskKind::MergeQuorum { .. });
                    let has_hard_fail_dep = t.depends_on.iter().any(|d| {
                        let ds = states.get(d).copied().unwrap_or(SwarmTaskState::Pending);
                        if is_merge {
                            // MergeQuorum tolerates a quarantined/contained poisoned sibling if clean overlays exist
                            matches!(ds, SwarmTaskState::Failed | SwarmTaskState::Skipped | SwarmTaskState::Cancelled)
                        } else {
                            matches!(
                                ds,
                                SwarmTaskState::Failed
                                    | SwarmTaskState::Contained
                                    | SwarmTaskState::Skipped
                                    | SwarmTaskState::Cancelled
                            )
                        }
                    });
                    if has_hard_fail_dep {
                        states.insert(t.task_id.clone(), SwarmTaskState::Skipped);
                        self.update_task_record(active, &t.task_id, |r| {
                            r.state = SwarmTaskState::Skipped;
                            r.detail = "skipped due to failed upstream dependency".to_string();
                        });
                        progressed_skips = true;
                    }
                }
            }

            // Collect ready tasks
            let mut ready_specs: Vec<&SwarmTaskSpec> = Vec::new();
            for t in &spec.tasks {
                if states.get(&t.task_id).copied() != Some(SwarmTaskState::Pending) {
                    continue;
                }
                let is_merge = matches!(t.kind, SwarmTaskKind::MergeQuorum { .. });
                let deps_done = t.depends_on.iter().all(|d| {
                    let ds = states.get(d).copied().unwrap_or(SwarmTaskState::Pending);
                    if is_merge {
                        matches!(ds, SwarmTaskState::Passed | SwarmTaskState::Contained)
                    } else {
                        ds == SwarmTaskState::Passed
                    }
                });
                if deps_done {
                    ready_specs.push(t);
                }
            }

            if ready_specs.is_empty() {
                break;
            }

            // Consult Ring 1 Module C Combinatorial Thermal/Load Optimizer (dT/dt)
            let hints: Vec<OptimizerTaskHint> = ready_specs
                .iter()
                .map(|t| OptimizerTaskHint {
                    task_id: t.task_id.clone(),
                    estimated_cost_ms: t.estimated_cost_ms.max(1),
                    thermal_weight: t.thermal_weight.clamp(1, 3),
                    critical_path_depth: depth_map.get(&t.task_id).copied().unwrap_or(1),
                })
                .collect();
            let opt_plan = self.ring1.compute_optimizer_plan(&hints, true);
            let (_, _, ring0_max_slots) = self.leases.current_thermal_policy();
            // Ring 0 ResourceLease hard ceiling always dominates advisory concurrency!
            let wave_conc = usize::from(
                opt_plan
                    .recommended_concurrency
                    .min(ring0_max_slots)
                    .max(1),
            );
            last_regime = opt_plan.regime.as_str().to_string();
            last_conc = wave_conc as u8;

            // Select up to `wave_conc` tasks in optimizer-recommended order (distinct actors per parallel wave
            // so two tasks for the same actor never race on the same ActorOverlay).
            let mut wave_ids: Vec<String> = Vec::with_capacity(wave_conc);
            let mut wave_actors: BTreeSet<String> = BTreeSet::new();
            for tid in &opt_plan.ordered_task_ids {
                if wave_ids.len() >= wave_conc {
                    break;
                }
                if let Some(t) = task_by_id.get(tid) {
                    // MergeQuorum runs solo so it snapshots all upstream overlays cleanly
                    if matches!(t.kind, SwarmTaskKind::MergeQuorum { .. }) && !wave_ids.is_empty() {
                        continue;
                    }
                    if wave_actors.insert(t.actor_id.clone()) {
                        wave_ids.push(tid.clone());
                        if matches!(t.kind, SwarmTaskKind::MergeQuorum { .. }) {
                            break;
                        }
                    }
                }
            }
            if wave_ids.is_empty()
                && let Some(first) = opt_plan.ordered_task_ids.first()
            {
                wave_ids.push(first.clone());
            }

            // Pre-assign/reuse per-actor overlay IDs for OverlayEdit tasks before parallel dispatch
            let mut pre_overlays: HashMap<String, Option<String>> = HashMap::new();
            for tid in &wave_ids {
                let t = &task_by_id[tid];
                dispatch_order.push(tid.clone());
                states.insert(tid.clone(), SwarmTaskState::Running);
                self.update_task_record(active, tid, |r| {
                    r.state = SwarmTaskState::Running;
                });
                if matches!(t.kind, SwarmTaskKind::OverlayEdit { .. }) {
                    pre_overlays.insert(tid.clone(), actor_overlays.get(&t.actor_id).cloned());
                } else {
                    pre_overlays.insert(tid.clone(), None);
                }
            }

            let snapshot_clean_overlays = clean_overlay_ids.clone();
            let wave_results: Vec<(String, TaskExecOutcome)> = thread::scope(|s| {
                let mut joins = Vec::with_capacity(wave_ids.len());
                for tid in &wave_ids {
                    let t = task_by_id[tid].clone();
                    let tid_key = tid.clone();
                    let existing_ov = pre_overlays.get(tid).cloned().flatten();
                    let overlays_ref = &snapshot_clean_overlays;
                    let caller_ref = caller_actor.as_str();
                    let run_id_ref = run_id.as_str();
                    let handle = s.spawn(move || {
                        let out = self.execute_single_task(
                            canon_root,
                            run_id_ref,
                            &t,
                            existing_ov,
                            overlays_ref,
                            caller_ref,
                            &active.cancel_requested,
                        );
                        (t.task_id, out)
                    });
                    joins.push((tid_key, handle));
                }
                let mut results = Vec::with_capacity(joins.len());
                for (tid_key, j) in joins {
                    match j.join() {
                        Ok(pair) => results.push(pair),
                        Err(payload) => {
                            let reason = if let Some(s) = payload.downcast_ref::<&str>() {
                                (*s).to_string()
                            } else if let Some(s) = payload.downcast_ref::<String>() {
                                s.clone()
                            } else {
                                "non-string panic payload".to_string()
                            };
                            results.push((
                                tid_key,
                                TaskExecOutcome::Failed {
                                    premise_poisoned: false,
                                    attempts: 1,
                                    consecutive_failures: 1,
                                    detail: format!("WORKER_THREAD_PANICKED: {reason}"),
                                    duration_ms: 0,
                                },
                            ));
                        }
                    }
                }
                results
            });

            // Reconcile wave outcomes & trigger runaway/poisoned worker containment when needed
            for (tid, outcome) in wave_results {
                let t = &task_by_id[&tid];
                match outcome {
                    TaskExecOutcome::Passed {
                        overlay_id,
                        quorum_proposal_id: qid,
                        detail,
                        attempts,
                        duration_ms,
                    } => {
                        actor_fail_streaks.insert(t.actor_id.clone(), 0);
                        if let Some(ref oid) = overlay_id {
                            actor_overlays.insert(t.actor_id.clone(), oid.clone());
                            if !clean_overlay_ids.contains(oid) {
                                clean_overlay_ids.push(oid.clone());
                            }
                        }
                        if let Some(ref p) = qid {
                            quorum_proposal_id = Some(p.clone());
                        }
                        states.insert(tid.clone(), SwarmTaskState::Passed);
                        self.update_task_record(active, &tid, |r| {
                            r.state = SwarmTaskState::Passed;
                            r.attempts = attempts;
                            r.overlay_id = overlay_id;
                            r.quorum_proposal_id = qid;
                            r.detail = detail.clone();
                            r.duration_ms = duration_ms;
                        });
                        let _ = self.bus.publish(
                            BusTopic::SwarmPipelineEvent,
                            &t.actor_id,
                            format!("task {tid} PASSED ({detail})"),
                            MsgValue::Map(vec![
                                (MsgValue::Str("run_id".into()), MsgValue::Str(run_id.clone())),
                                (MsgValue::Str("task_id".into()), MsgValue::Str(tid.clone())),
                                (MsgValue::Str("state".into()), MsgValue::Str("PASSED".into())),
                            ]),
                        );
                    }
                    TaskExecOutcome::Cancelled {
                        attempts,
                        detail,
                        duration_ms,
                    } => {
                        states.insert(tid.clone(), SwarmTaskState::Cancelled);
                        self.update_task_record(active, &tid, |r| {
                            r.state = SwarmTaskState::Cancelled;
                            r.attempts = attempts;
                            r.detail = detail;
                            r.duration_ms = duration_ms;
                        });
                    }
                    TaskExecOutcome::Failed {
                        premise_poisoned,
                        attempts,
                        consecutive_failures,
                        detail,
                        duration_ms,
                    } => {
                        let streak = actor_fail_streaks.entry(t.actor_id.clone()).or_insert(0);
                        *streak = streak.saturating_add(consecutive_failures.max(1));
                        let worker_panicked = detail.starts_with("WORKER_THREAD_PANICKED:");
                        let should_contain = t.role != ActorRole::HumanOperator
                            && (premise_poisoned
                                || worker_panicked
                                || *streak >= SWARM_PIPELINE_FAILURE_CONTAIN_THRESHOLD);

                        if should_contain {
                            let reason = if premise_poisoned {
                                format!(
                                    "Premise poisoning blocked in SwarmPipeline task '{tid}': {detail}"
                                )
                            } else {
                                format!(
                                    "runaway failure streak ({} consecutive failures) in SwarmPipeline task '{tid}': {detail}",
                                    *streak
                                )
                            };
                            contained_actors.insert(t.actor_id.clone());
                            let revoked = (self.contain_worker)(&t.actor_id, &reason);
                            revoked_sessions_total =
                                revoked_sessions_total.saturating_add(revoked as u64);
                            let discarded = self.swarm_vcs.discard_open_overlays_for_actor(
                                canon_root,
                                &t.actor_id,
                                "swarm-pipeline",
                            );
                            for oid in &discarded {
                                clean_overlay_ids.retain(|x| x != oid);
                            }
                            if let Some(prev_oid) = actor_overlays.remove(&t.actor_id) {
                                clean_overlay_ids.retain(|x| x != &prev_oid);
                            }

                            let contain_detail = format!(
                                "CONTAINED (revoked={revoked}, discarded_overlays={}): {detail}",
                                discarded.len()
                            );
                            states.insert(tid.clone(), SwarmTaskState::Contained);
                            self.update_task_record(active, &tid, |r| {
                                r.state = SwarmTaskState::Contained;
                                r.attempts = attempts;
                                r.detail = contain_detail.clone();
                                r.duration_ms = duration_ms;
                            });
                            let _ = self.bus.publish(
                                BusTopic::AnomalyAlert,
                                "swarm-pipeline",
                                format!(
                                    "auto-contained worker '{}' in {run_id}: revoked {revoked} session(s), discarded {} overlay(s)",
                                    t.actor_id,
                                    discarded.len()
                                ),
                                MsgValue::Map(vec![
                                    (MsgValue::Str("run_id".into()), MsgValue::Str(run_id.clone())),
                                    (
                                        MsgValue::Str("actor_id".into()),
                                        MsgValue::Str(t.actor_id.clone()),
                                    ),
                                    (MsgValue::Str("reason".into()), MsgValue::Str(reason)),
                                    (
                                        MsgValue::Str("revoked_sessions".into()),
                                        MsgValue::Uint(revoked as u64),
                                    ),
                                    (
                                        MsgValue::Str("discarded_overlays".into()),
                                        MsgValue::Uint(discarded.len() as u64),
                                    ),
                                ]),
                            );
                            let _ = self.bus.publish(
                                BusTopic::SwarmPipelineEvent,
                                &t.actor_id,
                                format!("task {tid} CONTAINED ({contain_detail})"),
                                MsgValue::Map(vec![
                                    (MsgValue::Str("run_id".into()), MsgValue::Str(run_id.clone())),
                                    (MsgValue::Str("task_id".into()), MsgValue::Str(tid.clone())),
                                    (MsgValue::Str("state".into()), MsgValue::Str("CONTAINED".into())),
                                ]),
                            );
                        } else {
                            states.insert(tid.clone(), SwarmTaskState::Failed);
                            self.update_task_record(active, &tid, |r| {
                                r.state = SwarmTaskState::Failed;
                                r.attempts = attempts;
                                r.detail = detail.clone();
                                r.duration_ms = duration_ms;
                            });
                            let _ = self.bus.publish(
                                BusTopic::SwarmPipelineEvent,
                                &t.actor_id,
                                format!("task {tid} FAILED ({detail})"),
                                MsgValue::Map(vec![
                                    (MsgValue::Str("run_id".into()), MsgValue::Str(run_id.clone())),
                                    (MsgValue::Str("task_id".into()), MsgValue::Str(tid.clone())),
                                    (MsgValue::Str("state".into()), MsgValue::Str("FAILED".into())),
                                ]),
                            );
                        }
                    }
                }
            }
        }

        // Compute terminal status & persist strictly before publishing completion.
        // Any task panic forces terminal status `FAILED` (never `PASSED` or `PASSED_WITH_CONTAINMENT`).
        let any_task_panicked = {
            let snap = self.lock_or(&active.snapshot);
            snap.tasks
                .iter()
                .any(|t| t.detail.contains("WORKER_THREAD_PANICKED"))
        };
        let final_status = if active.cancel_requested.load(Ordering::Acquire) {
            "CANCELLED"
        } else if any_task_panicked || states.values().any(|s| *s == SwarmTaskState::Failed) {
            "FAILED"
        } else if !contained_actors.is_empty() {
            if quorum_proposal_id.is_some()
                || states.values().any(|s| *s == SwarmTaskState::Passed)
            {
                "PASSED_WITH_CONTAINMENT"
            } else {
                "CONTAINED"
            }
        } else {
            "PASSED"
        };

        let final_snap = {
            let mut snap = self.lock_or(&active.snapshot);
            snap.status = final_status.to_string();
            snap.optimizer_regime = last_regime;
            snap.effective_concurrency = last_conc;
            snap.dispatch_order = dispatch_order;
            snap.quorum_proposal_id = quorum_proposal_id;
            snap.contained_actors = contained_actors.into_iter().collect();
            snap.revoked_sessions_total = revoked_sessions_total;
            snap.finished_epoch_ms = Some(epoch_ms());
            snap.clone()
        };

        persist_pipeline_snapshot(canon_root, &final_snap);
        let _ = self.bus.publish(
            BusTopic::SwarmPipelineEvent,
            &caller_actor,
            format!(
                "finished SwarmPipeline {run_id}: status={} regime={} contained={} quorum={}",
                final_snap.status,
                final_snap.optimizer_regime,
                final_snap.contained_actors.len(),
                final_snap.quorum_proposal_id.as_deref().unwrap_or("none")
            ),
            MsgValue::Map(vec![
                (MsgValue::Str("action".into()), MsgValue::Str("finish".into())),
                (MsgValue::Str("run_id".into()), MsgValue::Str(run_id)),
                (MsgValue::Str("status".into()), MsgValue::Str(final_snap.status.clone())),
                (
                    MsgValue::Str("optimizer_regime".into()),
                    MsgValue::Str(final_snap.optimizer_regime.clone()),
                ),
            ]),
        );
    }

    fn update_task_record<F: FnOnce(&mut SwarmTaskRecord)>(
        &self,
        active: &Arc<ActiveSwarmRun>,
        task_id: &str,
        f: F,
    ) {
        let mut snap = self.lock_or(&active.snapshot);
        if let Some(rec) = snap.tasks.iter_mut().find(|r| r.task_id == task_id) {
            f(rec);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_single_task(
        &self,
        canon_root: &Path,
        run_id: &str,
        task: &SwarmTaskSpec,
        existing_overlay: Option<String>,
        clean_overlay_ids: &[String],
        caller_actor: &str,
        cancel_flag: &AtomicBool,
    ) -> TaskExecOutcome {
        #[cfg(test)]
        if task.task_id == "__test_inject_task_panic__" {
            panic!("intentional swarm worker panic for B4 falsification");
        }
        let t0 = Instant::now();
        let max_attempts = u32::from(task.max_retries.min(SWARM_PIPELINE_MAX_RETRIES)) + 1;
        let lane = match task.kind {
            SwarmTaskKind::ShellStage { .. } => ExecutionLane::CiCdStage,
            _ => ExecutionLane::SwarmOverlay,
        };
        let timeout_ms = match &task.kind {
            SwarmTaskKind::ShellStage { timeout_ms, .. } => {
                if *timeout_ms == 0 {
                    SWARM_PIPELINE_DEFAULT_SHELL_TIMEOUT_MS
                } else {
                    (*timeout_ms).clamp(100, 60_000)
                }
            }
            _ => 15_000,
        };

        let mut last_err = String::new();
        let mut attempts = 0u32;
        let mut consecutive_failures = 0u32;

        for _ in 0..max_attempts {
            if cancel_flag.load(Ordering::Acquire) {
                return TaskExecOutcome::Cancelled {
                    attempts,
                    detail: "cancelled before attempt".to_string(),
                    duration_ms: t0.elapsed().as_millis() as u64,
                };
            }
            attempts += 1;

            // Acquire bare-metal ResourceLease (bounded wait up to 400 ms on brief slot handoff)
            let mut lease_opt = None;
            let lease_wait_deadline = Instant::now() + Duration::from_millis(400);
            loop {
                match self.leases.acquire(
                    &task.actor_id,
                    lane,
                    1,
                    32 * 1024 * 1024,
                    16 * 1024 * 1024,
                    timeout_ms,
                ) {
                    Ok(g) => {
                        lease_opt = Some(g);
                        break;
                    }
                    Err(e) if e.code == "LEASE_EXHAUSTED_BACKPRESSURE" => {
                        if cancel_flag.load(Ordering::Acquire) || Instant::now() >= lease_wait_deadline {
                            last_err = e.to_string();
                            break;
                        }
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(e) => {
                        last_err = e.to_string();
                        break;
                    }
                }
            }
            let Some(lease) = lease_opt else {
                consecutive_failures += 1;
                continue;
            };

            match &task.kind {
                SwarmTaskKind::OverlayEdit { rel_path, content } => {
                    let oid = if let Some(ref prev) = existing_overlay {
                        prev.clone()
                    } else {
                        match self.swarm_vcs.open_overlay(canon_root, &task.actor_id, None) {
                            Ok(ov) => ov.overlay_id,
                            Err(e) => {
                                consecutive_failures += 1;
                                last_err = e.to_string();
                                continue;
                            }
                        }
                    };
                    if let Err(e) = lease.check_deadline() {
                        consecutive_failures += 1;
                        last_err = e.to_string();
                        continue;
                    }
                    match self.swarm_vcs.put_file(&oid, rel_path, content) {
                        Ok(entry) => {
                            if !entry.premise_ok {
                                // Immediate Premise poisoning detection (e.g. f128 -> f64)!
                                return TaskExecOutcome::Failed {
                                    premise_poisoned: true,
                                    attempts,
                                    consecutive_failures: consecutive_failures + 1,
                                    detail: format!(
                                        "PREMISE_BLOCKED: overlay '{}' file '{}' failed Premise AST check",
                                        oid, entry.rel_path
                                    ),
                                    duration_ms: t0.elapsed().as_millis() as u64,
                                };
                            }
                            return TaskExecOutcome::Passed {
                                overlay_id: Some(oid.clone()),
                                quorum_proposal_id: None,
                                detail: format!("staged {} in {}", entry.rel_path, oid),
                                attempts,
                                duration_ms: t0.elapsed().as_millis() as u64,
                            };
                        }
                        Err(e) => {
                            let poisoned = e.code == "POLICY_BLOCKED" || e.code == "PREMISE_BLOCKED";
                            if poisoned {
                                return TaskExecOutcome::Failed {
                                    premise_poisoned: true,
                                    attempts,
                                    consecutive_failures: consecutive_failures + 1,
                                    detail: e.to_string(),
                                    duration_ms: t0.elapsed().as_millis() as u64,
                                };
                            }
                            consecutive_failures += 1;
                            last_err = e.to_string();
                        }
                    }
                }
                SwarmTaskKind::VerifyPremise { rel_paths } => {
                    if let Err(e) = lease.check_deadline() {
                        consecutive_failures += 1;
                        last_err = e.to_string();
                        continue;
                    }
                    let filter = (!rel_paths.is_empty()).then_some(rel_paths.as_slice());
                    match self
                        .swarm_vcs
                        .verify_overlays_premise(canon_root, clean_overlay_ids, filter)
                    {
                        Ok(checked) => {
                            return TaskExecOutcome::Passed {
                                overlay_id: None,
                                quorum_proposal_id: None,
                                detail: format!("Premise AST verified {checked} staged file(s)"),
                                attempts,
                                duration_ms: t0.elapsed().as_millis() as u64,
                            };
                        }
                        Err(e) => {
                            let poisoned = e.code == "PREMISE_BLOCKED";
                            return TaskExecOutcome::Failed {
                                premise_poisoned: poisoned,
                                attempts,
                                consecutive_failures: consecutive_failures + 1,
                                detail: e.to_string(),
                                duration_ms: t0.elapsed().as_millis() as u64,
                            };
                        }
                    }
                }
                SwarmTaskKind::ShellStage { command, args, .. } => {
                    match self.run_shell_stage_bounded(
                        canon_root,
                        run_id,
                        command,
                        args,
                        timeout_ms,
                        &lease,
                        cancel_flag,
                    ) {
                        Ok(detail) => {
                            return TaskExecOutcome::Passed {
                                overlay_id: None,
                                quorum_proposal_id: None,
                                detail,
                                attempts,
                                duration_ms: t0.elapsed().as_millis() as u64,
                            };
                        }
                        Err((cancelled, msg)) => {
                            if cancelled {
                                return TaskExecOutcome::Cancelled {
                                    attempts,
                                    detail: msg,
                                    duration_ms: t0.elapsed().as_millis() as u64,
                                };
                            }
                            consecutive_failures += 1;
                            last_err = msg;
                        }
                    }
                }
                SwarmTaskKind::MergeQuorum {
                    required_m,
                    eligible_n,
                    require_human_signer,
                    summary,
                } => {
                    // Release our SwarmOverlay lease before QuorumManager::propose acquires its own
                    drop(lease);
                    if clean_overlay_ids.is_empty() {
                        return TaskExecOutcome::Failed {
                            premise_poisoned: false,
                            attempts,
                            consecutive_failures: consecutive_failures + 1,
                            detail: "no clean upstream overlays available for MergeQuorum".to_string(),
                            duration_ms: t0.elapsed().as_millis() as u64,
                        };
                    }
                    let proposer = if task.actor_id.is_empty() {
                        caller_actor
                    } else {
                        task.actor_id.as_str()
                    };
                    match self.quorum.propose(
                        canon_root,
                        QuorumKind::SwarmOverlayMerge,
                        proposer,
                        clean_overlay_ids.to_vec(),
                        *required_m,
                        *eligible_n,
                        *require_human_signer,
                        summary,
                        None,
                        None,
                    ) {
                        Ok(prop) => {
                            return TaskExecOutcome::Passed {
                                overlay_id: None,
                                quorum_proposal_id: Some(prop.proposal_id.clone()),
                                detail: format!(
                                    "created QuorumProposal {} ({}-of-{}, {} overlay(s))",
                                    prop.proposal_id,
                                    prop.required_m,
                                    prop.eligible_n,
                                    prop.overlay_ids.len()
                                ),
                                attempts,
                                duration_ms: t0.elapsed().as_millis() as u64,
                            };
                        }
                        Err(e) => {
                            let poisoned = e.code == "PREMISE_BLOCKED";
                            return TaskExecOutcome::Failed {
                                premise_poisoned: poisoned,
                                attempts,
                                consecutive_failures: consecutive_failures + 1,
                                detail: e.to_string(),
                                duration_ms: t0.elapsed().as_millis() as u64,
                            };
                        }
                    }
                }
            }
        }

        TaskExecOutcome::Failed {
            premise_poisoned: false,
            attempts,
            consecutive_failures,
            detail: last_err,
            duration_ms: t0.elapsed().as_millis() as u64,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_shell_stage_bounded(
        &self,
        canon_root: &Path,
        run_id: &str,
        command: &str,
        args: &[String],
        timeout_ms: u64,
        lease: &crate::resource_lease::LeaseGuard,
        cancel_flag: &AtomicBool,
    ) -> Result<String, (bool, String)> {
        let extra_env = [("WRIGHT_SWARM_RUN_ID", run_id)];
        let spawn = self
            .supervisor
            .spawn_cicd_stage_job(command, args, canon_root, &extra_env, timeout_ms)
            .map_err(|e| (false, format!("spawn shell stage '{command}' failed: {e}")))?;
        let job_id = spawn.job_id;
        let wake_fd = self.supervisor.dup_job_wake_fd(job_id).ok();
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut cursor = 0u64;

        loop {
            if cancel_flag.load(Ordering::Acquire) {
                let _ = self.supervisor.force_kill_job_immediate(job_id);
                return Err((true, "shell stage cancelled".to_string()));
            }
            if lease.check_deadline().is_err() || Instant::now() >= deadline {
                let _ = self.supervisor.force_kill_job_immediate(job_id);
                return Err((false, format!("TEMPORAL_DEADLINE_EXCEEDED: shell stage '{command}' timed out")));
            }
            match self.supervisor.read_job(job_id, cursor, 16 * 1024) {
                Ok(rd) => {
                    cursor = rd.next_offset;
                    if rd.state.as_str() != "running" {
                        if rd.exit_code == Some(0) {
                            return Ok(format!("shell '{command}' exited 0"));
                        }
                        return Err((
                            false,
                            format!(
                                "shell '{command}' failed (status={}, exit={:?})",
                                rd.state.as_str(), rd.exit_code
                            ),
                        ));
                    }
                }
                Err(e) => {
                    let _ = self.supervisor.force_kill_job_immediate(job_id);
                    return Err((false, format!("read shell stage '{command}' failed: {e}")));
                }
            }

            if let Some(ref wfd) = wake_fd {
                let mut pfd = libc::pollfd {
                    fd: wfd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let rem_ms = deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(100) as i32;
                // SAFETY: `pfd` is a valid stack pollfd.
                let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms.max(10)) };
                if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                    let mut val = 0u64;
                    loop {
                        // SAFETY: draining non-blocking eventfd.
                        let n = unsafe {
                            libc::read(
                                wfd.as_raw_fd(),
                                (&mut val as *mut u64).cast::<libc::c_void>(),
                                std::mem::size_of::<u64>(),
                            )
                        };
                        if n <= 0 {
                            break;
                        }
                    }
                }
            } else {
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cicd::CiCdManager;
    use crate::rbac::RbacBroker;
    use crate::resource_lease::ResourceLeaseManager;
    use crate::ring1_core::Ring1Core;
    use crate::{DEFAULT_PREMISE_CONF, parse_premise_conf};

    #[test]
    fn test_b4_swarm_worker_thread_panic_fails_run_and_contains_actor() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "wright-b4-panic-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn ok(x: f128) -> f128 { x }\n").unwrap();

        let rules = parse_premise_conf(DEFAULT_PREMISE_CONF);
        let bus = Arc::new(WrightBus::new());
        crate::vcs::ensure_test_machine_anchor_key();
        let rbac = Arc::new(RbacBroker::new());
        assert_eq!(rbac.init_error(), None);
        assert_eq!(rbac.audit_persistence_error(), None);
        let leases = ResourceLeaseManager::new(Arc::clone(&bus));
        let sup = Arc::new(JobSupervisor::new(root.join("caps.db"), [0u8; 32]).unwrap());
        let cicd = Arc::new(CiCdManager::with_superkernel(
            Arc::clone(&sup),
            rules.clone(),
            Some(Arc::clone(&bus)),
            Some(Arc::clone(&leases)),
        ));
        let swarm_vcs = SwarmVcsManager::new(Arc::clone(&bus), Arc::clone(&leases), rules);
        let quorum = QuorumManager::new(
            Arc::clone(&bus),
            Arc::clone(&swarm_vcs),
            Arc::clone(&cicd),
            Arc::clone(&rbac),
        );
        let rbac_c = Arc::clone(&rbac);
        let ring1 = Ring1Core::start(
            Arc::clone(&bus),
            Arc::clone(&leases),
            Arc::new(move |aid, rsn| rbac_c.contain_nonhuman_actor(aid, rsn).len()),
        );
        let rogue = rbac
            .open_session("panicking-nmi", "NmiWorker", 1, "b4", false)
            .unwrap();
        let rbac_c2 = Arc::clone(&rbac);
        let mgr = SwarmPipelineManager::new(
            Arc::clone(&bus),
            Arc::clone(&leases),
            Arc::clone(&ring1),
            Arc::clone(&swarm_vcs),
            Arc::clone(&quorum),
            Arc::clone(&sup),
            Arc::new(move |aid, rsn| {
                rbac_c2
                    .revoke_nonhuman_sessions_for_actor(aid, rsn)
                    .len()
            }),
        );

        let spec = SwarmDagSpec {
            name: "b4-panic-falsification".into(),
            tasks: vec![SwarmTaskSpec {
                task_id: "__test_inject_task_panic__".into(),
                name: "panicking-task".into(),
                actor_id: "panicking-nmi".into(),
                role: ActorRole::NmiWorker,
                depends_on: Vec::new(),
                estimated_cost_ms: 10,
                thermal_weight: 1,
                max_retries: 0,
                kind: SwarmTaskKind::OverlayEdit {
                    rel_path: "src/lib.rs".into(),
                    content: "pub fn ok(x: f128) -> f128 { x + 1.0 }\n".into(),
                },
            }],
        };

        let snap = mgr
            .start_run(&root, spec, "operator", false)
            .expect("start_run");
        assert_ne!(snap.status, "PASSED", "panicking swarm task MUST NEVER report PASSED");
        assert!(
            snap.status == "FAILED" || snap.status == "CONTAINED",
            "expected FAILED or CONTAINED, got {}",
            snap.status
        );
        assert!(
            snap.tasks
                .iter()
                .any(|t| t.detail.contains("WORKER_THREAD_PANICKED")),
            "task detail must record WORKER_THREAD_PANICKED: {:?}",
            snap.tasks
        );
        assert!(
            snap.contained_actors.contains(&"panicking-nmi".to_string()),
            "panicking non-human worker must be auto-contained immediately"
        );
        assert!(
            rbac.check(Some(&rogue.session_token), "ping").is_err(),
            "contained panicking worker session must be revoked"
        );

        mgr.shutdown_all();
        ring1.shutdown();
        bus.shutdown_all();
        sup.shutdown_all();
        let _ = fs::remove_dir_all(&root);
    }
}
