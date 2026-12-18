//! Hierarchical Mega-Swarm delegation manager.
//!
//! A bounded, in-memory task tree per run: a Frontier Agent creates a run with
//! a claimed root task, delegates subtasks (which may recursively delegate
//! deeper subtasks up to `max_depth`), and workers claim the next ready task.
//! Completing the final child of a delegated parent bubbles that parent back
//! to `PENDING` so the delegating agent can claim it for synthesis.
//!
//! All state is deterministic and bounded by explicit constants; JSON output
//! is rendered through `crate::creative_suite::Json`.

use crate::creative_suite::Json;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_RUNS: usize = 32;
pub const MAX_TASKS_PER_RUN: usize = 128;
pub const MAX_DEPTH: u32 = 4;
pub const MAX_CHILDREN_PER_TASK: usize = 16;
pub const MAX_GOAL_BYTES: usize = 512;
pub const MAX_MISSION_BYTES: usize = 512;
pub const MAX_SUMMARY_BYTES: usize = 1024;
pub const MAX_SCOPE_ITEMS: usize = 32;
pub const MAX_SCOPE_BYTES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MegaSwarmError {
    pub code: String,
    pub message: String,
}

impl MegaSwarmError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for MegaSwarmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for MegaSwarmError {}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MegaTaskState {
    Pending,
    Claimed,
    Delegated,
    Passed,
    Failed,
    Cancelled,
}

impl MegaTaskState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Claimed => "CLAIMED",
            Self::Delegated => "DELEGATED",
            Self::Passed => "PASSED",
            Self::Failed => "FAILED",
            Self::Cancelled => "CANCELLED",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Passed | Self::Failed | Self::Cancelled)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MegaSwarmTask {
    pub task_id: String,
    pub parent_task_id: Option<String>,
    pub depth: u32,
    pub role: String,
    pub mission: String,
    pub file_scope: Vec<String>,
    pub depends_on: Vec<String>,
    pub state: MegaTaskState,
    pub claimed_by: Option<String>,
    pub summary: Option<String>,
    pub children: Vec<String>,
    pub created_epoch_ms: u64,
    pub updated_epoch_ms: u64,
}

impl MegaSwarmTask {
    fn to_json_value(&self) -> Json {
        let opt_str = |value: &Option<String>| match value {
            Some(s) => Json::Str(s.clone()),
            None => Json::Null,
        };
        let str_array = |items: &[String]| {
            Json::Array(items.iter().map(|s| Json::Str(s.clone())).collect())
        };
        Json::Object(vec![
            ("task_id".to_string(), Json::Str(self.task_id.clone())),
            ("parent_task_id".to_string(), opt_str(&self.parent_task_id)),
            ("depth".to_string(), Json::Uint(u64::from(self.depth))),
            ("role".to_string(), Json::Str(self.role.clone())),
            ("mission".to_string(), Json::Str(self.mission.clone())),
            ("file_scope".to_string(), str_array(&self.file_scope)),
            ("depends_on".to_string(), str_array(&self.depends_on)),
            (
                "state".to_string(),
                Json::Str(self.state.as_str().to_string()),
            ),
            ("claimed_by".to_string(), opt_str(&self.claimed_by)),
            ("summary".to_string(), opt_str(&self.summary)),
            ("children".to_string(), str_array(&self.children)),
            (
                "created_epoch_ms".to_string(),
                Json::Uint(self.created_epoch_ms),
            ),
            (
                "updated_epoch_ms".to_string(),
                Json::Uint(self.updated_epoch_ms),
            ),
        ])
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().stringify()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MegaSwarmRun {
    pub run_id: String,
    pub goal: String,
    pub created_by: String,
    pub max_depth: u32,
    pub max_workers: u32,
    pub root_task_id: String,
    pub tasks: BTreeMap<String, MegaSwarmTask>,
    pub created_epoch_ms: u64,
    pub updated_epoch_ms: u64,
}

impl MegaSwarmRun {
    pub fn status(&self) -> &'static str {
        match self.tasks.get(&self.root_task_id).map(|task| task.state) {
            Some(MegaTaskState::Passed) => "COMPLETED",
            Some(MegaTaskState::Failed) => "FAILED",
            Some(MegaTaskState::Cancelled) => "CANCELLED",
            _ => "ACTIVE",
        }
    }

    fn to_json_value(&self) -> Json {
        let tasks = Json::Array(
            self.tasks
                .values()
                .map(|task| task.to_json_value())
                .collect(),
        );
        Json::Object(vec![
            ("run_id".to_string(), Json::Str(self.run_id.clone())),
            ("goal".to_string(), Json::Str(self.goal.clone())),
            (
                "created_by".to_string(),
                Json::Str(self.created_by.clone()),
            ),
            (
                "max_depth".to_string(),
                Json::Uint(u64::from(self.max_depth)),
            ),
            (
                "max_workers".to_string(),
                Json::Uint(u64::from(self.max_workers)),
            ),
            (
                "root_task_id".to_string(),
                Json::Str(self.root_task_id.clone()),
            ),
            ("status".to_string(), Json::Str(self.status().to_string())),
            (
                "created_epoch_ms".to_string(),
                Json::Uint(self.created_epoch_ms),
            ),
            (
                "updated_epoch_ms".to_string(),
                Json::Uint(self.updated_epoch_ms),
            ),
            ("tasks".to_string(), tasks),
        ])
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().stringify()
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn validate_text(
    value: &str,
    field: &str,
    max_bytes: usize,
    allow_empty: bool,
) -> Result<String, MegaSwarmError> {
    let trimmed = value.trim();
    if trimmed.is_empty() && !allow_empty {
        return Err(MegaSwarmError::new(
            "INVALID_ARGUMENT",
            format!("{field} must not be empty"),
        ));
    }
    if trimmed.len() > max_bytes {
        return Err(MegaSwarmError::new(
            "INVALID_ARGUMENT",
            format!("{field} exceeds {max_bytes} bytes"),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(MegaSwarmError::new(
            "INVALID_ARGUMENT",
            format!("{field} must not contain control characters"),
        ));
    }
    Ok(trimmed.to_string())
}

fn normalize_agent_id(agent_id: &str) -> Result<String, MegaSwarmError> {
    validate_text(agent_id, "agent_id", MAX_GOAL_BYTES, false)
}

fn normalize_file_scope(file_scope: Vec<String>) -> Result<Vec<String>, MegaSwarmError> {
    if file_scope.len() > MAX_SCOPE_ITEMS {
        return Err(MegaSwarmError::new(
            "INVALID_ARGUMENT",
            format!("file_scope exceeds {MAX_SCOPE_ITEMS} items"),
        ));
    }
    let mut normalized = Vec::with_capacity(file_scope.len());
    for item in file_scope {
        normalized.push(validate_text(
            &item,
            "file_scope entry",
            MAX_SCOPE_BYTES,
            false,
        )?);
    }
    Ok(normalized)
}

fn normalize_depends_on(
    tasks: &BTreeMap<String, MegaSwarmTask>,
    depends_on: Vec<String>,
) -> Result<Vec<String>, MegaSwarmError> {
    let mut normalized = Vec::with_capacity(depends_on.len());
    let mut seen = BTreeSet::new();
    for dep in depends_on {
        let dep_id = validate_text(&dep, "depends_on entry", MAX_GOAL_BYTES, false)?;
        if !seen.insert(dep_id.clone()) {
            return Err(MegaSwarmError::new(
                "INVALID_ARGUMENT",
                format!("duplicate depends_on entry: {dep_id}"),
            ));
        }
        if !tasks.contains_key(&dep_id) {
            return Err(MegaSwarmError::new(
                "NOT_FOUND",
                format!("depends_on task not found: {dep_id}"),
            ));
        }
        normalized.push(dep_id);
    }
    Ok(normalized)
}

fn truncate_utf8(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

fn cancelled_summary(existing: Option<&str>, reason: &str) -> String {
    let Some(previous) = existing.filter(|value| !value.is_empty()) else {
        return reason.to_string();
    };
    if reason.is_empty() {
        return previous.to_string();
    }
    let combined = format!("{previous} | {reason}");
    truncate_utf8(&combined, MAX_SUMMARY_BYTES).to_string()
}

struct MegaSwarmState {
    runs: BTreeMap<String, MegaSwarmRun>,
    next_seq: u64,
}

pub struct MegaSwarmManager {
    inner: Mutex<MegaSwarmState>,
}

impl MegaSwarmManager {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MegaSwarmState {
                runs: BTreeMap::new(),
                next_seq: 1,
            }),
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, MegaSwarmState> {
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn create_run(
        &self,
        created_by: &str,
        goal: &str,
        max_depth: u32,
        max_workers: u32,
    ) -> Result<MegaSwarmRun, MegaSwarmError> {
        let created_by_norm = validate_text(created_by, "created_by", MAX_GOAL_BYTES, false)?;
        let goal_norm = validate_text(goal, "goal", MAX_GOAL_BYTES, false)?;
        if max_depth > MAX_DEPTH {
            return Err(MegaSwarmError::new(
                "INVALID_ARGUMENT",
                format!("max_depth exceeds {MAX_DEPTH}"),
            ));
        }
        if max_workers == 0 || max_workers > MAX_TASKS_PER_RUN as u32 {
            return Err(MegaSwarmError::new(
                "INVALID_ARGUMENT",
                format!("max_workers must be between 1 and {MAX_TASKS_PER_RUN}"),
            ));
        }

        let mut state = self.lock_state();
        if state.runs.len() >= MAX_RUNS {
            return Err(MegaSwarmError::new(
                "RUN_LIMIT",
                format!("maximum of {MAX_RUNS} runs reached"),
            ));
        }
        let seq = state.next_seq;
        let next_seq = seq
            .checked_add(1)
            .ok_or_else(|| MegaSwarmError::new("INVALID_STATE", "run sequence exhausted"))?;
        let run_id = format!("mega-{seq}");

        let now = now_epoch_ms();
        let root_task_id = "t-0001".to_string();
        let root = MegaSwarmTask {
            task_id: root_task_id.clone(),
            parent_task_id: None,
            depth: 0,
            role: "frontier".to_string(),
            mission: goal_norm.clone(),
            file_scope: Vec::new(),
            depends_on: Vec::new(),
            state: MegaTaskState::Claimed,
            claimed_by: Some(created_by_norm.clone()),
            summary: None,
            children: Vec::new(),
            created_epoch_ms: now,
            updated_epoch_ms: now,
        };
        let mut tasks = BTreeMap::new();
        tasks.insert(root_task_id.clone(), root);

        let run = MegaSwarmRun {
            run_id: run_id.clone(),
            goal: goal_norm,
            created_by: created_by_norm,
            max_depth,
            max_workers,
            root_task_id,
            tasks,
            created_epoch_ms: now,
            updated_epoch_ms: now,
        };
        state.next_seq = next_seq;
        state.runs.insert(run_id, run.clone());
        Ok(run)
    }

    pub fn delegate_task(
        &self,
        run_id: &str,
        parent_task_id: &str,
        role: &str,
        mission: &str,
        file_scope: Vec<String>,
        depends_on: Vec<String>,
    ) -> Result<MegaSwarmTask, MegaSwarmError> {
        let role_norm = validate_text(role, "role", MAX_GOAL_BYTES, false)?;
        let mission_norm = validate_text(mission, "mission", MAX_MISSION_BYTES, false)?;
        let scope_norm = normalize_file_scope(file_scope)?;

        let mut state = self.lock_state();
        let run = state
            .runs
            .get_mut(run_id)
            .ok_or_else(|| MegaSwarmError::new("NOT_FOUND", format!("run not found: {run_id}")))?;
        let max_depth = run.max_depth;
        let max_workers = run.max_workers as usize;
        let (parent_depth, parent_children_count) = {
            let parent = run.tasks.get(parent_task_id).ok_or_else(|| {
                MegaSwarmError::new(
                    "NOT_FOUND",
                    format!("parent task not found: {parent_task_id}"),
                )
            })?;
            if parent.state.is_terminal() {
                return Err(MegaSwarmError::new(
                    "INVALID_STATE",
                    format!("parent task is terminal: {parent_task_id}"),
                ));
            }
            (parent.depth, parent.children.len())
        };

        let child_depth = parent_depth.saturating_add(1);
        if child_depth > max_depth {
            return Err(MegaSwarmError::new(
                "DEPTH_LIMIT",
                format!("delegation depth {child_depth} exceeds run max_depth {max_depth}"),
            ));
        }
        if parent_children_count >= MAX_CHILDREN_PER_TASK {
            return Err(MegaSwarmError::new(
                "FANOUT_LIMIT",
                format!("parent task {parent_task_id} reached max children {MAX_CHILDREN_PER_TASK}"),
            ));
        }
        if run.tasks.len() >= max_workers || run.tasks.len() >= MAX_TASKS_PER_RUN {
            return Err(MegaSwarmError::new(
                "WORKER_LIMIT",
                format!(
                    "run task limit reached (tasks={}, max_workers={max_workers}, cap={MAX_TASKS_PER_RUN})",
                    run.tasks.len()
                ),
            ));
        }
        let depends_norm = normalize_depends_on(&run.tasks, depends_on)?;

        let mut max_suffix: u64 = 0;
        for existing_id in run.tasks.keys() {
            if let Some(rest) = existing_id.strip_prefix("t-")
                && let Ok(suffix) = rest.parse::<u64>()
                && suffix > max_suffix
            {
                max_suffix = suffix;
            }
        }
        let mut next_suffix = max_suffix
            .checked_add(1)
            .ok_or_else(|| MegaSwarmError::new("INVALID_STATE", "task id sequence exhausted"))?;
        let task_id = loop {
            let candidate = format!("t-{next_suffix:04}");
            if !run.tasks.contains_key(&candidate) {
                break candidate;
            }
            next_suffix = next_suffix
                .checked_add(1)
                .ok_or_else(|| MegaSwarmError::new("INVALID_STATE", "task id sequence exhausted"))?;
        };

        let now = now_epoch_ms();
        let task = MegaSwarmTask {
            task_id: task_id.clone(),
            parent_task_id: Some(parent_task_id.to_string()),
            depth: child_depth,
            role: role_norm,
            mission: mission_norm,
            file_scope: scope_norm,
            depends_on: depends_norm,
            state: MegaTaskState::Pending,
            claimed_by: None,
            summary: None,
            children: Vec::new(),
            created_epoch_ms: now,
            updated_epoch_ms: now,
        };
        run.tasks.insert(task_id.clone(), task.clone());
        if let Some(parent) = run.tasks.get_mut(parent_task_id) {
            parent.children.push(task_id);
            parent.state = MegaTaskState::Delegated;
            parent.updated_epoch_ms = now;
        }
        run.updated_epoch_ms = now;
        Ok(task)
    }

    pub fn claim_next(
        &self,
        agent_id: &str,
        run_id: Option<&str>,
    ) -> Result<Option<MegaSwarmTask>, MegaSwarmError> {
        let agent_norm = normalize_agent_id(agent_id)?;
        let mut state = self.lock_state();
        if let Some(rid) = run_id
            && !state.runs.contains_key(rid)
        {
            return Err(MegaSwarmError::new(
                "NOT_FOUND",
                format!("run not found: {rid}"),
            ));
        }

        let run_ids: Vec<String> = match run_id {
            Some(rid) => vec![rid.to_string()],
            None => state.runs.keys().cloned().collect(),
        };
        let mut best: Option<(u32, String, String)> = None;
        for rid in &run_ids {
            let Some(run) = state.runs.get(rid) else {
                continue;
            };
            for task in run.tasks.values() {
                if task.state != MegaTaskState::Pending {
                    continue;
                }
                let deps_ready = task.depends_on.iter().all(|dep| {
                    run.tasks
                        .get(dep)
                        .map(|target| target.state == MegaTaskState::Passed)
                        .unwrap_or(false)
                });
                if !deps_ready {
                    continue;
                }
                let better = match &best {
                    None => true,
                    Some((best_depth, best_task_id, _)) => {
                        // Depth-first: finish delegated sub-branches before unrelated
                        // shallower tasks, while keeping deterministic task-id order.
                        task.depth > *best_depth
                            || (task.depth == *best_depth
                                && task.task_id.as_str() < best_task_id.as_str())
                    }
                };
                if better {
                    best = Some((task.depth, task.task_id.clone(), rid.clone()));
                }
            }
        }

        let Some((_, task_id, selected_run_id)) = best else {
            return Ok(None);
        };
        let now = now_epoch_ms();
        let run = state.runs.get_mut(&selected_run_id).ok_or_else(|| {
            MegaSwarmError::new("NOT_FOUND", format!("run not found: {selected_run_id}"))
        })?;
        let claimed = {
            let task = run.tasks.get_mut(&task_id).ok_or_else(|| {
                MegaSwarmError::new("NOT_FOUND", format!("task not found: {task_id}"))
            })?;
            task.state = MegaTaskState::Claimed;
            task.claimed_by = Some(agent_norm);
            task.updated_epoch_ms = now;
            task.clone()
        };
        run.updated_epoch_ms = now;
        Ok(Some(claimed))
    }

    pub fn complete_task(
        &self,
        task_id: &str,
        agent_id: &str,
        success: bool,
        summary: &str,
    ) -> Result<MegaSwarmTask, MegaSwarmError> {
        let agent_norm = normalize_agent_id(agent_id)?;
        let summary_norm = validate_text(summary, "summary", MAX_SUMMARY_BYTES, true)?;
        let mut state = self.lock_state();

        let mut first_match: Option<String> = None;
        let mut owned_match: Option<String> = None;
        for (rid, run) in &state.runs {
            if let Some(task) = run.tasks.get(task_id) {
                if first_match.is_none() {
                    first_match = Some(rid.clone());
                }
                if task.state == MegaTaskState::Claimed
                    && task.claimed_by.as_deref() == Some(agent_norm.as_str())
                {
                    owned_match = Some(rid.clone());
                    break;
                }
            }
        }
        let selected_run_id = owned_match.or(first_match).ok_or_else(|| {
            MegaSwarmError::new("NOT_FOUND", format!("task not found: {task_id}"))
        })?;
        let run = state.runs.get_mut(&selected_run_id).ok_or_else(|| {
            MegaSwarmError::new("NOT_FOUND", format!("run not found: {selected_run_id}"))
        })?;

        {
            let task = run.tasks.get(task_id).ok_or_else(|| {
                MegaSwarmError::new("NOT_FOUND", format!("task not found: {task_id}"))
            })?;
            if task.state != MegaTaskState::Claimed {
                return Err(MegaSwarmError::new(
                    "INVALID_STATE",
                    format!(
                        "task {task_id} is {} and must be CLAIMED to complete",
                        task.state.as_str()
                    ),
                ));
            }
            if task.claimed_by.as_deref() != Some(agent_norm.as_str()) {
                return Err(MegaSwarmError::new(
                    "FORBIDDEN",
                    format!("task {task_id} is not claimed by agent {agent_norm}"),
                ));
            }
            for child_id in &task.children {
                let child_terminal = run
                    .tasks
                    .get(child_id)
                    .map(|child| child.state.is_terminal())
                    .unwrap_or(false);
                if !child_terminal {
                    return Err(MegaSwarmError::new(
                        "CHILDREN_PENDING",
                        format!("task {task_id} has non-terminal child {child_id}"),
                    ));
                }
            }
        }

        let now = now_epoch_ms();
        let completed = {
            let task = run.tasks.get_mut(task_id).ok_or_else(|| {
                MegaSwarmError::new("NOT_FOUND", format!("task not found: {task_id}"))
            })?;
            task.state = if success {
                MegaTaskState::Passed
            } else {
                MegaTaskState::Failed
            };
            task.summary = Some(summary_norm);
            task.updated_epoch_ms = now;
            task.clone()
        };

        let mut cursor = task_id.to_string();
        loop {
            let Some(parent_id) = run
                .tasks
                .get(&cursor)
                .and_then(|task| task.parent_task_id.clone())
            else {
                break;
            };
            let child_ids = {
                let Some(parent) = run.tasks.get(&parent_id) else {
                    break;
                };
                if parent.state != MegaTaskState::Delegated {
                    break;
                }
                parent.children.clone()
            };
            let all_terminal = child_ids.iter().all(|child_id| {
                run.tasks
                    .get(child_id)
                    .map(|child| child.state.is_terminal())
                    .unwrap_or(false)
            });
            if !all_terminal {
                break;
            }
            if let Some(parent) = run.tasks.get_mut(&parent_id) {
                parent.state = MegaTaskState::Pending;
                parent.claimed_by = None;
                parent.updated_epoch_ms = now;
            }
            cursor = parent_id;
        }
        run.updated_epoch_ms = now;
        Ok(completed)
    }

    pub fn cancel_run(&self, run_id: &str, reason: &str) -> Result<MegaSwarmRun, MegaSwarmError> {
        let reason_norm = validate_text(reason, "reason", MAX_SUMMARY_BYTES, true)?;
        let mut state = self.lock_state();
        let run = state
            .runs
            .get_mut(run_id)
            .ok_or_else(|| MegaSwarmError::new("NOT_FOUND", format!("run not found: {run_id}")))?;
        let now = now_epoch_ms();
        for task in run.tasks.values_mut() {
            if task.state.is_terminal() {
                continue;
            }
            task.state = MegaTaskState::Cancelled;
            task.summary = Some(cancelled_summary(task.summary.as_deref(), &reason_norm));
            task.updated_epoch_ms = now;
        }
        run.updated_epoch_ms = now;
        Ok(run.clone())
    }

    pub fn get_run(&self, run_id: &str) -> Result<MegaSwarmRun, MegaSwarmError> {
        let state = self.lock_state();
        state
            .runs
            .get(run_id)
            .cloned()
            .ok_or_else(|| MegaSwarmError::new("NOT_FOUND", format!("run not found: {run_id}")))
    }

    pub fn list_runs(&self) -> Vec<MegaSwarmRun> {
        let state = self.lock_state();
        state.runs.values().cloned().collect()
    }

    pub fn run_json_string(&self, run_id: &str) -> Result<String, MegaSwarmError> {
        Ok(self.get_run(run_id)?.to_json_string())
    }

    pub fn list_json_string(&self) -> String {
        let runs = self.list_runs();
        Json::Array(runs.iter().map(|run| run.to_json_value()).collect()).stringify()
    }
}

impl Default for MegaSwarmManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::creative_suite::{Json, parse_json};

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    fn json_field<'a>(obj: &'a [(String, Json)], key: &str) -> &'a Json {
        for (name, value) in obj {
            if name.as_str() == key {
                return value;
            }
        }
        panic!("missing JSON field {key}");
    }

    #[test]
    fn test_create_run_root_claimed_and_deterministic_sequence() {
        let manager = MegaSwarmManager::default();
        let run = manager
            .create_run("frontier", "Ship the mega swarm", 3, 16)
            .expect("create run");
        assert_eq!(run.run_id, "mega-1");
        assert_eq!(run.goal, "Ship the mega swarm");
        assert_eq!(run.created_by, "frontier");
        assert_eq!(run.max_depth, 3);
        assert_eq!(run.max_workers, 16);
        assert_eq!(run.root_task_id, "t-0001");
        assert_eq!(run.tasks.len(), 1);
        assert!(run.created_epoch_ms > 0);
        assert!(run.updated_epoch_ms >= run.created_epoch_ms);

        let root = run.tasks.get("t-0001").expect("root task");
        assert_eq!(root.task_id, "t-0001");
        assert_eq!(root.parent_task_id, None);
        assert_eq!(root.depth, 0);
        assert_eq!(root.role, "frontier");
        assert_eq!(root.mission, "Ship the mega swarm");
        assert!(root.file_scope.is_empty());
        assert!(root.depends_on.is_empty());
        assert_eq!(root.state, MegaTaskState::Claimed);
        assert_eq!(root.claimed_by.as_deref(), Some("frontier"));
        assert_eq!(root.summary, None);
        assert!(root.children.is_empty());

        let second = manager
            .create_run("frontier", "Second run", 0, 1)
            .expect("create second run");
        assert_eq!(second.run_id, "mega-2");

        let listed: Vec<String> = manager
            .list_runs()
            .into_iter()
            .map(|item| item.run_id)
            .collect();
        assert_eq!(listed, vec!["mega-1".to_string(), "mega-2".to_string()]);
    }

    #[test]
    fn test_nested_delegation_claim_complete_bubbles_to_completed() {
        let manager = MegaSwarmManager::new();
        let run = manager
            .create_run("frontier", "Ship feature", 4, 20)
            .expect("create run");
        let run_id = run.run_id.as_str();

        let a = manager
            .delegate_task(
                run_id,
                "t-0001",
                "builder",
                "Implement A",
                strings(&["src/a.rs"]),
                vec![],
            )
            .expect("delegate a");
        assert_eq!(a.task_id, "t-0002");
        assert_eq!(a.parent_task_id.as_deref(), Some("t-0001"));
        assert_eq!(a.depth, 1);
        assert_eq!(a.state, MegaTaskState::Pending);
        assert_eq!(a.claimed_by, None);
        assert_eq!(a.file_scope, strings(&["src/a.rs"]));

        let b = manager
            .delegate_task(
                run_id,
                "t-0001",
                "verifier",
                "Verify B",
                strings(&["src/b.rs"]),
                vec![],
            )
            .expect("delegate b");
        assert_eq!(b.task_id, "t-0003");
        assert_eq!(b.depth, 1);

        let after_delegations = manager.get_run(run_id).expect("get run");
        let root = after_delegations.tasks.get("t-0001").expect("root");
        assert_eq!(root.state, MegaTaskState::Delegated);
        assert_eq!(root.children, strings(&["t-0002", "t-0003"]));

        let claimed_a = manager
            .claim_next("worker-a", Some(run_id))
            .expect("claim next")
            .expect("a is claimable");
        assert_eq!(claimed_a.task_id, "t-0002");
        assert_eq!(claimed_a.state, MegaTaskState::Claimed);
        assert_eq!(claimed_a.claimed_by.as_deref(), Some("worker-a"));

        let a1 = manager
            .delegate_task(
                run_id,
                "t-0002",
                "builder",
                "Implement A1",
                strings(&["src/a1.rs"]),
                vec![],
            )
            .expect("delegate a1");
        assert_eq!(a1.task_id, "t-0004");
        assert_eq!(a1.parent_task_id.as_deref(), Some("t-0002"));
        assert_eq!(a1.depth, 2);

        let claimed_a1 = manager
            .claim_next("worker-a1", Some(run_id))
            .expect("claim next")
            .expect("a1 is claimable");
        assert_eq!(claimed_a1.task_id, "t-0004");
        assert_eq!(claimed_a1.depth, 2);

        let completed_a1 = manager
            .complete_task("t-0004", "worker-a1", true, "A1 done")
            .expect("complete a1");
        assert_eq!(completed_a1.state, MegaTaskState::Passed);
        assert_eq!(completed_a1.summary.as_deref(), Some("A1 done"));

        let after_a1 = manager.get_run(run_id).expect("run after a1");
        let task_a = after_a1.tasks.get("t-0002").expect("task a");
        assert_eq!(task_a.state, MegaTaskState::Pending);
        assert_eq!(task_a.claimed_by, None);

        let reclaimed_a = manager
            .claim_next("worker-a", Some(run_id))
            .expect("claim next")
            .expect("a bubbles back to pending");
        assert_eq!(reclaimed_a.task_id, "t-0002");
        assert_eq!(reclaimed_a.state, MegaTaskState::Claimed);

        manager
            .complete_task("t-0002", "worker-a", true, "A synthesized")
            .expect("complete a");
        let after_a = manager.get_run(run_id).expect("run after a");
        assert_eq!(
            after_a.tasks.get("t-0002").expect("task a").state,
            MegaTaskState::Passed
        );
        assert_eq!(
            after_a.tasks.get("t-0001").expect("root").state,
            MegaTaskState::Delegated
        );

        let claimed_b = manager
            .claim_next("worker-b", Some(run_id))
            .expect("claim next")
            .expect("b claimable");
        assert_eq!(claimed_b.task_id, "t-0003");
        manager
            .complete_task("t-0003", "worker-b", true, "B done")
            .expect("complete b");

        let after_b = manager.get_run(run_id).expect("run after b");
        let root_pending = after_b.tasks.get("t-0001").expect("root");
        assert_eq!(root_pending.state, MegaTaskState::Pending);
        assert_eq!(root_pending.claimed_by, None);

        let claimed_root = manager
            .claim_next("frontier", Some(run_id))
            .expect("claim root")
            .expect("root claimable");
        assert_eq!(claimed_root.task_id, "t-0001");
        assert_eq!(claimed_root.depth, 0);

        let completed_root = manager
            .complete_task("t-0001", "frontier", true, "goal achieved")
            .expect("complete root");
        assert_eq!(completed_root.state, MegaTaskState::Passed);

        let final_run = manager.get_run(run_id).expect("final run");
        assert_eq!(final_run.status(), "COMPLETED");
        let json = manager.run_json_string(run_id).expect("run json");
        let parsed = parse_json(&json).expect("valid run json");
        let Json::Object(fields) = parsed else {
            panic!("expected JSON object");
        };
        match json_field(&fields, "status") {
            Json::Str(status) => assert_eq!(status, "COMPLETED"),
            other => panic!("unexpected status JSON: {other:?}"),
        }
        assert_eq!(manager.claim_next("frontier", Some(run_id)).expect("claim none"), None);
    }

    #[test]
    fn test_dependency_ordering_and_blocking() {
        let manager = MegaSwarmManager::new();
        let run = manager
            .create_run("frontier", "Dependency run", 2, 10)
            .expect("create run");
        let run_id = run.run_id.as_str();

        let a = manager
            .delegate_task(run_id, "t-0001", "builder", "Task A", vec![], vec![])
            .expect("delegate a");
        let b = manager
            .delegate_task(
                run_id,
                "t-0001",
                "builder",
                "Task B",
                vec![],
                strings(&[a.task_id.as_str()]),
            )
            .expect("delegate b");
        let c = manager
            .delegate_task(
                run_id,
                "t-0001",
                "verifier",
                "Task C",
                vec![],
                strings(&[a.task_id.as_str(), b.task_id.as_str()]),
            )
            .expect("delegate c");
        assert_eq!(a.task_id, "t-0002");
        assert_eq!(b.task_id, "t-0003");
        assert_eq!(c.task_id, "t-0004");

        let claimed_a = manager
            .claim_next("worker", Some(run_id))
            .expect("claim")
            .expect("a ready");
        assert_eq!(claimed_a.task_id, "t-0002");
        assert_eq!(
            manager.claim_next("worker", Some(run_id)).expect("claim blocked"),
            None
        );

        manager
            .complete_task("t-0002", "worker", true, "A passed")
            .expect("complete a");

        let claimed_b = manager
            .claim_next("worker", Some(run_id))
            .expect("claim")
            .expect("b ready after a passed");
        assert_eq!(claimed_b.task_id, "t-0003");

        manager
            .complete_task("t-0003", "worker", false, "B failed")
            .expect("fail b");
        assert_eq!(
            manager.claim_next("worker", Some(run_id)).expect("claim blocked"),
            None,
            "failed dependency must keep dependent task unclaimable"
        );

        let duplicate = manager.delegate_task(
            run_id,
            "t-0001",
            "builder",
            "Dup deps",
            vec![],
            strings(&["t-0002", "t-0002"]),
        );
        assert_eq!(duplicate.expect_err("duplicate depends").code, "INVALID_ARGUMENT");

        let unknown = manager.delegate_task(
            run_id,
            "t-0001",
            "builder",
            "Unknown dep",
            vec![],
            strings(&["t-9999"]),
        );
        assert_eq!(unknown.expect_err("unknown depends").code, "NOT_FOUND");
    }

    #[test]
    fn test_fanout_depth_worker_and_run_limits_rejected() {
        let manager = MegaSwarmManager::new();

        let fanout_run = manager
            .create_run("frontier", "Fanout run", 2, 128)
            .expect("create fanout run");
        for index in 0..MAX_CHILDREN_PER_TASK {
            let child = manager
                .delegate_task(
                    &fanout_run.run_id,
                    "t-0001",
                    "builder",
                    &format!("Child {index}"),
                    vec![],
                    vec![],
                )
                .expect("child within fanout limit");
            assert_eq!(child.task_id, format!("t-{:04}", index + 2));
        }
        let fanout_err = manager
            .delegate_task(
                &fanout_run.run_id,
                "t-0001",
                "builder",
                "Too many children",
                vec![],
                vec![],
            )
            .expect_err("fanout limit");
        assert_eq!(fanout_err.code, "FANOUT_LIMIT");

        let depth_run = manager
            .create_run("frontier", "Depth run", 1, 10)
            .expect("create depth run");
        let depth_child = manager
            .delegate_task(&depth_run.run_id, "t-0001", "builder", "Depth 1", vec![], vec![])
            .expect("depth 1 allowed");
        assert_eq!(depth_child.depth, 1);
        let depth_err = manager
            .delegate_task(
                &depth_run.run_id,
                &depth_child.task_id,
                "builder",
                "Depth 2",
                vec![],
                vec![],
            )
            .expect_err("depth limit");
        assert_eq!(depth_err.code, "DEPTH_LIMIT");

        let bad_depth = manager.create_run("frontier", "Too deep", MAX_DEPTH + 1, 4);
        assert_eq!(bad_depth.expect_err("max_depth rejected").code, "INVALID_ARGUMENT");

        let worker_run = manager
            .create_run("frontier", "Worker run", 2, 2)
            .expect("create worker run");
        manager
            .delegate_task(&worker_run.run_id, "t-0001", "builder", "One", vec![], vec![])
            .expect("first child fits");
        let worker_err = manager
            .delegate_task(&worker_run.run_id, "t-0001", "builder", "Two", vec![], vec![])
            .expect_err("worker limit");
        assert_eq!(worker_err.code, "WORKER_LIMIT");

        let run_limit_manager = MegaSwarmManager::new();
        for index in 1..=MAX_RUNS {
            let run = run_limit_manager
                .create_run("frontier", &format!("Run {index}"), 1, 4)
                .expect("run within limit");
            assert_eq!(run.run_id, format!("mega-{index}"));
        }
        let run_err = run_limit_manager
            .create_run("frontier", "One too many", 1, 4)
            .expect_err("run limit");
        assert_eq!(run_err.code, "RUN_LIMIT");
    }

    #[test]
    fn test_input_validation_rejects_bad_values() {
        let manager = MegaSwarmManager::new();

        assert_eq!(
            manager.create_run("   ", "goal", 1, 4).expect_err("empty creator").code,
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            manager.create_run("frontier", "", 1, 4).expect_err("empty goal").code,
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            manager.create_run("frontier", "bad\nline", 1, 4).expect_err("control char").code,
            "INVALID_ARGUMENT"
        );
        let long_goal = "x".repeat(MAX_GOAL_BYTES + 1);
        assert_eq!(
            manager.create_run("frontier", &long_goal, 1, 4).expect_err("long goal").code,
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            manager.create_run("frontier", "goal", 1, 0).expect_err("zero workers").code,
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            manager.create_run("frontier", "goal", 1, 129).expect_err("too many workers").code,
            "INVALID_ARGUMENT"
        );

        let run = manager
            .create_run("frontier", "Validation run", 2, 10)
            .expect("create run");
        let run_id = run.run_id.as_str();

        assert_eq!(
            manager
                .delegate_task(run_id, "t-0001", " ", "mission", vec![], vec![])
                .expect_err("empty role")
                .code,
            "INVALID_ARGUMENT"
        );
        let long_mission = "m".repeat(MAX_MISSION_BYTES + 1);
        assert_eq!(
            manager
                .delegate_task(run_id, "t-0001", "builder", &long_mission, vec![], vec![])
                .expect_err("long mission")
                .code,
            "INVALID_ARGUMENT"
        );
        let too_many_scope = vec!["src/x.rs".to_string(); MAX_SCOPE_ITEMS + 1];
        assert_eq!(
            manager
                .delegate_task(run_id, "t-0001", "builder", "mission", too_many_scope, vec![])
                .expect_err("scope item limit")
                .code,
            "INVALID_ARGUMENT"
        );
        let long_scope = vec!["s".repeat(MAX_SCOPE_BYTES + 1)];
        assert_eq!(
            manager
                .delegate_task(run_id, "t-0001", "builder", "mission", long_scope, vec![])
                .expect_err("scope byte limit")
                .code,
            "INVALID_ARGUMENT"
        );
        let control_scope = vec!["src/\tbad.rs".to_string()];
        assert_eq!(
            manager
                .delegate_task(run_id, "t-0001", "builder", "mission", control_scope, vec![])
                .expect_err("scope control char")
                .code,
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            manager
                .claim_next("  ", Some(run_id))
                .expect_err("empty agent")
                .code,
            "INVALID_ARGUMENT"
        );

        let task = manager
            .delegate_task(run_id, "t-0001", "builder", "Valid child", vec![], vec![])
            .expect("delegate");
        manager
            .claim_next("worker", Some(run_id))
            .expect("claim")
            .expect("child claimed");
        let long_summary = "z".repeat(MAX_SUMMARY_BYTES + 1);
        assert_eq!(
            manager
                .complete_task(&task.task_id, "worker", true, &long_summary)
                .expect_err("summary byte limit")
                .code,
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            manager
                .complete_task(&task.task_id, "worker", true, "bad\u{0007}summary")
                .expect_err("summary control char")
                .code,
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            manager.cancel_run(run_id, &long_summary).expect_err("cancel reason limit").code,
            "INVALID_ARGUMENT"
        );
    }

    #[test]
    fn test_claim_complete_errors_ownership_and_not_found() {
        let manager = MegaSwarmManager::new();
        let run = manager
            .create_run("frontier", "Errors run", 2, 10)
            .expect("create run");
        let run_id = run.run_id.as_str();

        assert_eq!(
            manager.claim_next("worker", Some(run_id)).expect("claim"),
            None,
            "root is already claimed by frontier"
        );

        let child = manager
            .delegate_task(run_id, "t-0001", "builder", "Child", vec![], vec![])
            .expect("delegate");
        let claimed = manager
            .claim_next("worker-a", Some(run_id))
            .expect("claim")
            .expect("child claimed");
        assert_eq!(claimed.task_id, child.task_id);

        let forbidden = manager
            .complete_task(&child.task_id, "worker-b", true, "wrong owner")
            .expect_err("wrong agent");
        assert_eq!(forbidden.code, "FORBIDDEN");

        manager
            .complete_task(&child.task_id, "worker-a", true, "done")
            .expect("owner completes");

        let invalid_state = manager
            .complete_task(&child.task_id, "worker-a", true, "again")
            .expect_err("already passed");
        assert_eq!(invalid_state.code, "INVALID_STATE");

        assert_eq!(
            manager
                .complete_task("t-9999", "worker-a", true, "missing")
                .expect_err("missing task")
                .code,
            "NOT_FOUND"
        );
        assert_eq!(
            manager
                .get_run("mega-999")
                .expect_err("missing run")
                .code,
            "NOT_FOUND"
        );
        assert_eq!(
            manager
                .claim_next("worker-a", Some("mega-999"))
                .expect_err("missing run claim")
                .code,
            "NOT_FOUND"
        );
        assert_eq!(
            manager
                .delegate_task("mega-999", "t-0001", "builder", "x", vec![], vec![])
                .expect_err("delegate missing run")
                .code,
            "NOT_FOUND"
        );
        assert_eq!(
            manager
                .delegate_task(run_id, "t-9999", "builder", "x", vec![], vec![])
                .expect_err("delegate missing parent")
                .code,
            "NOT_FOUND"
        );
        assert_eq!(
            manager
                .delegate_task(run_id, &child.task_id, "builder", "x", vec![], vec![])
                .expect_err("delegate from terminal parent")
                .code,
            "INVALID_STATE"
        );
        let next_child = manager
            .delegate_task(run_id, "t-0001", "builder", "Child 2", vec![], vec![])
            .expect("root bubbled to pending and can delegate again");
        assert_eq!(next_child.task_id, "t-0003");
        let after_delegate = manager.get_run(run_id).expect("run after redelegate");
        assert_eq!(
            after_delegate.tasks.get("t-0001").expect("root").children,
            strings(&["t-0002", "t-0003"])
        );
    }

    #[test]
    fn test_cross_run_claim_and_owned_completion_selection() {
        let manager = MegaSwarmManager::new();
        let run1 = manager
            .create_run("frontier", "Run one", 2, 8)
            .expect("create run1");
        let run2 = manager
            .create_run("frontier", "Run two", 2, 8)
            .expect("create run2");
        manager
            .delegate_task(&run1.run_id, "t-0001", "builder", "R1 child", vec![], vec![])
            .expect("delegate r1");
        manager
            .delegate_task(&run2.run_id, "t-0001", "builder", "R2 child", vec![], vec![])
            .expect("delegate r2");

        let claimed_global = manager
            .claim_next("worker-1", None)
            .expect("claim")
            .expect("task ready");
        assert_eq!(claimed_global.task_id, "t-0002");
        assert_eq!(claimed_global.claimed_by.as_deref(), Some("worker-1"));

        let claimed_r2 = manager
            .claim_next("worker-2", Some(&run2.run_id))
            .expect("claim run2")
            .expect("r2 task ready");
        assert_eq!(claimed_r2.task_id, "t-0002");
        assert_eq!(claimed_r2.claimed_by.as_deref(), Some("worker-2"));

        let completed_r2 = manager
            .complete_task("t-0002", "worker-2", true, "R2 done")
            .expect("complete owned task in run2");
        assert_eq!(completed_r2.state, MegaTaskState::Passed);

        let after = manager.get_run(&run2.run_id).expect("run2");
        assert_eq!(
            after.tasks.get("t-0002").expect("r2 task").state,
            MegaTaskState::Passed
        );
        let run1_after = manager.get_run(&run1.run_id).expect("run1");
        assert_eq!(
            run1_after.tasks.get("t-0002").expect("r1 task").state,
            MegaTaskState::Claimed,
            "unowned run's same task id must be untouched"
        );
    }

    #[test]
    fn test_cancel_run_marks_non_terminal_and_preserves_terminal() {
        let manager = MegaSwarmManager::new();
        let run = manager
            .create_run("frontier", "Cancel run", 2, 10)
            .expect("create run");
        let run_id = run.run_id.as_str();
        let a = manager
            .delegate_task(run_id, "t-0001", "builder", "Task A", vec![], vec![])
            .expect("a");
        let b = manager
            .delegate_task(run_id, "t-0001", "builder", "Task B", vec![], vec![])
            .expect("b");
        manager
            .claim_next("worker", Some(run_id))
            .expect("claim")
            .expect("a claimed");
        manager
            .complete_task(&a.task_id, "worker", true, "A finished")
            .expect("complete a");

        let cancelled = manager
            .cancel_run(run_id, "operator cancelled")
            .expect("cancel run");
        assert_eq!(cancelled.tasks.get(&a.task_id).expect("a").state, MegaTaskState::Passed);
        assert_eq!(
            cancelled.tasks.get(&a.task_id).expect("a").summary.as_deref(),
            Some("A finished")
        );
        let root = cancelled.tasks.get("t-0001").expect("root");
        assert_eq!(root.state, MegaTaskState::Cancelled);
        assert!(
            root.summary
                .as_deref()
                .unwrap_or("")
                .contains("operator cancelled")
        );
        let b_task = cancelled.tasks.get(&b.task_id).expect("b");
        assert_eq!(b_task.state, MegaTaskState::Cancelled);
        assert_eq!(b_task.summary.as_deref(), Some("operator cancelled"));
        assert_eq!(cancelled.status(), "CANCELLED");

        assert_eq!(
            manager.claim_next("worker", Some(run_id)).expect("claim"),
            None
        );
        assert_eq!(
            manager
                .delegate_task(run_id, "t-0001", "builder", "After cancel", vec![], vec![])
                .expect_err("cancelled root is terminal")
                .code,
            "INVALID_STATE"
        );
        assert_eq!(
            manager.cancel_run("mega-999", "x").expect_err("missing run").code,
            "NOT_FOUND"
        );
    }

    #[test]
    fn test_json_outputs_valid_shape_escaping_and_determinism() {
        let manager = MegaSwarmManager::new();
        let run = manager
            .create_run("frontier", "Ship \"quoted\" \\ goal", 2, 8)
            .expect("create run");
        let run_id = run.run_id.as_str();
        let child = manager
            .delegate_task(
                run_id,
                "t-0001",
                "builder",
                "Implement parser",
                strings(&["src/parser.rs", "tests/parser.rs"]),
                vec![],
            )
            .expect("delegate");

        let run_json = manager.run_json_string(run_id).expect("run json");
        assert_eq!(run_json, manager.run_json_string(run_id).expect("repeat run json"));
        let parsed_run = parse_json(&run_json).expect("valid run json");
        let Json::Object(run_fields) = parsed_run else {
            panic!("expected run JSON object");
        };
        match json_field(&run_fields, "run_id") {
            Json::Str(value) => assert_eq!(value, "mega-1"),
            other => panic!("unexpected run_id: {other:?}"),
        }
        match json_field(&run_fields, "goal") {
            Json::Str(value) => assert_eq!(value, "Ship \"quoted\" \\ goal"),
            other => panic!("unexpected goal: {other:?}"),
        }
        match json_field(&run_fields, "status") {
            Json::Str(value) => assert_eq!(value, "ACTIVE"),
            other => panic!("unexpected status: {other:?}"),
        }
        match json_field(&run_fields, "root_task_id") {
            Json::Str(value) => assert_eq!(value, "t-0001"),
            other => panic!("unexpected root_task_id: {other:?}"),
        }
        match json_field(&run_fields, "created_epoch_ms") {
            Json::Uint(value) => assert!(*value > 0),
            other => panic!("unexpected created_epoch_ms: {other:?}"),
        }
        let Json::Array(task_values) = json_field(&run_fields, "tasks") else {
            panic!("tasks must be an array");
        };
        assert_eq!(task_values.len(), 2);
        let Json::Object(first_task) = &task_values[0] else {
            panic!("task must be an object");
        };
        assert!(matches!(json_field(first_task, "state"), Json::Str(s) if s == "DELEGATED"));
        assert!(matches!(json_field(first_task, "claimed_by"), Json::Str(s) if s == "frontier"));
        let Json::Object(second_task) = &task_values[1] else {
            panic!("task must be an object");
        };
        match json_field(second_task, "task_id") {
            Json::Str(value) => assert_eq!(value, &child.task_id),
            other => panic!("unexpected task_id: {other:?}"),
        }
        assert!(matches!(json_field(second_task, "parent_task_id"), Json::Str(s) if s == "t-0001"));
        assert!(matches!(json_field(second_task, "state"), Json::Str(s) if s == "PENDING"));
        assert!(matches!(json_field(second_task, "claimed_by"), Json::Null));
        assert!(matches!(json_field(second_task, "summary"), Json::Null));
        assert!(matches!(json_field(second_task, "depth"), Json::Uint(1)));

        let task_json = child.to_json_string();
        let parsed_task = parse_json(&task_json).expect("valid task json");
        let Json::Object(task_fields) = parsed_task else {
            panic!("expected task JSON object");
        };
        assert!(matches!(json_field(&task_fields, "parent_task_id"), Json::Str(s) if s == "t-0001"));
        match json_field(&task_fields, "file_scope") {
            Json::Array(items) => {
                assert_eq!(items.len(), 2);
                assert!(matches!(&items[0], Json::Str(s) if s == "src/parser.rs"));
                assert!(matches!(&items[1], Json::Str(s) if s == "tests/parser.rs"));
            }
            other => panic!("unexpected file_scope: {other:?}"),
        }

        let list_json = manager.list_json_string();
        let parsed_list = parse_json(&list_json).expect("valid list json");
        let Json::Array(runs) = parsed_list else {
            panic!("expected list JSON array");
        };
        assert_eq!(runs.len(), 1);
        let empty_manager = MegaSwarmManager::new();
        assert_eq!(empty_manager.list_json_string(), "[]");
    }
}
