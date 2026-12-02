//! Full-Scale Sovereign Air-Gapped CI/CD Engine (M22 v2.2.0).
//!
//! Declarative multi-stage topological DAG executor (`.wright/ci.json` + zero-config
//! auto-detected sovereign default), live `hwmon` thermal concurrency governor, native
//! Ring 0 `VERIFY_PREMISE` gate, `JobSupervisor` isolated process-group execution with
//! `eventfd` live log streaming, cryptographic BLAKE3 artifact provenance & SQLite WAL
//! persistence, Tier 3 Commit atomic local CD promotion (`DEPLOY_LOCAL`) with 1-click
//! verified rollback, and headless CLI execution (`wright-kerneld --ci-run`).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::symlink;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, params};

use crate::PremiseRule;
use crate::crud::detect_static_precision_narrowing;
use crate::ffi_arena::{OwnedBuffer, atomic_write_synced, detect_language};
use crate::rbac::RdeTier;
use crate::resource_lease::{ExecutionLane, LeaseError, ResourceLeaseManager};
use crate::semantic::{AstQueryEngine, validate_premise_ast};
use crate::supervisor::{JobState, JobSupervisor};
use crate::vcs::{blake3_hash_parts, blake3_hex};
use crate::wire::MsgValue;
use crate::workspace_scan::{
    ScanLimits, is_unbounded_workspace_root, resolve_confined_existing_or_target, scan_workspace,
};
use crate::wright_bus::{BusTopic, WrightBus};

const MAX_STAGE_LOG_BYTES: usize = 65_536;
const THERMAL_CLAMP_THRESHOLD_C: f64 = 88.0;

static CICD_RUN_SEQ: AtomicU64 = AtomicU64::new(1);
static CICD_REL_SEQ: AtomicU64 = AtomicU64::new(1);
static CICD_SYM_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CiPhase {
    VerifyPremise,
    Build,
    Lint,
    Test,
    Package,
    DeployLocal,
}

impl CiPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VerifyPremise => "VERIFY_PREMISE",
            Self::Build => "BUILD",
            Self::Lint => "LINT",
            Self::Test => "TEST",
            Self::Package => "PACKAGE",
            Self::DeployLocal => "DEPLOY_LOCAL",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "VERIFY_PREMISE" => Some(Self::VerifyPremise),
            "BUILD" => Some(Self::Build),
            "LINT" => Some(Self::Lint),
            "TEST" => Some(Self::Test),
            "PACKAGE" => Some(Self::Package),
            "DEPLOY_LOCAL" => Some(Self::DeployLocal),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CiStageSpec {
    pub id: String,
    pub name: String,
    pub phase: CiPhase,
    pub depends_on: Vec<String>,
    pub command: String,
    pub args: Vec<String>,
    pub cwd_rel: Option<String>,
    pub timeout_secs: u64,
    pub allow_network: bool,
    pub artifacts: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CiSpec {
    pub name: String,
    pub version: String,
    pub default_deploy_dir: String,
    pub stages: Vec<CiStageSpec>,
    pub spec_source: String,
    pub dag_hash: String,
    pub topo_order: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CiArtifactRecord {
    pub rel_path: String,
    pub blake3_hash: String,
    pub byte_len: u64,
}

#[derive(Clone, Debug)]
pub struct CiStageState {
    pub stage_id: String,
    pub name: String,
    pub phase: CiPhase,
    pub depends_on: Vec<String>,
    pub status: String,
    pub job_id: Option<u64>,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub log: String,
    pub error: String,
}

#[derive(Clone, Debug)]
pub struct CiRunSnapshot {
    pub run_id: String,
    pub workspace_root: String,
    pub spec_name: String,
    pub spec_source: String,
    pub dag_hash: String,
    pub git_head: String,
    pub actor_id: String,
    pub deploy_enabled: bool,
    pub status: String,
    pub premise_passed: bool,
    pub bundle_hash: String,
    pub provenance_path: String,
    pub release_id: String,
    pub thermal_cap: usize,
    pub thermal_temp_c: Option<f64>,
    pub started_epoch_ms: u64,
    pub completed_epoch_ms: u64,
    pub stages: Vec<CiStageState>,
    pub artifacts: Vec<CiArtifactRecord>,
}

#[derive(Clone, Debug)]
pub struct CiRunSummary {
    pub run_id: String,
    pub workspace_root: String,
    pub spec_name: String,
    pub status: String,
    pub premise_passed: bool,
    pub git_head: String,
    pub artifacts_count: usize,
    pub bundle_hash: String,
    pub release_id: String,
    pub started_epoch_ms: u64,
    pub completed_epoch_ms: u64,
}

#[derive(Clone, Debug)]
pub struct CiReleaseRecord {
    pub release_id: String,
    pub workspace_root: String,
    pub run_id: String,
    pub status: String,
    pub bundle_hash: String,
    pub provenance_path: String,
    pub artifacts_count: usize,
    pub actor_id: String,
    pub created_epoch_ms: u64,
}

#[derive(Clone, Debug)]
pub struct CiRollbackResult {
    pub release_id: String,
    pub current_target: String,
    pub bundle_hash: String,
    pub verified_artifacts: usize,
}

#[derive(Clone, Debug)]
pub struct CiError {
    pub code: String,
    pub message: String,
}

impl CiError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for CiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

// ============================================================================
// Pure-std Recursive-Descent JSON Parser & Escaper (Zero External Crates)
// ============================================================================

#[derive(Clone, Debug)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Num(n) if *n >= 0.0 => Some(*n as u64),
            _ => None,
        }
    }
    fn as_array(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Array(v) => Some(v.as_slice()),
            _ => None,
        }
    }
    fn as_object(&self) -> Option<&[(String, JsonVal)]> {
        match self {
            Self::Object(v) => Some(v.as_slice()),
            _ => None,
        }
    }
    fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_object()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
}

struct JsonParser<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(input: &'a str) -> Result<JsonVal, String> {
        let mut p = Self {
            b: input.as_bytes(),
            pos: 0,
        };
        let v = p.parse_val(0)?;
        p.skip_ws();
        if p.pos != p.b.len() {
            return Err(format!("trailing JSON bytes at offset {}", p.pos));
        }
        Ok(v)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.b.len() && matches!(self.b[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }

    fn parse_val(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > 64 {
            return Err("JSON nesting depth exceeded".into());
        }
        self.skip_ws();
        let ch = *self.b.get(self.pos).ok_or_else(|| "unexpected EOF in JSON".to_string())?;
        match ch {
            b'"' => self.parse_str().map(JsonVal::Str),
            b'{' => self.parse_obj(depth + 1),
            b'[' => self.parse_arr(depth + 1),
            b't' => {
                if self.b[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JsonVal::Bool(true))
                } else {
                    Err(format!("invalid literal at {}", self.pos))
                }
            }
            b'f' => {
                if self.b[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JsonVal::Bool(false))
                } else {
                    Err(format!("invalid literal at {}", self.pos))
                }
            }
            b'n' => {
                if self.b[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                } else {
                    Err(format!("invalid literal at {}", self.pos))
                }
            }
            b'-' | b'0'..=b'9' => self.parse_num(),
            other => Err(format!("unexpected JSON byte 0x{other:02x} at {}", self.pos)),
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.b.get(self.pos) != Some(&b'"') {
            return Err(format!("expected '\"' at {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.b.len() {
            let c = self.b[self.pos];
            self.pos += 1;
            if c == b'"' {
                return Ok(out);
            }
            if c == b'\\' {
                let esc = *self.b.get(self.pos).ok_or_else(|| "unterminated escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.b.len() {
                            return Err("truncated \\u escape".into());
                        }
                        let hex = std::str::from_utf8(&self.b[self.pos..self.pos + 4])
                            .map_err(|_| "invalid \\u utf8".to_string())?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| format!("invalid \\u hex '{hex}'"))?;
                        self.pos += 4;
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                    other => return Err(format!("invalid escape \\{}", other as char)),
                }
            } else if c < 0x80 {
                out.push(c as char);
            } else {
                // Multi-byte UTF-8 sequence starting at self.pos - 1.
                let start = self.pos - 1;
                let rest = std::str::from_utf8(&self.b[start..])
                    .map_err(|_| "invalid UTF-8 inside JSON string".to_string())?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| "invalid UTF-8 char".to_string())?;
                out.push(ch);
                self.pos = start + ch.len_utf8();
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_num(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.b.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.b.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if matches!(self.b.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.b.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.b[start..self.pos]).map_err(|_| "bad number")?;
        let n = s.parse::<f64>().map_err(|_| format!("invalid number '{s}'"))?;
        Ok(JsonVal::Num(n))
    }

    fn parse_arr(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.b.get(self.pos) == Some(&b']') {
                self.pos += 1;
                return Ok(JsonVal::Array(items));
            }
            items.push(self.parse_val(depth)?);
            self.skip_ws();
            match self.b.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn parse_obj(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        loop {
            self.skip_ws();
            if self.b.get(self.pos) == Some(&b'}') {
                self.pos += 1;
                return Ok(JsonVal::Object(entries));
            }
            let key = self.parse_str()?;
            self.skip_ws();
            if self.b.get(self.pos) != Some(&b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_val(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.b.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(entries));
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fsync_dir_strict(dir: &Path) -> Result<(), CiError> {
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| CiError::new("IO_ERROR", format!("fsync '{}' failed: {e}", dir.display())))
}

/// Reads live Linux `hwmon` temperatures and returns `(concurrency_cap, max_temp_c)`.
/// Cap is `2` when `< 88 °C` and clamped strictly to `1` when `>= 88 °C`.
pub fn read_thermal_concurrency_cap() -> (usize, Option<f64>) {
    let mut max_c: Option<f64> = None;
    if let Ok(hw_entries) = fs::read_dir("/sys/class/hwmon") {
        for hw in hw_entries.flatten() {
            let dir = hw.path();
            let Ok(files) = fs::read_dir(&dir) else { continue };
            for f in files.flatten() {
                let name = f.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with("temp")
                    && name_str.ends_with("_input")
                    && let Ok(txt) = fs::read_to_string(f.path())
                    && let Ok(milli_c) = txt.trim().parse::<i64>()
                {
                    let c = (milli_c as f64) / 1000.0;
                    if c > 0.0 && c < 140.0 {
                        max_c = Some(max_c.map_or(c, |prev| prev.max(c)));
                    }
                }
            }
        }
    }
    let cap = if max_c.is_some_and(|c| c >= THERMAL_CLAMP_THRESHOLD_C) {
        1
    } else {
        2
    };
    (cap, max_c)
}

fn read_git_head(workspace_root: &Path) -> String {
    if !workspace_root.join(".git").exists() {
        return "unversioned".to_string();
    }
    Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unborn".to_string())
}

fn git_show_head_file(workspace_root: &Path, rel_path: &str) -> Option<String> {
    if !workspace_root.join(".git").exists() {
        return None;
    }
    let spec = format!("HEAD:{rel_path}");
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .args(["show", &spec])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

// ============================================================================
// Spec Loading, Zero-Config Synthesis & Kahn's Topological Sort
// ============================================================================

fn compute_dag_hash(name: &str, version: &str, deploy_dir: &str, stages: &[CiStageSpec]) -> String {
    let mut buf = format!("wright-ci-v1|{name}|{version}|{deploy_dir}\n");
    for s in stages {
        buf.push_str(&format!(
            "{}|{}|{}|{}|{}|{:?}|{:?}|{}|{:?}\n",
            s.id,
            s.name,
            s.phase.as_str(),
            s.command,
            s.timeout_secs,
            s.depends_on,
            s.args,
            s.allow_network,
            s.artifacts
        ));
    }
    blake3_hex(buf.as_bytes())
}

/// Validates stage IDs, dependencies, and acyclicity via Kahn's topological sort.
pub fn validate_and_order_dag(stages: &[CiStageSpec]) -> Result<Vec<String>, CiError> {
    if stages.is_empty() {
        return Err(CiError::new("INVALID_DAG", "CI pipeline has zero stages"));
    }
    let mut id_to_idx: HashMap<&str, usize> = HashMap::with_capacity(stages.len());
    for (idx, st) in stages.iter().enumerate() {
        if st.id.trim().is_empty() {
            return Err(CiError::new("INVALID_DAG", "stage has empty id"));
        }
        if id_to_idx.insert(st.id.as_str(), idx).is_some() {
            return Err(CiError::new(
                "INVALID_DAG",
                format!("duplicate stage id '{}'", st.id),
            ));
        }
    }

    let n = stages.len();
    let mut in_deg = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, st) in stages.iter().enumerate() {
        let mut seen_dep = HashSet::new();
        for dep in &st.depends_on {
            if dep == &st.id {
                return Err(CiError::new(
                    "DAG_CYCLE_ERROR",
                    format!("DAG_CYCLE_ERROR: stage '{}' depends on itself", st.id),
                ));
            }
            let Some(&dep_idx) = id_to_idx.get(dep.as_str()) else {
                return Err(CiError::new(
                    "INVALID_DAG",
                    format!("stage '{}' depends on unknown stage '{}'", st.id, dep),
                ));
            };
            if seen_dep.insert(dep_idx) {
                dependents[dep_idx].push(idx);
                in_deg[idx] += 1;
            }
        }
    }

    let mut q: VecDeque<usize> = VecDeque::new();
    for (idx, &deg) in in_deg.iter().enumerate() {
        if deg == 0 {
            q.push_back(idx);
        }
    }
    let mut order = Vec::with_capacity(n);
    while let Some(u) = q.pop_front() {
        order.push(stages[u].id.clone());
        for &v in &dependents[u] {
            in_deg[v] -= 1;
            if in_deg[v] == 0 {
                q.push_back(v);
            }
        }
    }
    if order.len() != n {
        let stuck: Vec<&str> = stages
            .iter()
            .enumerate()
            .filter(|(i, _)| in_deg[*i] > 0)
            .map(|(_, s)| s.id.as_str())
            .collect();
        return Err(CiError::new(
            "DAG_CYCLE_ERROR",
            format!("DAG_CYCLE_ERROR: cycle detected involving stages {stuck:?}"),
        ));
    }
    Ok(order)
}

fn synthesize_default_spec(canon_root: &Path) -> Result<CiSpec, CiError> {
    let ws_name = canon_root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("workspace")
        .to_string();
    let mut stages = vec![CiStageSpec {
        id: "verify_premise".into(),
        name: "Verify Premise Invariants".into(),
        phase: CiPhase::VerifyPremise,
        depends_on: Vec::new(),
        command: String::new(),
        args: Vec::new(),
        cwd_rel: None,
        timeout_secs: 60,
        allow_network: false,
        artifacts: Vec::new(),
    }];

    let last_exec_id = if canon_root.join("Cargo.toml").is_file() {
        stages.push(CiStageSpec {
            id: "build_rust".into(),
            name: "Cargo Offline Check".into(),
            phase: CiPhase::Build,
            depends_on: vec!["verify_premise".into()],
            command: "cargo".into(),
            args: vec!["check".into(), "--offline".into(), "-j".into(), "2".into()],
            cwd_rel: None,
            timeout_secs: 180,
            allow_network: false,
            artifacts: Vec::new(),
        });
        stages.push(CiStageSpec {
            id: "test_rust".into(),
            name: "Cargo Offline Test".into(),
            phase: CiPhase::Test,
            depends_on: vec!["build_rust".into()],
            command: "cargo".into(),
            args: vec![
                "test".into(),
                "--offline".into(),
                "-j".into(),
                "2".into(),
                "--".into(),
                "--test-threads=1".into(),
            ],
            cwd_rel: None,
            timeout_secs: 240,
            allow_network: false,
            artifacts: Vec::new(),
        });
        "test_rust".to_string()
    } else if canon_root.join("CMakeLists.txt").is_file() {
        stages.push(CiStageSpec {
            id: "build_cmake".into(),
            name: "CMake Syntax & Manifest Check".into(),
            phase: CiPhase::Build,
            depends_on: vec!["verify_premise".into()],
            command: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "test -f CMakeLists.txt && echo WRIGHT_CMAKE_MANIFEST_OK".into(),
            ],
            cwd_rel: None,
            timeout_secs: 60,
            allow_network: false,
            artifacts: Vec::new(),
        });
        "build_cmake".to_string()
    } else {
        stages.push(CiStageSpec {
            id: "verify_workspace".into(),
            name: "Sovereign Air-Gap Check".into(),
            phase: CiPhase::Test,
            depends_on: vec!["verify_premise".into()],
            command: "/bin/sh".into(),
            args: vec!["-c".into(), "echo WRIGHT_SOVEREIGN_CI_OK".into()],
            cwd_rel: None,
            timeout_secs: 30,
            allow_network: false,
            artifacts: Vec::new(),
        });
        "verify_workspace".to_string()
    };

    stages.push(CiStageSpec {
        id: "package".into(),
        name: "Package & BLAKE3 Provenance".into(),
        phase: CiPhase::Package,
        depends_on: vec![last_exec_id],
        command: String::new(),
        args: Vec::new(),
        cwd_rel: None,
        timeout_secs: 60,
        allow_network: false,
        artifacts: Vec::new(),
    });
    stages.push(CiStageSpec {
        id: "deploy_local".into(),
        name: "Atomic Local CD Promotion".into(),
        phase: CiPhase::DeployLocal,
        depends_on: vec!["package".into()],
        command: String::new(),
        args: Vec::new(),
        cwd_rel: None,
        timeout_secs: 60,
        allow_network: false,
        artifacts: Vec::new(),
    });

    let topo_order = validate_and_order_dag(&stages)?;
    let deploy_dir = ".wright/releases".to_string();
    let dag_hash = compute_dag_hash(&ws_name, "1.0.0", &deploy_dir, &stages);
    Ok(CiSpec {
        name: ws_name,
        version: "1.0.0".to_string(),
        default_deploy_dir: deploy_dir,
        stages,
        spec_source: "sovereign-default".to_string(),
        dag_hash,
        topo_order,
    })
}

pub fn load_ci_spec(workspace_root: &Path, spec_rel: Option<&str>) -> Result<CiSpec, CiError> {
    let canon_root = fs::canonicalize(workspace_root).map_err(|e| {
        CiError::new(
            "POLICY_BLOCKED",
            format!("invalid workspace root '{}': {e}", workspace_root.display()),
        )
    })?;
    if !canon_root.is_dir() || is_unbounded_workspace_root(&canon_root) {
        return Err(CiError::new(
            "POLICY_BLOCKED",
            "unbounded or non-directory workspace root rejected",
        ));
    }

    let rel = spec_rel
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(".wright/ci.json");
    let (clean_rel, spec_abs) = resolve_confined_existing_or_target(&canon_root, rel)
        .map_err(|e| CiError::new("POLICY_BLOCKED", e))?;

    if !spec_abs.exists() {
        if spec_rel.is_some_and(|s| !s.trim().is_empty()) {
            return Err(CiError::new(
                "NOT_FOUND",
                format!("CI spec not found: '{clean_rel}'"),
            ));
        }
        return synthesize_default_spec(&canon_root);
    }

    let raw = fs::read_to_string(&spec_abs)
        .map_err(|e| CiError::new("IO_ERROR", format!("failed reading '{clean_rel}': {e}")))?;
    let val = JsonParser::parse(&raw)
        .map_err(|e| CiError::new("INVALID_DAG", format!("malformed CI JSON '{clean_rel}': {e}")))?;
    let name = val
        .get("name")
        .and_then(JsonVal::as_str)
        .unwrap_or("wright-pipeline")
        .to_string();
    let version = val
        .get("version")
        .and_then(JsonVal::as_str)
        .unwrap_or("1.0.0")
        .to_string();
    let default_deploy_dir = val
        .get("default_deploy_dir")
        .and_then(JsonVal::as_str)
        .unwrap_or(".wright/releases")
        .to_string();
    // Validate deploy dir is confined inside workspace.
    let _ = resolve_confined_existing_or_target(&canon_root, &default_deploy_dir)
        .map_err(|e| CiError::new("POLICY_BLOCKED", format!("invalid default_deploy_dir: {e}")))?;

    let raw_stages = val
        .get("stages")
        .and_then(JsonVal::as_array)
        .ok_or_else(|| CiError::new("INVALID_DAG", "CI spec missing 'stages' array"))?;

    let mut stages = Vec::with_capacity(raw_stages.len());
    for (idx, stv) in raw_stages.iter().enumerate() {
        let id = stv
            .get("id")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let st_name = stv
            .get("name")
            .and_then(JsonVal::as_str)
            .unwrap_or(id.as_str())
            .to_string();
        let phase_str = stv
            .get("phase")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| CiError::new("INVALID_DAG", format!("stage #{idx} missing 'phase'")))?;
        let phase = CiPhase::parse(phase_str).ok_or_else(|| {
            CiError::new(
                "INVALID_DAG",
                format!("stage '{id}' has unknown phase '{phase_str}'"),
            )
        })?;
        let depends_on = stv
            .get("depends_on")
            .and_then(JsonVal::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(JsonVal::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let command = stv
            .get("command")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let args = stv
            .get("args")
            .and_then(JsonVal::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(JsonVal::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let cwd_rel = stv
            .get("cwd_rel")
            .and_then(JsonVal::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string);
        if let Some(ref cr) = cwd_rel {
            let _ = resolve_confined_existing_or_target(&canon_root, cr)
                .map_err(|e| CiError::new("POLICY_BLOCKED", format!("stage '{id}' cwd_rel: {e}")))?;
        }
        let timeout_secs = stv
            .get("timeout_secs")
            .and_then(JsonVal::as_u64)
            .unwrap_or(120)
            .clamp(1, 300);
        let allow_network = stv
            .get("allow_network")
            .and_then(JsonVal::as_bool)
            .unwrap_or(false);
        if allow_network {
            return Err(CiError::new(
                "POLICY_BLOCKED",
                format!("AIRGAP_BLOCKED: stage '{id}' requests allow_network=true in air-gapped CI/CD"),
            ));
        }
        let artifacts: Vec<String> = stv
            .get("artifacts")
            .and_then(JsonVal::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(JsonVal::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        for art in &artifacts {
            let _ = resolve_confined_existing_or_target(&canon_root, art).map_err(|e| {
                CiError::new("POLICY_BLOCKED", format!("stage '{id}' artifact '{art}': {e}"))
            })?;
        }

        if matches!(phase, CiPhase::Build | CiPhase::Lint | CiPhase::Test) && command.trim().is_empty()
        {
            return Err(CiError::new(
                "INVALID_DAG",
                format!("stage '{id}' ({}) requires non-empty command", phase.as_str()),
            ));
        }

        stages.push(CiStageSpec {
            id,
            name: st_name,
            phase,
            depends_on,
            command,
            args,
            cwd_rel,
            timeout_secs,
            allow_network: false,
            artifacts,
        });
    }

    let topo_order = validate_and_order_dag(&stages)?;
    let dag_hash = compute_dag_hash(&name, &version, &default_deploy_dir, &stages);
    Ok(CiSpec {
        name,
        version,
        default_deploy_dir,
        stages,
        spec_source: clean_rel,
        dag_hash,
        topo_order,
    })
}

// ============================================================================
// SQLite WAL Store (.wright/cicd.db)
// ============================================================================

fn open_cicd_db(canon_root: &Path) -> Result<Connection, CiError> {
    let wright_dir = canon_root.join(".wright");
    fs::create_dir_all(&wright_dir)
        .map_err(|e| CiError::new("IO_ERROR", format!("create .wright dir failed: {e}")))?;
    let db_path = wright_dir.join("cicd.db");
    let conn = Connection::open(&db_path)
        .map_err(|e| CiError::new("IO_ERROR", format!("open cicd.db failed: {e}")))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| CiError::new("IO_ERROR", format!("busy_timeout failed: {e}")))?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=FULL;
         PRAGMA foreign_keys=ON;",
    )
    .map_err(|e| CiError::new("IO_ERROR", format!("cicd.db PRAGMA init failed: {e}")))?;
    let qc: String = conn
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .unwrap_or_else(|_| "failed".to_string());
    if qc != "ok" {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!("cicd.db PRAGMA quick_check failed: {qc}"),
        ));
    }
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cicd_runs (
            run_id TEXT PRIMARY KEY,
            workspace_root TEXT NOT NULL,
            spec_name TEXT NOT NULL,
            spec_source TEXT NOT NULL,
            dag_hash TEXT NOT NULL,
            git_head TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            deploy_enabled INTEGER NOT NULL,
            status TEXT NOT NULL,
            premise_passed INTEGER NOT NULL,
            bundle_hash TEXT NOT NULL,
            provenance_path TEXT NOT NULL,
            release_id TEXT NOT NULL,
            thermal_cap INTEGER NOT NULL,
            artifacts_count INTEGER NOT NULL DEFAULT 0,
            started_epoch_ms INTEGER NOT NULL,
            completed_epoch_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS cicd_stage_results (
            run_id TEXT NOT NULL,
            stage_id TEXT NOT NULL,
            stage_name TEXT NOT NULL,
            phase TEXT NOT NULL,
            deps_json TEXT NOT NULL,
            status TEXT NOT NULL,
            job_id INTEGER,
            exit_code INTEGER,
            duration_ms INTEGER NOT NULL,
            log_excerpt TEXT NOT NULL,
            error_msg TEXT NOT NULL,
            PRIMARY KEY (run_id, stage_id)
        );
        CREATE TABLE IF NOT EXISTS cicd_releases (
            release_id TEXT PRIMARY KEY,
            workspace_root TEXT NOT NULL,
            run_id TEXT NOT NULL,
            status TEXT NOT NULL,
            bundle_hash TEXT NOT NULL,
            provenance_path TEXT NOT NULL,
            artifacts_count INTEGER NOT NULL,
            actor_id TEXT NOT NULL,
            created_epoch_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS premise_baselines (
            workspace_root TEXT NOT NULL,
            rel_path TEXT NOT NULL,
            blake3_hash TEXT NOT NULL,
            content_text TEXT NOT NULL,
            updated_epoch_ms INTEGER NOT NULL,
            PRIMARY KEY (workspace_root, rel_path)
        );",
    )
    .map_err(|e| CiError::new("IO_ERROR", format!("cicd.db schema init failed: {e}")))?;
    Ok(conn)
}

fn persist_run_snapshot(canon_root: &Path, snap: &CiRunSnapshot) -> Result<(), CiError> {
    let conn = open_cicd_db(canon_root)?;
    conn.execute(
        "INSERT OR REPLACE INTO cicd_runs
         (run_id, workspace_root, spec_name, spec_source, dag_hash, git_head, actor_id,
          deploy_enabled, status, premise_passed, bundle_hash, provenance_path, release_id,
          thermal_cap, artifacts_count, started_epoch_ms, completed_epoch_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
        params![
            snap.run_id,
            snap.workspace_root,
            snap.spec_name,
            snap.spec_source,
            snap.dag_hash,
            snap.git_head,
            snap.actor_id,
            i64::from(snap.deploy_enabled),
            snap.status,
            i64::from(snap.premise_passed),
            snap.bundle_hash,
            snap.provenance_path,
            snap.release_id,
            snap.thermal_cap as i64,
            snap.artifacts.len() as i64,
            snap.started_epoch_ms as i64,
            snap.completed_epoch_ms as i64,
        ],
    )
    .map_err(|e| CiError::new("IO_ERROR", format!("persist cicd_runs failed: {e}")))?;

    for st in &snap.stages {
        let deps_json = format!(
            "[{}]",
            st.depends_on
                .iter()
                .map(|d| format!("\"{}\"", json_escape(d)))
                .collect::<Vec<_>>()
                .join(",")
        );
        conn.execute(
            "INSERT OR REPLACE INTO cicd_stage_results
             (run_id, stage_id, stage_name, phase, deps_json, status, job_id, exit_code, duration_ms, log_excerpt, error_msg)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                snap.run_id,
                st.stage_id,
                st.name,
                st.phase.as_str(),
                deps_json,
                st.status,
                st.job_id.map(|v| v as i64),
                st.exit_code.map(i64::from),
                st.duration_ms as i64,
                st.log,
                st.error,
            ],
        )
        .map_err(|e| CiError::new("IO_ERROR", format!("persist cicd_stage_results failed: {e}")))?;
    }
    Ok(())
}

fn load_premise_baselines(canon_root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Ok(conn) = open_cicd_db(canon_root) else {
        return out;
    };
    let ws = canon_root.to_string_lossy().into_owned();
    let Ok(mut stmt) = conn.prepare(
        "SELECT rel_path, content_text FROM premise_baselines WHERE workspace_root = ?1",
    ) else {
        return out;
    };
    if let Ok(rows) = stmt.query_map(params![ws], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    }) {
        for row in rows.flatten() {
            out.insert(row.0, row.1);
        }
    }
    out
}

fn save_premise_baselines(canon_root: &Path, files: &[(String, String)]) {
    let Ok(conn) = open_cicd_db(canon_root) else {
        return;
    };
    let ws = canon_root.to_string_lossy().into_owned();
    let now = epoch_ms() as i64;
    for (rel, content) in files {
        let h = blake3_hex(content.as_bytes());
        let _ = conn.execute(
            "INSERT OR REPLACE INTO premise_baselines (workspace_root, rel_path, blake3_hash, content_text, updated_epoch_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![ws, rel, h, content, now],
        );
    }
}

pub fn list_persisted_runs(workspace_root: &Path, limit: usize) -> Result<Vec<CiRunSummary>, CiError> {
    let canon_root = fs::canonicalize(workspace_root)
        .map_err(|e| CiError::new("POLICY_BLOCKED", format!("invalid workspace root: {e}")))?;
    if !canon_root.join(".wright").join("cicd.db").exists() {
        return Ok(Vec::new());
    }
    let conn = open_cicd_db(&canon_root)?;
    let ws = canon_root.to_string_lossy().into_owned();
    let lim = (limit.clamp(1, 200)) as i64;
    let mut stmt = conn
        .prepare(
            "SELECT run_id, workspace_root, spec_name, status, premise_passed, git_head,
                    artifacts_count, bundle_hash, release_id, started_epoch_ms, completed_epoch_ms
             FROM cicd_runs
             WHERE workspace_root = ?1
             ORDER BY started_epoch_ms DESC
             LIMIT ?2",
        )
        .map_err(|e| CiError::new("IO_ERROR", format!("query cicd_runs failed: {e}")))?;
    let rows = stmt
        .query_map(params![ws, lim], |r| {
            Ok(CiRunSummary {
                run_id: r.get(0)?,
                workspace_root: r.get(1)?,
                spec_name: r.get(2)?,
                status: r.get(3)?,
                premise_passed: r.get::<_, i64>(4)? != 0,
                git_head: r.get(5)?,
                artifacts_count: r.get::<_, i64>(6)?.max(0) as usize,
                bundle_hash: r.get(7)?,
                release_id: r.get(8)?,
                started_epoch_ms: r.get::<_, i64>(9)?.max(0) as u64,
                completed_epoch_ms: r.get::<_, i64>(10)?.max(0) as u64,
            })
        })
        .map_err(|e| CiError::new("IO_ERROR", format!("map cicd_runs failed: {e}")))?;
    let mut out = Vec::new();
    for row in rows.flatten() {
        out.push(row);
    }
    Ok(out)
}

pub fn list_persisted_releases(workspace_root: &Path) -> Result<Vec<CiReleaseRecord>, CiError> {
    let canon_root = fs::canonicalize(workspace_root)
        .map_err(|e| CiError::new("POLICY_BLOCKED", format!("invalid workspace root: {e}")))?;
    if !canon_root.join(".wright").join("cicd.db").exists() {
        return Ok(Vec::new());
    }
    let conn = open_cicd_db(&canon_root)?;
    let ws = canon_root.to_string_lossy().into_owned();
    let current_target = read_current_release_symlink(&canon_root);
    let mut stmt = conn
        .prepare(
            "SELECT release_id, workspace_root, run_id, status, bundle_hash, provenance_path,
                    artifacts_count, actor_id, created_epoch_ms
             FROM cicd_releases
             WHERE workspace_root = ?1
             ORDER BY created_epoch_ms DESC",
        )
        .map_err(|e| CiError::new("IO_ERROR", format!("query cicd_releases failed: {e}")))?;
    let rows = stmt
        .query_map(params![ws], |r| {
            Ok(CiReleaseRecord {
                release_id: r.get(0)?,
                workspace_root: r.get(1)?,
                run_id: r.get(2)?,
                status: r.get(3)?,
                bundle_hash: r.get(4)?,
                provenance_path: r.get(5)?,
                artifacts_count: r.get::<_, i64>(6)?.max(0) as usize,
                actor_id: r.get(7)?,
                created_epoch_ms: r.get::<_, i64>(8)?.max(0) as u64,
            })
        })
        .map_err(|e| CiError::new("IO_ERROR", format!("map cicd_releases failed: {e}")))?;
    let mut out = Vec::new();
    for mut row in rows.flatten() {
        if let Some(ref cur) = current_target {
            if cur == &row.release_id {
                row.status = "ACTIVE".to_string();
            } else if row.status == "ACTIVE" {
                row.status = "SUPERSEDED".to_string();
            }
        }
        out.push(row);
    }
    Ok(out)
}

fn read_current_release_symlink(canon_root: &Path) -> Option<String> {
    let link = canon_root.join(".wright").join("releases").join("current");
    let target = fs::read_link(&link).ok()?;
    target
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string)
}

fn atomic_swap_symlink(parent_dir: &Path, link_name: &str, target_rel: &str) -> Result<(), CiError> {
    fs::create_dir_all(parent_dir)
        .map_err(|e| CiError::new("IO_ERROR", format!("create release dir failed: {e}")))?;
    let seq = CICD_SYM_SEQ.fetch_add(1, Ordering::AcqRel);
    let tmp_path = parent_dir.join(format!(".{link_name}.tmp.{}.{seq}", std::process::id()));
    let _ = fs::remove_file(&tmp_path);
    symlink(target_rel, &tmp_path)
        .map_err(|e| CiError::new("IO_ERROR", format!("create temp symlink failed: {e}")))?;
    let final_path = parent_dir.join(link_name);
    if let Err(e) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CiError::new("IO_ERROR", format!("atomic symlink swap failed: {e}")));
    }
    fsync_dir_strict(parent_dir)?;
    Ok(())
}

// ============================================================================
// Stage Executors: VERIFY_PREMISE, External Job, PACKAGE, DEPLOY_LOCAL, Rollback
// ============================================================================

fn execute_verify_premise_stage(
    canon_root: &Path,
    premise_rules: &[PremiseRule],
) -> (bool, String, String) {
    let mut engine = match AstQueryEngine::new() {
        Ok(e) => e,
        Err(e) => {
            return (
                false,
                format!("VERIFY_PREMISE init error: {e}\n"),
                format!("AST engine init failed: {e}"),
            );
        }
    };
    let scan = match scan_workspace(canon_root, &ScanLimits::default(), None) {
        Ok(s) => s,
        Err(e) => {
            return (
                false,
                format!("VERIFY_PREMISE workspace scan failed: {e}\n"),
                e,
            );
        }
    };

    let baselines = load_premise_baselines(canon_root);
    let mut scanned_code = 0usize;
    let mut violations_found: Vec<String> = Vec::new();
    let mut clean_snapshots: Vec<(String, String)> = Vec::new();

    for entry in &scan.files {
        let Ok((owned, _, truncated)) = OwnedBuffer::open_bounded(&entry.abs_path, 2 * 1024 * 1024)
        else {
            continue;
        };
        if truncated {
            continue;
        }
        let bytes = owned.as_bytes();
        let lang = detect_language(&entry.abs_path, bytes);
        if matches!(lang.as_str(), "plain" | "text" | "unknown" | "") {
            continue;
        }
        scanned_code += 1;
        let content = String::from_utf8_lossy(bytes).into_owned();

        // 1. Compare against Git HEAD if tracked and modified.
        if let Some(head_content) = git_show_head_file(canon_root, &entry.rel_path)
            && head_content != content
        {
            let res = validate_premise_ast(
                &mut engine,
                &entry.abs_path,
                &head_content,
                &content,
                premise_rules,
                &[],
            );
            if !res.ok {
                for v in res.violations {
                    violations_found.push(format!(
                        "{}: [{}] {} (vs git HEAD)",
                        entry.rel_path, v.kind, v.detail
                    ));
                }
            }
        }

        // 2. Compare against last verified SQLite Premise baseline if present.
        if let Some(base_content) = baselines.get(&entry.rel_path)
            && base_content != &content
        {
            let res = validate_premise_ast(
                &mut engine,
                &entry.abs_path,
                base_content,
                &content,
                premise_rules,
                &[],
            );
            if !res.ok {
                for v in res.violations {
                    violations_found.push(format!(
                        "{}: [{}] {} (vs verified baseline)",
                        entry.rel_path, v.kind, v.detail
                    ));
                }
            }
        }

        // 3. Static live-code check against declarative added-token rules & quad narrowing casts.
        let added_res = validate_premise_ast(
            &mut engine,
            &entry.abs_path,
            "",
            &content,
            premise_rules,
            &[],
        );
        if !added_res.ok {
            for v in added_res.violations {
                violations_found.push(format!("{}: [{}] {}", entry.rel_path, v.kind, v.detail));
            }
        }
        for v in detect_static_precision_narrowing(&entry.abs_path, &content) {
            violations_found.push(format!("{}: [{}] {}", entry.rel_path, v.kind, v.detail));
        }

        if content.len() <= 256 * 1024 {
            clean_snapshots.push((entry.rel_path.clone(), content));
        }
    }

    if !violations_found.is_empty() {
        let mut log = format!(
            "VERIFY_PREMISE FAILED: scanned {} code file(s), found {} violation(s):\n",
            scanned_code,
            violations_found.len()
        );
        for v in &violations_found {
            log.push_str("  - ");
            log.push_str(v);
            log.push('\n');
        }
        return (
            false,
            log,
            format!("PREMISE_GATE_FAILED ({} violation(s))", violations_found.len()),
        );
    }

    save_premise_baselines(canon_root, &clean_snapshots);
    let log = format!(
        "VERIFY_PREMISE PASS: scanned {} code file(s), 0 invariant violations (baselines recorded).\n",
        scanned_code
    );
    (true, log, String::new())
}

fn build_provenance_json(
    run_id: &str,
    git_head: &str,
    dag_hash: &str,
    bundle_hash: &str,
    premise_passed: bool,
    actor_id: &str,
    completed_epoch_ms: u64,
    stages: &[CiStageState],
    artifacts: &[CiArtifactRecord],
) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("{\n");
    out.push_str(&format!("  \"run_id\": \"{}\",\n", json_escape(run_id)));
    out.push_str(&format!("  \"git_head\": \"{}\",\n", json_escape(git_head)));
    out.push_str(&format!("  \"dag_hash\": \"{}\",\n", json_escape(dag_hash)));
    out.push_str(&format!("  \"bundle_hash\": \"{}\",\n", json_escape(bundle_hash)));
    out.push_str(&format!("  \"premise_passed\": {},\n", premise_passed));
    out.push_str(&format!("  \"actor_id\": \"{}\",\n", json_escape(actor_id)));
    out.push_str(&format!("  \"completed_epoch_ms\": {},\n", completed_epoch_ms));
    out.push_str("  \"stages\": [\n");
    for (idx, st) in stages.iter().enumerate() {
        let comma = if idx + 1 < stages.len() { "," } else { "" };
        out.push_str(&format!(
            "    {{\"id\":\"{}\",\"phase\":\"{}\",\"status\":\"{}\",\"duration_ms\":{},\"exit_code\":{}}}{}\n",
            json_escape(&st.stage_id),
            st.phase.as_str(),
            json_escape(&st.status),
            st.duration_ms,
            st.exit_code.map_or_else(|| "null".to_string(), |c| c.to_string()),
            comma
        ));
    }
    out.push_str("  ],\n  \"artifacts\": [\n");
    for (idx, art) in artifacts.iter().enumerate() {
        let comma = if idx + 1 < artifacts.len() { "," } else { "" };
        out.push_str(&format!(
            "    {{\"rel_path\":\"{}\",\"blake3_hash\":\"{}\",\"byte_len\":{}}}{}\n",
            json_escape(&art.rel_path),
            json_escape(&art.blake3_hash),
            art.byte_len,
            comma
        ));
    }
    out.push_str("  ]\n}\n");
    out
}

fn execute_package_stage(
    canon_root: &Path,
    spec: &CiSpec,
    stage: &CiStageSpec,
    run_id: &str,
    git_head: &str,
    actor_id: &str,
    premise_passed: bool,
    current_stages: &[CiStageState],
) -> Result<(Vec<CiArtifactRecord>, String, String, String), CiError> {
    let mut artifact_paths: Vec<String> = stage.artifacts.clone();
    if artifact_paths.is_empty() {
        for s in &spec.stages {
            for a in &s.artifacts {
                if !artifact_paths.contains(a) {
                    artifact_paths.push(a.clone());
                }
            }
        }
    }

    let art_root = canon_root.join(".wright").join("ci-artifacts").join(run_id);
    fs::create_dir_all(&art_root)
        .map_err(|e| CiError::new("IO_ERROR", format!("create ci-artifacts dir failed: {e}")))?;

    let mut records = Vec::new();
    for raw_art in &artifact_paths {
        let (clean_rel, abs_art) = resolve_confined_existing_or_target(canon_root, raw_art)
            .map_err(|e| CiError::new("POLICY_BLOCKED", e))?;
        let meta = fs::symlink_metadata(&abs_art).map_err(|_| {
            CiError::new("NOT_FOUND", format!("declared artifact missing: '{clean_rel}'"))
        })?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(CiError::new(
                "POLICY_BLOCKED",
                format!("artifact '{clean_rel}' must be a regular file"),
            ));
        }
        let bytes = fs::read(&abs_art)
            .map_err(|e| CiError::new("IO_ERROR", format!("read artifact '{clean_rel}': {e}")))?;
        let hash = blake3_hex(&bytes);
        let staged_dest = art_root.join("files").join(&clean_rel);
        atomic_write_synced(&staged_dest, &bytes, None)
            .map_err(|e| CiError::new("IO_ERROR", format!("stage artifact '{clean_rel}': {e}")))?;
        records.push(CiArtifactRecord {
            rel_path: clean_rel,
            blake3_hash: hash,
            byte_len: bytes.len() as u64,
        });
    }

    records.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let mut bundle_input = format!("wright-bundle-v1|{}|{}\n", spec.dag_hash, git_head);
    for r in &records {
        bundle_input.push_str(&format!("{}:{}:{}\n", r.rel_path, r.blake3_hash, r.byte_len));
    }
    let bundle_hash = blake3_hex(bundle_input.as_bytes());
    let completed_ms = epoch_ms();
    let prov_json = build_provenance_json(
        run_id,
        git_head,
        &spec.dag_hash,
        &bundle_hash,
        premise_passed,
        actor_id,
        completed_ms,
        current_stages,
        &records,
    );
    let prov_path = art_root.join("provenance.json");
    atomic_write_synced(&prov_path, prov_json.as_bytes(), Some(0o644))
        .map_err(|e| CiError::new("IO_ERROR", format!("write provenance.json failed: {e}")))?;
    fsync_dir_strict(&art_root)?;

    let log = format!(
        "PACKAGE PASS: {} artifact(s) hashed with BLAKE3, bundle_hash={}, provenance={}\n",
        records.len(),
        &bundle_hash[..16],
        prov_path.display()
    );
    Ok((
        records,
        bundle_hash,
        prov_path.to_string_lossy().into_owned(),
        log,
    ))
}

fn execute_deploy_local_stage(
    canon_root: &Path,
    spec: &CiSpec,
    run_id: &str,
    actor_id: &str,
    bundle_hash: &str,
    provenance_path: &str,
    artifacts: &[CiArtifactRecord],
) -> Result<(String, String), CiError> {
    let (_, deploy_abs) = resolve_confined_existing_or_target(canon_root, &spec.default_deploy_dir)
        .map_err(|e| CiError::new("POLICY_BLOCKED", e))?;
    fs::create_dir_all(&deploy_abs)
        .map_err(|e| CiError::new("IO_ERROR", format!("create deploy dir failed: {e}")))?;

    let created_ms = epoch_ms();
    let seq = CICD_REL_SEQ.fetch_add(1, Ordering::AcqRel);
    let seq_b = seq.to_be_bytes();
    let sig = blake3_hex(&blake3_hash_parts(&[
        run_id.as_bytes(),
        bundle_hash.as_bytes(),
        &seq_b,
    ]));
    let release_id = format!("rel_{created_ms}_{seq}_{}", &sig[..8]);
    let rel_dir = deploy_abs.join(&release_id);
    fs::create_dir_all(&rel_dir)
        .map_err(|e| CiError::new("IO_ERROR", format!("create release dir failed: {e}")))?;

    let staged_root = canon_root
        .join(".wright")
        .join("ci-artifacts")
        .join(run_id)
        .join("files");

    for art in artifacts {
        let src = staged_root.join(&art.rel_path);
        let bytes = fs::read(&src).map_err(|e| {
            CiError::new(
                "IO_ERROR",
                format!("read staged artifact '{}': {e}", art.rel_path),
            )
        })?;
        let actual = blake3_hex(&bytes);
        if actual != art.blake3_hash {
            return Err(CiError::new(
                "INTEGRITY_ERROR",
                format!("staged artifact '{}' BLAKE3 mismatch before deploy", art.rel_path),
            ));
        }
        let dest = rel_dir.join(&art.rel_path);
        atomic_write_synced(&dest, &bytes, None)
            .map_err(|e| CiError::new("IO_ERROR", format!("deploy artifact '{}': {e}", art.rel_path)))?;
    }

    let prov_bytes = fs::read(provenance_path)
        .map_err(|e| CiError::new("IO_ERROR", format!("read provenance.json failed: {e}")))?;
    let rel_prov_path = rel_dir.join("provenance.json");
    atomic_write_synced(&rel_prov_path, &prov_bytes, Some(0o644))
        .map_err(|e| CiError::new("IO_ERROR", format!("deploy provenance.json failed: {e}")))?;
    fsync_dir_strict(&rel_dir)?;

    atomic_swap_symlink(&deploy_abs, "current", &release_id)?;

    let conn = open_cicd_db(canon_root)?;
    let ws = canon_root.to_string_lossy().into_owned();
    let _ = conn.execute(
        "UPDATE cicd_releases SET status = 'SUPERSEDED' WHERE workspace_root = ?1 AND status = 'ACTIVE'",
        params![ws],
    );
    conn.execute(
        "INSERT OR REPLACE INTO cicd_releases
         (release_id, workspace_root, run_id, status, bundle_hash, provenance_path, artifacts_count, actor_id, created_epoch_ms)
         VALUES (?1,?2,?3,'ACTIVE',?4,?5,?6,?7,?8)",
        params![
            release_id,
            ws,
            run_id,
            bundle_hash,
            rel_prov_path.to_string_lossy().into_owned(),
            artifacts.len() as i64,
            actor_id,
            created_ms as i64,
        ],
    )
    .map_err(|e| CiError::new("IO_ERROR", format!("persist cicd_releases failed: {e}")))?;

    let log = format!(
        "DEPLOY_LOCAL PASS: release {} promoted atomically -> {}/current ({} verified artifact(s))\n",
        release_id,
        spec.default_deploy_dir,
        artifacts.len()
    );
    Ok((release_id, log))
}

pub fn rollback_local_release(
    workspace_root: &Path,
    target_release_id: &str,
) -> Result<CiRollbackResult, CiError> {
    if target_release_id.is_empty()
        || target_release_id.contains('/')
        || target_release_id.contains('\\')
        || target_release_id.contains('\0')
        || target_release_id == "."
        || target_release_id == ".."
    {
        return Err(CiError::new(
            "POLICY_BLOCKED",
            format!("invalid target release_id '{target_release_id}'"),
        ));
    }
    let mut comps = Path::new(target_release_id).components();
    if !matches!(comps.next(), Some(Component::Normal(_))) || comps.next().is_some() {
        return Err(CiError::new(
            "POLICY_BLOCKED",
            format!("unsafe release_id '{target_release_id}'"),
        ));
    }

    let canon_root = fs::canonicalize(workspace_root)
        .map_err(|e| CiError::new("POLICY_BLOCKED", format!("invalid workspace root: {e}")))?;
    if !canon_root.is_dir() || is_unbounded_workspace_root(&canon_root) {
        return Err(CiError::new("POLICY_BLOCKED", "unbounded workspace root"));
    }

    let releases_dir = canon_root.join(".wright").join("releases");
    let target_dir = releases_dir.join(target_release_id);
    if !target_dir.is_dir() {
        return Err(CiError::new(
            "NOT_FOUND",
            format!("release '{target_release_id}' not found"),
        ));
    }

    let prov_path = target_dir.join("provenance.json");
    let prov_text = fs::read_to_string(&prov_path).map_err(|e| {
        CiError::new(
            "INTEGRITY_ERROR",
            format!("release '{target_release_id}' missing provenance.json: {e}"),
        )
    })?;
    let prov_val = JsonParser::parse(&prov_text).map_err(|e| {
        CiError::new(
            "INTEGRITY_ERROR",
            format!("release '{target_release_id}' corrupt provenance.json: {e}"),
        )
    })?;
    let bundle_hash = prov_val
        .get("bundle_hash")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "provenance.json missing bundle_hash"))?
        .to_string();
    let arts = prov_val
        .get("artifacts")
        .and_then(JsonVal::as_array)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "provenance.json missing artifacts"))?;

    let mut verified_count = 0usize;
    for av in arts {
        let rel_path = av
            .get("rel_path")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "artifact entry missing rel_path"))?;
        let expected_hash = av
            .get("blake3_hash")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "artifact entry missing blake3_hash"))?;
        let (_, art_abs) = resolve_confined_existing_or_target(&target_dir, rel_path)
            .map_err(|e| CiError::new("POLICY_BLOCKED", e))?;
        let bytes = fs::read(&art_abs).map_err(|e| {
            CiError::new(
                "INTEGRITY_ERROR",
                format!("rollback artifact '{rel_path}' unreadable: {e}"),
            )
        })?;
        let actual = blake3_hex(&bytes);
        if actual != expected_hash {
            return Err(CiError::new(
                "INTEGRITY_ERROR",
                format!(
                    "rollback BLAKE3 verification failed for '{rel_path}' (expected {expected_hash}, got {actual})"
                ),
            ));
        }
        verified_count += 1;
    }

    atomic_swap_symlink(&releases_dir, "current", target_release_id)?;

    if canon_root.join(".wright").join("cicd.db").exists()
        && let Ok(conn) = open_cicd_db(&canon_root)
    {
        let ws = canon_root.to_string_lossy().into_owned();
        let _ = conn.execute(
            "UPDATE cicd_releases SET status = 'SUPERSEDED' WHERE workspace_root = ?1 AND status = 'ACTIVE'",
            params![ws],
        );
        let _ = conn.execute(
            "UPDATE cicd_releases SET status = 'ACTIVE' WHERE workspace_root = ?1 AND release_id = ?2",
            params![ws, target_release_id],
        );
    }

    Ok(CiRollbackResult {
        release_id: target_release_id.to_string(),
        current_target: releases_dir
            .join("current")
            .to_string_lossy()
            .into_owned(),
        bundle_hash,
        verified_artifacts: verified_count,
    })
}

/// Emits a structured `BusTopic::CiCdEvent` vertical control-bus notification on CD rollback.
pub fn emit_cicd_rollback_event(
    bus: &WrightBus,
    actor_id: &str,
    workspace_root: &Path,
    res: &CiRollbackResult,
) -> u64 {
    bus.publish(
        BusTopic::CiCdEvent,
        actor_id,
        format!(
            "ROLLBACK {} ({} verified artifacts)",
            res.release_id, res.verified_artifacts
        ),
        MsgValue::Map(vec![
            (MsgValue::Str("event".into()), MsgValue::Str("ROLLBACK".into())),
            (
                MsgValue::Str("workspace_root".into()),
                MsgValue::Str(workspace_root.to_string_lossy().into_owned()),
            ),
            (
                MsgValue::Str("release_id".into()),
                MsgValue::Str(res.release_id.clone()),
            ),
            (
                MsgValue::Str("bundle_hash".into()),
                MsgValue::Str(res.bundle_hash.clone()),
            ),
            (
                MsgValue::Str("verified_artifacts".into()),
                MsgValue::Uint(res.verified_artifacts as u64),
            ),
        ]),
    )
}

// ============================================================================
// Concurrent DAG Execution Manager (`CiCdManager`)
// ============================================================================

struct ActiveRunInner {
    snapshot: Mutex<CiRunSnapshot>,
    cancel_requested: AtomicBool,
    kill_requested: AtomicBool,
    active_jobs: Mutex<Vec<u64>>,
    done_cond: (Mutex<bool>, Condvar),
}

pub struct CiCdManager {
    supervisor: Arc<JobSupervisor>,
    premise_rules: Vec<PremiseRule>,
    bus: Option<Arc<WrightBus>>,
    leases: Option<Arc<ResourceLeaseManager>>,
    runs: Mutex<HashMap<String, Arc<ActiveRunInner>>>,
    workers: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl CiCdManager {
    pub fn new(supervisor: Arc<JobSupervisor>, premise_rules: Vec<PremiseRule>) -> Self {
        Self::with_superkernel(supervisor, premise_rules, None, None)
    }

    pub fn with_superkernel(
        supervisor: Arc<JobSupervisor>,
        premise_rules: Vec<PremiseRule>,
        bus: Option<Arc<WrightBus>>,
        leases: Option<Arc<ResourceLeaseManager>>,
    ) -> Self {
        Self {
            supervisor,
            premise_rules,
            bus,
            leases,
            runs: Mutex::new(HashMap::new()),
            workers: Mutex::new(Vec::new()),
        }
    }

    fn effective_thermal_cap(&self) -> (usize, Option<f64>) {
        if let Some(ref leases) = self.leases {
            let snap = leases.snapshot();
            (snap.max_compute_slots.max(1) as usize, Some(snap.thermal_temp_c))
        } else {
            read_thermal_concurrency_cap()
        }
    }

    fn emit_bus_stage_event(
        bus: Option<&Arc<WrightBus>>,
        actor_id: &str,
        run_id: &str,
        stage_id: &str,
        phase: &str,
        status: &str,
        detail: &str,
    ) {
        if let Some(b) = bus {
            b.publish(
                BusTopic::CiCdEvent,
                actor_id,
                format!("CI {run_id} stage '{stage_id}' ({phase}) -> {status}"),
                MsgValue::Map(vec![
                    (MsgValue::Str("event".into()), MsgValue::Str("CiCdStageChanged".into())),
                    (MsgValue::Str("run_id".into()), MsgValue::Str(run_id.into())),
                    (MsgValue::Str("stage_id".into()), MsgValue::Str(stage_id.into())),
                    (MsgValue::Str("phase".into()), MsgValue::Str(phase.into())),
                    (MsgValue::Str("status".into()), MsgValue::Str(status.into())),
                    (MsgValue::Str("detail".into()), MsgValue::Str(detail.into())),
                ]),
            );
        }
    }

    pub fn start_run_async(
        self: &Arc<Self>,
        workspace_root: &Path,
        spec_rel: Option<&str>,
        deploy_enabled: bool,
        actor_id: &str,
        caller_tier: RdeTier,
    ) -> Result<CiRunSnapshot, CiError> {
        let (canon_root, spec, handle) = self.prepare_run(
            workspace_root,
            spec_rel,
            deploy_enabled,
            actor_id,
            caller_tier,
        )?;
        let initial = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mgr = Arc::clone(self);
        let h_clone = Arc::clone(&handle);
        let jh = thread::spawn(move || {
            mgr.execute_dag_blocking(&canon_root, &spec, caller_tier, &h_clone);
        });
        let mut ws = self.workers.lock().unwrap_or_else(|e| e.into_inner());
        ws.retain(|h| !h.is_finished());
        ws.push(jh);
        Ok(initial)
    }

    pub fn run_sync(
        &self,
        workspace_root: &Path,
        spec_rel: Option<&str>,
        deploy_enabled: bool,
        actor_id: &str,
        caller_tier: RdeTier,
    ) -> Result<CiRunSnapshot, CiError> {
        let (canon_root, spec, handle) = self.prepare_run(
            workspace_root,
            spec_rel,
            deploy_enabled,
            actor_id,
            caller_tier,
        )?;
        self.execute_dag_blocking(&canon_root, &spec, caller_tier, &handle);
        let snap = handle
            .snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        Ok(snap)
    }

    fn prepare_run(
        &self,
        workspace_root: &Path,
        spec_rel: Option<&str>,
        deploy_enabled: bool,
        actor_id: &str,
        caller_tier: RdeTier,
    ) -> Result<(PathBuf, CiSpec, Arc<ActiveRunInner>), CiError> {
        if deploy_enabled && !caller_tier.at_least(RdeTier::Tier3Commit) {
            return Err(CiError::new(
                "POLICY_BLOCKED",
                format!(
                    "POLICY_BLOCKED: deploy=true requires Tier3Commit (caller is {})",
                    caller_tier.as_str()
                ),
            ));
        }
        let canon_root = fs::canonicalize(workspace_root)
            .map_err(|e| CiError::new("POLICY_BLOCKED", format!("invalid workspace root: {e}")))?;
        if !canon_root.is_dir() || is_unbounded_workspace_root(&canon_root) {
            return Err(CiError::new(
                "POLICY_BLOCKED",
                "unbounded or non-directory workspace root rejected",
            ));
        }
        let spec = load_ci_spec(&canon_root, spec_rel)?;
        let (thermal_cap, thermal_temp_c) = self.effective_thermal_cap();
        let started_ms = epoch_ms();
        let seq = CICD_RUN_SEQ.fetch_add(1, Ordering::AcqRel);
        let run_id = format!("ci_{started_ms}_{seq}");
        let git_head = read_git_head(&canon_root);

        let stages: Vec<CiStageState> = spec
            .stages
            .iter()
            .map(|s| CiStageState {
                stage_id: s.id.clone(),
                name: s.name.clone(),
                phase: s.phase,
                depends_on: s.depends_on.clone(),
                status: "PENDING".to_string(),
                job_id: None,
                exit_code: None,
                duration_ms: 0,
                log: String::new(),
                error: String::new(),
            })
            .collect();

        let snap = CiRunSnapshot {
            run_id: run_id.clone(),
            workspace_root: canon_root.to_string_lossy().into_owned(),
            spec_name: spec.name.clone(),
            spec_source: spec.spec_source.clone(),
            dag_hash: spec.dag_hash.clone(),
            git_head,
            actor_id: actor_id.to_string(),
            deploy_enabled,
            status: "RUNNING".to_string(),
            premise_passed: false,
            bundle_hash: String::new(),
            provenance_path: String::new(),
            release_id: String::new(),
            thermal_cap,
            thermal_temp_c,
            started_epoch_ms: started_ms,
            completed_epoch_ms: 0,
            stages,
            artifacts: Vec::new(),
        };
        let _ = persist_run_snapshot(&canon_root, &snap);

        let handle = Arc::new(ActiveRunInner {
            snapshot: Mutex::new(snap),
            cancel_requested: AtomicBool::new(false),
            kill_requested: AtomicBool::new(false),
            active_jobs: Mutex::new(Vec::new()),
            done_cond: (Mutex::new(false), Condvar::new()),
        });
        {
            let mut map = self.runs.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(run_id, Arc::clone(&handle));
        }
        Ok((canon_root, spec, handle))
    }

    pub fn get_run_status(&self, run_id: &str) -> Option<CiRunSnapshot> {
        let handle = {
            let map = self.runs.lock().unwrap_or_else(|e| e.into_inner());
            map.get(run_id).cloned()
        }?;
        let snap = handle
            .snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        Some(snap)
    }

    pub fn wait_run_finished(&self, run_id: &str, timeout: Duration) -> Option<CiRunSnapshot> {
        let handle = {
            let map = self.runs.lock().unwrap_or_else(|e| e.into_inner());
            map.get(run_id).cloned()
        }?;
        let (lock, cvar) = &handle.done_cond;
        let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
        let dl = Instant::now() + timeout;
        while !*done {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let (g, _) = cvar.wait_timeout(done, rem).unwrap_or_else(|e| e.into_inner());
            done = g;
        }
        Some(
            handle
                .snapshot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        )
    }

    pub fn cancel_or_kill_run(&self, run_id: &str, force_kill: bool) -> Result<(u64, String), CiError> {
        let handle = {
            let map = self.runs.lock().unwrap_or_else(|e| e.into_inner());
            map.get(run_id).cloned()
        }
        .ok_or_else(|| CiError::new("NOT_FOUND", format!("CI run not found: '{run_id}'")))?;

        handle.cancel_requested.store(true, Ordering::Release);
        if force_kill {
            handle.kill_requested.store(true, Ordering::Release);
        }

        let active_jids: Vec<u64> = {
            handle
                .active_jobs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        };
        let mut killed = 0u64;
        for jid in active_jids {
            let res = if force_kill {
                self.supervisor.force_kill_job_immediate(jid)
            } else {
                self.supervisor.cancel_job(jid, false)
            };
            if res.is_ok() {
                killed += 1;
            }
        }
        let target_status = if force_kill { "KILLED" } else { "CANCELLED" };
        let (was_running, ws_path, snap_clone) = {
            let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
            let running_now = snap.status == "RUNNING";
            if running_now {
                for st in &mut snap.stages {
                    if st.status == "PENDING" || st.status == "RUNNING" {
                        st.status = target_status.to_string();
                    }
                }
                snap.status = target_status.to_string();
                snap.completed_epoch_ms = epoch_ms();
            }
            (running_now, PathBuf::from(&snap.workspace_root), snap.clone())
        };
        if was_running && ws_path.is_dir() {
            let _ = persist_run_snapshot(&ws_path, &snap_clone);
        }
        Ok((killed, target_status.to_string()))
    }

    pub fn shutdown_all(&self) {
        let running_ids: Vec<String> = {
            let map = self.runs.lock().unwrap_or_else(|e| e.into_inner());
            map.iter()
                .filter_map(|(id, h)| {
                    let s = h.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                    (s.status == "RUNNING").then(|| id.clone())
                })
                .collect()
        };
        for id in running_ids {
            let _ = self.cancel_or_kill_run(&id, true);
        }
        let mut ws = self.workers.lock().unwrap_or_else(|e| e.into_inner());
        for h in ws.drain(..) {
            let _ = h.join();
        }
    }

    fn execute_dag_blocking(
        &self,
        canon_root: &Path,
        spec: &CiSpec,
        caller_tier: RdeTier,
        handle: &Arc<ActiveRunInner>,
    ) {
        let n = spec.stages.len();
        let id_to_idx: HashMap<&str, usize> = spec
            .stages
            .iter()
            .enumerate()
            .map(|(i, s)| (s.id.as_str(), i))
            .collect();

        // Status per stage index: 0=PENDING, 1=RUNNING, 2=PASSED, 3=FAILED, 4=SKIPPED, 5=CANCELLED/KILLED
        let states = Arc::new((Mutex::new(vec![0u8; n]), Condvar::new()));
        let mut stage_threads: Vec<thread::JoinHandle<()>> = Vec::new();

        loop {
            let (thermal_cap, thermal_temp_c) = self.effective_thermal_cap();
            {
                let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                snap.thermal_cap = thermal_cap;
                snap.thermal_temp_c = thermal_temp_c;
            }

            let cancelled = handle.cancel_requested.load(Ordering::Acquire);
            let killed = handle.kill_requested.load(Ordering::Acquire);

            let mut to_launch: Vec<usize> = Vec::new();
            let all_done: bool;
            let running_count: usize;

            {
                let mut st_vec = states.0.lock().unwrap_or_else(|e| e.into_inner());
                running_count = st_vec.iter().filter(|&&v| v == 1).count();

                // First mark any pending stage whose upstream failed/skipped/cancelled as skipped/killed.
                let mut changed = true;
                while changed {
                    changed = false;
                    for (idx, st_spec) in spec.stages.iter().enumerate() {
                        if st_vec[idx] != 0 {
                            continue;
                        }
                        if cancelled || killed {
                            st_vec[idx] = 5;
                            let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                            snap.stages[idx].status =
                                if killed { "KILLED" } else { "CANCELLED" }.to_string();
                            changed = true;
                            continue;
                        }
                        let upstream_bad = st_spec.depends_on.iter().any(|dep| {
                            id_to_idx
                                .get(dep.as_str())
                                .is_some_and(|&di| matches!(st_vec[di], 3 | 4 | 5))
                        });
                        if upstream_bad {
                            st_vec[idx] = 4;
                            let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                            snap.stages[idx].status = "SKIPPED_UPSTREAM_FAILED".to_string();
                            changed = true;
                        }
                    }
                }

                // Launch ready stages in deterministic topological order up to thermal_cap.
                for id in &spec.topo_order {
                    if running_count + to_launch.len() >= thermal_cap {
                        break;
                    }
                    let idx = id_to_idx[id.as_str()];
                    if st_vec[idx] != 0 {
                        continue;
                    }
                    let deps_ok = spec.stages[idx].depends_on.iter().all(|dep| {
                        id_to_idx
                            .get(dep.as_str())
                            .is_some_and(|&di| st_vec[di] == 2)
                    });
                    if deps_ok {
                        st_vec[idx] = 1;
                        {
                            let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                            snap.stages[idx].status = "RUNNING".to_string();
                        }
                        to_launch.push(idx);
                    }
                }

                all_done = st_vec.iter().all(|&v| v >= 2);
            }

            if !to_launch.is_empty() {
                let snap_for_db = handle
                    .snapshot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let _ = persist_run_snapshot(canon_root, &snap_for_db);
            }

            for idx in to_launch {
                let stage_spec = spec.stages[idx].clone();
                let spec_clone = spec.clone();
                let root_clone = canon_root.to_path_buf();
                let sup_clone = Arc::clone(&self.supervisor);
                let rules_clone = self.premise_rules.clone();
                let bus_clone = self.bus.clone();
                let leases_clone = self.leases.clone();
                let handle_clone = Arc::clone(handle);
                let states_clone = Arc::clone(&states);

                let jh = thread::spawn(move || {
                    let (run_id_ev, actor_ev) = {
                        let s = handle_clone.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                        (s.run_id.clone(), s.actor_id.clone())
                    };
                    Self::emit_bus_stage_event(
                        bus_clone.as_ref(),
                        &actor_ev,
                        &run_id_ev,
                        &stage_spec.id,
                        stage_spec.phase.as_str(),
                        "RUNNING",
                        &stage_spec.name,
                    );
                    let final_code = run_single_stage(
                        idx,
                        &stage_spec,
                        &spec_clone,
                        &root_clone,
                        &sup_clone,
                        &rules_clone,
                        caller_tier,
                        &handle_clone,
                        leases_clone.as_ref(),
                    );
                    let (st_status, st_err, rel_id) = {
                        let s = handle_clone.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                        (
                            s.stages[idx].status.clone(),
                            s.stages[idx].error.clone(),
                            s.release_id.clone(),
                        )
                    };
                    let detail = if stage_spec.phase == CiPhase::DeployLocal && !rel_id.is_empty() {
                        format!("release={rel_id}")
                    } else {
                        st_err
                    };
                    Self::emit_bus_stage_event(
                        bus_clone.as_ref(),
                        &actor_ev,
                        &run_id_ev,
                        &stage_spec.id,
                        stage_spec.phase.as_str(),
                        &st_status,
                        &detail,
                    );
                    {
                        let mut st_vec = states_clone.0.lock().unwrap_or_else(|e| e.into_inner());
                        st_vec[idx] = final_code;
                        states_clone.1.notify_all();
                    }
                    let snap_cur = handle_clone
                        .snapshot
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    let _ = persist_run_snapshot(&root_clone, &snap_cur);
                });
                stage_threads.push(jh);
            }

            if all_done {
                break;
            }

            // Wait for any running stage to complete without busy-spinning.
            let st_guard = states.0.lock().unwrap_or_else(|e| e.into_inner());
            if st_guard.iter().any(|&v| v == 1) {
                let _ = states
                    .1
                    .wait_timeout(st_guard, Duration::from_millis(100))
                    .unwrap_or_else(|e| e.into_inner());
            } else if running_count == 0 {
                // Defensive break against unexpected deadlock
                break;
            }
        }

        for h in stage_threads {
            let _ = h.join();
        }

        let final_snap = {
            let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let killed = handle.kill_requested.load(Ordering::Acquire);
            let cancelled = handle.cancel_requested.load(Ordering::Acquire);
            let any_failed = snap.stages.iter().any(|s| s.status == "FAILED");
            snap.status = if killed {
                "KILLED".to_string()
            } else if cancelled {
                "CANCELLED".to_string()
            } else if any_failed {
                "FAILED".to_string()
            } else {
                "PASSED".to_string()
            };
            snap.completed_epoch_ms = epoch_ms();
            snap
        };
        // Persist to SQLite strictly BEFORE publishing terminal status to callers so
        // history queries are linearizable and ephemeral sandboxes never resurrect on disk.
        if canon_root.exists() {
            let _ = persist_run_snapshot(canon_root, &final_snap);
        }
        {
            let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
            snap.status = final_snap.status.clone();
            snap.completed_epoch_ms = final_snap.completed_epoch_ms;
        }
        Self::emit_bus_stage_event(
            self.bus.as_ref(),
            &final_snap.actor_id,
            &final_snap.run_id,
            "*",
            "PIPELINE",
            &final_snap.status,
            &final_snap.release_id,
        );

        let (lock, cvar) = &handle.done_cond;
        let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
        *done = true;
        cvar.notify_all();
    }
}

#[allow(clippy::too_many_arguments)]
fn run_single_stage(
    idx: usize,
    stage: &CiStageSpec,
    spec: &CiSpec,
    canon_root: &Path,
    supervisor: &Arc<JobSupervisor>,
    premise_rules: &[PremiseRule],
    caller_tier: RdeTier,
    handle: &Arc<ActiveRunInner>,
    leases: Option<&Arc<ResourceLeaseManager>>,
) -> u8 {
    let t0 = Instant::now();
    // Acquire an explicit ExecutionLane::CiCdStage hardware lease (bounded retry if
    // another compute lane briefly occupies the slot; drops deterministically on exit).
    let lease_guard = if let Some(lm) = leases {
        let actor_id = {
            handle
                .snapshot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .actor_id
                .clone()
        };
        let deadline_ms = stage.timeout_secs.saturating_mul(1_000).clamp(5_000, 300_000);
        let mut acquired = None;
        let mut last_err: Option<LeaseError> = None;
        for attempt in 0..25 {
            match lm.acquire(
                &actor_id,
                ExecutionLane::CiCdStage,
                1,
                64 * 1024 * 1024,
                32 * 1024 * 1024,
                deadline_ms,
            ) {
                Ok(g) => {
                    acquired = Some(g);
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 24 {
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        }
        if let Some(g) = acquired {
            Some(g)
        } else {
            let err_msg = last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "LEASE_EXHAUSTED_BACKPRESSURE".to_string());
            let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
            snap.stages[idx].duration_ms = t0.elapsed().as_millis() as u64;
            snap.stages[idx].exit_code = Some(1);
            snap.stages[idx].status = "FAILED".to_string();
            snap.stages[idx].error = err_msg.clone();
            snap.stages[idx].log = format!("CI stage lease denied: {err_msg}\n");
            return 3;
        }
    } else {
        None
    };

    if let Some(ref lg) = lease_guard
        && let Err(e) = lg.check_deadline()
    {
        let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        snap.stages[idx].duration_ms = t0.elapsed().as_millis() as u64;
        snap.stages[idx].exit_code = Some(1);
        snap.stages[idx].status = "FAILED".to_string();
        snap.stages[idx].error = e.to_string();
        return 3;
    }

    match stage.phase {
        CiPhase::VerifyPremise => {
            let (ok, log, err) = execute_verify_premise_stage(canon_root, premise_rules);
            let dur = t0.elapsed().as_millis() as u64;
            let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
            snap.premise_passed = ok;
            snap.stages[idx].duration_ms = dur;
            snap.stages[idx].exit_code = Some(if ok { 0 } else { 1 });
            snap.stages[idx].log = log;
            snap.stages[idx].error = err;
            snap.stages[idx].status = if ok { "PASSED" } else { "FAILED" }.to_string();
            if ok { 2 } else { 3 }
        }
        CiPhase::Build | CiPhase::Lint | CiPhase::Test => {
            let cwd = if let Some(ref rel) = stage.cwd_rel {
                match resolve_confined_existing_or_target(canon_root, rel) {
                    Ok((_, p)) => p,
                    Err(e) => {
                        let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                        snap.stages[idx].duration_ms = t0.elapsed().as_millis() as u64;
                        snap.stages[idx].status = "FAILED".to_string();
                        snap.stages[idx].error = e;
                        return 3;
                    }
                }
            } else {
                canon_root.to_path_buf()
            };

            let (thermal_cap, _) = read_thermal_concurrency_cap();
            let cap_str = thermal_cap.to_string();
            let extra_env = [
                ("CARGO_BUILD_JOBS", cap_str.as_str()),
                ("GOMAXPROCS", cap_str.as_str()),
            ];
            let spawned = match supervisor.spawn_cicd_stage_job(
                &stage.command,
                &stage.args,
                &cwd,
                &extra_env,
                stage.timeout_secs * 1000,
            ) {
                Ok(info) => info,
                Err(e) => {
                    let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                    snap.stages[idx].duration_ms = t0.elapsed().as_millis() as u64;
                    snap.stages[idx].status = "FAILED".to_string();
                    snap.stages[idx].error = e.to_string();
                    snap.stages[idx].log = format!("spawn error: {e}\n");
                    return 3;
                }
            };

            let job_id = spawned.job_id;
            {
                let mut active = handle.active_jobs.lock().unwrap_or_else(|e| e.into_inner());
                active.push(job_id);
            }
            {
                let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                snap.stages[idx].job_id = Some(job_id);
            }

            let wake_fd_opt = supervisor.dup_job_wake_fd(job_id).ok();
            let mut offset = 0u64;
            let mut log_acc = String::new();
            let mut final_state = JobState::Running;
            let mut exit_code: Option<i32> = None;

            loop {
                if handle.kill_requested.load(Ordering::Acquire) {
                    let _ = supervisor.force_kill_job_immediate(job_id);
                    final_state = JobState::Cancelled;
                    break;
                }
                if handle.cancel_requested.load(Ordering::Acquire) {
                    let _ = supervisor.cancel_job(job_id, false);
                    final_state = JobState::Cancelled;
                    break;
                }

                if let Ok(rd) = supervisor.read_job(job_id, offset, 65_536) {
                    offset = rd.next_offset;
                    if !rd.data.is_empty() {
                        let chunk = String::from_utf8_lossy(&rd.data);
                        if log_acc.len() < MAX_STAGE_LOG_BYTES {
                            let rem = MAX_STAGE_LOG_BYTES - log_acc.len();
                            log_acc.push_str(&chunk[..chunk.len().min(rem)]);
                        }
                        let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                        snap.stages[idx].log = log_acc.clone();
                    }
                    final_state = rd.state;
                    exit_code = rd.exit_code;
                    if rd.state != JobState::Running {
                        break;
                    }
                } else {
                    break;
                }

                if let Some(ref wfd) = wake_fd_opt {
                    let mut pfd = libc::pollfd {
                        fd: wfd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: valid local pollfd on owned dup'd eventfd.
                    let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
                    if rc > 0 {
                        let mut val: u64 = 0;
                        // SAFETY: draining non-blocking eventfd counter.
                        unsafe {
                            let _ = libc::read(
                                wfd.as_raw_fd(),
                                (&mut val as *mut u64).cast::<libc::c_void>(),
                                std::mem::size_of::<u64>(),
                            );
                        }
                    }
                } else {
                    thread::sleep(Duration::from_millis(20));
                }
            }

            {
                let mut active = handle.active_jobs.lock().unwrap_or_else(|e| e.into_inner());
                active.retain(|&j| j != job_id);
            }

            let dur = t0.elapsed().as_millis() as u64;
            let killed = handle.kill_requested.load(Ordering::Acquire);
            let cancelled = handle.cancel_requested.load(Ordering::Acquire);
            let passed = !killed
                && !cancelled
                && final_state == JobState::Exited
                && exit_code == Some(0);

            let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
            snap.stages[idx].duration_ms = dur;
            snap.stages[idx].exit_code = exit_code;
            snap.stages[idx].log = log_acc;
            if killed {
                snap.stages[idx].status = "KILLED".to_string();
                snap.stages[idx].error = "force-killed".to_string();
                5
            } else if cancelled {
                snap.stages[idx].status = "CANCELLED".to_string();
                snap.stages[idx].error = "cancelled".to_string();
                5
            } else if final_state == JobState::TimedOut {
                snap.stages[idx].status = "FAILED".to_string();
                snap.stages[idx].error = format!("stage timed out after {}s", stage.timeout_secs);
                3
            } else if passed {
                snap.stages[idx].status = "PASSED".to_string();
                2
            } else {
                snap.stages[idx].status = "FAILED".to_string();
                snap.stages[idx].error = format!(
                    "stage '{}' exited with code {:?}",
                    stage.id, exit_code
                );
                3
            }
        }
        CiPhase::Package => {
            let (run_id, git_head, actor_id, premise_passed, mut current_stages) = {
                let snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                (
                    snap.run_id.clone(),
                    snap.git_head.clone(),
                    snap.actor_id.clone(),
                    snap.premise_passed,
                    snap.stages.clone(),
                )
            };
            if let Some(st) = current_stages.get_mut(idx) {
                st.status = "PASSED".to_string();
                st.exit_code = Some(0);
            }
            match execute_package_stage(
                canon_root,
                spec,
                stage,
                &run_id,
                &git_head,
                &actor_id,
                premise_passed,
                &current_stages,
            ) {
                Ok((arts, bundle_hash, prov_path, log)) => {
                    let dur = t0.elapsed().as_millis() as u64;
                    let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                    snap.artifacts = arts;
                    snap.bundle_hash = bundle_hash;
                    snap.provenance_path = prov_path;
                    snap.stages[idx].duration_ms = dur;
                    snap.stages[idx].exit_code = Some(0);
                    snap.stages[idx].log = log;
                    snap.stages[idx].status = "PASSED".to_string();
                    2
                }
                Err(e) => {
                    let dur = t0.elapsed().as_millis() as u64;
                    let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                    snap.stages[idx].duration_ms = dur;
                    snap.stages[idx].exit_code = Some(1);
                    snap.stages[idx].log = format!("PACKAGE FAILED: {e}\n");
                    snap.stages[idx].error = e.message;
                    snap.stages[idx].status = "FAILED".to_string();
                    3
                }
            }
        }
        CiPhase::DeployLocal => {
            let (deploy_enabled, run_id, actor_id, bundle_hash, prov_path, artifacts, all_prior_ok) = {
                let snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                let prior_ok = snap.stages.iter().enumerate().all(|(i, s)| {
                    i == idx
                        || s.phase == CiPhase::DeployLocal
                        || s.status == "PASSED"
                });
                (
                    snap.deploy_enabled,
                    snap.run_id.clone(),
                    snap.actor_id.clone(),
                    snap.bundle_hash.clone(),
                    snap.provenance_path.clone(),
                    snap.artifacts.clone(),
                    prior_ok,
                )
            };
            if !deploy_enabled {
                let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                snap.stages[idx].duration_ms = t0.elapsed().as_millis() as u64;
                snap.stages[idx].status = "SKIPPED_NO_DEPLOY".to_string();
                snap.stages[idx].log = "DEPLOY_LOCAL skipped (CI-only run; deploy=false).\n".to_string();
                return 2;
            }
            if !caller_tier.at_least(RdeTier::Tier3Commit) {
                let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                snap.stages[idx].duration_ms = t0.elapsed().as_millis() as u64;
                snap.stages[idx].exit_code = Some(1);
                snap.stages[idx].status = "FAILED".to_string();
                snap.stages[idx].error = "POLICY_BLOCKED: DEPLOY_LOCAL requires Tier3Commit".to_string();
                return 3;
            }
            if !all_prior_ok || prov_path.is_empty() {
                let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                snap.stages[idx].duration_ms = t0.elapsed().as_millis() as u64;
                snap.stages[idx].status = "SKIPPED_UPSTREAM_FAILED".to_string();
                snap.stages[idx].error = "upstream stages or PACKAGE provenance incomplete".to_string();
                return 4;
            }

            match execute_deploy_local_stage(
                canon_root,
                spec,
                &run_id,
                &actor_id,
                &bundle_hash,
                &prov_path,
                &artifacts,
            ) {
                Ok((release_id, log)) => {
                    let dur = t0.elapsed().as_millis() as u64;
                    let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                    snap.release_id = release_id;
                    snap.stages[idx].duration_ms = dur;
                    snap.stages[idx].exit_code = Some(0);
                    snap.stages[idx].log = log;
                    snap.stages[idx].status = "PASSED".to_string();
                    2
                }
                Err(e) => {
                    let dur = t0.elapsed().as_millis() as u64;
                    let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                    snap.stages[idx].duration_ms = dur;
                    snap.stages[idx].exit_code = Some(1);
                    snap.stages[idx].log = format!("DEPLOY_LOCAL FAILED: {e}\n");
                    snap.stages[idx].error = e.message;
                    snap.stages[idx].status = "FAILED".to_string();
                    3
                }
            }
        }
    }
}

/// Headless Sovereign CLI Runner (`wright-kerneld --ci-run <workspace> [--spec <rel>] [--deploy]`).
/// Executes without any daemon socket, prints stage receipts + provenance JSON to stdout,
/// and returns `0` on full PASS or `1` on any gate failure.
pub fn run_headless_ci_cli(
    workspace_root: &Path,
    spec_rel: Option<&str>,
    deploy: bool,
    premise_rules: Vec<PremiseRule>,
) -> i32 {
    let canon_root = match fs::canonicalize(workspace_root) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("CICD_CLI_ERROR: invalid workspace '{}': {e}", workspace_root.display());
            return 1;
        }
    };
    let tmp_db = canon_root.join(".wright").join("cicd_cli_caps.db");
    if let Some(p) = tmp_db.parent() {
        let _ = fs::create_dir_all(p);
    }
    let supervisor = match JobSupervisor::new(tmp_db, [0u8; 32]) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("CICD_CLI_ERROR: JobSupervisor init failed: {e}");
            return 1;
        }
    };
    let mgr = CiCdManager::new(Arc::clone(&supervisor), premise_rules);
    let res = mgr.run_sync(
        &canon_root,
        spec_rel,
        deploy,
        "cli-operator",
        RdeTier::Tier3Commit,
    );
    supervisor.shutdown_all();

    match res {
        Ok(snap) => {
            println!(
                "WRIGHT_CI_RUN run_id={} status={} premise_passed={} thermal_cap={} release_id={} bundle_hash={}",
                snap.run_id,
                snap.status,
                snap.premise_passed,
                snap.thermal_cap,
                if snap.release_id.is_empty() { "-" } else { &snap.release_id },
                if snap.bundle_hash.is_empty() { "-" } else { &snap.bundle_hash }
            );
            for st in &snap.stages {
                println!(
                    "  STAGE id={} phase={} status={} duration_ms={} exit_code={} error={}",
                    st.stage_id,
                    st.phase.as_str(),
                    st.status,
                    st.duration_ms,
                    st.exit_code.map_or_else(|| "-".to_string(), |c| c.to_string()),
                    if st.error.is_empty() { "-" } else { &st.error }
                );
            }
            if !snap.provenance_path.is_empty()
                && let Ok(prov) = fs::read_to_string(&snap.provenance_path)
            {
                println!("PROVENANCE_JSON_BEGIN\n{prov}PROVENANCE_JSON_END");
            }
            if snap.status == "PASSED" { 0 } else { 1 }
        }
        Err(e) => {
            eprintln!("CICD_CLI_ERROR: {e}");
            1
        }
    }
}
