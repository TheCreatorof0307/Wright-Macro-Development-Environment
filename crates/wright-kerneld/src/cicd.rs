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
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags, config::DbConfig, params};

use crate::PremiseRule;
use crate::crud::detect_static_precision_narrowing;
use crate::ffi_arena::{OwnedBuffer, atomic_write_synced, detect_language};
use crate::pq_trust::{PQ_DOMAIN_CICD_RELEASE, PqSignedEnvelope, PqTrustAuthority};
use crate::oss_kinematics::{SensorState, THERMAL_CLAMP_MILLI};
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

/// Hard thermal clamp expressed in Celsius, sourced from the shared
/// `oss_kinematics::THERMAL_CLAMP_MILLI` policy (84.0 C).
fn thermal_clamp_threshold_c() -> f64 {
    THERMAL_CLAMP_MILLI as f64 / 1000.0
}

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
    /// Structured terminal/intermediate ledger persistence failure, if any.
    pub ledger_error: String,
    pub premise_passed: bool,
    pub bundle_hash: String,
    pub provenance_path: String,
    pub release_id: String,
    pub pq_alg: String,
    pub pq_public_fingerprint: String,
    pub pq_signature_hex: String,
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
    pub pq_public_fingerprint: String,
    pub pq_signature_hex: String,
    pub created_epoch_ms: u64,
}

#[derive(Clone, Debug)]
pub struct CiReleaseVerifyReport {
    pub release_id: String,
    pub verified: bool,
    pub blake3_valid: bool,
    pub db_ledger_valid: bool,
    pub pq_valid: bool,
    pub pq_alg: String,
    pub pq_public_fingerprint: String,
    pub bundle_hash: String,
    pub verified_artifacts: usize,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct CiRollbackResult {
    pub release_id: String,
    pub current_target: String,
    pub bundle_hash: String,
    pub verified_artifacts: usize,
    pub pq_verified: bool,
    pub pq_public_fingerprint: String,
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

#[derive(Copy, Clone, Debug, PartialEq)]
pub struct ThermalConcurrencyCap {
    pub concurrency_cap: usize,
    pub thermal_state: SensorState<f64>,
}

fn thermal_cap_from_sensor(
    declared_cap: usize,
    thermal_state: SensorState<f64>,
    sensor_unavailable: bool,
) -> (usize, Option<f64>) {
    let valid_reading = match thermal_state {
        SensorState::Available(c) if c.is_finite() && c > 0.0 && c < 140.0 => Some(c),
        _ => None,
    };
    let Some(readings) = valid_reading else {
        // Missing, out-of-range, or non-finite sensor data is explicitly unavailable
        // and sheds Tier-2 CI concurrency to zero (never coerces 0 -> 1).
        return (0, None);
    };
    if sensor_unavailable {
        return (0, Some(readings));
    }
    let cap = if readings >= thermal_clamp_threshold_c() {
        declared_cap.min(1)
    } else {
        declared_cap
    };
    (cap, Some(readings))
}

fn thermal_cap_from_leases(leases: &ResourceLeaseManager) -> (usize, Option<f64>) {
    let snap = leases.snapshot();
    thermal_cap_from_sensor(
        snap.max_compute_slots as usize,
        snap.thermal_state(),
        snap.sensor_unavailable || !snap.thermal_available || !snap.mem_available,
    )
}

/// Explicit bounded concurrency value exported to child build/test jobs.
/// Zero thermal cap means "shed compute" (fail closed), never unlimited/default
/// concurrency (`CARGO_BUILD_JOBS=0` / `GOMAXPROCS=0`); positive values are
/// clamped to the safe 1..=2 slot envelope.
fn bounded_build_env_concurrency(thermal_cap: usize) -> Result<usize, CiError> {
    if thermal_cap == 0 {
        return Err(CiError::new(
            "THERMAL_SENSOR_UNAVAILABLE",
            "compute concurrency cap is 0 (sensor unavailable or invalid); refusing to export unbounded build concurrency",
        ));
    }
    Ok(thermal_cap.clamp(1, 2))
}

fn apply_thermal_max_c(max_c: Option<f64>) -> ThermalConcurrencyCap {
    match max_c {
        Some(c) if c.is_finite() && c > 0.0 && c < 140.0 => {
            let cap = if c >= thermal_clamp_threshold_c() { 1 } else { 2 };
            ThermalConcurrencyCap {
                concurrency_cap: cap,
                thermal_state: SensorState::Available(c),
            }
        }
        _ => ThermalConcurrencyCap {
            concurrency_cap: 0,
            thermal_state: SensorState::Unavailable,
        },
    }
}

fn read_thermal_concurrency_cap_from(hwmon_root: &Path) -> ThermalConcurrencyCap {
    let mut max_c: Option<f64> = None;
    if let Ok(hw_entries) = fs::read_dir(hwmon_root) {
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
    apply_thermal_max_c(max_c)
}

/// Reads live Linux `hwmon` temperatures and returns an explicit sensor state plus
/// `(concurrency_cap, thermal_state)`. Available readings clamp to 1 slot at or above
/// the shared 84.0 C hard threshold, otherwise 2 slots; unavailable/invalid sensors
/// report `SensorState::Unavailable` with cap 0 (fail closed).
pub fn read_thermal_concurrency_cap() -> ThermalConcurrencyCap {
    read_thermal_concurrency_cap_from(Path::new("/sys/class/hwmon"))
}

/// Tri-state outcome of `run_hardened_git_bounded` so hostile timeouts or output-cap
/// violations fail closed instead of masquerading as legitimate empty/unborn repo state.
enum HardenedGitOutcome {
    Ok(Vec<u8>),
    /// Git exited cleanly with non-zero status (e.g. unborn HEAD or untracked file).
    NotFoundOrEmpty,
    /// Hard timeout (`SIGKILL` to process group), output-cap overflow, or spawn/wait fault.
    HardFailure(String),
}

/// Runs a read-only `git` metadata command with neutralized environment/config, bounded stdout,
/// and a process-group deadline (`SIGKILL` on `-pid` on timeout) so hostile `include.path = <fifo>`
/// cannot hang `cicd.rs` forever. Distinguishes genuine empty/unborn state from hostile timeouts.
fn run_hardened_git_bounded(
    workspace_root: &Path,
    git_args: &[&str],
    timeout_ms: u64,
    max_stdout_bytes: usize,
) -> HardenedGitOutcome {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    let mut cmd = Command::new("git");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.pager=cat",
            "-c",
            "gpg.program=/bin/false",
            "-C",
        ])
        .arg(workspace_root)
        .args(git_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: Isolated process group allows killing the full child subtree on timeout.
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
        Err(e) => return HardenedGitOutcome::HardFailure(format!("git spawn failed: {e}")),
    };
    let pid = child.id() as i32;
    let Some(stdout_pipe) = child.stdout.take() else {
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
        let _ = child.wait();
        return HardenedGitOutcome::HardFailure("git stdout pipe unavailable".into());
    };
    let reader_done = Arc::new(AtomicBool::new(false));
    let reader_done_c = Arc::clone(&reader_done);
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut limited = std::io::Read::take(stdout_pipe, (max_stdout_bytes as u64) + 1);
        let _ = std::io::Read::read_to_end(&mut limited, &mut buf);
        reader_done_c.store(true, Ordering::Release);
        buf
    });
    let wait_reader_bounded = |jh: thread::JoinHandle<Vec<u8>>, flag: &AtomicBool| -> Option<Vec<u8>> {
        let grace = Instant::now() + Duration::from_millis(250);
        while !flag.load(Ordering::Acquire) && Instant::now() < grace {
            thread::sleep(Duration::from_millis(2));
        }
        if flag.load(Ordering::Acquire) {
            jh.join().ok()
        } else {
            // Detached after grace window so an escaped grandchild holding stdout cannot hang us.
            None
        }
    };

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    // SAFETY: `pid` is a child in its own process group (`setpgid(0, 0)`).
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    let _ = wait_reader_bounded(reader, &reader_done);
                    return HardenedGitOutcome::HardFailure(
                        "git metadata inspection timed out (possible hostile include.path FIFO)"
                            .into(),
                    );
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
                let _ = child.wait();
                let _ = wait_reader_bounded(reader, &reader_done);
                return HardenedGitOutcome::HardFailure(format!("git wait failed: {e}"));
            }
        }
    };
    let Some(out) = wait_reader_bounded(reader, &reader_done) else {
        return HardenedGitOutcome::HardFailure(
            "git stdout reader timed out after child exit".into(),
        );
    };
    if out.len() > max_stdout_bytes {
        return HardenedGitOutcome::HardFailure(format!(
            "git stdout exceeded {max_stdout_bytes} byte cap"
        ));
    }
    if !status.success() {
        return HardenedGitOutcome::NotFoundOrEmpty;
    }
    HardenedGitOutcome::Ok(out)
}

fn read_git_head(workspace_root: &Path) -> Result<String, CiError> {
    if !workspace_root.join(".git").exists() {
        return Ok("unversioned".to_string());
    }
    match run_hardened_git_bounded(workspace_root, &["rev-parse", "--short=12", "HEAD"], 2_000, 256)
    {
        HardenedGitOutcome::Ok(o) => {
            let s = String::from_utf8_lossy(&o).trim().to_string();
            Ok(if s.is_empty() { "unborn".to_string() } else { s })
        }
        HardenedGitOutcome::NotFoundOrEmpty => Ok("unborn".to_string()),
        HardenedGitOutcome::HardFailure(reason) => Err(CiError::new("POLICY_BLOCKED", reason)),
    }
}

fn git_show_head_file(workspace_root: &Path, rel_path: &str) -> Result<Option<String>, CiError> {
    if !workspace_root.join(".git").exists() {
        return Ok(None);
    }
    let spec = format!("HEAD:{rel_path}");
    match run_hardened_git_bounded(
        workspace_root,
        &["cat-file", "blob", &spec],
        2_000,
        16 * 1024 * 1024,
    ) {
        HardenedGitOutcome::Ok(out) => Ok(Some(String::from_utf8_lossy(&out).into_owned())),
        HardenedGitOutcome::NotFoundOrEmpty => Ok(None),
        HardenedGitOutcome::HardFailure(reason) => Err(CiError::new("POLICY_BLOCKED", reason)),
    }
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

struct CicdDb {
    conn: Connection,
    _lock: File,
}

impl std::ops::Deref for CicdDb {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.conn
    }
}

static CICD_ANCHOR_SEQ: AtomicU64 = AtomicU64::new(1);

// `.wright/cicd.db` is a source-of-truth CI ledger, not a disposable cache. Its
// external anchor is a workspace-root- and machine-key-bound MAC over the exact
// schema plus every row of cicd_runs, cicd_stage_results, cicd_releases and
// premise_baselines. An existing DB without an anchor (including a legacy
// unsigned cicd.db) or any row/schema/alias tamper fails closed with
// INTEGRITY_ERROR. Writes use a sealed 2-phase anchor transition around the
// SQLite immediate transaction, mirroring maia_ir::sealed.
const CICD_ANCHOR_DOMAIN: &[u8] = b"wright-cicd-ledger-v1";
const CICD_ANCHOR_TRANSITION_DOMAIN: &[u8] = b"wright-cicd-anchor-transition-v1";

fn cicd_euid() -> u32 {
    // SAFETY: `geteuid` is always safe.
    unsafe { libc::geteuid() }
}

fn path_present_strict(path: &Path) -> Result<bool, CiError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CiError::new(
            "IO_ERROR",
            format!("stat '{}' failed: {e}", path.display()),
        )),
    }
}

fn open_cicd_lock(wright_dir: &Path) -> Result<File, CiError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let lock_path = wright_dir.join("cicd.lock");
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|e| CiError::new("INTEGRITY_ERROR", format!("open cicd.lock failed: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| CiError::new("IO_ERROR", format!("stat cicd.lock failed: {e}")))?;
    if !meta.is_file()
        || meta.uid() != cicd_euid()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
    {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "cicd.lock failed regular-file/owner/mode verification",
        ));
    }
    file.lock()
        .map_err(|e| CiError::new("IO_ERROR", format!("lock cicd.lock failed: {e}")))?;
    Ok(file)
}

fn read_cicd_anchor(wright_dir: &Path) -> Result<Option<String>, CiError> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let path = wright_dir.join("cicd.anchor");
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CiError::new(
                "IO_ERROR",
                format!("stat cicd.anchor failed: {e}"),
            ));
        }
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.uid() != cicd_euid()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
        || !matches!(meta.len(), 64 | 192)
    {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "cicd.anchor failed regular-file/owner/mode/size verification",
        ));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|e| CiError::new("INTEGRITY_ERROR", format!("open cicd.anchor failed: {e}")))?;
    let mut raw = Vec::with_capacity(193);
    let mut limited = file.take(193);
    limited
        .read_to_end(&mut raw)
        .map_err(|e| CiError::new("IO_ERROR", format!("read cicd.anchor failed: {e}")))?;
    if raw.len() as u64 != meta.len() || !raw.iter().all(u8::is_ascii_hexdigit) {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "cicd.anchor encoding or length invalid",
        ));
    }
    String::from_utf8(raw)
        .map(Some)
        .map_err(|_| CiError::new("INTEGRITY_ERROR", "cicd.anchor is not valid UTF-8"))
}

fn publish_cicd_anchor(
    canon_root: &Path,
    text: &str,
    replace_existing: bool,
) -> Result<(), CiError> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let wright_dir = canon_root.join(".wright");
    let seq = CICD_ANCHOR_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = wright_dir.join(format!(".cicd-anchor-{}-{seq}.tmp", std::process::id()));
    let path = wright_dir.join("cicd.anchor");
    let outcome = (|| -> Result<(), CiError> {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .map_err(|e| {
                CiError::new("IO_ERROR", format!("create temp cicd.anchor failed: {e}"))
            })?;
        file.write_all(text.as_bytes())
            .map_err(|e| CiError::new("IO_ERROR", format!("write temp cicd.anchor failed: {e}")))?;
        file.sync_all()
            .map_err(|e| CiError::new("IO_ERROR", format!("sync temp cicd.anchor failed: {e}")))?;
        let meta = file
            .metadata()
            .map_err(|e| CiError::new("IO_ERROR", format!("stat temp cicd.anchor failed: {e}")))?;
        if !meta.is_file()
            || meta.uid() != cicd_euid()
            || meta.nlink() != 1
            || meta.mode() & 0o7777 != 0o600
            || meta.len() != text.len() as u64
        {
            return Err(CiError::new(
                "INTEGRITY_ERROR",
                "temp cicd.anchor failed verification",
            ));
        }
        if replace_existing {
            fs::rename(&tmp, &path)
                .map_err(|e| CiError::new("IO_ERROR", format!("rename cicd.anchor failed: {e}")))?;
        } else {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let tmp_c = CString::new(tmp.as_os_str().as_bytes()).map_err(|_| {
                CiError::new("INTEGRITY_ERROR", "temp cicd.anchor path contains NUL")
            })?;
            let path_c = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
                CiError::new("INTEGRITY_ERROR", "cicd.anchor path contains NUL")
            })?;
            // SAFETY: both paths are NUL-terminated C strings valid for the syscall.
            let rc = unsafe {
                libc::renameat2(
                    libc::AT_FDCWD,
                    tmp_c.as_ptr(),
                    libc::AT_FDCWD,
                    path_c.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    return Err(CiError::new(
                        "INTEGRITY_ERROR",
                        format!("cicd.anchor already exists; refusing to overwrite: {err}"),
                    ));
                }
                return Err(CiError::new(
                    "IO_ERROR",
                    format!("publish cicd.anchor no-clobber failed: {err}"),
                ));
            }
        }
        fsync_dir_strict(&wright_dir)?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    outcome
}

fn encode_sql_value(
    value: rusqlite::types::ValueRef<'_>,
    out: &mut Vec<u8>,
) -> Result<(), CiError> {
    use rusqlite::types::ValueRef;
    match value {
        ValueRef::Null => out.push(0),
        ValueRef::Integer(i) => {
            out.push(1);
            out.extend_from_slice(&i.to_be_bytes());
        }
        ValueRef::Real(f) => {
            out.push(2);
            out.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        ValueRef::Text(bytes) => {
            out.push(3);
            out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        ValueRef::Blob(bytes) => {
            out.push(4);
            out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            out.extend_from_slice(bytes);
        }
    }
    Ok(())
}

fn hash_cicd_table(
    conn: &Connection,
    running: &mut [u8; 32],
    tag: &[u8],
    sql: &str,
    columns: usize,
) -> Result<(), CiError> {
    let mut stmt = conn
        .prepare(sql)
        .map_err(|e| CiError::new("INTEGRITY_ERROR", format!("prepare cicd digest failed: {e}")))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| CiError::new("INTEGRITY_ERROR", format!("query cicd digest failed: {e}")))?;
    let mut count: u64 = 0;
    let mut buf: Vec<u8> = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|e| CiError::new("INTEGRITY_ERROR", format!("read cicd digest row failed: {e}")))?
    {
        buf.clear();
        for col in 0..columns {
            let value = row.get_ref(col).map_err(|e| {
                CiError::new("INTEGRITY_ERROR", format!("read cicd digest column failed: {e}"))
            })?;
            encode_sql_value(value, &mut buf)?;
        }
        let row_hash = crate::vcs::blake3_hash(&buf);
        *running = crate::vcs::blake3_hash_parts(&[
            b"wright-cicd-row-v1",
            tag,
            &running[..],
            &row_hash,
        ]);
        count = count.saturating_add(1);
    }
    *running = crate::vcs::blake3_hash_parts(&[
        b"wright-cicd-table-v1",
        tag,
        &running[..],
        &count.to_be_bytes(),
    ]);
    Ok(())
}

fn cicd_db_mac(canon_root: &Path, conn: &Connection) -> Result<String, CiError> {
    let key = crate::vcs::load_or_create_machine_anchor_key()
        .map_err(|_| CiError::new("INTEGRITY_ERROR", "machine anchor key unavailable"))?;
    let canon = fs::canonicalize(canon_root)
        .map_err(|e| CiError::new("POLICY_BLOCKED", format!("invalid workspace root: {e}")))?;
    let mut schema_buf: Vec<u8> = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT type, name, COALESCE(sql, '') FROM sqlite_schema
                 WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
            )
            .map_err(|e| {
                CiError::new(
                    "INTEGRITY_ERROR",
                    format!("prepare cicd schema digest failed: {e}"),
                )
            })?;
        let mut rows = stmt.query([]).map_err(|e| {
            CiError::new(
                "INTEGRITY_ERROR",
                format!("query cicd schema digest failed: {e}"),
            )
        })?;
        while let Some(row) = rows.next().map_err(|e| {
            CiError::new(
                "INTEGRITY_ERROR",
                format!("read cicd schema digest row failed: {e}"),
            )
        })? {
            for col in 0..3 {
                let value = row.get_ref(col).map_err(|e| {
                    CiError::new(
                        "INTEGRITY_ERROR",
                        format!("read cicd schema digest column failed: {e}"),
                    )
                })?;
                encode_sql_value(value, &mut schema_buf)?;
            }
        }
    }
    let schema_hash = crate::vcs::blake3_hash_parts(&[
        b"wright-cicd-schema-v1",
        schema_buf.as_slice(),
    ]);
    let mut running = crate::vcs::blake3_hash_parts(&[
        b"wright-cicd-ledger-state-v1",
        &schema_hash,
    ]);
    hash_cicd_table(
        conn,
        &mut running,
        b"cicd_runs",
        "SELECT run_id, workspace_root, spec_name, spec_source, dag_hash, git_head,
                actor_id, deploy_enabled, status, premise_passed, bundle_hash,
                provenance_path, release_id, thermal_cap, artifacts_count,
                started_epoch_ms, completed_epoch_ms
         FROM cicd_runs ORDER BY run_id",
        17,
    )?;
    hash_cicd_table(
        conn,
        &mut running,
        b"cicd_stage_results",
        "SELECT run_id, stage_id, stage_name, phase, deps_json, status, job_id,
                exit_code, duration_ms, log_excerpt, error_msg
         FROM cicd_stage_results ORDER BY run_id, stage_id",
        11,
    )?;
    hash_cicd_table(
        conn,
        &mut running,
        b"cicd_releases",
        "SELECT release_id, workspace_root, run_id, status, bundle_hash,
                provenance_path, artifacts_count, actor_id, created_epoch_ms,
                pq_public_fingerprint, pq_signature_hex
         FROM cicd_releases ORDER BY release_id",
        11,
    )?;
    hash_cicd_table(
        conn,
        &mut running,
        b"premise_baselines",
        "SELECT workspace_root, rel_path, blake3_hash, content_text, updated_epoch_ms
         FROM premise_baselines ORDER BY workspace_root, rel_path",
        5,
    )?;
    Ok(blake3_hex(&blake3_hash_parts(&[
        CICD_ANCHOR_DOMAIN,
        &key[..],
        canon.to_string_lossy().as_bytes(),
        &running,
    ])))
}

fn cicd_anchor_transition_proof(
    canon_root: &Path,
    old: &str,
    new: &str,
) -> Result<String, CiError> {
    let key = crate::vcs::load_or_create_machine_anchor_key()
        .map_err(|_| CiError::new("INTEGRITY_ERROR", "machine anchor key unavailable"))?;
    let canon = fs::canonicalize(canon_root)
        .map_err(|e| CiError::new("POLICY_BLOCKED", format!("invalid workspace root: {e}")))?;
    Ok(blake3_hex(&blake3_hash_parts(&[
        CICD_ANCHOR_TRANSITION_DOMAIN,
        &key[..],
        canon.to_string_lossy().as_bytes(),
        old.as_bytes(),
        new.as_bytes(),
    ])))
}

fn verify_cicd_anchor(canon_root: &Path, conn: &Connection) -> Result<String, CiError> {
    let wright_dir = canon_root.join(".wright");
    let Some(text) = read_cicd_anchor(&wright_dir)? else {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "cicd.db integrity anchor is missing",
        ));
    };
    let actual = cicd_db_mac(canon_root, conn)?;
    if text.len() == 64 {
        if !crate::maia_ir::sealed::matches_mac(&text, &actual) {
            return Err(CiError::new(
                "INTEGRITY_ERROR",
                "cicd.db differs from its external integrity anchor",
            ));
        }
        return Ok(actual);
    }
    let (old, rest) = text.split_at(64);
    let (new, proof) = rest.split_at(64);
    let expected_proof = cicd_anchor_transition_proof(canon_root, old, new)?;
    if !crate::maia_ir::sealed::matches_mac(proof, &expected_proof)
        || !(crate::maia_ir::sealed::matches_mac(old, &actual)
            || crate::maia_ir::sealed::matches_mac(new, &actual))
    {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "cicd.db has an invalid integrity anchor transition",
        ));
    }
    publish_cicd_anchor(canon_root, &actual, true)?;
    Ok(actual)
}

fn quarantine_failed_cicd_bootstrap(wright_dir: &Path) {
    if path_present_strict(&wright_dir.join("cicd.anchor")).unwrap_or(true) {
        return;
    }
    for name in ["cicd.db-wal", "cicd.db-shm", "cicd.db-journal", "cicd.db"] {
        let src = wright_dir.join(name);
        let Ok(meta) = fs::symlink_metadata(&src) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let dst = wright_dir.join(format!("{name}.quarantined"));
        let _ = fs::rename(&src, &dst);
    }
}

const CICD_PROVISION_MARKER: &str = "cicd.provisioned";
const CICD_PROVISION_MARKER_CONTENT: &[u8] = b"wright-cicd-ledger-provisioned-v1\n";

fn open_cicd_wright_dir(canon_root: &Path, create: bool) -> Result<PathBuf, CiError> {
    use std::os::unix::fs::MetadataExt;
    let wright_dir = canon_root.join(".wright");
    match fs::symlink_metadata(&wright_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CiError::new(
                    "POLICY_BLOCKED",
                    "symlinked .wright directory rejected for cicd.db",
                ));
            }
            if !meta.is_dir() || meta.uid() != cicd_euid() {
                return Err(CiError::new(
                    "INTEGRITY_ERROR",
                    ".wright directory failed ownership/type check",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Err(CiError::new(
                    "INTEGRITY_ERROR",
                    "cicd ledger store is not provisioned (.wright missing); explicit provisioning required",
                ));
            }
            fs::create_dir_all(&wright_dir)
                .map_err(|e| CiError::new("IO_ERROR", format!("create .wright dir failed: {e}")))?;
            let dir_meta = fs::symlink_metadata(&wright_dir)
                .map_err(|e| CiError::new("IO_ERROR", format!("stat .wright dir failed: {e}")))?;
            if dir_meta.file_type().is_symlink()
                || !dir_meta.is_dir()
                || dir_meta.uid() != cicd_euid()
            {
                return Err(CiError::new(
                    "INTEGRITY_ERROR",
                    ".wright directory failed ownership/type check",
                ));
            }
        }
        Err(e) => {
            return Err(CiError::new(
                "IO_ERROR",
                format!("stat .wright dir failed: {e}"),
            ));
        }
    }
    if create {
        fs::set_permissions(&wright_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| CiError::new("IO_ERROR", format!("chmod 0700 .wright dir failed: {e}")))?;
    }
    Ok(wright_dir)
}

fn read_cicd_provision_marker(wright_dir: &Path) -> Result<bool, CiError> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let path = wright_dir.join(CICD_PROVISION_MARKER);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(CiError::new(
                "IO_ERROR",
                format!("stat cicd provisioning marker failed: {e}"),
            ));
        }
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.uid() != cicd_euid()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
        || meta.len() != CICD_PROVISION_MARKER_CONTENT.len() as u64
    {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "cicd provisioning marker failed regular-file/owner/mode/size verification",
        ));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|e| {
            CiError::new(
                "INTEGRITY_ERROR",
                format!("open cicd provisioning marker failed: {e}"),
            )
        })?;
    let mut raw = Vec::with_capacity(CICD_PROVISION_MARKER_CONTENT.len() + 1);
    let mut limited = file.take((CICD_PROVISION_MARKER_CONTENT.len() + 1) as u64);
    limited
        .read_to_end(&mut raw)
        .map_err(|e| CiError::new("IO_ERROR", format!("read cicd provisioning marker failed: {e}")))?;
    if raw != CICD_PROVISION_MARKER_CONTENT {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "cicd provisioning marker content invalid",
        ));
    }
    Ok(true)
}

fn ensure_cicd_provision_marker(wright_dir: &Path) -> Result<(), CiError> {
    if read_cicd_provision_marker(wright_dir)? {
        return Ok(());
    }
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let seq = CICD_ANCHOR_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = wright_dir.join(format!(".cicd-provision-{}-{seq}.tmp", std::process::id()));
    let path = wright_dir.join(CICD_PROVISION_MARKER);
    let outcome = (|| -> Result<(), CiError> {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .map_err(|e| {
                CiError::new(
                    "IO_ERROR",
                    format!("create temp provisioning marker failed: {e}"),
                )
            })?;
        file.write_all(CICD_PROVISION_MARKER_CONTENT)
            .map_err(|e| {
                CiError::new(
                    "IO_ERROR",
                    format!("write temp provisioning marker failed: {e}"),
                )
            })?;
        file.sync_all().map_err(|e| {
            CiError::new(
                "IO_ERROR",
                format!("sync temp provisioning marker failed: {e}"),
            )
        })?;
        let meta = file.metadata().map_err(|e| {
            CiError::new(
                "IO_ERROR",
                format!("stat temp provisioning marker failed: {e}"),
            )
        })?;
        if !meta.is_file()
            || meta.uid() != cicd_euid()
            || meta.nlink() != 1
            || meta.mode() & 0o7777 != 0o600
            || meta.len() != CICD_PROVISION_MARKER_CONTENT.len() as u64
        {
            return Err(CiError::new(
                "INTEGRITY_ERROR",
                "temp provisioning marker failed verification",
            ));
        }
        fs::rename(&tmp, &path).map_err(|e| {
            CiError::new(
                "IO_ERROR",
                format!("rename provisioning marker failed: {e}"),
            )
        })?;
        fsync_dir_strict(wright_dir)?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    outcome
}

/// Explicit ledger provisioning entry point. Runtime reads/writes fail closed when
/// `.wright/cicd.provisioned`, `cicd.db`, or `cicd.anchor` is missing; callers must
/// invoke this during workspace initialization or an explicit recovery command.
pub fn provision_cicd_store(workspace_root: &Path) -> Result<(), CiError> {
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
    let wright_dir = open_cicd_wright_dir(&canon_root, true)?;
    ensure_cicd_provision_marker(&wright_dir)?;
    let _db = open_cicd_db_inner(&canon_root, true, true)?;
    Ok(())
}

fn open_cicd_db_inner(
    canon_root: &Path,
    verify_existing: bool,
    allow_bootstrap: bool,
) -> Result<CicdDb, CiError> {
    use std::os::unix::fs::MetadataExt;
    let euid = cicd_euid();
    let wright_dir = open_cicd_wright_dir(canon_root, allow_bootstrap)?;
    if !read_cicd_provision_marker(&wright_dir)? {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "cicd ledger store is not provisioned (missing .wright/cicd.provisioned); explicit provisioning required",
        ));
    }
    let db_path = wright_dir.join("cicd.db");
    let anchor_path = wright_dir.join("cicd.anchor");
    let exists = path_present_strict(&db_path)?;
    let anchor_present = path_present_strict(&anchor_path)?;
    let adopt_legacy_anchor = exists && !anchor_present && allow_bootstrap;
    if !exists && anchor_present {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "cicd.anchor exists without cicd.db",
        ));
    }
    if exists && !anchor_present && !allow_bootstrap {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "cicd.db integrity anchor is missing",
        ));
    }
    if !exists && !allow_bootstrap {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "cicd.db/cicd.anchor missing; writes and reads never recreate genesis (explicit provisioning required)",
        ));
    }
    let lock = open_cicd_lock(&wright_dir)?;
    if exists {
        let meta = fs::symlink_metadata(&db_path)
            .map_err(|e| CiError::new("IO_ERROR", format!("stat cicd.db failed: {e}")))?;
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.uid() != euid
            || meta.nlink() != 1
            || meta.mode() & 0o7777 != 0o600
        {
            return Err(CiError::new(
                "INTEGRITY_ERROR",
                "cicd.db failed symlink/owner/mode/nlink verification",
            ));
        }
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | if exists {
            OpenFlags::empty()
        } else {
            OpenFlags::SQLITE_OPEN_CREATE
        };
    let conn = Connection::open_with_flags(&db_path, flags)
        .map_err(|e| CiError::new("IO_ERROR", format!("open cicd.db failed: {e}")))?;
    let post_meta = fs::symlink_metadata(&db_path)
        .map_err(|e| CiError::new("IO_ERROR", format!("post-open stat cicd.db failed: {e}")))?;
    if post_meta.file_type().is_symlink()
        || !post_meta.is_file()
        || post_meta.uid() != euid
        || post_meta.nlink() != 1
        || (exists && post_meta.mode() & 0o7777 != 0o600)
    {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "cicd.db failed post-open symlink/owner/mode/nlink verification",
        ));
    }
    if !exists {
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| CiError::new("IO_ERROR", format!("chmod 0600 cicd.db failed: {e}")))?;
    }
    let _ = conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true);
    let _ = conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false);
    // SAFETY: `conn.handle()` is a live SQLite connection owned by `conn`.
    unsafe {
        rusqlite::ffi::sqlite3_limit(
            conn.handle(),
            rusqlite::ffi::SQLITE_LIMIT_LENGTH,
            16 * 1024 * 1024,
        );
    }
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| CiError::new("IO_ERROR", format!("busy_timeout failed: {e}")))?;
    if exists {
        conn.execute_batch(
            "PRAGMA trusted_schema=OFF;
             PRAGMA foreign_keys=ON;
             PRAGMA synchronous=FULL;",
        )
        .map_err(|e| CiError::new("IO_ERROR", format!("cicd.db PRAGMA init failed: {e}")))?;
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .map_err(|e| {
                CiError::new("INTEGRITY_ERROR", format!("cicd.db journal_mode query failed: {e}"))
            })?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(CiError::new(
                "INTEGRITY_ERROR",
                format!("cicd.db expected SQLite WAL, got '{mode}'"),
            ));
        }
        let qc: String = conn
            .query_row("PRAGMA quick_check", [], |r| r.get(0))
            .map_err(|e| {
                CiError::new(
                    "INTEGRITY_ERROR",
                    format!("cicd.db PRAGMA quick_check error: {e}"),
                )
            })?;
        if qc != "ok" {
            return Err(CiError::new(
                "INTEGRITY_ERROR",
                format!("cicd.db PRAGMA quick_check failed: {qc}"),
            ));
        }
        if adopt_legacy_anchor {
            // Explicit provisioning only: bind an existing legacy cicd.db to a fresh
            // external anchor without rewriting the db; no-clobber prevents replacing
            // any existing anchor, valid or invalid.
            let mac = cicd_db_mac(canon_root, &conn)?;
            publish_cicd_anchor(canon_root, &mac, false)?;
        } else if verify_existing {
            verify_cicd_anchor(canon_root, &conn)?;
        }
        return Ok(CicdDb { conn, _lock: lock });
    }
    let init = (|| -> Result<(), CiError> {
        conn.execute_batch(
            "PRAGMA trusted_schema=OFF;
             PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             PRAGMA wal_autocheckpoint=256;",
        )
        .map_err(|e| CiError::new("IO_ERROR", format!("cicd.db PRAGMA init failed: {e}")))?;
        let qc: String = conn
            .query_row("PRAGMA quick_check", [], |r| r.get(0))
            .map_err(|e| {
                CiError::new(
                    "INTEGRITY_ERROR",
                    format!("cicd.db PRAGMA quick_check error: {e}"),
                )
            })?;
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
                created_epoch_ms INTEGER NOT NULL,
                pq_public_fingerprint TEXT NOT NULL DEFAULT '',
                pq_signature_hex TEXT NOT NULL DEFAULT ''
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
        let mac = cicd_db_mac(canon_root, &conn)?;
        publish_cicd_anchor(canon_root, &mac, true)?;
        Ok(())
    })();
    if let Err(e) = init {
        drop(conn);
        quarantine_failed_cicd_bootstrap(&wright_dir);
        return Err(e);
    }
    Ok(CicdDb { conn, _lock: lock })
}

fn open_cicd_db(canon_root: &Path) -> Result<CicdDb, CiError> {
    open_cicd_db_inner(canon_root, true, false)
}

fn with_cicd_write<T>(
    canon_root: &Path,
    mutate: impl FnOnce(&Connection) -> Result<T, CiError>,
) -> Result<T, CiError> {
    let mut db = open_cicd_db_inner(canon_root, false, false)?;
    let tx = db
        .conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| {
            CiError::new(
                "IO_ERROR",
                format!("cicd.db begin write transaction failed: {e}"),
            )
        })?;
    let old_mac = verify_cicd_anchor(canon_root, &tx)?;
    let result = mutate(&tx)?;
    let new_mac = cicd_db_mac(canon_root, &tx)?;
    if new_mac != old_mac {
        let proof = cicd_anchor_transition_proof(canon_root, &old_mac, &new_mac)?;
        publish_cicd_anchor(canon_root, &format!("{old_mac}{new_mac}{proof}"), true)?;
    }
    tx.commit()
        .map_err(|e| CiError::new("IO_ERROR", format!("cicd.db commit failed: {e}")))?;
    if new_mac != old_mac {
        publish_cicd_anchor(canon_root, &new_mac, true)?;
    }
    Ok(result)
}

fn persist_run_snapshot(canon_root: &Path, snap: &CiRunSnapshot) -> Result<(), CiError> {
    with_cicd_write(canon_root, |conn| {
        conn.execute(
            "INSERT OR REPLACE INTO cicd_runs
             (run_id, workspace_root, spec_name, spec_source, dag_hash, git_head, actor_id,
              deploy_enabled, status, premise_passed, bundle_hash, provenance_path, release_id,
              thermal_cap, artifacts_count, started_epoch_ms, completed_epoch_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
            params![
                &snap.run_id,
                &snap.workspace_root,
                &snap.spec_name,
                &snap.spec_source,
                &snap.dag_hash,
                &snap.git_head,
                &snap.actor_id,
                i64::from(snap.deploy_enabled),
                &snap.status,
                i64::from(snap.premise_passed),
                &snap.bundle_hash,
                &snap.provenance_path,
                &snap.release_id,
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
                    &snap.run_id,
                    &st.stage_id,
                    &st.name,
                    st.phase.as_str(),
                    &deps_json,
                    &st.status,
                    st.job_id.map(|v| v as i64),
                    st.exit_code.map(i64::from),
                    st.duration_ms as i64,
                    &st.log,
                    &st.error,
                ],
            )
            .map_err(|e| CiError::new("IO_ERROR", format!("persist cicd_stage_results failed: {e}")))?;
        }
        Ok(())
    })
}

fn load_premise_baselines(canon_root: &Path) -> Result<BTreeMap<String, String>, CiError> {
    let mut out = BTreeMap::new();
    let conn = open_cicd_db(canon_root)?;
    let ws = canon_root.to_string_lossy().into_owned();
    let mut stmt = conn
        .prepare("SELECT rel_path, content_text FROM premise_baselines WHERE workspace_root = ?1")
        .map_err(|e| CiError::new("IO_ERROR", format!("query premise_baselines failed: {e}")))?;
    let rows = stmt
        .query_map(params![ws], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(|e| CiError::new("IO_ERROR", format!("map premise_baselines failed: {e}")))?;
    for row in rows {
        let (rel, content) = row
            .map_err(|e| CiError::new("INTEGRITY_ERROR", format!("read premise_baselines failed: {e}")))?;
        out.insert(rel, content);
    }
    Ok(out)
}

fn save_premise_baselines(canon_root: &Path, files: &[(String, String)]) -> Result<(), CiError> {
    if files.is_empty() {
        return Ok(());
    }
    with_cicd_write(canon_root, |conn| {
        let ws = canon_root.to_string_lossy().into_owned();
        let now = epoch_ms() as i64;
        for (rel, content) in files {
            let h = blake3_hex(content.as_bytes());
            conn.execute(
                "INSERT OR REPLACE INTO premise_baselines (workspace_root, rel_path, blake3_hash, content_text, updated_epoch_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![&ws, rel, h, content, now],
            )
            .map_err(|e| CiError::new("IO_ERROR", format!("persist premise_baselines failed: {e}")))?;
        }
        Ok(())
    })
}

pub fn list_persisted_runs(workspace_root: &Path, limit: usize) -> Result<Vec<CiRunSummary>, CiError> {
    let canon_root = fs::canonicalize(workspace_root)
        .map_err(|e| CiError::new("POLICY_BLOCKED", format!("invalid workspace root: {e}")))?;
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
    for row in rows {
        out.push(row.map_err(|e| {
            CiError::new("INTEGRITY_ERROR", format!("read cicd_runs row failed: {e}"))
        })?);
    }
    Ok(out)
}

pub fn list_persisted_releases(workspace_root: &Path) -> Result<Vec<CiReleaseRecord>, CiError> {
    let canon_root = fs::canonicalize(workspace_root)
        .map_err(|e| CiError::new("POLICY_BLOCKED", format!("invalid workspace root: {e}")))?;
    let conn = open_cicd_db(&canon_root)?;
    let ws = canon_root.to_string_lossy().into_owned();
    let current_target = read_current_release_symlink(&canon_root);
    let mut stmt = conn
        .prepare(
            "SELECT release_id, workspace_root, run_id, status, bundle_hash, provenance_path,
                    artifacts_count, actor_id, pq_public_fingerprint, pq_signature_hex, created_epoch_ms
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
                pq_public_fingerprint: r.get(8)?,
                pq_signature_hex: r.get(9)?,
                created_epoch_ms: r.get::<_, i64>(10)?.max(0) as u64,
            })
        })
        .map_err(|e| CiError::new("IO_ERROR", format!("map cicd_releases failed: {e}")))?;
    let mut out = Vec::new();
    for row in rows {
        let mut row = row.map_err(|e| {
            CiError::new(
                "INTEGRITY_ERROR",
                format!("read cicd_releases row failed: {e}"),
            )
        })?;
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

fn snapshot_current_symlink(deploy_abs: &Path) -> Result<Option<String>, CiError> {
    let link = deploy_abs.join("current");
    match fs::symlink_metadata(&link) {
        Ok(meta) => {
            if !meta.file_type().is_symlink() {
                return Err(CiError::new(
                    "INTEGRITY_ERROR",
                    "releases/current exists but is not a symlink",
                ));
            }
            let target = fs::read_link(&link).map_err(|e| {
                CiError::new("IO_ERROR", format!("read releases/current symlink failed: {e}"))
            })?;
            target
                .to_str()
                .map(|s| Some(s.to_string()))
                .ok_or_else(|| {
                    CiError::new("INTEGRITY_ERROR", "releases/current target is not valid UTF-8")
                })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CiError::new(
            "IO_ERROR",
            format!("stat releases/current failed: {e}"),
        )),
    }
}

fn restore_current_symlink(deploy_abs: &Path, previous: Option<&str>) -> Result<(), CiError> {
    match previous {
        Some(prev) => atomic_swap_symlink(deploy_abs, "current", prev),
        None => {
            let link = deploy_abs.join("current");
            match fs::remove_file(&link) {
                Ok(()) => fsync_dir_strict(deploy_abs),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(CiError::new(
                    "IO_ERROR",
                    format!("remove rolled-back releases/current failed: {e}"),
                )),
            }
        }
    }
}

const RELEASE_SWAP_MARKER: &str = ".cicd-release-swap.intent";
const RELEASE_SWAP_LOCK: &str = ".cicd-release-swap.lock";
const MAX_RELEASE_SWAP_MARKER_BYTES: u64 = 8192;

#[derive(Clone, Debug)]
struct ReleaseSwapIntent {
    operation: String,
    target_release: String,
    previous_target: Option<String>,
    prior_status: String,
}

fn release_swap_intent_path(deploy_abs: &Path) -> PathBuf {
    deploy_abs.join(RELEASE_SWAP_MARKER)
}

fn acquire_release_swap_lock(deploy_abs: &Path) -> Result<File, CiError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    fs::create_dir_all(deploy_abs)
        .map_err(|e| CiError::new("IO_ERROR", format!("create release dir failed: {e}")))?;
    let lock_path = deploy_abs.join(RELEASE_SWAP_LOCK);
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|e| {
            CiError::new(
                "INTEGRITY_ERROR",
                format!("open release swap lock failed: {e}"),
            )
        })?;
    let meta = file
        .metadata()
        .map_err(|e| CiError::new("IO_ERROR", format!("stat release swap lock failed: {e}")))?;
    if !meta.is_file()
        || meta.uid() != cicd_euid()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
    {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "release swap lock failed regular-file/owner/mode verification",
        ));
    }
    file.lock()
        .map_err(|e| CiError::new("IO_ERROR", format!("lock release swap lock failed: {e}")))?;
    Ok(file)
}

fn write_release_swap_intent(
    deploy_abs: &Path,
    intent: &ReleaseSwapIntent,
) -> Result<(), CiError> {
    let previous_json = match &intent.previous_target {
        Some(prev) => format!("\"{}\"", json_escape(prev)),
        None => "null".to_string(),
    };
    let body = format!(
        "{{\"version\":1,\"operation\":\"{}\",\"target_release\":\"{}\",\"previous_target\":{},\"prior_status\":\"{}\"}}\n",
        json_escape(&intent.operation),
        json_escape(&intent.target_release),
        previous_json,
        json_escape(&intent.prior_status),
    );
    let path = release_swap_intent_path(deploy_abs);
    atomic_write_synced(&path, body.as_bytes(), Some(0o600)).map_err(|e| {
        CiError::new(
            "IO_ERROR",
            format!("write durable release swap intent marker failed: {e}"),
        )
    })?;
    fsync_dir_strict(deploy_abs)?;
    Ok(())
}

fn remove_release_swap_intent(deploy_abs: &Path) -> Result<(), CiError> {
    let path = release_swap_intent_path(deploy_abs);
    match fs::remove_file(&path) {
        Ok(()) => fsync_dir_strict(deploy_abs),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CiError::new(
            "IO_ERROR",
            format!("remove durable release swap intent marker failed: {e}"),
        )),
    }
}

fn read_release_swap_intent_if_present(
    deploy_abs: &Path,
) -> Result<Option<ReleaseSwapIntent>, CiError> {
    use std::os::unix::fs::MetadataExt;
    let path = release_swap_intent_path(deploy_abs);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CiError::new(
                "IO_ERROR",
                format!("stat release swap intent marker failed: {e}"),
            ));
        }
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() > MAX_RELEASE_SWAP_MARKER_BYTES
        || meta.uid() != cicd_euid()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
    {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "release swap intent marker failed regular-file/owner/mode/length verification",
        ));
    }
    let text = fs::read_to_string(&path).map_err(|e| {
        CiError::new(
            "INTEGRITY_ERROR",
            format!("read release swap intent marker failed: {e}"),
        )
    })?;
    let val = JsonParser::parse(&text).map_err(|e| {
        CiError::new(
            "INTEGRITY_ERROR",
            format!("corrupt release swap intent marker: {e}"),
        )
    })?;
    if val.get("version").and_then(JsonVal::as_u64) != Some(1) {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "release swap intent marker has unsupported version",
        ));
    }
    let operation = val
        .get("operation")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| {
            CiError::new(
                "INTEGRITY_ERROR",
                "release swap intent marker missing operation",
            )
        })?
        .to_string();
    if operation != "deploy" && operation != "rollback" {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!("release swap intent marker has invalid operation '{operation}'"),
        ));
    }
    let target_release = val
        .get("target_release")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| {
            CiError::new(
                "INTEGRITY_ERROR",
                "release swap intent marker missing target_release",
            )
        })?
        .to_string();
    if target_release.is_empty()
        || target_release.contains('/')
        || target_release.contains('\\')
        || target_release.contains('\0')
        || target_release == "."
        || target_release == ".."
    {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!("release swap intent marker has unsafe target_release '{target_release}'"),
        ));
    }
    let previous_target = match val.get("previous_target") {
        Some(JsonVal::Null) => None,
        Some(v) => {
            let prev = v.as_str().ok_or_else(|| {
                CiError::new(
                    "INTEGRITY_ERROR",
                    "release swap intent marker previous_target is not a string/null",
                )
            })?;
            if prev.contains('\0') {
                return Err(CiError::new(
                    "INTEGRITY_ERROR",
                    "release swap intent marker previous_target contains NUL",
                ));
            }
            Some(prev.to_string())
        }
        None => {
            return Err(CiError::new(
                "INTEGRITY_ERROR",
                "release swap intent marker missing previous_target",
            ));
        }
    };
    let prior_status = val
        .get("prior_status")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| {
            CiError::new(
                "INTEGRITY_ERROR",
                "release swap intent marker missing prior_status",
            )
        })?
        .to_string();
    Ok(Some(ReleaseSwapIntent {
        operation,
        target_release,
        previous_target,
        prior_status,
    }))
}

fn lookup_release_status(
    canon_root: &Path,
    ws: &str,
    release_id: &str,
) -> Result<Option<String>, CiError> {
    let conn = open_cicd_db(canon_root)?;
    match conn.query_row(
        "SELECT status FROM cicd_releases WHERE workspace_root = ?1 AND release_id = ?2",
        params![ws, release_id],
        |r| r.get::<_, String>(0),
    ) {
        Ok(status) => Ok(Some(status)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(CiError::new(
            "IO_ERROR",
            format!("query release status during swap reconciliation failed: {e}"),
        )),
    }
}

/// Reconciles a durable release-swap intent marker left by a crash or failed
/// compensation. Caller must hold the release swap lock. Completed swaps are
/// cleaned up; half-swapped transactions are compensated back to the prior
/// symlink+ledger state; any unreconcilable combination fails closed.
fn reconcile_pending_release_swap(
    canon_root: &Path,
    ws: &str,
    deploy_abs: &Path,
) -> Result<(), CiError> {
    let Some(intent) = read_release_swap_intent_if_present(deploy_abs)? else {
        return Ok(());
    };
    let current = snapshot_current_symlink(deploy_abs)?;
    let target = intent.target_release.as_str();
    let previous = intent.previous_target.as_deref();
    if current.as_deref() != Some(target) && current.as_deref() != previous {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!(
                "release swap intent for '{target}' (previous {:?}) mismatches releases/current {:?}; refusing fail-open",
                previous, current
            ),
        ));
    }
    let status = lookup_release_status(canon_root, ws, target)?;
    let restore_status = if intent.operation == "rollback" {
        intent.prior_status.as_str()
    } else {
        "FAILED"
    };
    match status.as_deref() {
        Some("ACTIVE") if current.as_deref() == Some(target) => {
            remove_release_swap_intent(deploy_abs)?;
            Ok(())
        }
        Some("PENDING") => {
            if current.as_deref() == Some(target) {
                restore_current_symlink(deploy_abs, previous)?;
            }
            update_release_status(canon_root, ws, target, restore_status)?;
            remove_release_swap_intent(deploy_abs)?;
            Ok(())
        }
        None if current.as_deref() == previous => {
            remove_release_swap_intent(deploy_abs)?;
            Ok(())
        }
        Some(s) if current.as_deref() == previous && s == restore_status => {
            remove_release_swap_intent(deploy_abs)?;
            Ok(())
        }
        other => Err(CiError::new(
            "INTEGRITY_ERROR",
            format!(
                "unreconciled release swap intent for '{target}' mismatches ledger status {:?} and releases/current {:?}; refusing fail-open",
                other, current
            ),
        )),
    }
}

/// Registers a durable PENDING swap intent marker and PENDING ledger row before
/// swapping `releases/current`, then finalizes the ledger after the swap.
/// A release-swap file lock spans reconciliation, snapshot, pending insert,
/// swap, finalize, and restore/compensation. On failure the symlink is restored
/// to its previous target, `compensate` reverts ledger side effects, and the
/// marker is cleared only when restoration and compensation both succeeded.
fn swap_with_transactional_ledger<FPend, FFinalize, FCompensate, FReconcile>(
    deploy_abs: &Path,
    target_release: &str,
    operation: &str,
    prior_status: &str,
    reconcile: FReconcile,
    pending_commit: FPend,
    finalize_commit: FFinalize,
    mut compensate: FCompensate,
) -> Result<(), CiError>
where
    FReconcile: FnOnce() -> Result<(), CiError>,
    FPend: FnOnce() -> Result<(), CiError>,
    FFinalize: FnOnce() -> Result<(), CiError>,
    FCompensate: FnMut() -> Result<(), CiError>,
{
    let _swap_lock = acquire_release_swap_lock(deploy_abs)?;
    reconcile()?;
    let previous = snapshot_current_symlink(deploy_abs)?;
    let intent = ReleaseSwapIntent {
        operation: operation.to_string(),
        target_release: target_release.to_string(),
        previous_target: previous.clone(),
        prior_status: prior_status.to_string(),
    };
    write_release_swap_intent(deploy_abs, &intent)?;
    if let Err(e) = pending_commit() {
        let _ = remove_release_swap_intent(deploy_abs);
        return Err(e);
    }
    if let Err(e) = atomic_swap_symlink(deploy_abs, "current", target_release) {
        let CiError { code, message } = e;
        let restore = restore_current_symlink(deploy_abs, previous.as_deref());
        let comp = compensate();
        let restore_ok = restore.is_ok();
        let comp_ok = comp.is_ok();
        let mut msg = message;
        if let Err(re) = restore {
            msg.push_str(&format!(
                "; additionally failed restoring releases/current: {}",
                re.message
            ));
        }
        if let Err(ce) = comp {
            msg.push_str(&format!(
                "; additionally failed compensating ledger: {}",
                ce.message
            ));
        }
        if restore_ok && comp_ok {
            if let Err(me) = remove_release_swap_intent(deploy_abs) {
                msg.push_str(&format!(
                    "; additionally failed clearing release swap intent marker: {}",
                    me.message
                ));
            }
        }
        return Err(CiError::new(&code, msg));
    }
    if let Err(e) = finalize_commit() {
        let CiError { code, message } = e;
        let restore = restore_current_symlink(deploy_abs, previous.as_deref());
        let comp = compensate();
        let restore_ok = restore.is_ok();
        let comp_ok = comp.is_ok();
        let mut msg = message;
        if let Err(re) = restore {
            msg.push_str(&format!(
                "; additionally failed restoring releases/current: {}",
                re.message
            ));
        }
        if let Err(ce) = comp {
            msg.push_str(&format!(
                "; additionally failed compensating ledger: {}",
                ce.message
            ));
        }
        if restore_ok && comp_ok {
            if let Err(me) = remove_release_swap_intent(deploy_abs) {
                msg.push_str(&format!(
                    "; additionally failed clearing release swap intent marker: {}",
                    me.message
                ));
            }
        }
        return Err(CiError::new(&code, msg));
    }
    if let Err(me) = remove_release_swap_intent(deploy_abs) {
        return Err(CiError::new(
            "IO_ERROR",
            format!(
                "release swap finalized but failed clearing durable intent marker: {}",
                me.message
            ),
        ));
    }
    Ok(())
}

fn update_release_status(
    canon_root: &Path,
    ws: &str,
    release_id: &str,
    status: &str,
) -> Result<(), CiError> {
    with_cicd_write(canon_root, |conn| {
        let changed = conn
            .execute(
                "UPDATE cicd_releases SET status = ?1 WHERE workspace_root = ?2 AND release_id = ?3",
                params![status, ws, release_id],
            )
            .map_err(|e| {
                CiError::new(
                    "IO_ERROR",
                    format!("update cicd_releases status '{status}' failed: {e}"),
                )
            })?;
        if changed != 1 {
            return Err(CiError::new(
                "INTEGRITY_ERROR",
                format!("release '{release_id}' row missing during status update to '{status}'"),
            ));
        }
        Ok(())
    })
}

fn query_release_status(
    canon_root: &Path,
    ws: &str,
    release_id: &str,
) -> Result<String, CiError> {
    let conn = open_cicd_db(canon_root)?;
    let row: Option<String> = conn
        .query_row(
            "SELECT status FROM cicd_releases WHERE workspace_root = ?1 AND release_id = ?2",
            params![ws, release_id],
            |r| r.get(0),
        )
        .ok();
    row.ok_or_else(|| {
        CiError::new(
            "INTEGRITY_ERROR",
            format!("release '{release_id}' is not registered in cicd.db"),
        )
    })
}

fn register_pending_release(
    canon_root: &Path,
    release_id: &str,
    ws: &str,
    run_id: &str,
    bundle_hash: &str,
    provenance_path: &str,
    artifacts_count: usize,
    actor_id: &str,
    created_ms: u64,
    pq_fp: &str,
    pq_sig: &str,
) -> Result<(), CiError> {
    with_cicd_write(canon_root, |conn| {
        conn.execute(
            "INSERT INTO cicd_releases
             (release_id, workspace_root, run_id, status, bundle_hash, provenance_path,
              artifacts_count, actor_id, created_epoch_ms, pq_public_fingerprint, pq_signature_hex)
             VALUES (?1,?2,?3,'PENDING',?4,?5,?6,?7,?8,?9,?10)",
            params![
                release_id,
                ws,
                run_id,
                bundle_hash,
                provenance_path,
                artifacts_count as i64,
                actor_id,
                created_ms as i64,
                pq_fp,
                pq_sig,
            ],
        )
        .map_err(|e| CiError::new("IO_ERROR", format!("register PENDING cicd_releases failed: {e}")))?;
        Ok(())
    })
}

fn finalize_active_release(
    canon_root: &Path,
    ws: &str,
    release_id: &str,
) -> Result<(), CiError> {
    with_cicd_write(canon_root, |conn| {
        conn.execute(
            "UPDATE cicd_releases SET status = 'SUPERSEDED' WHERE workspace_root = ?1 AND status = 'ACTIVE' AND release_id <> ?2",
            params![ws, release_id],
        )
        .map_err(|e| CiError::new("IO_ERROR", format!("supersede cicd_releases failed: {e}")))?;
        let changed = conn
            .execute(
                "UPDATE cicd_releases SET status = 'ACTIVE' WHERE workspace_root = ?1 AND release_id = ?2 AND status = 'PENDING'",
                params![ws, release_id],
            )
            .map_err(|e| CiError::new("IO_ERROR", format!("activate cicd_releases failed: {e}")))?;
        if changed != 1 {
            return Err(CiError::new(
                "INTEGRITY_ERROR",
                format!("release '{release_id}' PENDING row missing during finalize"),
            ));
        }
        Ok(())
    })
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

    let baselines = match load_premise_baselines(canon_root) {
        Ok(baselines) => baselines,
        Err(e) => {
            return (
                false,
                format!("VERIFY_PREMISE FAILED: premise baseline store error: {e}\n"),
                format!("PREMISE_STORE_ERROR: {e}"),
            );
        }
    };
    let mut scanned_code = 0usize;
    let mut violations_found: Vec<String> = Vec::new();
    let mut clean_snapshots: Vec<(String, String)> = Vec::new();

    // C1-18: scanner-level skips (unreadable/oversized files, symlinks/cycles,
    // and truncation caps) must never silently pass the premise gate.
    if scan.truncated {
        violations_found.push(
            "[PREMISE_SCAN_TRUNCATED] workspace scan hit its file/byte cap; refusing partial premise pass"
                .to_string(),
        );
    }
    if scan.skipped_unreadable > 0 {
        violations_found.push(format!(
            "[PREMISE_SCAN_UNREADABLE] workspace scan skipped {} unreadable path(s); refusing to ignore them",
            scan.skipped_unreadable
        ));
    }
    if scan.skipped_oversized > 0 {
        violations_found.push(format!(
            "[PREMISE_SCAN_SKIPPED_OVERSIZED] workspace scan skipped {} oversized file(s); refusing to ignore them",
            scan.skipped_oversized
        ));
    }
    if scan.skipped_cycles > 0 {
        violations_found.push(format!(
            "[PREMISE_SCAN_SKIPPED_SYMLINK_OR_CYCLE] workspace scan skipped {} symlink/cycle path(s); refusing to ignore them",
            scan.skipped_cycles
        ));
    }

    for entry in &scan.files {
        let (owned, _, truncated) = match OwnedBuffer::open_bounded(&entry.abs_path, 2 * 1024 * 1024)
        {
            Ok(buf) => buf,
            Err(e) => {
                violations_found.push(format!(
                    "{}: [PREMISE_READ_FAILED] premise scan could not read file ({e}); refusing to skip",
                    entry.rel_path
                ));
                continue;
            }
        };
        if truncated {
            violations_found.push(format!(
                "{}: [PREMISE_FILE_TOO_LARGE] file exceeds 2 MiB premise scan bound; refusing to skip forbidden-content check",
                entry.rel_path
            ));
            continue;
        }
        let bytes = owned.as_bytes();
        let lang = detect_language(&entry.abs_path, bytes);
        if matches!(lang.as_str(), "plain" | "text" | "unknown" | "") {
            continue;
        }
        scanned_code += 1;
        let content = String::from_utf8_lossy(bytes).into_owned();

        // 1. Compare against Git HEAD if tracked and modified (fail CLOSED on timeout/cap).
        match git_show_head_file(canon_root, &entry.rel_path) {
            Ok(Some(head_content)) if head_content != content => {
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
            Ok(_) => {}
            Err(e) => {
                violations_found.push(format!(
                    "{}: [{}] {} (git HEAD inspection failed closed)",
                    entry.rel_path, e.code, e.message
                ));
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

        // 4. Frontier Sec/Def private-key leak guard (concatenated markers prevent self-matching).
        for marker in [
            concat!("-----BEGIN ", "PRIVATE KEY-----"),
            concat!("-----BEGIN ", "RSA PRIVATE KEY-----"),
            concat!("-----BEGIN ", "EC PRIVATE KEY-----"),
            concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----"),
        ] {
            if content.contains(marker) {
                violations_found.push(format!(
                    "{}: [SECRET_LEAK_BLOCKED] raw private key PEM header detected in tracked workspace file",
                    entry.rel_path
                ));
                break;
            }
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

    if let Err(e) = save_premise_baselines(canon_root, &clean_snapshots) {
        return (
            false,
            format!("VERIFY_PREMISE FAILED: premise baseline persistence error: {e}\n"),
            format!("PREMISE_BASELINE_PERSIST_FAILED: {e}"),
        );
    }
    let log = format!(
        "VERIFY_PREMISE PASS: scanned {} code file(s), 0 invariant violations (baselines recorded).\n",
        scanned_code
    );
    (true, log, String::new())
}

fn cicd_release_pq_root(run_id: &str, dag_hash: &str, git_head: &str, bundle_hash: &str) -> String {
    let rl = (run_id.len() as u32).to_be_bytes();
    let dl = (dag_hash.len() as u32).to_be_bytes();
    let gl = (git_head.len() as u32).to_be_bytes();
    let bl = (bundle_hash.len() as u32).to_be_bytes();
    blake3_hex(&blake3_hash_parts(&[
        b"wright-cicd-pq-root-v1",
        &rl,
        run_id.as_bytes(),
        &dl,
        dag_hash.as_bytes(),
        &gl,
        git_head.as_bytes(),
        &bl,
        bundle_hash.as_bytes(),
    ]))
}

fn verify_provenance_pq_receipt(
    prov_val: &JsonVal,
    run_id: &str,
    dag_hash: &str,
    git_head: &str,
    bundle_hash: &str,
    require_present: bool,
) -> Result<Option<(String, String, String)>, CiError> {
    let Some(pq_obj) = prov_val.get("pq_receipt") else {
        if require_present {
            return Err(CiError::new(
                "INTEGRITY_ERROR",
                "provenance.json missing mandatory ML-DSA-65 pq_receipt",
            ));
        }
        return Ok(None);
    };
    let alg = pq_obj
        .get("alg")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "pq_receipt missing alg"))?;
    let domain = pq_obj
        .get("domain")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "pq_receipt missing domain"))?;
    let root = pq_obj
        .get("root")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "pq_receipt missing root"))?;
    let sig_hex = pq_obj
        .get("signature_hex")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "pq_receipt missing signature_hex"))?;
    let pub_fp = pq_obj
        .get("public_fingerprint")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "pq_receipt missing public_fingerprint"))?;
    let pub_pem = pq_obj
        .get("public_pem")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "pq_receipt missing public_pem"))?;

    if domain != PQ_DOMAIN_CICD_RELEASE {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!("pq_receipt domain mismatch: '{domain}'"),
        ));
    }
    let expected_root = cicd_release_pq_root(run_id, dag_hash, git_head, bundle_hash);
    if root != expected_root {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!("pq_receipt root mismatch (expected {expected_root}, got {root})"),
        ));
    }
    let env = PqSignedEnvelope {
        alg: alg.to_string(),
        domain: domain.to_string(),
        root: root.to_string(),
        signature_hex: sig_hex.to_string(),
        public_fingerprint: pub_fp.to_string(),
        public_pem: pub_pem.to_string(),
    };
    env.verify_self()
        .map_err(|e| CiError::new("INTEGRITY_ERROR", format!("ML-DSA-65 verification failed: {e}")))?;
    let pinned = PqTrustAuthority::global().map_err(|e| {
        CiError::new(
            "INTEGRITY_ERROR",
            format!("ML-DSA-65 pinned trust authority unavailable: {e}"),
        )
    })?;
    let pinned_fp = pinned.public_fingerprint();
    if !crate::maia_ir::sealed::matches_mac(pub_fp, &pinned_fp)
        || pub_pem != pinned.public_pem()
    {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "pq_receipt public key/fingerprint does not match pinned global trust authority",
        ));
    }
    PqTrustAuthority::verify_receipt(pinned.public_pem(), alg, domain, root, sig_hex)
        .map_err(|e| {
            CiError::new(
                "INTEGRITY_ERROR",
                format!("ML-DSA-65 pinned verification failed: {e}"),
            )
        })?;
    Ok(Some((
        alg.to_string(),
        pub_fp.to_string(),
        sig_hex.to_string(),
    )))
}

#[allow(clippy::too_many_arguments)]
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
    pq_receipt: &PqSignedEnvelope,
) -> String {
    let mut out = String::with_capacity(8192);
    out.push_str("{\n");
    out.push_str(&format!("  \"run_id\": \"{}\",\n", json_escape(run_id)));
    out.push_str(&format!("  \"git_head\": \"{}\",\n", json_escape(git_head)));
    out.push_str(&format!("  \"dag_hash\": \"{}\",\n", json_escape(dag_hash)));
    out.push_str(&format!("  \"bundle_hash\": \"{}\",\n", json_escape(bundle_hash)));
    out.push_str(&format!("  \"premise_passed\": {},\n", premise_passed));
    out.push_str(&format!("  \"actor_id\": \"{}\",\n", json_escape(actor_id)));
    out.push_str(&format!("  \"completed_epoch_ms\": {},\n", completed_epoch_ms));
    out.push_str("  \"pq_receipt\": {\n");
    out.push_str(&format!("    \"alg\": \"{}\",\n", json_escape(&pq_receipt.alg)));
    out.push_str(&format!("    \"domain\": \"{}\",\n", json_escape(&pq_receipt.domain)));
    out.push_str(&format!("    \"root\": \"{}\",\n", json_escape(&pq_receipt.root)));
    out.push_str(&format!(
        "    \"public_fingerprint\": \"{}\",\n",
        json_escape(&pq_receipt.public_fingerprint)
    ));
    out.push_str(&format!(
        "    \"signature_hex\": \"{}\",\n",
        json_escape(&pq_receipt.signature_hex)
    ));
    out.push_str(&format!(
        "    \"public_pem\": \"{}\"\n",
        json_escape(&pq_receipt.public_pem)
    ));
    out.push_str("  },\n");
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

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn execute_package_stage(
    canon_root: &Path,
    spec: &CiSpec,
    stage: &CiStageSpec,
    run_id: &str,
    git_head: &str,
    actor_id: &str,
    premise_passed: bool,
    current_stages: &[CiStageState],
) -> Result<(Vec<CiArtifactRecord>, String, String, PqSignedEnvelope, String), CiError> {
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
        let validated_rel = validate_ci_artifact_rel_path(&clean_rel)?;
        let bytes = read_confined_regular_file(canon_root, &validated_rel, MAX_CI_ARTIFACT_BYTES)?;
        let hash = blake3_hex(&bytes);
        let staged_dest = art_root.join("files").join(&validated_rel);
        atomic_write_synced(&staged_dest, &bytes, None)
            .map_err(|e| CiError::new("IO_ERROR", format!("stage artifact '{validated_rel}': {e}")))?;
        records.push(CiArtifactRecord {
            rel_path: validated_rel,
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
    let pq_root = cicd_release_pq_root(run_id, &spec.dag_hash, git_head, &bundle_hash);
    let pq_auth = PqTrustAuthority::global()
        .map_err(|e| CiError::new("PQ_ERROR", format!("ML-DSA-65 authority unavailable: {e}")))?;
    let pq_receipt = pq_auth
        .sign_domain_root(PQ_DOMAIN_CICD_RELEASE, &pq_root)
        .map_err(|e| CiError::new("PQ_ERROR", format!("ML-DSA-65 provenance signing failed: {e}")))?;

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
        &pq_receipt,
    );
    let prov_path = art_root.join("provenance.json");
    atomic_write_synced(&prov_path, prov_json.as_bytes(), Some(0o644))
        .map_err(|e| CiError::new("IO_ERROR", format!("write provenance.json failed: {e}")))?;
    fsync_dir_strict(&art_root)?;

    let log = format!(
        "PACKAGE PASS: {} artifact(s) hashed with BLAKE3 + signed with {} (fp={}), bundle_hash={}, provenance={}\n",
        records.len(),
        pq_receipt.alg,
        &pq_receipt.public_fingerprint[..16],
        &bundle_hash[..16],
        prov_path.display()
    );
    Ok((
        records,
        bundle_hash,
        prov_path.to_string_lossy().into_owned(),
        pq_receipt,
        log,
    ))
}

const MAX_CI_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;
const MAX_CI_PROVENANCE_BYTES: usize = 8 * 1024 * 1024;

/// Truncates `s` to the largest valid UTF-8 prefix whose byte length is `<= max_bytes`.
fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    let mut end = s.len().min(max_bytes);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn validate_ci_run_id(run_id: &str) -> Result<(), CiError> {
    if run_id.is_empty() || run_id.as_bytes().contains(&0) {
        return Err(CiError::new("POLICY_BLOCKED", "invalid CI run_id"));
    }
    let mut comps = Path::new(run_id).components();
    let ok = matches!(comps.next(), Some(std::path::Component::Normal(_)))
        && comps.next().is_none()
        && !run_id.contains('/')
        && !run_id.contains('\\');
    if !ok {
        return Err(CiError::new(
            "POLICY_BLOCKED",
            format!("unsafe CI run_id rejected: '{run_id}'"),
        ));
    }
    Ok(())
}

/// Validates that an artifact `rel_path` from `provenance.json` is strictly a relative,
/// normal-component path with no traversal (`..`), root/prefix, NUL, `.wright`, or `provenance.json`.
fn validate_ci_artifact_rel_path(raw: &str) -> Result<String, CiError> {
    if raw.is_empty() || raw.as_bytes().contains(&0) {
        return Err(CiError::new("POLICY_BLOCKED", "empty or NUL artifact rel_path"));
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        return Err(CiError::new(
            "POLICY_BLOCKED",
            format!("absolute artifact rel_path rejected: '{raw}'"),
        ));
    }
    let mut parts: Vec<String> = Vec::new();
    for c in p.components() {
        match c {
            std::path::Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    CiError::new("POLICY_BLOCKED", format!("non-UTF8 artifact rel_path: '{raw}'"))
                })?;
                if s.is_empty() || s == "." || s == ".." || s == ".wright" {
                    return Err(CiError::new(
                        "POLICY_BLOCKED",
                        format!("disallowed artifact path segment '{s}' in '{raw}'"),
                    ));
                }
                parts.push(s.to_string());
            }
            _ => {
                return Err(CiError::new(
                    "POLICY_BLOCKED",
                    format!("path traversal/non-normal component in artifact rel_path: '{raw}'"),
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err(CiError::new("POLICY_BLOCKED", "empty artifact rel_path"));
    }
    let clean = parts.join("/");
    if clean == "provenance.json" {
        return Err(CiError::new(
            "POLICY_BLOCKED",
            "artifact rel_path cannot overwrite provenance.json",
        ));
    }
    Ok(clean)
}

fn read_confined_regular_file(
    canon_base: &Path,
    clean_rel: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, CiError> {
    let mut cur = canon_base.to_path_buf();
    let segs: Vec<&str> = clean_rel.split('/').collect();
    for (idx, seg) in segs.iter().enumerate() {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(|e| {
            CiError::new("INTEGRITY_ERROR", format!("artifact '{clean_rel}' unreadable: {e}"))
        })?;
        if meta.file_type().is_symlink() {
            return Err(CiError::new(
                "POLICY_BLOCKED",
                format!("symlink component rejected in artifact path '{clean_rel}'"),
            ));
        }
        if idx + 1 < segs.len() {
            if !meta.is_dir() {
                return Err(CiError::new(
                    "POLICY_BLOCKED",
                    format!("non-directory parent in artifact path '{clean_rel}'"),
                ));
            }
        } else {
            if !meta.is_file() {
                return Err(CiError::new(
                    "POLICY_BLOCKED",
                    format!("artifact '{clean_rel}' is not a regular file"),
                ));
            }
            if meta.len() > max_bytes as u64 {
                return Err(CiError::new(
                    "POLICY_BLOCKED",
                    format!("artifact '{clean_rel}' exceeds size limit ({max_bytes} bytes)"),
                ));
            }
        }
    }
    let canon_file = fs::canonicalize(&cur).map_err(|e| {
        CiError::new("INTEGRITY_ERROR", format!("canonicalize artifact '{clean_rel}' failed: {e}"))
    })?;
    if !canon_file.starts_with(canon_base) {
        return Err(CiError::new(
            "POLICY_BLOCKED",
            format!("artifact '{clean_rel}' escapes confined root"),
        ));
    }
    let file = fs::File::open(&canon_file).map_err(|e| {
        CiError::new("INTEGRITY_ERROR", format!("open artifact '{clean_rel}' failed: {e}"))
    })?;
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    let mut reader = std::io::Read::take(file, limit);
    std::io::Read::read_to_end(&mut reader, &mut buf)
        .map_err(|e| CiError::new("IO_ERROR", format!("read artifact '{clean_rel}' failed: {e}")))?;
    if buf.len() > max_bytes {
        return Err(CiError::new(
            "POLICY_BLOCKED",
            format!("artifact '{clean_rel}' exceeded size limit during read"),
        ));
    }
    Ok(buf)
}

fn write_confined_release_artifact(
    canon_rel_dir: &Path,
    clean_rel: &str,
    bytes: &[u8],
) -> Result<(), CiError> {
    let validated = validate_ci_artifact_rel_path(clean_rel)?;
    let segs: Vec<&str> = validated.split('/').collect();
    let mut cur = canon_rel_dir.to_path_buf();
    for seg in &segs[..segs.len().saturating_sub(1)] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(CiError::new(
                        "POLICY_BLOCKED",
                        format!("unsafe parent directory component for release artifact '{validated}'"),
                    ));
                }
            }
            Err(_) => {
                fs::create_dir(&cur).map_err(|e| {
                    CiError::new("IO_ERROR", format!("create release subdir '{}': {e}", validated))
                })?;
            }
        }
    }
    let canon_parent = fs::canonicalize(&cur).map_err(|e| {
        CiError::new("POLICY_BLOCKED", format!("canonicalize release parent failed: {e}"))
    })?;
    if !canon_parent.starts_with(canon_rel_dir) {
        return Err(CiError::new(
            "POLICY_BLOCKED",
            format!("release artifact '{validated}' escapes release directory"),
        ));
    }
    let dest = canon_parent.join(segs[segs.len() - 1]);
    if let Ok(meta) = fs::symlink_metadata(&dest)
        && meta.file_type().is_symlink()
    {
        return Err(CiError::new(
            "POLICY_BLOCKED",
            format!("refusing to write release artifact through symlink '{validated}'"),
        ));
    }
    atomic_write_synced(&dest, bytes, None)
        .map_err(|e| CiError::new("IO_ERROR", format!("deploy artifact '{validated}': {e}")))?;
    Ok(())
}

fn validate_confined_provenance_path(
    canon_root: &Path,
    run_id: &str,
    provenance_path: &str,
) -> Result<PathBuf, CiError> {
    validate_ci_run_id(run_id)?;
    let expected = canon_root
        .join(".wright")
        .join("ci-artifacts")
        .join(run_id)
        .join("provenance.json");
    let meta = fs::symlink_metadata(&expected).map_err(|e| {
        CiError::new(
            "INTEGRITY_ERROR",
            format!("expected provenance.json for '{run_id}' unreadable: {e}"),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_CI_PROVENANCE_BYTES as u64 {
        return Err(CiError::new(
            "POLICY_BLOCKED",
            format!("provenance.json for '{run_id}' is not a bounded regular file"),
        ));
    }
    let canon_expected = fs::canonicalize(&expected).map_err(|e| {
        CiError::new("INTEGRITY_ERROR", format!("canonicalize provenance.json failed: {e}"))
    })?;
    if !provenance_path.is_empty() {
        let canon_supplied = fs::canonicalize(provenance_path).map_err(|e| {
            CiError::new("POLICY_BLOCKED", format!("invalid provenance_path: {e}"))
        })?;
        if canon_supplied != canon_expected {
            return Err(CiError::new(
                "POLICY_BLOCKED",
                format!("provenance_path for '{run_id}' does not match confined run directory"),
            ));
        }
    }
    Ok(canon_expected)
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
    validate_ci_run_id(run_id)?;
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
    let canon_rel_dir = fs::canonicalize(&rel_dir)
        .map_err(|e| CiError::new("IO_ERROR", format!("canonicalize release dir failed: {e}")))?;

    let staged_root = canon_root
        .join(".wright")
        .join("ci-artifacts")
        .join(run_id)
        .join("files");
    let canon_staged_root = fs::canonicalize(&staged_root).map_err(|e| {
        CiError::new("INTEGRITY_ERROR", format!("staged artifact root missing for '{run_id}': {e}"))
    })?;
    let expected_stage_parent = canon_root.join(".wright").join("ci-artifacts").join(run_id);
    if !canon_staged_root.starts_with(&expected_stage_parent) {
        return Err(CiError::new(
            "POLICY_BLOCKED",
            format!("staged artifact root escapes .wright/ci-artifacts/{run_id}"),
        ));
    }

    for art in artifacts {
        let clean_rel = validate_ci_artifact_rel_path(&art.rel_path)?;
        let bytes = read_confined_regular_file(&canon_staged_root, &clean_rel, MAX_CI_ARTIFACT_BYTES)?;
        let actual = blake3_hex(&bytes);
        if actual != art.blake3_hash {
            return Err(CiError::new(
                "INTEGRITY_ERROR",
                format!("staged artifact '{}' BLAKE3 mismatch before deploy", clean_rel),
            ));
        }
        write_confined_release_artifact(&canon_rel_dir, &clean_rel, &bytes)?;
    }

    let canon_prov = validate_confined_provenance_path(canon_root, run_id, provenance_path)?;
    let prov_bytes = fs::read(&canon_prov)
        .map_err(|e| CiError::new("IO_ERROR", format!("read provenance.json failed: {e}")))?;
    let prov_text = String::from_utf8(prov_bytes.clone()).map_err(|_| {
        CiError::new("INTEGRITY_ERROR", "provenance.json is not valid UTF-8")
    })?;
    let prov_val = JsonParser::parse(&prov_text)
        .map_err(|e| CiError::new("INTEGRITY_ERROR", format!("corrupt provenance.json: {e}")))?;
    let prov_run_id = prov_val
        .get("run_id")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "provenance.json missing run_id"))?;
    if prov_run_id != run_id {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!("provenance.json run_id '{prov_run_id}' does not match deploy run_id '{run_id}'"),
        ));
    }
    let prov_bundle_hash = prov_val
        .get("bundle_hash")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "provenance.json missing bundle_hash"))?;
    if prov_bundle_hash != bundle_hash {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "provenance.json bundle_hash does not match staged bundle_hash",
        ));
    }
    let prov_dag = prov_val
        .get("dag_hash")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "provenance.json missing dag_hash"))?;
    let prov_git = prov_val
        .get("git_head")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "provenance.json missing git_head"))?;
    let pq_verified = verify_provenance_pq_receipt(
        &prov_val,
        run_id,
        prov_dag,
        prov_git,
        bundle_hash,
        true,
    )?;
    let (pq_fp, pq_sig) = match pq_verified {
        Some((_, fp, sig)) => (fp, sig),
        None => (String::new(), String::new()),
    };
    let rel_prov_path = canon_rel_dir.join("provenance.json");
    atomic_write_synced(&rel_prov_path, &prov_bytes, Some(0o644))
        .map_err(|e| CiError::new("IO_ERROR", format!("deploy provenance.json failed: {e}")))?;
    fsync_dir_strict(&canon_rel_dir)?;

    let ws = canon_root.to_string_lossy().into_owned();
    let rel_prov_path_str = rel_prov_path.to_string_lossy().into_owned();
    swap_with_transactional_ledger(
        &deploy_abs,
        &release_id,
        "deploy",
        "",
        || reconcile_pending_release_swap(canon_root, &ws, &deploy_abs),
        || {
            register_pending_release(
                canon_root,
                &release_id,
                &ws,
                run_id,
                bundle_hash,
                &rel_prov_path_str,
                artifacts.len(),
                actor_id,
                created_ms,
                &pq_fp,
                &pq_sig,
            )
        },
        || finalize_active_release(canon_root, &ws, &release_id),
        || update_release_status(canon_root, &ws, &release_id, "FAILED"),
    )?;

    let log = format!(
        "DEPLOY_LOCAL PASS: release {} promoted atomically -> {}/current ({} verified artifact(s), ML-DSA-65 verified)\n",
        release_id,
        spec.default_deploy_dir,
        artifacts.len()
    );
    Ok((release_id, log))
}

#[derive(Clone)]
struct CicdRunLinkage {
    status: String,
    premise_passed: bool,
    bundle_hash: String,
    artifacts_count: usize,
}

fn validate_release_run_linkage(
    target_release_id: &str,
    expected_bundle: &str,
    release_run_id: &str,
    release_artifacts: usize,
    verified_artifacts: usize,
    run: &CicdRunLinkage,
) -> Result<(), CiError> {
    if release_run_id.is_empty() {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!("release '{target_release_id}' has an empty run_id"),
        ));
    }
    if run.status != "PASSED" {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!(
                "release '{target_release_id}' links to run '{release_run_id}' with non-PASSED status '{}'",
                run.status
            ),
        ));
    }
    if !run.premise_passed {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!("release '{target_release_id}' links to run '{release_run_id}' that failed the premise gate"),
        ));
    }
    if run.bundle_hash != expected_bundle {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!(
                "release '{target_release_id}' run bundle_hash differs from verified bundle: run={} actual={expected_bundle}",
                run.bundle_hash
            ),
        ));
    }
    if release_artifacts != verified_artifacts || run.artifacts_count != verified_artifacts {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!(
                "release '{target_release_id}' artifact count linkage mismatch: verified={verified_artifacts} release={release_artifacts} run={}",
                run.artifacts_count
            ),
        ));
    }
    Ok(())
}

/// Independently verifies a promoted local release directory against on-disk artifacts,
/// recomputed `bundle_hash`, hardened `cicd.db` ledger, and detached `ML-DSA-65` PQ receipt.
pub fn verify_local_release(
    workspace_root: &Path,
    target_release_id: &str,
) -> Result<CiReleaseVerifyReport, CiError> {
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
    if path_present_strict(&release_swap_intent_path(&releases_dir))? {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "unreconciled release swap intent marker present; refusing release verification until swap reconciliation completes",
        ));
    }
    let target_dir = releases_dir.join(target_release_id);
    if !target_dir.is_dir() {
        return Err(CiError::new(
            "NOT_FOUND",
            format!("release '{target_release_id}' not found"),
        ));
    }
    let canon_target_dir = fs::canonicalize(&target_dir)
        .map_err(|e| CiError::new("INTEGRITY_ERROR", format!("canonicalize release dir: {e}")))?;
    let canon_releases_dir = fs::canonicalize(&releases_dir)
        .map_err(|e| CiError::new("INTEGRITY_ERROR", format!("canonicalize releases dir: {e}")))?;
    if !canon_target_dir.starts_with(&canon_releases_dir) {
        return Err(CiError::new(
            "POLICY_BLOCKED",
            format!("release '{target_release_id}' escapes releases directory"),
        ));
    }

    let prov_path = canon_target_dir.join("provenance.json");
    let prov_meta = fs::symlink_metadata(&prov_path).map_err(|e| {
        CiError::new(
            "INTEGRITY_ERROR",
            format!("release '{target_release_id}' missing provenance.json: {e}"),
        )
    })?;
    if prov_meta.file_type().is_symlink()
        || !prov_meta.is_file()
        || prov_meta.len() > MAX_CI_PROVENANCE_BYTES as u64
    {
        return Err(CiError::new(
            "POLICY_BLOCKED",
            format!("release '{target_release_id}' provenance.json is not a bounded regular file"),
        ));
    }
    let prov_text = fs::read_to_string(&prov_path).map_err(|e| {
        CiError::new(
            "INTEGRITY_ERROR",
            format!("release '{target_release_id}' unreadable provenance.json: {e}"),
        )
    })?;
    let prov_val = JsonParser::parse(&prov_text).map_err(|e| {
        CiError::new(
            "INTEGRITY_ERROR",
            format!("release '{target_release_id}' corrupt provenance.json: {e}"),
        )
    })?;
    let prov_run_id = prov_val
        .get("run_id")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "provenance.json missing run_id"))?;
    let bundle_hash = prov_val
        .get("bundle_hash")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "provenance.json missing bundle_hash"))?
        .to_string();
    let dag_hash = prov_val
        .get("dag_hash")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "provenance.json missing dag_hash"))?;
    let git_head = prov_val
        .get("git_head")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "provenance.json missing git_head"))?;
    let arts = prov_val
        .get("artifacts")
        .and_then(JsonVal::as_array)
        .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "provenance.json missing artifacts"))?;

    let mut verified_records: Vec<(String, String, u64)> = Vec::with_capacity(arts.len());
    for av in arts {
        let rel_path = av
            .get("rel_path")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "artifact entry missing rel_path"))?;
        let clean_rel = validate_ci_artifact_rel_path(rel_path)?;
        let expected_hash = av
            .get("blake3_hash")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "artifact entry missing blake3_hash"))?;
        let bytes = read_confined_regular_file(&canon_target_dir, &clean_rel, MAX_CI_ARTIFACT_BYTES)?;
        let actual = blake3_hex(&bytes);
        if actual != expected_hash {
            return Err(CiError::new(
                "INTEGRITY_ERROR",
                format!(
                    "release BLAKE3 verification failed for '{clean_rel}' (expected {expected_hash}, got {actual})"
                ),
            ));
        }
        verified_records.push((clean_rel, actual, bytes.len() as u64));
    }

    verified_records.sort_by(|a, b| a.0.cmp(&b.0));
    let mut bundle_input = format!("wright-bundle-v1|{dag_hash}|{git_head}\n");
    for (rel_path, hash, len) in &verified_records {
        bundle_input.push_str(&format!("{rel_path}:{hash}:{len}\n"));
    }
    let recomputed_bundle = blake3_hex(bundle_input.as_bytes());
    if recomputed_bundle != bundle_hash {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!(
                "release bundle_hash mismatch: provenance={bundle_hash} recomputed={recomputed_bundle}"
            ),
        ));
    }

    let cicd_db_path = canon_root.join(".wright").join("cicd.db");
    if !cicd_db_path.is_file() {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            "release verification requires authoritative cicd.db release ledger",
        ));
    }
    let conn = open_cicd_db(&canon_root)?;
    let ws = canon_root.to_string_lossy().into_owned();
    let db_row: Option<(String, String, i64, String, String)> = conn
        .query_row(
            "SELECT run_id, bundle_hash, artifacts_count, pq_public_fingerprint, pq_signature_hex
             FROM cicd_releases WHERE workspace_root = ?1 AND release_id = ?2",
            params![&ws, target_release_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                ))
            },
        )
        .ok();
    let Some((release_run_id, expected_db_hash, release_artifacts, db_pq_fp, db_pq_sig)) = db_row
    else {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!("release '{target_release_id}' is not registered in cicd.db"),
        ));
    };
    if expected_db_hash != recomputed_bundle {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!(
                "release bundle_hash differs from cicd.db release ledger: db={expected_db_hash} actual={recomputed_bundle}"
            ),
        ));
    }
    let release_artifacts = usize::try_from(release_artifacts).map_err(|_| {
        CiError::new("INTEGRITY_ERROR", "release artifacts_count out of range")
    })?;
    let run_row: Option<(String, i64, String, i64)> = conn
        .query_row(
            "SELECT status, premise_passed, bundle_hash, artifacts_count
             FROM cicd_runs WHERE workspace_root = ?1 AND run_id = ?2",
            params![&ws, &release_run_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .ok();
    let Some((run_status, run_premise, run_bundle, run_artifacts)) = run_row else {
        return Err(CiError::new(
            "INTEGRITY_ERROR",
            format!("release run '{release_run_id}' is not registered in cicd.db"),
        ));
    };
    let run_artifacts = usize::try_from(run_artifacts)
        .map_err(|_| CiError::new("INTEGRITY_ERROR", "run artifacts_count out of range"))?;
    validate_release_run_linkage(
        target_release_id,
        &recomputed_bundle,
        &release_run_id,
        release_artifacts,
        verified_records.len(),
        &CicdRunLinkage {
            status: run_status,
            premise_passed: run_premise != 0,
            bundle_hash: run_bundle,
            artifacts_count: run_artifacts,
        },
    )?;

    let require_pq = !db_pq_sig.is_empty() || prov_val.get("pq_receipt").is_some();
    let (pq_valid, pq_alg, pq_fp) = match verify_provenance_pq_receipt(
        &prov_val,
        prov_run_id,
        dag_hash,
        git_head,
        &recomputed_bundle,
        require_pq,
    )? {
        Some((alg, fp, sig)) => {
            if !db_pq_sig.is_empty() && (db_pq_sig != sig || db_pq_fp != fp) {
                return Err(CiError::new(
                    "INTEGRITY_ERROR",
                    "release ML-DSA-65 receipt drifted from cicd.db release ledger",
                ));
            }
            (true, alg, fp)
        }
        None => (false, String::new(), String::new()),
    };

    Ok(CiReleaseVerifyReport {
        release_id: target_release_id.to_string(),
        verified: true,
        blake3_valid: true,
        db_ledger_valid: true,
        pq_valid,
        pq_alg: pq_alg.clone(),
        pq_public_fingerprint: pq_fp.clone(),
        bundle_hash,
        verified_artifacts: verified_records.len(),
        detail: if pq_valid {
            format!(
                "VERIFIED: {} artifact(s) BLAKE3 + cicd.db ledger + {} (fp={})",
                verified_records.len(),
                pq_alg,
                &pq_fp[..pq_fp.len().min(16)]
            )
        } else {
            format!(
                "VERIFIED: {} artifact(s) BLAKE3 + cicd.db ledger (legacy pre-PQ release)",
                verified_records.len()
            )
        },
    })
}

pub fn rollback_local_release(
    workspace_root: &Path,
    target_release_id: &str,
) -> Result<CiRollbackResult, CiError> {
    let canon_root = fs::canonicalize(workspace_root)
        .map_err(|e| CiError::new("POLICY_BLOCKED", format!("invalid workspace root: {e}")))?;
    let releases_dir = canon_root.join(".wright").join("releases");
    let ws = canon_root.to_string_lossy().into_owned();
    // Reconcile any crashed prior swap before release verification can inspect a
    // divergent PENDING ledger / releases/current pair.
    if path_present_strict(&release_swap_intent_path(&releases_dir))? {
        let _swap_lock = acquire_release_swap_lock(&releases_dir)?;
        reconcile_pending_release_swap(&canon_root, &ws, &releases_dir)?;
    }
    let report = verify_local_release(workspace_root, target_release_id)?;
    let prior_status = query_release_status(&canon_root, &ws, target_release_id)?;

    swap_with_transactional_ledger(
        &releases_dir,
        target_release_id,
        "rollback",
        &prior_status,
        || reconcile_pending_release_swap(&canon_root, &ws, &releases_dir),
        || update_release_status(&canon_root, &ws, target_release_id, "PENDING"),
        || finalize_active_release(&canon_root, &ws, target_release_id),
        || update_release_status(&canon_root, &ws, target_release_id, &prior_status),
    )?;

    Ok(CiRollbackResult {
        release_id: report.release_id,
        current_target: releases_dir
            .join("current")
            .to_string_lossy()
            .into_owned(),
        bundle_hash: report.bundle_hash,
        verified_artifacts: report.verified_artifacts,
        pq_verified: report.pq_valid,
        pq_public_fingerprint: report.pq_public_fingerprint,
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
            thermal_cap_from_leases(leases)
        } else {
            let reading = read_thermal_concurrency_cap();
            (reading.concurrency_cap, reading.thermal_state.value())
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
        #[cfg(test)]
        let parent_state = crate::vcs::ensure_test_machine_anchor_key();
        let jh = thread::spawn(move || {
            #[cfg(test)]
            let _state_guard = crate::vcs::inherit_test_state_data_dir(&parent_state);
            let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = mgr.execute_dag_blocking(&canon_root, &spec, caller_tier, &h_clone);
            }));
            if let Err(payload) = panicked {
                let msg = payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown panic payload".to_string());
                let final_snap = {
                    let mut snap = h_clone.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                    snap.status = "FAILED".to_string();
                    snap.completed_epoch_ms = epoch_ms();
                    for st in &mut snap.stages {
                        if st.status == "PENDING" || st.status == "RUNNING" {
                            st.status = "FAILED".to_string();
                            st.error = format!("CI_ORCHESTRATOR_PANICKED: {msg}");
                        }
                    }
                    snap.clone()
                };
                if canon_root.exists()
                    && let Err(e) = persist_run_snapshot(&canon_root, &final_snap)
                {
                    let mut snap = h_clone.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                    snap.status = "FAILED".to_string();
                    snap.ledger_error = format!("LEDGER_PERSIST_FAILED: {e}");
                }
                let (lock, cvar) = &h_clone.done_cond;
                let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
                *done = true;
                cvar.notify_all();
            }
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
        self.execute_dag_blocking(&canon_root, &spec, caller_tier, &handle)?;
        let snap = handle
            .snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        Ok(snap)
    }

    /// Loads a terminal run summary strictly from the persisted SQLite ledger,
    /// independent of any in-memory run map (safe for a fresh manager).
    pub fn load_persisted_run_summary(
        &self,
        workspace_root: &Path,
        run_id: &str,
    ) -> Result<CiRunSummary, CiError> {
        validate_ci_run_id(run_id)?;
        let runs = list_persisted_runs(workspace_root, 200)?;
        runs.into_iter().find(|r| r.run_id == run_id).ok_or_else(|| {
            CiError::new(
                "NOT_FOUND",
                format!("persisted CI run '{run_id}' not found"),
            )
        })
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
        let git_head = read_git_head(&canon_root)?;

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
            ledger_error: String::new(),
            premise_passed: false,
            bundle_hash: String::new(),
            provenance_path: String::new(),
            release_id: String::new(),
            pq_alg: String::new(),
            pq_public_fingerprint: String::new(),
            pq_signature_hex: String::new(),
            thermal_cap,
            thermal_temp_c,
            started_epoch_ms: started_ms,
            completed_epoch_ms: 0,
            stages,
            artifacts: Vec::new(),
        };
        persist_run_snapshot(&canon_root, &snap)?;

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
        {
            let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
            if snap.status == "RUNNING" {
                let mut candidate = snap.clone();
                for st in &mut candidate.stages {
                    if st.status == "PENDING" || st.status == "RUNNING" {
                        st.status = target_status.to_string();
                    }
                }
                candidate.status = target_status.to_string();
                candidate.completed_epoch_ms = epoch_ms();
                let ws_path = PathBuf::from(&candidate.workspace_root);
                if ws_path.is_dir() {
                    persist_run_snapshot(&ws_path, &candidate)?;
                }
                *snap = candidate;
            }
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
        let handles: Vec<thread::JoinHandle<()>> = {
            let mut ws = self.workers.lock().unwrap_or_else(|e| e.into_inner());
            ws.drain(..).collect()
        };
        for h in handles {
            let _ = h.join();
        }
    }

    /// Validates a completed CI run for `CiCdReleasePromote` quorum binding: requires terminal
    /// `PASSED` status, `VERIFY_PREMISE` and `PACKAGE` completion, confined `provenance.json`
    /// parity on BOTH in-memory and DB-loaded runs, and re-verifies every staged artifact's
    /// BLAKE3 digest and recomputed `bundle_hash` on disk before returning
    /// `(bundle_hash, provenance_path, artifacts)`.
    pub fn inspect_run_for_quorum(
        &self,
        workspace_root: &Path,
        run_id: &str,
    ) -> Result<(String, String, Vec<CiArtifactRecord>), CiError> {
        validate_ci_run_id(run_id)?;
        let canon_root = fs::canonicalize(workspace_root)
            .map_err(|e| CiError::new("POLICY_BLOCKED", format!("invalid workspace root: {e}")))?;
        if !canon_root.is_dir() || is_unbounded_workspace_root(&canon_root) {
            return Err(CiError::new("POLICY_BLOCKED", "unbounded workspace root"));
        }

        let (run_status, premise_passed, bundle_hash, provenance_path, inmem_artifacts) =
            if let Some(snap) = self.get_run_status(run_id) {
                let mut clean_arts = Vec::with_capacity(snap.artifacts.len());
                for mut a in snap.artifacts {
                    a.rel_path = validate_ci_artifact_rel_path(&a.rel_path)?;
                    clean_arts.push(a);
                }
                (
                    snap.status,
                    snap.premise_passed,
                    snap.bundle_hash,
                    snap.provenance_path,
                    Some(clean_arts),
                )
            } else {
                let conn = open_cicd_db(&canon_root)?;
                let row: Option<(String, i64, String, String)> = conn
                    .query_row(
                        "SELECT status, premise_passed, bundle_hash, provenance_path
                         FROM cicd_runs WHERE run_id = ?1",
                        params![run_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .ok();
                let Some((st, pp, bh, prov_p)) = row else {
                    return Err(CiError::new(
                        "NOT_FOUND",
                        format!("CI run '{run_id}' not found"),
                    ));
                };
                (st, pp != 0, bh, prov_p, None)
            };

        if run_status != "PASSED" {
            return Err(CiError::new(
                "INVALID_STATE",
                format!("CI run '{run_id}' is not in terminal PASSED state (status={run_status})"),
            ));
        }
        if !premise_passed {
            return Err(CiError::new(
                "PREMISE_BLOCKED",
                format!("CI run '{run_id}' did not pass VERIFY_PREMISE"),
            ));
        }
        if bundle_hash.is_empty() || provenance_path.is_empty() {
            return Err(CiError::new(
                "INVALID_STATE",
                format!("CI run '{run_id}' has not completed PACKAGE provenance"),
            ));
        }

        // Unconditionally verify provenance.json on disk for BOTH in-memory and DB runs.
        let canon_prov = validate_confined_provenance_path(&canon_root, run_id, &provenance_path)?;
        let prov_text = fs::read_to_string(&canon_prov).map_err(|e| {
            CiError::new(
                "INTEGRITY_ERROR",
                format!("read provenance.json for '{run_id}' failed: {e}"),
            )
        })?;
        let prov_val = JsonParser::parse(&prov_text).map_err(|e| {
            CiError::new(
                "INTEGRITY_ERROR",
                format!("corrupt provenance.json for '{run_id}': {e}"),
            )
        })?;
        let prov_bundle = prov_val
            .get("bundle_hash")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                CiError::new("INTEGRITY_ERROR", "provenance.json missing bundle_hash")
            })?;
        if prov_bundle != bundle_hash {
            return Err(CiError::new(
                "QUORUM_PAYLOAD_DRIFT",
                format!(
                    "provenance.json bundle_hash mismatch for '{run_id}' (expected={bundle_hash}, prov={prov_bundle})"
                ),
            ));
        }
        let dag_hash = prov_val
            .get("dag_hash")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "provenance.json missing dag_hash"))?;
        let git_head = prov_val
            .get("git_head")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CiError::new("INTEGRITY_ERROR", "provenance.json missing git_head"))?;
        let arr = prov_val
            .get("artifacts")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                CiError::new("INTEGRITY_ERROR", "provenance.json missing artifacts array")
            })?;
        let mut artifacts = Vec::with_capacity(arr.len());
        for a in arr {
            let rel = a
                .get("rel_path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    CiError::new("INTEGRITY_ERROR", "provenance artifact missing rel_path")
                })?;
            let clean_rel = validate_ci_artifact_rel_path(rel)?;
            let h = a
                .get("blake3_hash")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    CiError::new("INTEGRITY_ERROR", "provenance artifact missing blake3_hash")
                })?
                .to_string();
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(CiError::new(
                    "INTEGRITY_ERROR",
                    format!("invalid blake3_hash for artifact '{clean_rel}'"),
                ));
            }
            let sz = a
                .get("byte_len")
                .or_else(|| a.get("bytes"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            artifacts.push(CiArtifactRecord {
                rel_path: clean_rel,
                blake3_hash: h,
                byte_len: sz,
            });
        }

        if let Some(inmem) = inmem_artifacts {
            let mut a_disk: Vec<(String, String, u64)> = artifacts
                .iter()
                .map(|r| (r.rel_path.clone(), r.blake3_hash.clone(), r.byte_len))
                .collect();
            let mut a_mem: Vec<(String, String, u64)> = inmem
                .iter()
                .map(|r| (r.rel_path.clone(), r.blake3_hash.clone(), r.byte_len))
                .collect();
            a_disk.sort();
            a_mem.sort();
            if a_disk != a_mem {
                return Err(CiError::new(
                    "QUORUM_PAYLOAD_DRIFT",
                    format!(
                        "provenance.json artifact list drifted from in-memory run '{run_id}'"
                    ),
                ));
            }
        }

        let staged_root = canon_root
            .join(".wright")
            .join("ci-artifacts")
            .join(run_id)
            .join("files");
        let canon_staged_root = fs::canonicalize(&staged_root).map_err(|e| {
            CiError::new(
                "INTEGRITY_ERROR",
                format!("staged artifact root missing for '{run_id}': {e}"),
            )
        })?;
        let expected_stage_parent = canon_root.join(".wright").join("ci-artifacts").join(run_id);
        if !canon_staged_root.starts_with(&expected_stage_parent) {
            return Err(CiError::new(
                "POLICY_BLOCKED",
                format!("staged artifact root escapes .wright/ci-artifacts/{run_id}"),
            ));
        }

        let mut verified_records: Vec<(String, String, u64)> = Vec::with_capacity(artifacts.len());
        for art in &artifacts {
            let clean_rel = validate_ci_artifact_rel_path(&art.rel_path)?;
            let bytes =
                read_confined_regular_file(&canon_staged_root, &clean_rel, MAX_CI_ARTIFACT_BYTES)?;
            let actual = blake3_hex(&bytes);
            if actual != art.blake3_hash {
                return Err(CiError::new(
                    "QUORUM_PAYLOAD_DRIFT",
                    format!(
                        "staged artifact '{}' tampered (expected {}, got {actual})",
                        clean_rel, art.blake3_hash
                    ),
                ));
            }
            verified_records.push((clean_rel, actual, bytes.len() as u64));
        }

        verified_records.sort_by(|a, b| a.0.cmp(&b.0));
        let mut bundle_input = format!("wright-bundle-v1|{dag_hash}|{git_head}\n");
        for (rel, h, sz) in &verified_records {
            bundle_input.push_str(&format!("{rel}:{h}:{sz}\n"));
        }
        let recomputed = blake3_hex(bundle_input.as_bytes());
        if recomputed != bundle_hash {
            return Err(CiError::new(
                "QUORUM_PAYLOAD_DRIFT",
                format!(
                    "recomputed bundle_hash mismatch on '{run_id}' (expected {bundle_hash}, got {recomputed})"
                ),
            ));
        }
        // If provenance.json carries an ML-DSA-65 receipt (all v4.0.0 runs), verify it fail-closed.
        let _ = verify_provenance_pq_receipt(
            &prov_val,
            run_id,
            dag_hash,
            git_head,
            &recomputed,
            false,
        )?;
        Ok((bundle_hash, canon_prov.to_string_lossy().into_owned(), artifacts))
    }

    /// Quorum-verified atomic local CD release promotion (`CiCdReleasePromote`). Re-verifies
    /// exact `bundle_hash == expected_bundle_hash` + staged artifact digests before swapping
    /// `.wright/releases/current`.
    pub fn promote_quorum_verified_release(
        &self,
        workspace_root: &Path,
        run_id: &str,
        expected_bundle_hash: &str,
        actor_id: &str,
        proposal_id: &str,
        quorum_signers: &[String],
    ) -> Result<(String, String), CiError> {
        let canon_root = fs::canonicalize(workspace_root)
            .map_err(|e| CiError::new("POLICY_BLOCKED", format!("invalid workspace root: {e}")))?;
        let (bundle_hash, prov_path, artifacts) = self.inspect_run_for_quorum(&canon_root, run_id)?;
        if bundle_hash != expected_bundle_hash {
            return Err(CiError::new(
                "QUORUM_PAYLOAD_DRIFT",
                format!(
                    "CI release bundle drift on '{run_id}': expected {expected_bundle_hash}, got {bundle_hash}"
                ),
            ));
        }
        let spec = load_ci_spec(&canon_root, None)?;
        let (release_id, _log) = execute_deploy_local_stage(
            &canon_root,
            &spec,
            run_id,
            actor_id,
            &bundle_hash,
            &prov_path,
            &artifacts,
        )?;
        if let Some(ref bus) = self.bus {
            let _ = bus.publish(
                BusTopic::CiCdEvent,
                actor_id,
                format!(
                    "quorum-promoted release {release_id} via {proposal_id} (signers={})",
                    quorum_signers.join(",")
                ),
                MsgValue::Map(vec![
                    (MsgValue::Str("action".into()), MsgValue::Str("quorum_promote".into())),
                    (MsgValue::Str("proposal_id".into()), MsgValue::Str(proposal_id.to_string())),
                    (MsgValue::Str("run_id".into()), MsgValue::Str(run_id.to_string())),
                    (MsgValue::Str("release_id".into()), MsgValue::Str(release_id.clone())),
                    (MsgValue::Str("bundle_hash".into()), MsgValue::Str(bundle_hash.clone())),
                ]),
            );
        }
        Ok((release_id, bundle_hash))
    }

    fn execute_dag_blocking(
        &self,
        canon_root: &Path,
        spec: &CiSpec,
        caller_tier: RdeTier,
        handle: &Arc<ActiveRunInner>,
    ) -> Result<(), CiError> {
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
        let mut ledger_failure: Option<CiError> = None;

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

                if let Some(ref failure) = ledger_failure {
                    let msg = failure.to_string();
                    for idx in 0..n {
                        if st_vec[idx] == 0 {
                            st_vec[idx] = 3;
                            let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                            snap.stages[idx].status = "FAILED".to_string();
                            snap.stages[idx].error = format!("LEDGER_PERSIST_FAILED: {msg}");
                            snap.ledger_error = format!("LEDGER_PERSIST_FAILED: {msg}");
                        }
                    }
                } else if thermal_cap > 0 {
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
                                let mut snap =
                                    handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                                snap.stages[idx].status = "RUNNING".to_string();
                            }
                            to_launch.push(idx);
                        }
                    }
                } else if running_count == 0 {
                    // Sensor unavailable / concurrency shed to zero: fail pending stages closed.
                    for idx in 0..n {
                        if st_vec[idx] == 0 {
                            st_vec[idx] = 3;
                            let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                            snap.stages[idx].status = "FAILED".to_string();
                            snap.stages[idx].error =
                                "THERMAL_SENSOR_UNAVAILABLE: compute concurrency shed to 0 (sensor unavailable or invalid)"
                                    .to_string();
                        }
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
                match persist_run_snapshot(canon_root, &snap_for_db) {
                    Ok(()) => {}
                    Err(e) => {
                        let msg = e.to_string();
                        {
                            let mut snap =
                                handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                            for &idx in &to_launch {
                                snap.stages[idx].status = "FAILED".to_string();
                                snap.stages[idx].exit_code = Some(1);
                                snap.stages[idx].error = format!("LEDGER_PERSIST_FAILED: {msg}");
                            }
                            snap.ledger_error = format!("LEDGER_PERSIST_FAILED: {msg}");
                        }
                        {
                            let mut st_vec = states.0.lock().unwrap_or_else(|e| e.into_inner());
                            for &idx in &to_launch {
                                st_vec[idx] = 3;
                            }
                            states.1.notify_all();
                        }
                        ledger_failure = Some(e);
                        to_launch.clear();
                    }
                }
            }

            for &idx in &to_launch {
                let stage_spec = spec.stages[idx].clone();
                let spec_clone = spec.clone();
                let root_clone = canon_root.to_path_buf();
                let sup_clone = Arc::clone(&self.supervisor);
                let rules_clone = self.premise_rules.clone();
                let bus_clone = self.bus.clone();
                let leases_clone = self.leases.clone();
                let handle_clone = Arc::clone(handle);
                let states_clone = Arc::clone(&states);

                #[cfg(test)]
                let parent_state = crate::vcs::ensure_test_machine_anchor_key();
                let jh = thread::spawn(move || {
                    #[cfg(test)]
                    let _state_guard = crate::vcs::inherit_test_state_data_dir(&parent_state);
                    let (run_id_ev, actor_ev) = {
                        let s = handle_clone.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                        (s.run_id.clone(), s.actor_id.clone())
                    };
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        Self::emit_bus_stage_event(
                            bus_clone.as_ref(),
                            &actor_ev,
                            &run_id_ev,
                            &stage_spec.id,
                            stage_spec.phase.as_str(),
                            "RUNNING",
                            &stage_spec.name,
                        );
                        run_single_stage(
                            idx,
                            &stage_spec,
                            &spec_clone,
                            &root_clone,
                            &sup_clone,
                            &rules_clone,
                            caller_tier,
                            &handle_clone,
                            leases_clone.as_ref(),
                        )
                    }));
                    let mut final_code = match outcome {
                        Ok(code) => code,
                        Err(payload) => {
                            let msg = payload
                                .downcast_ref::<&str>()
                                .map(|s| (*s).to_string())
                                .or_else(|| payload.downcast_ref::<String>().cloned())
                                .unwrap_or_else(|| "unknown panic payload".to_string());
                            let mut s = handle_clone
                                .snapshot
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            s.stages[idx].status = "FAILED".to_string();
                            s.stages[idx].error = format!("STAGE_WORKER_PANICKED: {msg}");
                            3u8
                        }
                    };
                    let snap_cur = handle_clone
                        .snapshot
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    if let Err(e) = persist_run_snapshot(&root_clone, &snap_cur) {
                        let mut s = handle_clone
                            .snapshot
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        s.stages[idx].status = "FAILED".to_string();
                        s.stages[idx].exit_code = Some(1);
                        s.stages[idx].error = format!("LEDGER_PERSIST_FAILED: {e}");
                        s.ledger_error = format!("LEDGER_PERSIST_FAILED: {e}");
                        final_code = 3;
                    }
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
            } else if running_count == 0 && ledger_failure.is_none() && thermal_cap > 0 {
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
            if let Some(ref e) = ledger_failure {
                snap.status = "FAILED".to_string();
                if snap.ledger_error.is_empty() {
                    snap.ledger_error = format!("LEDGER_PERSIST_FAILED: {e}");
                }
            }
            snap.completed_epoch_ms = epoch_ms();
            snap
        };
        // Persist to SQLite strictly BEFORE publishing terminal status to callers so
        // history queries are linearizable. A ledger failure downgrades the published
        // terminal state to FAILED and is returned as a structured error.
        let persist_result = persist_run_snapshot(canon_root, &final_snap);
        let (published, terminal_err) = match persist_result {
            Ok(()) => match ledger_failure {
                Some(e) => (final_snap, Some(e)),
                None => (final_snap, None),
            },
            Err(e) => {
                let mut failed = final_snap;
                failed.status = "FAILED".to_string();
                failed.ledger_error = format!("LEDGER_PERSIST_FAILED: {e}");
                failed.completed_epoch_ms = epoch_ms();
                (failed, Some(e))
            }
        };
        {
            let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
            snap.status = published.status.clone();
            snap.completed_epoch_ms = published.completed_epoch_ms;
            snap.ledger_error = published.ledger_error.clone();
        }
        Self::emit_bus_stage_event(
            self.bus.as_ref(),
            &published.actor_id,
            &published.run_id,
            "*",
            "PIPELINE",
            &published.status,
            &published.release_id,
        );

        let (lock, cvar) = &handle.done_cond;
        let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
        *done = true;
        cvar.notify_all();
        match terminal_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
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

            let thermal_cap = match leases {
                Some(lm) => thermal_cap_from_leases(lm).0,
                None => read_thermal_concurrency_cap().concurrency_cap,
            };
            let env_cap = match bounded_build_env_concurrency(thermal_cap) {
                Ok(cap) => cap,
                Err(e) => {
                    let mut snap = handle.snapshot.lock().unwrap_or_else(|err| err.into_inner());
                    snap.stages[idx].duration_ms = t0.elapsed().as_millis() as u64;
                    snap.stages[idx].status = "FAILED".to_string();
                    snap.stages[idx].error = e.to_string();
                    snap.stages[idx].log = format!("compute concurrency rejection: {e}\n");
                    return 3;
                }
            };
            let cap_str = env_cap.to_string();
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
                            let prefix = truncate_utf8_prefix(&chunk, rem);
                            if !prefix.is_empty() {
                                log_acc.push_str(prefix);
                            }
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
                Ok((arts, bundle_hash, prov_path, pq_receipt, log)) => {
                    let dur = t0.elapsed().as_millis() as u64;
                    let mut snap = handle.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                    snap.artifacts = arts;
                    snap.bundle_hash = bundle_hash;
                    snap.provenance_path = prov_path;
                    snap.pq_alg = pq_receipt.alg;
                    snap.pq_public_fingerprint = pq_receipt.public_fingerprint;
                    snap.pq_signature_hex = pq_receipt.signature_hex;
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

#[cfg(test)]
mod wave_a_tests {
    use super::*;
    use crate::default_premise_rules;
    use crate::maia_ir::sealed::scratch;

    #[test]
    fn test_wave_a_h3_utf8_log_truncation_and_multibyte_stage_completion() {
        // Direct boundary check: splitting mid-codepoint must back off to a valid char boundary.
        let s = "aé🦀z"; // lengths: 'a'=1, 'é'=2 (1..3), '🦀'=4 (3..7), 'z'=1 (7..8)
        assert_eq!(truncate_utf8_prefix(s, 0), "");
        assert_eq!(truncate_utf8_prefix(s, 1), "a");
        assert_eq!(truncate_utf8_prefix(s, 2), "a");
        assert_eq!(truncate_utf8_prefix(s, 3), "aé");
        assert_eq!(truncate_utf8_prefix(s, 5), "aé");
        assert_eq!(truncate_utf8_prefix(s, 7), "aé🦀");
        assert_eq!(truncate_utf8_prefix(s, 100), s);

        // End-to-end CI stage emitting > MAX_STAGE_LOG_BYTES of 2-byte UTF-8 characters (`é`)
        // so `MAX_STAGE_LOG_BYTES - log_acc.len()` lands mid-codepoint if unguarded.
        let ws = scratch();
        fs::create_dir_all(ws.join(".wright")).unwrap();
        let spec_json = r#"{
  "name": "utf8-boundary-test",
  "version": "1.0.0",
  "default_deploy_dir": ".wright/releases",
  "stages": [
    {
      "id": "emit_utf8",
      "name": "Emit >256KiB multi-byte UTF-8",
      "phase": "BUILD",
      "depends_on": [],
      "command": "python3",
      "args": ["-c", "import sys; sys.stdout.write('A' + 'é' * 150000); sys.stdout.flush()"],
      "timeout_secs": 30
    }
  ]
}"#;
        fs::write(ws.join(".wright/ci.json"), spec_json).unwrap();
        provision_cicd_store(&ws).expect("provision cicd store");
        let loaded = load_ci_spec(&ws, None).expect("load .wright/ci.json");
        assert_eq!(loaded.spec_source, ".wright/ci.json");
        assert_eq!(loaded.stages.len(), 1);
        assert_eq!(loaded.stages[0].id, "emit_utf8");

        let bus = Arc::new(WrightBus::new());
        let leases = ResourceLeaseManager::new(Arc::clone(&bus));
        leases.set_simulated_temp_c(Some(50.0));
        leases.set_simulated_mem_available_bytes(Some(512 * 1024 * 1024));
        let sup = Arc::new(JobSupervisor::new(ws.join("sup_h3.db"), [0u8; 32]).unwrap());
        let mgr = Arc::new(CiCdManager::with_superkernel(
            Arc::clone(&sup),
            default_premise_rules(),
            Some(Arc::clone(&bus)),
            Some(Arc::clone(&leases)),
        ));
        let bounded_snapshot_failure = |s: &CiRunSnapshot| -> String {
            let stages = s
                .stages
                .iter()
                .map(|st| {
                    format!(
                        "id={} status={} exit={:?} err={} log_len={}",
                        st.stage_id,
                        st.status,
                        st.exit_code,
                        truncate_utf8_prefix(&st.error, 160),
                        st.log.len()
                    )
                })
                .collect::<Vec<_>>()
                .join(" | ");
            format!(
                "run_status={} ledger_error={} stages=[{}]",
                s.status,
                truncate_utf8_prefix(&s.ledger_error, 160),
                stages
            )
        };
        let snap = mgr
            .run_sync(&ws, None, false, "wave-a-test", RdeTier::Tier3Commit)
            .unwrap_or_else(|e| {
                panic!(
                    "UTF-8 boundary stage must not panic or wedge: code={} message={}",
                    e.code,
                    truncate_utf8_prefix(&e.message, 160)
                )
            });
        assert_eq!(
            snap.status,
            "PASSED",
            "stage status={}",
            bounded_snapshot_failure(&snap)
        );
        assert_eq!(snap.spec_source, ".wright/ci.json");
        assert_eq!(snap.stages.len(), 1);
        assert_eq!(snap.stages[0].stage_id, "emit_utf8");
        assert_eq!(
            snap.stages[0].status,
            "PASSED",
            "emit_utf8 stage failed: {}",
            bounded_snapshot_failure(&snap)
        );
        let log = &snap.stages[0].log;
        assert!(log.len() <= MAX_STAGE_LOG_BYTES, "log len {}", log.len());
        assert!(
            log.len() >= MAX_STAGE_LOG_BYTES - 3,
            "log should truncate at a UTF-8 boundary near cap, got {}",
            log.len()
        );
        assert!(log.starts_with('A'));
        assert!(std::str::from_utf8(log.as_bytes()).is_ok());
        mgr.shutdown_all();
        sup.shutdown_all();

        // Deterministic ledger-only verification from a fresh manager that has
        // no in-memory run state.
        let fresh_sup = Arc::new(
            JobSupervisor::new(ws.join("sup_h3_fresh.db"), [0u8; 32])
                .expect("fresh supervisor"),
        );
        let fresh_mgr = Arc::new(CiCdManager::new(
            Arc::clone(&fresh_sup),
            default_premise_rules(),
        ));
        assert!(
            fresh_mgr.get_run_status(&snap.run_id).is_none(),
            "fresh manager must not have in-memory run state"
        );
        let persisted = fresh_mgr
            .load_persisted_run_summary(&ws, &snap.run_id)
            .unwrap_or_else(|e| {
                panic!(
                    "persisted completion missing in fresh manager: code={} message={}",
                    e.code,
                    truncate_utf8_prefix(&e.message, 160)
                )
            });
        assert_eq!(persisted.status, "PASSED");
        assert_eq!(persisted.spec_name, "utf8-boundary-test");
        assert!(persisted.completed_epoch_ms > 0);
        assert!(persisted.completed_epoch_ms >= persisted.started_epoch_ms);
        fresh_mgr.shutdown_all();
        fresh_sup.shutdown_all();
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn test_wave_a_h5_provenance_path_traversal_and_symlink_blocked() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ws = PathBuf::from(format!("/tmp/wright-wavea-h5-{nanos}"));
        let escape_target = PathBuf::from(format!("/tmp/wright-wavea-h5-escaped-{nanos}.txt"));
        let _ = fs::remove_file(&escape_target);
        fs::create_dir_all(&ws).unwrap();

        // Reject traversal, absolute paths, and provenance overwrite directly.
        assert!(validate_ci_artifact_rel_path("../../../../tmp/pwn.txt").is_err());
        assert!(validate_ci_artifact_rel_path("/etc/passwd").is_err());
        assert!(validate_ci_artifact_rel_path("provenance.json").is_err());
        assert!(validate_ci_artifact_rel_path(".wright/oplog.db").is_err());
        assert_eq!(
            validate_ci_artifact_rel_path("bin/app").unwrap(),
            "bin/app"
        );

        // Build a DB-persisted run whose provenance.json attempts a `../../..` escape.
        let run_id = "ci_h5_test";
        let art_root = ws.join(".wright").join("ci-artifacts").join(run_id);
        let files_dir = art_root.join("files");
        fs::create_dir_all(&files_dir).unwrap();
        let evil_rel = format!("../../../../../../tmp/wright-wavea-h5-escaped-{nanos}.txt");
        let payload = b"escaped-payload";
        let h = blake3_hex(payload);
        let dag_hash = "d".repeat(64);
        let git_head = "a".repeat(40);
        let bundle_input = format!(
            "wright-bundle-v1|{dag_hash}|{git_head}\n{evil_rel}:{h}:{}\n",
            payload.len()
        );
        let bundle_hash = blake3_hex(bundle_input.as_bytes());
        let prov_path = art_root.join("provenance.json");
        let prov_json = format!(
            "{{\"run_id\":\"{run_id}\",\"git_head\":\"{git_head}\",\"dag_hash\":\"{dag_hash}\",\"bundle_hash\":\"{bundle_hash}\",\"artifacts\":[{{\"rel_path\":\"{evil_rel}\",\"blake3_hash\":\"{h}\",\"bytes\":{}}}]}}",
            payload.len()
        );
        fs::write(&prov_path, &prov_json).unwrap();
        provision_cicd_store(&ws).expect("provision cicd store");

        with_cicd_write(&ws, |conn| {
            conn.execute(
                "INSERT INTO cicd_runs
                 (run_id, workspace_root, spec_name, spec_source, dag_hash, git_head, actor_id,
                  deploy_enabled, status, premise_passed, bundle_hash, provenance_path, release_id,
                  thermal_cap, artifacts_count, started_epoch_ms, completed_epoch_ms)
                 VALUES (?1,?2,'p','wright.ci.toml',?3,?4,'a',0,'PASSED',1,?5,?6,'',1,1,1,2)",
                params![
                    run_id,
                    ws.to_string_lossy().as_ref(),
                    dag_hash,
                    git_head,
                    bundle_hash,
                    prov_path.to_string_lossy().as_ref(),
                ],
            )
            .map_err(|e| CiError::new("IO_ERROR", format!("test insert run failed: {e}")))?;
            Ok(())
        })
        .unwrap();

        let sup = Arc::new(JobSupervisor::new(ws.join("sup_h5.db"), [0u8; 32]).unwrap());
        let mgr = CiCdManager::new(Arc::clone(&sup), default_premise_rules());
        let err = mgr
            .inspect_run_for_quorum(&ws, run_id)
            .expect_err("path traversal rel_path in provenance.json MUST be rejected");
        assert_eq!(err.code, "POLICY_BLOCKED", "got err={err:?}");
        assert!(
            !escape_target.exists(),
            "traversal target outside release dir MUST NOT be created"
        );

        // Also test symlink inside staged `files/` directory.
        let outside_secret = ws.join("outside.txt");
        fs::write(&outside_secret, b"outside-secret").unwrap();
        let sym_art = files_dir.join("link.bin");
        std::os::unix::fs::symlink(&outside_secret, &sym_art).unwrap();
        let sym_hash = blake3_hex(b"outside-secret");
        let sym_bundle_in = format!(
            "wright-bundle-v1|{dag_hash}|{git_head}\nlink.bin:{sym_hash}:14\n"
        );
        let sym_bundle = blake3_hex(sym_bundle_in.as_bytes());
        let sym_prov = format!(
            "{{\"run_id\":\"{run_id}\",\"git_head\":\"{git_head}\",\"dag_hash\":\"{dag_hash}\",\"bundle_hash\":\"{sym_bundle}\",\"artifacts\":[{{\"rel_path\":\"link.bin\",\"blake3_hash\":\"{sym_hash}\",\"bytes\":14}}]}}"
        );
        fs::write(&prov_path, &sym_prov).unwrap();
        with_cicd_write(&ws, |conn| {
            conn.execute(
                "UPDATE cicd_runs SET bundle_hash = ?1 WHERE run_id = ?2",
                params![sym_bundle, run_id],
            )
            .map_err(|e| CiError::new("IO_ERROR", format!("test update run failed: {e}")))?;
            Ok(())
        })
        .unwrap();
        let err_sym = mgr
            .inspect_run_for_quorum(&ws, run_id)
            .expect_err("symlinked staged artifact MUST be rejected");
        assert_eq!(err_sym.code, "POLICY_BLOCKED", "got err_sym={err_sym:?}");

        // 3. Test non-terminal status gate (RUNNING / FAILED must be rejected).
        with_cicd_write(&ws, |conn| {
            conn.execute(
                "UPDATE cicd_runs SET status = 'RUNNING' WHERE run_id = ?1",
                params![run_id],
            )
            .map_err(|e| CiError::new("IO_ERROR", format!("test update run failed: {e}")))?;
            Ok(())
        })
        .unwrap();
        let err_running = mgr
            .inspect_run_for_quorum(&ws, run_id)
            .expect_err("non-terminal RUNNING run MUST be rejected");
        assert_eq!(err_running.code, "INVALID_STATE", "got err_running={err_running:?}");

        // 4. Test bundle recomputation mismatch (valid file, wrong dag_hash in provenance.json).
        let _ = fs::remove_file(&sym_art);
        let good_art = files_dir.join("good.bin");
        fs::write(&good_art, b"good-artifact").unwrap();
        let good_h = blake3_hex(b"good-artifact");
        let good_bundle_in = format!(
            "wright-bundle-v1|{dag_hash}|{git_head}\ngood.bin:{good_h}:13\n"
        );
        let good_bundle = blake3_hex(good_bundle_in.as_bytes());
        let tampered_dag = "e".repeat(64);
        let bad_bundle_prov = format!(
            "{{\"run_id\":\"{run_id}\",\"git_head\":\"{git_head}\",\"dag_hash\":\"{tampered_dag}\",\"bundle_hash\":\"{good_bundle}\",\"artifacts\":[{{\"rel_path\":\"good.bin\",\"blake3_hash\":\"{good_h}\",\"bytes\":13}}]}}"
        );
        fs::write(&prov_path, &bad_bundle_prov).unwrap();
        with_cicd_write(&ws, |conn| {
            conn.execute(
                "UPDATE cicd_runs SET status = 'PASSED', bundle_hash = ?1 WHERE run_id = ?2",
                params![good_bundle, run_id],
            )
            .map_err(|e| CiError::new("IO_ERROR", format!("test update run failed: {e}")))?;
            Ok(())
        })
        .unwrap();
        let err_recomp = mgr
            .inspect_run_for_quorum(&ws, run_id)
            .expect_err("bundle_hash recomputation mismatch MUST be rejected");
        assert_eq!(err_recomp.code, "QUORUM_PAYLOAD_DRIFT", "got err_recomp={err_recomp:?}");

        // 5. Test IN-MEMORY branch also validates provenance.json on disk & terminal status.
        let valid_prov = format!(
            "{{\"run_id\":\"{run_id}\",\"git_head\":\"{git_head}\",\"dag_hash\":\"{dag_hash}\",\"bundle_hash\":\"{good_bundle}\",\"artifacts\":[{{\"rel_path\":\"good.bin\",\"blake3_hash\":\"{good_h}\",\"bytes\":13}}]}}"
        );
        fs::write(&prov_path, &valid_prov).unwrap();
        let inmem_id = "ci_h5_inmem";
        let inmem_root = ws.join(".wright").join("ci-artifacts").join(inmem_id);
        let inmem_files = inmem_root.join("files");
        fs::create_dir_all(&inmem_files).unwrap();
        fs::write(inmem_files.join("app.bin"), b"good-artifact").unwrap();
        let inmem_bundle_in = format!(
            "wright-bundle-v1|{dag_hash}|{git_head}\napp.bin:{good_h}:13\n"
        );
        let inmem_bundle = blake3_hex(inmem_bundle_in.as_bytes());
        let inmem_prov_path = inmem_root.join("provenance.json");
        let inmem_valid_prov = format!(
            "{{\"run_id\":\"{inmem_id}\",\"git_head\":\"{git_head}\",\"dag_hash\":\"{dag_hash}\",\"bundle_hash\":\"{inmem_bundle}\",\"artifacts\":[{{\"rel_path\":\"app.bin\",\"blake3_hash\":\"{good_h}\",\"bytes\":13}}]}}"
        );
        fs::write(&inmem_prov_path, &inmem_valid_prov).unwrap();
        let inmem_handle = Arc::new(ActiveRunInner {
            snapshot: Mutex::new(CiRunSnapshot {
                run_id: inmem_id.to_string(),
                workspace_root: ws.to_string_lossy().into_owned(),
                spec_name: "p".into(),
                spec_source: "wright.ci.toml".into(),
                dag_hash: dag_hash.clone(),
                git_head: git_head.clone(),
                actor_id: "a".into(),
                deploy_enabled: false,
                status: "PASSED".into(),
                ledger_error: String::new(),
                premise_passed: true,
                bundle_hash: inmem_bundle.clone(),
                provenance_path: inmem_prov_path.to_string_lossy().into_owned(),
                release_id: String::new(),
                pq_alg: String::new(),
                pq_public_fingerprint: String::new(),
                pq_signature_hex: String::new(),
                thermal_cap: 1,
                thermal_temp_c: Some(50.0),
                started_epoch_ms: 1,
                completed_epoch_ms: 2,
                stages: Vec::new(),
                artifacts: vec![CiArtifactRecord {
                    rel_path: "app.bin".into(),
                    blake3_hash: good_h.clone(),
                    byte_len: 13,
                }],
            }),
            cancel_requested: AtomicBool::new(false),
            kill_requested: AtomicBool::new(false),
            active_jobs: Mutex::new(Vec::new()),
            done_cond: (Mutex::new(true), Condvar::new()),
        });
        mgr.runs
            .lock()
            .unwrap()
            .insert(inmem_id.to_string(), Arc::clone(&inmem_handle));
        assert!(
            mgr.inspect_run_for_quorum(&ws, inmem_id).is_ok(),
            "valid in-memory PASSED run with intact provenance.json should succeed"
        );
        // Now tamper provenance.json on disk while the run is still in memory!
        fs::write(&inmem_prov_path, "{\"tampered\":true}").unwrap();
        let err_inmem_tamper = mgr
            .inspect_run_for_quorum(&ws, inmem_id)
            .expect_err("tampered provenance.json on in-memory run MUST be rejected");
        assert!(
            matches!(
                err_inmem_tamper.code.as_str(),
                "INTEGRITY_ERROR" | "QUORUM_PAYLOAD_DRIFT"
            ),
            "got err_inmem_tamper={err_inmem_tamper:?}"
        );
        // Restore valid provenance, set in-memory status to RUNNING -> must fail INVALID_STATE!
        fs::write(&inmem_prov_path, &inmem_valid_prov).unwrap();
        inmem_handle.snapshot.lock().unwrap().status = "RUNNING".into();
        let err_inmem_running = mgr
            .inspect_run_for_quorum(&ws, inmem_id)
            .expect_err("in-memory RUNNING run MUST be rejected");
        assert_eq!(err_inmem_running.code, "INVALID_STATE");

        sup.shutdown_all();
        let _ = fs::remove_dir_all(&ws);
        let _ = fs::remove_file(&escape_target);
    }

    #[test]
    fn test_wave_a_cicd_git_helpers_timeout_on_fifo_include() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ws = PathBuf::from(format!("/tmp/wright-wavea-cicd-fifo-{nanos}"));
        fs::create_dir_all(&ws).unwrap();
        let init = Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(&ws)
            .output()
            .expect("git init");
        assert!(init.status.success());

        let fifo = ws.join("hang.fifo");
        let c_fifo = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let cfg_path = ws.join(".git/config");
        let mut cfg = fs::read_to_string(&cfg_path).unwrap();
        cfg.push_str(&format!("\n[include]\n\tpath = {}\n", fifo.display()));
        fs::write(&cfg_path, cfg).unwrap();

        let t0 = Instant::now();
        let head_err = read_git_head(&ws)
            .expect_err("read_git_head MUST fail closed on hostile FIFO include timeout");
        let d0 = t0.elapsed();
        assert_eq!(head_err.code, "POLICY_BLOCKED");
        assert!(
            d0 >= Duration::from_millis(1_800) && d0 < Duration::from_secs(4),
            "read_git_head FIFO timeout out of expected 2s window: {d0:?}"
        );

        let t1 = Instant::now();
        let blob_err = git_show_head_file(&ws, "README.md")
            .expect_err("git_show_head_file MUST fail closed on hostile FIFO include timeout");
        let d1 = t1.elapsed();
        assert_eq!(blob_err.code, "POLICY_BLOCKED");
        assert!(
            d1 >= Duration::from_millis(1_800) && d1 < Duration::from_secs(4),
            "git_show_head_file FIFO timeout out of expected 2s window: {d1:?}"
        );

        let _ = fs::remove_dir_all(&ws);
    }
}

#[cfg(test)]
mod cdc_integrity_tests {
    use super::*;
    use crate::maia_ir::sealed::scratch;
    use std::os::unix::fs::PermissionsExt;

    fn sample_run(ws: &Path, run_id: &str) -> CiRunSnapshot {
        CiRunSnapshot {
            run_id: run_id.to_string(),
            workspace_root: ws.to_string_lossy().into_owned(),
            spec_name: "cdc-test".into(),
            spec_source: "wright.ci.toml".into(),
            dag_hash: "d".repeat(64),
            git_head: "a".repeat(40),
            actor_id: "operator".into(),
            deploy_enabled: true,
            status: "PASSED".into(),
            ledger_error: String::new(),
            premise_passed: true,
            bundle_hash: "b".repeat(64),
            provenance_path: ws
                .join(".wright/ci-artifacts")
                .join(run_id)
                .join("provenance.json")
                .to_string_lossy()
                .into_owned(),
            release_id: "rel-test-1".into(),
            pq_alg: String::new(),
            pq_public_fingerprint: String::new(),
            pq_signature_hex: String::new(),
            thermal_cap: 1,
            thermal_temp_c: None,
            started_epoch_ms: 1,
            completed_epoch_ms: 2,
            stages: Vec::new(),
            artifacts: Vec::new(),
        }
    }

    fn seed_run_and_release(canon: &Path) {
        provision_cicd_store(canon).expect("provision cicd store");
        let ws = canon.to_string_lossy().into_owned();
        let snap = sample_run(canon, "run1");
        let bundle = "b".repeat(64);
        persist_run_snapshot(canon, &snap).expect("persist run");
        with_cicd_write(canon, |conn| {
            conn.execute(
                "INSERT INTO cicd_releases
                 (release_id, workspace_root, run_id, status, bundle_hash, provenance_path,
                  artifacts_count, actor_id, created_epoch_ms, pq_public_fingerprint, pq_signature_hex)
                 VALUES (?1,?2,?3,'ACTIVE',?4,?5,1,'operator',2,'','')",
                params![
                    "rel-test-1",
                    &ws,
                    "run1",
                    &bundle,
                    &snap.provenance_path,
                ],
            )
            .map_err(|e| CiError::new("IO_ERROR", format!("seed release failed: {e}")))?;
            Ok(())
        })
        .expect("seed release");
    }

    #[test]
    fn cicd_rows_are_anchor_verified_and_tamper_fails_closed() {
        let ws = scratch();
        let canon = fs::canonicalize(&ws).unwrap();
        seed_run_and_release(&canon);
        let runs = list_persisted_runs(&canon, 10).expect("clean list runs");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].status, "PASSED");
        assert_eq!(runs[0].release_id, "rel-test-1");
        let releases = list_persisted_releases(&canon).expect("clean list releases");
        assert_eq!(releases.len(), 1);
        assert_eq!(releases[0].release_id, "rel-test-1");

        let anchor_path = canon.join(".wright/cicd.anchor");
        let original_anchor = fs::read(&anchor_path).expect("read anchor");
        assert_eq!(original_anchor.len(), 64);

        // Direct SQLite tamper of run status/premise/bundle/artifacts must be rejected.
        {
            let raw = Connection::open(canon.join(".wright/cicd.db")).expect("raw open");
            assert_eq!(
                raw.execute(
                    "UPDATE cicd_runs SET status='PASS', premise_passed=1, bundle_hash='deadbeef', artifacts_count=999 WHERE run_id='run1'",
                    [],
                )
                .unwrap(),
                1
            );
        }
        let err = list_persisted_runs(&canon, 10).expect_err("tampered runs must fail closed");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        let err = list_persisted_releases(&canon).expect_err("tampered ledger must fail closed");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");

        // Writes must verify the pre-image inside the transaction and must not launder tamper.
        let snap_new = sample_run(&canon, "run2");
        let werr = persist_run_snapshot(&canon, &snap_new).expect_err("write must fail closed");
        assert_eq!(werr.code, "INTEGRITY_ERROR", "{werr:?}");
        {
            let raw = Connection::open(canon.join(".wright/cicd.db")).expect("raw open");
            let st: String = raw
                .query_row("SELECT status FROM cicd_runs WHERE run_id='run1'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(st, "PASS", "tampered row must remain untouched");
        }
        assert_eq!(fs::read(&anchor_path).unwrap().len(), 64);

        // Restoring exact original row bytes makes the anchor valid again.
        {
            let clean_bundle = "b".repeat(64);
            let raw = Connection::open(canon.join(".wright/cicd.db")).expect("raw open");
            raw.execute(
                "UPDATE cicd_runs SET status='PASSED', bundle_hash=?1, artifacts_count=0 WHERE run_id='run1'",
                params![&clean_bundle],
            )
            .unwrap();
        }
        assert_eq!(list_persisted_runs(&canon, 10).expect("restored run").len(), 1);

        // Direct SQLite tamper of release rows.
        {
            let raw = Connection::open(canon.join(".wright/cicd.db")).expect("raw open");
            raw.execute(
                "UPDATE cicd_releases SET status='FORGED_STATUS', bundle_hash='deadbeef' WHERE release_id='rel-test-1'",
                [],
            )
            .unwrap();
        }
        let err = list_persisted_releases(&canon).expect_err("tampered release must fail closed");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        {
            let clean_bundle = "b".repeat(64);
            let raw = Connection::open(canon.join(".wright/cicd.db")).expect("raw open");
            raw.execute(
                "UPDATE cicd_releases SET status='ACTIVE', bundle_hash=?1 WHERE release_id='rel-test-1'",
                params![&clean_bundle],
            )
            .unwrap();
        }
        assert_eq!(list_persisted_releases(&canon).expect("restored release").len(), 1);

        // Flipped anchor hex must fail closed.
        let mut flipped = original_anchor.clone();
        flipped[0] = if flipped[0] == b'0' { b'1' } else { b'0' };
        fs::write(&anchor_path, &flipped).unwrap();
        let err = list_persisted_runs(&canon, 10).expect_err("flipped anchor must fail closed");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        fs::write(&anchor_path, &original_anchor).unwrap();
        assert_eq!(list_persisted_runs(&canon, 10).expect("restored anchor").len(), 1);

        // Missing anchor and missing db are both integrity failures, not fresh genesis.
        fs::rename(&anchor_path, canon.join(".wright/cicd.anchor.saved")).unwrap();
        let err = list_persisted_runs(&canon, 10).expect_err("missing anchor must fail closed");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        fs::rename(canon.join(".wright/cicd.anchor.saved"), &anchor_path).unwrap();
        fs::rename(canon.join(".wright/cicd.db"), canon.join(".wright/cicd.db.saved")).unwrap();
        let err = list_persisted_releases(&canon).expect_err("orphan anchor must fail closed");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        fs::rename(canon.join(".wright/cicd.db.saved"), canon.join(".wright/cicd.db")).unwrap();

        // Cross-workspace transplant of db + anchor fails root-bound MAC.
        let other = scratch();
        let other_canon = fs::canonicalize(&other).unwrap();
        provision_cicd_store(&other_canon).expect("provision other workspace");
        fs::create_dir_all(other_canon.join(".wright")).unwrap();
        fs::set_permissions(
            other_canon.join(".wright"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        for name in ["cicd.db", "cicd.anchor"] {
            let dest = other_canon.join(".wright").join(name);
            fs::copy(canon.join(".wright").join(name), &dest).unwrap();
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let err = list_persisted_runs(&other_canon, 10).expect_err("transplant must fail closed");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
    }

    #[test]
    fn cicd_anchor_transition_normalizes_and_verifies() {
        let ws = scratch();
        let canon = fs::canonicalize(&ws).unwrap();
        seed_run_and_release(&canon);
        let anchor_path = canon.join(".wright/cicd.anchor");
        let old_anchor = fs::read_to_string(&anchor_path).unwrap();
        assert_eq!(old_anchor.len(), 64);
        {
            let raw = Connection::open(canon.join(".wright/cicd.db")).unwrap();
            raw.execute("UPDATE cicd_runs SET status='FAILED' WHERE run_id='run1'", [])
                .unwrap();
        }
        let new_mac = {
            let db = open_cicd_db_inner(&canon, false, false).expect("open without verify");
            cicd_db_mac(&canon, &db).expect("compute new mac")
        };
        let proof = cicd_anchor_transition_proof(&canon, &old_anchor, &new_mac).unwrap();
        fs::write(&anchor_path, format!("{old_anchor}{new_mac}{proof}")).unwrap();
        let runs = list_persisted_runs(&canon, 10).expect("transition anchor accepted");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].status, "FAILED");
        assert_eq!(fs::read(&anchor_path).unwrap().len(), 64);
    }

    #[test]
    fn release_run_linkage_rejects_tampered_run_binding() {
        let run = CicdRunLinkage {
            status: "PASSED".into(),
            premise_passed: true,
            bundle_hash: "b".repeat(64),
            artifacts_count: 2,
        };
        validate_release_run_linkage(
            "rel-1",
            &"b".repeat(64),
            "run-1",
            2,
            2,
            &run,
        )
        .expect("clean linkage");

        let bad_status = CicdRunLinkage {
            status: "RUNNING".into(),
            ..run
        };
        assert_eq!(
            validate_release_run_linkage("rel-1", &"b".repeat(64), "run-1", 2, 2, &bad_status)
                .unwrap_err()
                .code,
            "INTEGRITY_ERROR"
        );
    }

    #[test]
    fn release_run_linkage_rejects_premise_bundle_and_artifacts_drift() {
        let base = CicdRunLinkage {
            status: "PASSED".into(),
            premise_passed: true,
            bundle_hash: "b".repeat(64),
            artifacts_count: 2,
        };
        let cases = [
            CicdRunLinkage {
                premise_passed: false,
                ..base.clone()
            },
            CicdRunLinkage {
                bundle_hash: "c".repeat(64),
                ..base.clone()
            },
            CicdRunLinkage {
                artifacts_count: 3,
                ..base.clone()
            },
        ];
        for (i, run) in cases.iter().enumerate() {
            let err =
                validate_release_run_linkage("rel-1", &"b".repeat(64), "run-1", 2, 2, run)
                    .expect_err(&format!("case {i} must reject"));
            assert_eq!(err.code, "INTEGRITY_ERROR", "case {i}: {err:?}");
        }
        // Count drift between verified artifacts, release row and run row.
        assert!(validate_release_run_linkage("rel-1", &"b".repeat(64), "run-1", 2, 1, &base)
            .is_err());
        assert!(validate_release_run_linkage("rel-1", &"b".repeat(64), "", 2, 2, &base).is_err());
    }

    #[test]
    fn missing_sealed_store_fails_closed_and_requires_explicit_provisioning() {
        let ws = scratch();
        let canon = fs::canonicalize(&ws).unwrap();
        let err = list_persisted_runs(&canon, 10).expect_err("uninitialized store read must fail");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        let err =
            list_persisted_releases(&canon).expect_err("uninitialized release read must fail");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        let snap = sample_run(&canon, "run-uninit");
        let err = persist_run_snapshot(&canon, &snap).expect_err("write must not create genesis");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        let err =
            with_cicd_write(&canon, |_| Ok(())).expect_err("with_cicd_write must fail closed");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        assert!(
            !canon.join(".wright").exists(),
            "runtime failure must not create .wright"
        );
        assert!(!canon.join(".wright/cicd.db").exists());

        provision_cicd_store(&canon).expect("explicit provisioning");
        assert!(canon.join(".wright/cicd.provisioned").is_file());
        assert!(canon.join(".wright/cicd.db").is_file());
        assert!(canon.join(".wright/cicd.anchor").is_file());
        persist_run_snapshot(&canon, &snap).expect("persist after provisioning");
        assert_eq!(list_persisted_runs(&canon, 10).expect("list").len(), 1);

        // Marker deletion fails closed for reads and writes and never recreates the marker.
        fs::remove_file(canon.join(".wright/cicd.provisioned")).unwrap();
        let err = list_persisted_runs(&canon, 10).expect_err("missing marker must fail");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        let err = persist_run_snapshot(&canon, &sample_run(&canon, "run-nomarker"))
            .expect_err("write with missing marker must fail");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        assert!(!canon.join(".wright/cicd.provisioned").exists());

        // Missing db+anchor with marker present fails closed and never bootstraps a new db.
        provision_cicd_store(&canon).expect("re-provision marker");
        let _ = fs::remove_file(canon.join(".wright/cicd.db"));
        let _ = fs::remove_file(canon.join(".wright/cicd.anchor"));
        let err = list_persisted_runs(&canon, 10)
            .expect_err("missing db/anchor with marker must fail closed");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        assert!(
            !canon.join(".wright/cicd.db").exists(),
            "runtime read must never recreate genesis cicd.db"
        );
        let err = with_cicd_write(&canon, |_| Ok(()))
            .expect_err("runtime write must never recreate genesis cicd.db");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        assert!(!canon.join(".wright/cicd.db").exists());
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn legacy_cicd_db_without_anchor_requires_explicit_provisioning() {
        use std::os::unix::fs::MetadataExt;

        let ws = scratch();
        let canon = fs::canonicalize(&ws).unwrap();
        seed_run_and_release(&canon);
        let wright_dir = canon.join(".wright");
        let db_path = wright_dir.join("cicd.db");
        let anchor_path = wright_dir.join("cicd.anchor");
        assert!(wright_dir.join(CICD_PROVISION_MARKER).is_file());
        assert_eq!(fs::read(&anchor_path).unwrap().len(), 64);
        fs::remove_file(&anchor_path).unwrap();

        // Runtime reads and writes must fail closed while the anchor is missing.
        for (label, result) in [
            ("read runs", list_persisted_runs(&canon, 10).map(|_| ())),
            ("read releases", list_persisted_releases(&canon).map(|_| ())),
            (
                "persist",
                persist_run_snapshot(&canon, &sample_run(&canon, "run-runtime")).map(|_| ()),
            ),
            ("direct write", with_cicd_write(&canon, |_| Ok(()))),
        ] {
            let err = result.expect_err(label);
            assert_eq!(err.code, "INTEGRITY_ERROR", "{label}: {err:?}");
        }
        let err = open_cicd_db(&canon)
            .map(|_| ())
            .expect_err("verified runtime open must fail closed");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        assert!(
            !anchor_path.exists(),
            "runtime paths must never adopt or publish an anchor"
        );
        assert!(db_path.is_file());

        // Explicit provisioning adopts the existing db without replacing it.
        provision_cicd_store(&canon).expect("explicit provisioning adopts legacy db");
        let adopted_anchor = fs::read(&anchor_path).expect("adopted anchor");
        assert_eq!(adopted_anchor.len(), 64);
        let anchor_meta = fs::symlink_metadata(&anchor_path).unwrap();
        assert_eq!(anchor_meta.mode() & 0o7777, 0o600);
        assert_eq!(anchor_meta.nlink(), 1);
        let runs = list_persisted_runs(&canon, 10).expect("rows readable after adoption");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].run_id, "run1");
        assert_eq!(runs[0].release_id, "rel-test-1");
        assert_eq!(
            list_persisted_releases(&canon)
                .expect("release readable after adoption")
                .len(),
            1
        );

        // Subsequent provisioning on the valid store is idempotent.
        provision_cicd_store(&canon).expect("idempotent provisioning");
        assert_eq!(fs::read(&anchor_path).unwrap(), adopted_anchor);

        // Verified writes keep working and rotate the anchor via transitions.
        persist_run_snapshot(&canon, &sample_run(&canon, "run2")).expect("post-adoption write");
        let rotated = fs::read(&anchor_path).unwrap();
        assert_eq!(rotated.len(), 64);
        assert_ne!(rotated, adopted_anchor);
        assert_eq!(
            list_persisted_runs(&canon, 10)
                .expect("rows readable after post-adoption write")
                .len(),
            2
        );
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn legacy_cicd_adoption_refuses_corrupt_db_without_publishing_anchor() {
        let ws = scratch();
        let canon = fs::canonicalize(&ws).unwrap();
        provision_cicd_store(&canon).expect("initial provision");
        let wright_dir = canon.join(".wright");
        let db_path = wright_dir.join("cicd.db");
        let anchor_path = wright_dir.join("cicd.anchor");
        fs::remove_file(&anchor_path).unwrap();
        for side in ["cicd.db-wal", "cicd.db-shm"] {
            let _ = fs::remove_file(wright_dir.join(side));
        }
        let corrupt = b"not a sqlite database: corrupted legacy cicd ledger".to_vec();
        fs::write(&db_path, &corrupt).expect("corrupt legacy db");

        let err = provision_cicd_store(&canon).expect_err("corrupt db must be refused");
        assert!(
            err.code == "INTEGRITY_ERROR" || err.code == "IO_ERROR",
            "unexpected corrupt-db rejection: {err:?}"
        );
        assert!(
            !anchor_path.exists(),
            "corrupt db must not receive a published anchor"
        );
        assert_eq!(
            fs::read(&db_path).unwrap(),
            corrupt,
            "corrupt db must never be rewritten during adoption"
        );
        let err = list_persisted_runs(&canon, 10).expect_err("runtime corrupt db fails closed");
        assert!(
            err.code == "INTEGRITY_ERROR" || err.code == "IO_ERROR",
            "unexpected runtime rejection: {err:?}"
        );
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn legacy_cicd_adoption_refuses_existing_invalid_or_orphan_anchor() {
        // Invalid existing anchor is refused and never overwritten.
        let ws = scratch();
        let canon = fs::canonicalize(&ws).unwrap();
        seed_run_and_release(&canon);
        let wright_dir = canon.join(".wright");
        let anchor_path = wright_dir.join("cicd.anchor");
        let invalid_anchor = vec![b'0'; 64];
        fs::write(&anchor_path, &invalid_anchor).unwrap();
        let err = provision_cicd_store(&canon).expect_err("invalid anchor must be refused");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        assert_eq!(
            fs::read(&anchor_path).unwrap(),
            invalid_anchor,
            "invalid existing anchor must never be overwritten"
        );
        assert_eq!(
            list_persisted_runs(&canon, 10)
                .expect_err("invalid anchor fails closed")
                .code,
            "INTEGRITY_ERROR"
        );

        // Orphan anchor without db is also refused by explicit provisioning.
        let ws2 = scratch();
        let canon2 = fs::canonicalize(&ws2).unwrap();
        seed_run_and_release(&canon2);
        let wright_dir2 = canon2.join(".wright");
        let anchor_path2 = wright_dir2.join("cicd.anchor");
        let db_path2 = wright_dir2.join("cicd.db");
        let orphan_anchor = fs::read(&anchor_path2).unwrap();
        fs::remove_file(&db_path2).unwrap();
        let err = provision_cicd_store(&canon2).expect_err("orphan anchor must be refused");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        assert_eq!(fs::read(&anchor_path2).unwrap(), orphan_anchor);
        assert!(
            !db_path2.exists(),
            "orphan-anchor provisioning must not create cicd.db"
        );

        let _ = fs::remove_dir_all(&ws);
        let _ = fs::remove_dir_all(&ws2);
    }

    #[test]
    fn thermal_concurrency_cap_boundaries_and_unavailable_fail_closed() {
        assert!((thermal_clamp_threshold_c() - 84.0).abs() < 1e-9);
        for (temp, expected_cap) in [(83.999, 2usize), (84.0, 1), (87.999, 1), (88.0, 1)] {
            let reading = apply_thermal_max_c(Some(temp));
            assert_eq!(reading.concurrency_cap, expected_cap, "temp={temp}");
            match reading.thermal_state {
                SensorState::Available(v) => assert!((v - temp).abs() < 1e-9, "v={v}"),
                SensorState::Unavailable => panic!("expected available sensor"),
            }
            let (cap, value) = thermal_cap_from_sensor(2, SensorState::Available(temp), false);
            assert_eq!(cap, expected_cap, "helper temp={temp}");
            assert!(value.is_some_and(|v| (v - temp).abs() < 1e-9));
        }
        let missing = apply_thermal_max_c(None);
        assert_eq!(missing.concurrency_cap, 0);
        assert_eq!(missing.thermal_state, SensorState::Unavailable);

        let ws = scratch();
        let missing_dir = ws.join("hwmon-missing");
        let reading = read_thermal_concurrency_cap_from(&missing_dir);
        assert_eq!(reading.concurrency_cap, 0);
        assert_eq!(reading.thermal_state, SensorState::Unavailable);

        let hw = ws.join("hwmon");
        fs::create_dir_all(hw.join("hwmon0")).unwrap();
        fs::write(hw.join("hwmon0/temp1_input"), "200000\n").unwrap();
        let reading = read_thermal_concurrency_cap_from(&hw);
        assert_eq!(reading.concurrency_cap, 0, "out-of-range sensor must fail closed");
        assert_eq!(reading.thermal_state, SensorState::Unavailable);
        fs::write(hw.join("hwmon0/temp1_input"), "83999\n").unwrap();
        let reading = read_thermal_concurrency_cap_from(&hw);
        assert_eq!(reading.concurrency_cap, 2);
        assert!(reading.thermal_state.is_available());
        fs::write(hw.join("hwmon0/temp1_input"), "84000\n").unwrap();
        let reading = read_thermal_concurrency_cap_from(&hw);
        assert_eq!(reading.concurrency_cap, 1);
        assert!(reading.thermal_state.is_available());

        // Lease snapshot coercion guard: 0 stays 0 and NaN sentinel is never exposed.
        assert_eq!(
            thermal_cap_from_sensor(0, SensorState::Available(50.0), false),
            (0, Some(50.0))
        );
        assert_eq!(
            thermal_cap_from_sensor(2, SensorState::Unavailable, true),
            (0, None)
        );
        assert_eq!(
            thermal_cap_from_sensor(2, SensorState::Available(f64::NAN), false),
            (0, None)
        );
        assert_eq!(
            thermal_cap_from_sensor(2, SensorState::Available(50.0), true),
            (0, Some(50.0))
        );
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn premise_gate_oversized_and_unreadable_files_are_explicit_violations() {
        let ws = scratch();
        let canon = fs::canonicalize(&ws).unwrap();
        provision_cicd_store(&canon).expect("provision");
        let big = canon.join("oversized_forbidden.rs");
        let mut content = String::with_capacity(2 * 1024 * 1024 + 128);
        content.push_str("fn ivory() -> usize { 1 }\n");
        while content.len() <= 2 * 1024 * 1024 + 64 {
            content.push_str("// premise padding line for oversized scan test\n");
        }
        content.push_str("// tail must never be silently skipped\n");
        fs::write(&big, content).unwrap();
        let (ok, log, err) =
            execute_verify_premise_stage(&canon, &crate::default_premise_rules());
        assert!(!ok, "oversized file must fail premise gate");
        assert!(log.contains("PREMISE_FILE_TOO_LARGE"), "log={log}");
        assert!(err.contains("PREMISE_GATE_FAILED"), "err={err}");
        fs::remove_file(&big).unwrap();

        // Scanner-skipped oversized files (>16 MiB shared scan cap) must be
        // explicit premise violations, not silently ignored.
        let sparse = canon.join("sparse_forbidden.rs");
        {
            let f = fs::File::create(&sparse).unwrap();
            f.set_len(16 * 1024 * 1024 + 1).unwrap();
        }
        let (ok, log, err) =
            execute_verify_premise_stage(&canon, &crate::default_premise_rules());
        assert!(!ok, "scanner-skipped oversized file must fail premise gate");
        assert!(
            log.contains("PREMISE_SCAN_SKIPPED_OVERSIZED"),
            "log={log}"
        );
        assert!(err.contains("PREMISE_GATE_FAILED"), "err={err}");
        fs::remove_file(&sparse).unwrap();

        // Scanner-skipped symlink/cycle paths must also be explicit violations.
        let real = canon.join("real_target.rs");
        fs::write(&real, "fn ok() -> usize { 1 }\n").unwrap();
        std::os::unix::fs::symlink("real_target.rs", canon.join("linked.rs")).unwrap();
        let (ok, log, _) =
            execute_verify_premise_stage(&canon, &crate::default_premise_rules());
        assert!(!ok, "scanner-skipped symlink must fail premise gate");
        assert!(
            log.contains("PREMISE_SCAN_SKIPPED_SYMLINK_OR_CYCLE"),
            "log={log}"
        );
        fs::remove_file(canon.join("linked.rs")).unwrap();
        fs::remove_file(&real).unwrap();

        let locked = canon.join("locked.rs");
        fs::write(&locked, "fn ivory() -> usize { 1 }\n").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::File::open(&locked).is_err() {
            let (ok, log, _) =
                execute_verify_premise_stage(&canon, &crate::default_premise_rules());
            assert!(!ok, "unreadable file must fail premise gate");
            assert!(log.contains("PREMISE_READ_FAILED"), "log={log}");
        }
        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o600));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn forged_pq_receipt_keypair_is_rejected_by_pinned_authority() {
        let run_id = "run_forge";
        let dag = "d".repeat(64);
        let git = "a".repeat(40);
        let bundle = "b".repeat(64);
        let expected_root = cicd_release_pq_root(run_id, &dag, &git, &bundle);
        let forged = PqTrustAuthority::ephemeral().expect("ephemeral forged authority");
        let receipt = forged
            .sign_domain_root(PQ_DOMAIN_CICD_RELEASE, &expected_root)
            .expect("forge sign");
        let prov_json = format!(
            "{{\"pq_receipt\":{{\"alg\":\"{}\",\"domain\":\"{}\",\"root\":\"{}\",\"signature_hex\":\"{}\",\"public_fingerprint\":\"{}\",\"public_pem\":\"{}\"}}}}",
            json_escape(&receipt.alg),
            json_escape(&receipt.domain),
            json_escape(&receipt.root),
            json_escape(&receipt.signature_hex),
            json_escape(&receipt.public_fingerprint),
            json_escape(&receipt.public_pem),
        );
        let val = JsonParser::parse(&prov_json).expect("parse forged provenance");
        let err = verify_provenance_pq_receipt(&val, run_id, &dag, &git, &bundle, true)
            .expect_err("forged keypair receipt must not verify against pinned authority");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        assert!(
            err.message.contains("pinned"),
            "expected pinned-authority rejection, got {err:?}"
        );
    }

    #[test]
    fn transactional_swap_restores_current_symlink_on_ledger_failure() {
        let ws = scratch();
        let canon = fs::canonicalize(&ws).unwrap();
        provision_cicd_store(&canon).expect("provision");
        let ws_str = canon.to_string_lossy().into_owned();
        let deploy = canon.join(".wright/releases");
        fs::create_dir_all(&deploy).unwrap();
        fs::create_dir(deploy.join("rel_old")).unwrap();
        atomic_swap_symlink(&deploy, "current", "rel_old").expect("initial symlink");
        assert_eq!(
            read_current_release_symlink(&canon).as_deref(),
            Some("rel_old")
        );

        let mut compensated = 0usize;
        let marker_path = release_swap_intent_path(&deploy);
        let err = swap_with_transactional_ledger(
            &deploy,
            "rel_new",
            "deploy",
            "",
            || Ok(()),
            || Ok(()),
            || {
                assert!(
                    marker_path.exists(),
                    "durable swap intent marker must be persisted before finalize"
                );
                Err(CiError::new("IO_ERROR", "forced ledger finalize failure"))
            },
            || {
                compensated += 1;
                Ok(())
            },
        )
        .expect_err("finalize failure must fail deploy");
        assert_eq!(err.code, "IO_ERROR");
        assert_eq!(compensated, 1);
        assert_eq!(
            read_current_release_symlink(&canon).as_deref(),
            Some("rel_old"),
            "failed finalize must restore previous releases/current"
        );
        assert!(
            !marker_path.exists(),
            "successful restore+compensation must clear swap intent marker"
        );

        let mut compensated_pending = 0usize;
        let err = swap_with_transactional_ledger(
            &deploy,
            "rel_never",
            "deploy",
            "",
            || Ok(()),
            || Err(CiError::new("INTEGRITY_ERROR", "forced pending failure")),
            || Ok(()),
            || {
                compensated_pending += 1;
                Ok(())
            },
        )
        .expect_err("pending failure must fail before swap");
        assert_eq!(err.code, "INTEGRITY_ERROR");
        assert_eq!(compensated_pending, 0);
        assert_eq!(
            read_current_release_symlink(&canon).as_deref(),
            Some("rel_old")
        );

        {
            let raw = Connection::open(canon.join(".wright/cicd.db")).unwrap();
            raw.execute(
                "INSERT INTO premise_baselines VALUES ('x','y','z','c',1)",
                [],
            )
            .unwrap();
        }
        let err = swap_with_transactional_ledger(
            &deploy,
            "rel_tampered",
            "deploy",
            "",
            || Ok(()),
            || {
                register_pending_release(
                    &canon,
                    "rel_tampered",
                    &ws_str,
                    "run-x",
                    "b",
                    "/x",
                    0,
                    "a",
                    1,
                    "",
                    "",
                )
            },
            || Ok(()),
            || {
                compensated += 100;
                Ok(())
            },
        )
        .expect_err("tampered ledger must block pending registration before swap");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        assert_eq!(compensated, 1, "pending failure must not call compensation");
        assert_eq!(
            read_current_release_symlink(&canon).as_deref(),
            Some("rel_old")
        );
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn salvage_reconciles_crashed_swap_marker_and_fails_closed_on_mismatch() {
        let ws = scratch();
        let canon = fs::canonicalize(&ws).unwrap();
        provision_cicd_store(&canon).expect("provision");
        let ws_str = canon.to_string_lossy().into_owned();
        let deploy = canon.join(".wright/releases");
        fs::create_dir_all(&deploy).unwrap();
        fs::create_dir(deploy.join("rel_old")).unwrap();
        fs::create_dir(deploy.join("rel_new")).unwrap();
        atomic_swap_symlink(&deploy, "current", "rel_old").expect("initial symlink");

        with_cicd_write(&canon, |conn| {
            conn.execute(
                "INSERT INTO cicd_releases
                 (release_id, workspace_root, run_id, status, bundle_hash, provenance_path,
                  artifacts_count, actor_id, created_epoch_ms, pq_public_fingerprint, pq_signature_hex)
                 VALUES ('rel_new',?1,'run-x','PENDING','b','/x',0,'a',1,'','')",
                params![&ws_str],
            )
            .map_err(|e| CiError::new("IO_ERROR", format!("seed pending release failed: {e}")))?;
            Ok(())
        })
        .expect("seed pending release");

        let marker = release_swap_intent_path(&deploy);
        write_release_swap_intent(
            &deploy,
            &ReleaseSwapIntent {
                operation: "deploy".to_string(),
                target_release: "rel_new".to_string(),
                previous_target: Some("rel_old".to_string()),
                prior_status: String::new(),
            },
        )
        .expect("write marker");
        // Simulate crash after symlink swap but before ledger finalize.
        atomic_swap_symlink(&deploy, "current", "rel_new").expect("simulated swapped current");
        assert!(marker.exists());
        {
            let _lock = acquire_release_swap_lock(&deploy).expect("lock");
            reconcile_pending_release_swap(&canon, &ws_str, &deploy)
                .expect("crash window must reconcile");
        }
        assert_eq!(
            read_current_release_symlink(&canon).as_deref(),
            Some("rel_old"),
            "reconciliation must restore prior symlink"
        );
        assert_eq!(
            query_release_status(&canon, &ws_str, "rel_new").unwrap(),
            "FAILED",
            "reconciliation must compensate PENDING ledger row"
        );
        assert!(!marker.exists(), "marker must be cleared after recovery");

        // Mismatch: marker says swap to rel_new but ledger says ACTIVE while
        // releases/current still points at rel_old -> must fail closed.
        with_cicd_write(&canon, |conn| {
            conn.execute(
                "UPDATE cicd_releases SET status='ACTIVE' WHERE release_id='rel_new'",
                [],
            )
            .map_err(|e| CiError::new("IO_ERROR", format!("set active failed: {e}")))?;
            Ok(())
        })
        .expect("set active");
        write_release_swap_intent(
            &deploy,
            &ReleaseSwapIntent {
                operation: "deploy".to_string(),
                target_release: "rel_new".to_string(),
                previous_target: Some("rel_old".to_string()),
                prior_status: String::new(),
            },
        )
        .expect("rewrite marker");
        let err = reconcile_pending_release_swap(&canon, &ws_str, &deploy)
            .expect_err("divergent marker/ledger/symlink must fail closed");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        assert!(
            marker.exists(),
            "unreconciled mismatch must leave marker detectable"
        );
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn build_env_concurrency_cap_rejects_zero_and_bounds_positive_values() {
        let err = bounded_build_env_concurrency(0)
            .expect_err("zero thermal cap must never export CARGO_BUILD_JOBS/GOMAXPROCS=0");
        assert_eq!(err.code, "THERMAL_SENSOR_UNAVAILABLE", "{err:?}");
        for (cap, expected) in [(1usize, 1usize), (2, 2), (3, 2), (usize::MAX, 2)] {
            assert_eq!(
                bounded_build_env_concurrency(cap).unwrap(),
                expected,
                "cap={cap}"
            );
        }
    }

    #[test]
    fn run_persist_failure_blocks_passed_terminal_state() {
        let ws = scratch();
        let canon = fs::canonicalize(&ws).unwrap();
        provision_cicd_store(&canon).expect("provision");
        let sup = Arc::new(JobSupervisor::new(canon.join("sup_persist.db"), [0u8; 32]).unwrap());
        let mgr = Arc::new(CiCdManager::new(
            Arc::clone(&sup),
            crate::default_premise_rules(),
        ));
        let (canon_root, spec, handle) = mgr
            .prepare_run(&canon, None, false, "tester", RdeTier::Tier3Commit)
            .expect("prepare run persists RUNNING snapshot");
        {
            let raw = Connection::open(canon_root.join(".wright/cicd.db")).unwrap();
            raw.execute("UPDATE cicd_runs SET status='PASSED'", [])
                .unwrap();
        }
        let err = mgr
            .execute_dag_blocking(&canon_root, &spec, RdeTier::Tier3Commit, &handle)
            .expect_err("tampered ledger must fail terminal publish");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        let snap = handle.snapshot.lock().unwrap().clone();
        assert_ne!(snap.status, "PASSED");
        assert_eq!(snap.status, "FAILED");
        assert!(!snap.ledger_error.is_empty(), "structured ledger error required");
        assert!(
            snap.stages.iter().all(|s| s.status != "PASSED"),
            "no stage may publish PASSED after ledger failure: {:?}",
            snap.stages
        );
        let err = mgr
            .run_sync(&canon, None, false, "tester", RdeTier::Tier3Commit)
            .expect_err("run_sync on tampered store must return structured error");
        assert_eq!(err.code, "INTEGRITY_ERROR", "{err:?}");
        sup.shutdown_all();
        let _ = fs::remove_dir_all(&ws);
    }
}
