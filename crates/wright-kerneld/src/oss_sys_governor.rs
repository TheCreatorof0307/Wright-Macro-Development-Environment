//! Real OS Resource & Cgroup v2 Governor (OSS v5.0).
//!
//! Direct Linux procfs/sysfs introspection (RAM, per-core CPU MHz, hwmon thermals, delegated
//! cgroup v2 controllers, live process table) plus non-disruptive OS enforcement through
//! `/usr/bin/renice`, `/usr/bin/ionice`, and transient `systemd-run --user --scope` cgroup
//! slices. Protected Lane A processes always fail closed with `ERR_PROTECTED_PROCESS`.

use crate::vcs::blake3_hex;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const TOP_N_MAX: usize = 32;
const CMDLINE_EXCERPT_MAX: usize = 96;
const COMM_MAX: usize = 64;
const STREAM_EXCERPT_MAX: usize = 240;
const THERMAL_FALLBACK_MILLIC: i32 = 85_000;
const THERMAL_PLAUSIBLE_MAX_MILLIC: i32 = 150_000;

const RENICE_BIN: &str = "/usr/bin/renice";
const IONICE_BIN: &str = "/usr/bin/ionice";
const SYSTEMD_RUN_BIN: &str = "/usr/bin/systemd-run";
const TRUE_BIN: &str = "/usr/bin/true";

/// Permanent Lane A protection: pid bounds, self, other users, and critical daemons.
/// Matching is a case-insensitive prefix test so `tensa-s`, `konektikad`, `kwin_wayland`,
/// `systemd-journald`, and friends all stay protected (fail closed on over-match).
const PROTECTED_COMM_PREFIXES: &[&str] = &[
    "systemd",
    "kwin",
    "plasmashell",
    "wright-kerneld",
    "wright-ui",
    "tensa",
    "nii-",
    "konektika",
    "bound",
    "postgres",
    "valkey",
    "redis",
    "crowdsec",
    "dbus",
    "pipewire",
    "wireplumber",
    "sshd",
    "xwayland",
    "init",
];

/// Fail-closed governor error carrying a stable machine code and a human message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysGovernorError {
    pub code: String,
    pub message: String,
}

impl SysGovernorError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for SysGovernorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for SysGovernorError {}

/// One live process sample captured from `/proc/<pid>/{stat,status,cmdline}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessSysSample {
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    pub cmdline_excerpt: String,
    pub rss_kib: u64,
    pub cpu_ticks: u64,
    pub nice: i32,
    pub lane_class: String,
    pub throttled_eligible: bool,
}

/// Full live host telemetry snapshot with a deterministic 64-hex BLAKE3 digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysTelemetrySnapshot {
    pub mem_total_kib: u64,
    pub mem_available_kib: u64,
    pub swap_total_kib: u64,
    pub swap_free_kib: u64,
    pub cpu_count: usize,
    pub cpu_avg_mhz: u64,
    pub cpu_mhz_per_core: Vec<u64>,
    pub thermal_peak_millic: i32,
    pub cgroup_controllers: Vec<String>,
    pub top_processes: Vec<ProcessSysSample>,
    pub self_uid: u32,
    pub snapshot_blake3: String,
}

/// Kernel-verified receipt proving `renice`/`ionice` were applied to a background process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysThrottleReceipt {
    pub pid: u32,
    pub comm: String,
    pub previous_nice: i32,
    pub applied_nice: i32,
    pub idle_io_applied: bool,
    pub cgroup_controllers: Vec<String>,
    pub receipt_blake3: String,
}

/// Receipt proving a real transient cgroup v2 scope ran a command to completion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupProbeReceipt {
    pub unit: String,
    pub cpu_quota_pct: u32,
    pub memory_high_mib: u32,
    pub exit_code: i32,
    pub cgroup_controllers: Vec<String>,
    pub receipt_blake3: String,
}

fn push_framed(buf: &mut Vec<u8>, part: &str) {
    buf.extend_from_slice(&(part.len() as u64).to_le_bytes());
    buf.extend_from_slice(part.as_bytes());
}

fn proc_read_error(path: &str, err: &std::io::Error) -> SysGovernorError {
    SysGovernorError::new("ERR_PROC_READ", format!("cannot read {path}: {err}"))
}

fn malformed_stat(path: &str) -> SysGovernorError {
    SysGovernorError::new(
        "ERR_PROC_READ",
        format!("malformed /proc stat record at {path}"),
    )
}

fn sanitize_excerpt(raw: &str, cap: usize) -> String {
    let mut out = String::with_capacity(cap);
    let mut last_space = false;
    for ch in raw.chars() {
        if out.len() >= cap {
            break;
        }
        let mapped = if ch.is_ascii_graphic() { ch } else { ' ' };
        if mapped == ' ' {
            if last_space || out.is_empty() {
                continue;
            }
            last_space = true;
        } else {
            last_space = false;
        }
        out.push(mapped);
    }
    out.trim_end().to_string()
}

struct ProcStat {
    comm: String,
    cpu_ticks: u64,
    nice: i32,
}

fn read_proc_stat(pid: u32) -> Result<ProcStat, SysGovernorError> {
    let path = format!("/proc/{pid}/stat");
    let raw = fs::read_to_string(&path).map_err(|e| proc_read_error(&path, &e))?;
    let open = raw.find('(').ok_or_else(|| malformed_stat(&path))?;
    let close = raw.rfind(')').ok_or_else(|| malformed_stat(&path))?;
    if close <= open {
        return Err(malformed_stat(&path));
    }
    let comm = raw[open + 1..close].to_string();
    let rest: Vec<&str> = raw[close + 1..].split_whitespace().collect();
    // Field N of /proc/<pid>/stat lives at index N-3 after the `(comm)` field.
    let field = |idx: usize| rest.get(idx).and_then(|v| v.parse::<u64>().ok());
    let utime = field(11).ok_or_else(|| malformed_stat(&path))?;
    let stime = field(12).ok_or_else(|| malformed_stat(&path))?;
    let nice = rest
        .get(16)
        .and_then(|v| v.parse::<i32>().ok())
        .ok_or_else(|| malformed_stat(&path))?;
    Ok(ProcStat {
        comm,
        cpu_ticks: utime.saturating_add(stime),
        nice,
    })
}

/// Returns `(real_uid, rss_kib)` from `/proc/<pid>/status`.
fn read_proc_status(pid: u32) -> Result<(u32, u64), SysGovernorError> {
    let path = format!("/proc/{pid}/status");
    let raw = fs::read_to_string(&path).map_err(|e| proc_read_error(&path, &e))?;
    let mut uid: Option<u32> = None;
    let mut rss_kib = 0u64;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u32>().ok());
        } else if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss_kib = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    let uid = uid.ok_or_else(|| {
        SysGovernorError::new("ERR_PROC_READ", format!("missing Uid field in {path}"))
    })?;
    Ok((uid, rss_kib))
}

fn read_cmdline_excerpt(pid: u32, comm: &str) -> String {
    let path = format!("/proc/{pid}/cmdline");
    let Ok(raw) = fs::read(&path) else {
        return sanitize_excerpt(comm, CMDLINE_EXCERPT_MAX);
    };
    let text = String::from_utf8_lossy(&raw).replace('\0', " ");
    let excerpt = sanitize_excerpt(&text, CMDLINE_EXCERPT_MAX);
    if excerpt.is_empty() {
        sanitize_excerpt(comm, CMDLINE_EXCERPT_MAX)
    } else {
        excerpt
    }
}

/// Hard protected-process allowlist. Protected processes are never throttle eligible and any
/// throttle request targeting them must fail closed with `ERR_PROTECTED_PROCESS`.
pub fn is_protected_process(pid: u32, uid: u32, self_uid: u32, comm: &str) -> bool {
    if pid <= 2 || pid == std::process::id() || uid != self_uid {
        return true;
    }
    let name = comm.trim().to_ascii_lowercase();
    if name.is_empty() {
        return false;
    }
    PROTECTED_COMM_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn classify_lane(protected: bool, nice: i32) -> &'static str {
    if protected {
        "LANE_A_PROTECTED"
    } else if nice < 0 {
        "SYSTEM_CRITICAL"
    } else {
        "USER_BACKGROUND"
    }
}

fn pressure_score(sample: &ProcessSysSample) -> u64 {
    sample.rss_kib.saturating_add(sample.cpu_ticks)
}

fn sample_process(pid: u32, self_uid: u32) -> Option<ProcessSysSample> {
    let stat = read_proc_stat(pid).ok()?;
    let (uid, rss_kib) = read_proc_status(pid).ok()?;
    let protected = is_protected_process(pid, uid, self_uid, &stat.comm);
    Some(ProcessSysSample {
        pid,
        uid,
        comm: sanitize_excerpt(&stat.comm, COMM_MAX),
        cmdline_excerpt: read_cmdline_excerpt(pid, &stat.comm),
        rss_kib,
        cpu_ticks: stat.cpu_ticks,
        nice: stat.nice,
        lane_class: classify_lane(protected, stat.nice).to_string(),
        throttled_eligible: !protected,
    })
}

fn scan_processes(self_uid: u32) -> Vec<ProcessSysSample> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if let Some(sample) = sample_process(pid, self_uid) {
            out.push(sample);
        }
    }
    out
}

fn read_meminfo() -> Result<(u64, u64, u64, u64), SysGovernorError> {
    let path = "/proc/meminfo";
    let raw = fs::read_to_string(path).map_err(|e| proc_read_error(path, &e))?;
    let mut total_kib: Option<u64> = None;
    let mut available_kib: Option<u64> = None;
    let mut swap_total_kib = 0u64;
    let mut swap_free_kib = 0u64;
    for line in raw.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let value = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        match key {
            "MemTotal" => total_kib = Some(value),
            "MemAvailable" => available_kib = Some(value),
            "SwapTotal" => swap_total_kib = value,
            "SwapFree" => swap_free_kib = value,
            _ => {}
        }
    }
    let total_kib = total_kib.ok_or_else(|| {
        SysGovernorError::new("ERR_PROC_READ", "MemTotal missing from /proc/meminfo")
    })?;
    if total_kib == 0 {
        return Err(SysGovernorError::new(
            "ERR_PROC_READ",
            "MemTotal is zero in /proc/meminfo",
        ));
    }
    // MemAvailable is kernel-provided on every supported kernel; a missing field is read as
    // "nothing known available" so a governor never over-commits on absent evidence.
    Ok((
        total_kib,
        available_kib.unwrap_or(0),
        swap_total_kib,
        swap_free_kib,
    ))
}

/// Returns `(online_cpu_count, per-core MHz, average MHz)` from cpufreq sysfs.
fn read_cpu_mhz() -> (usize, Vec<u64>, u64) {
    let mut cpu_dirs: Vec<(u32, PathBuf)> = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/devices/system/cpu") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(index) = name
                .to_str()
                .and_then(|n| n.strip_prefix("cpu"))
                .and_then(|n| n.parse::<u32>().ok())
            else {
                continue;
            };
            cpu_dirs.push((index, entry.path()));
        }
    }
    cpu_dirs.sort_by_key(|(index, _)| *index);
    let mut online = 0usize;
    let mut mhz = Vec::new();
    for (index, dir) in cpu_dirs {
        // cpu0 has no `online` file; any other core without one is treated as online.
        let is_online = if index == 0 {
            true
        } else {
            fs::read_to_string(dir.join("online"))
                .map(|raw| raw.trim() != "0")
                .unwrap_or(true)
        };
        if !is_online {
            continue;
        }
        online += 1;
        if let Ok(raw) = fs::read_to_string(dir.join("cpufreq/scaling_cur_freq"))
            && let Ok(khz) = raw.trim().parse::<u64>()
            && khz > 0
        {
            mhz.push(khz / 1000);
        }
    }
    let avg_mhz = if mhz.is_empty() {
        0
    } else {
        mhz.iter().copied().sum::<u64>() / mhz.len() as u64
    };
    (online, mhz, avg_mhz)
}

/// Peak readable hwmon `temp*_input` in millidegrees C, with a conservative warm fallback
/// when the host exposes no readable sensor (never silently report 0 = cool).
fn read_peak_thermal_millic() -> i32 {
    let mut peak = 0i32;
    if let Ok(entries) = fs::read_dir("/sys/class/hwmon") {
        for entry in entries.flatten() {
            let Ok(files) = fs::read_dir(entry.path()) else {
                continue;
            };
            for file in files.flatten() {
                let name = file.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if !name.starts_with("temp") || !name.ends_with("_input") {
                    continue;
                }
                if let Ok(raw) = fs::read_to_string(file.path())
                    && let Ok(value) = raw.trim().parse::<i32>()
                    && value > peak
                    && value < THERMAL_PLAUSIBLE_MAX_MILLIC
                {
                    peak = value;
                }
            }
        }
    }
    if peak > 0 {
        peak
    } else {
        THERMAL_FALLBACK_MILLIC
    }
}

/// Real delegated cgroup v2 controllers for `uid`: the user slice file first, then the
/// root hierarchy. An empty vector means no controller file was readable.
fn read_cgroup_controllers(uid: u32) -> Vec<String> {
    let user_slice = format!("/sys/fs/cgroup/user.slice/user-{uid}.slice/cgroup.controllers");
    for path in [user_slice, "/sys/fs/cgroup/cgroup.controllers".to_string()] {
        if let Ok(raw) = fs::read_to_string(&path) {
            let controllers: Vec<String> = raw.split_whitespace().map(str::to_string).collect();
            if !controllers.is_empty() {
                return controllers;
            }
        }
    }
    Vec::new()
}

fn compute_telemetry_digest(snapshot: &SysTelemetrySnapshot) -> String {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    buf.extend_from_slice(b"wright-oss-sys-governor-telemetry-v1\0");
    for value in [
        snapshot.mem_total_kib,
        snapshot.mem_available_kib,
        snapshot.swap_total_kib,
        snapshot.swap_free_kib,
        snapshot.cpu_count as u64,
        snapshot.cpu_avg_mhz,
        u64::from(snapshot.self_uid),
    ] {
        buf.extend_from_slice(&value.to_le_bytes());
    }
    buf.extend_from_slice(&snapshot.thermal_peak_millic.to_le_bytes());
    buf.extend_from_slice(&(snapshot.cpu_mhz_per_core.len() as u64).to_le_bytes());
    for mhz in &snapshot.cpu_mhz_per_core {
        buf.extend_from_slice(&mhz.to_le_bytes());
    }
    push_framed(&mut buf, "controllers");
    buf.extend_from_slice(&(snapshot.cgroup_controllers.len() as u64).to_le_bytes());
    for controller in &snapshot.cgroup_controllers {
        push_framed(&mut buf, controller);
    }
    push_framed(&mut buf, "processes");
    buf.extend_from_slice(&(snapshot.top_processes.len() as u64).to_le_bytes());
    for process in &snapshot.top_processes {
        buf.extend_from_slice(&process.pid.to_le_bytes());
        buf.extend_from_slice(&process.uid.to_le_bytes());
        buf.extend_from_slice(&process.rss_kib.to_le_bytes());
        buf.extend_from_slice(&process.cpu_ticks.to_le_bytes());
        buf.extend_from_slice(&process.nice.to_le_bytes());
        buf.push(u8::from(process.throttled_eligible));
        push_framed(&mut buf, &process.comm);
        push_framed(&mut buf, &process.cmdline_excerpt);
        push_framed(&mut buf, &process.lane_class);
    }
    blake3_hex(&buf)
}

fn compute_throttle_digest(receipt: &SysThrottleReceipt) -> String {
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    buf.extend_from_slice(b"wright-oss-sys-throttle-receipt-v1\0");
    buf.extend_from_slice(&receipt.pid.to_le_bytes());
    buf.extend_from_slice(&receipt.previous_nice.to_le_bytes());
    buf.extend_from_slice(&receipt.applied_nice.to_le_bytes());
    buf.push(u8::from(receipt.idle_io_applied));
    push_framed(&mut buf, &receipt.comm);
    buf.extend_from_slice(&(receipt.cgroup_controllers.len() as u64).to_le_bytes());
    for controller in &receipt.cgroup_controllers {
        push_framed(&mut buf, controller);
    }
    blake3_hex(&buf)
}

fn compute_cgroup_probe_digest(receipt: &CgroupProbeReceipt) -> String {
    let mut buf: Vec<u8> = Vec::with_capacity(256);
    buf.extend_from_slice(b"wright-oss-cgroup-probe-receipt-v1\0");
    push_framed(&mut buf, &receipt.unit);
    buf.extend_from_slice(&receipt.cpu_quota_pct.to_le_bytes());
    buf.extend_from_slice(&receipt.memory_high_mib.to_le_bytes());
    buf.extend_from_slice(&receipt.exit_code.to_le_bytes());
    buf.extend_from_slice(&(receipt.cgroup_controllers.len() as u64).to_le_bytes());
    for controller in &receipt.cgroup_controllers {
        push_framed(&mut buf, controller);
    }
    blake3_hex(&buf)
}

/// Captures live host RAM/swap, per-core CPU MHz, peak thermal, delegated cgroup v2
/// controllers, and the `top_n` (clamped 1..=32) highest-pressure processes ranked by
/// `RSS KiB + CPU ticks` with a deterministic pid tie-break.
pub fn capture_live_sys_telemetry(top_n: usize) -> Result<SysTelemetrySnapshot, SysGovernorError> {
    let top_n = top_n.clamp(1, TOP_N_MAX);
    let (mem_total_kib, mem_available_kib, swap_total_kib, swap_free_kib) = read_meminfo()?;
    let (cpu_count, cpu_mhz_per_core, cpu_avg_mhz) = read_cpu_mhz();
    let thermal_peak_millic = read_peak_thermal_millic();
    let self_uid = read_proc_status(std::process::id())?.0;
    let cgroup_controllers = read_cgroup_controllers(self_uid);
    let mut top_processes = scan_processes(self_uid);
    top_processes.sort_by(|a, b| {
        pressure_score(b)
            .cmp(&pressure_score(a))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    top_processes.truncate(top_n);

    let mut snapshot = SysTelemetrySnapshot {
        mem_total_kib,
        mem_available_kib,
        swap_total_kib,
        swap_free_kib,
        cpu_count,
        cpu_avg_mhz,
        cpu_mhz_per_core,
        thermal_peak_millic,
        cgroup_controllers,
        top_processes,
        self_uid,
        snapshot_blake3: String::new(),
    };
    snapshot.snapshot_blake3 = compute_telemetry_digest(&snapshot);
    Ok(snapshot)
}

fn run_checked(program: &str, args: &[String]) -> Result<(), SysGovernorError> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            SysGovernorError::new(
                "ERR_COMMAND_EXEC",
                format!("failed to execute {program}: {e}"),
            )
        })?;
    if !output.status.success() {
        let stderr = sanitize_excerpt(&String::from_utf8_lossy(&output.stderr), STREAM_EXCERPT_MAX);
        return Err(SysGovernorError::new(
            "ERR_ENFORCE_FAILED",
            format!("{program} exited with {:?}: {stderr}", output.status.code()),
        ));
    }
    Ok(())
}

/// Applies a real, non-disruptive background throttle: validates the nice band, refuses
/// protected processes, executes `/usr/bin/renice` plus optional idle-class `/usr/bin/ionice`,
/// and proves the kernel applied the value by reading `/proc/<pid>/stat` back.
pub fn enforce_background_throttle(
    pid: u32,
    nice_level: i32,
    idle_io: bool,
) -> Result<SysThrottleReceipt, SysGovernorError> {
    if !(1..=19).contains(&nice_level) {
        return Err(SysGovernorError::new(
            "ERR_INVALID_NICE",
            format!("nice_level {nice_level} outside the permitted background band 1..=19"),
        ));
    }
    let stat = read_proc_stat(pid)?;
    let (uid, _rss_kib) = read_proc_status(pid)?;
    let self_uid = read_proc_status(std::process::id())?.0;
    if is_protected_process(pid, uid, self_uid, &stat.comm) {
        return Err(SysGovernorError::new(
            "ERR_PROTECTED_PROCESS",
            format!(
                "refusing to throttle protected process pid={pid} comm='{}'",
                stat.comm
            ),
        ));
    }
    let pid_arg = pid.to_string();
    run_checked(
        RENICE_BIN,
        &[
            "-n".to_string(),
            nice_level.to_string(),
            "-p".to_string(),
            pid_arg.clone(),
        ],
    )?;
    if idle_io {
        run_checked(
            IONICE_BIN,
            &["-c".to_string(), "3".to_string(), "-p".to_string(), pid_arg],
        )?;
    }
    let applied = read_proc_stat(pid)?;
    if applied.nice != nice_level {
        return Err(SysGovernorError::new(
            "ERR_ENFORCE_FAILED",
            format!(
                "kernel did not apply nice {nice_level} to pid {pid}: read back {}",
                applied.nice
            ),
        ));
    }
    let mut receipt = SysThrottleReceipt {
        pid,
        comm: sanitize_excerpt(&stat.comm, COMM_MAX),
        previous_nice: stat.nice,
        applied_nice: applied.nice,
        idle_io_applied: idle_io,
        cgroup_controllers: read_cgroup_controllers(self_uid),
        receipt_blake3: String::new(),
    };
    receipt.receipt_blake3 = compute_throttle_digest(&receipt);
    Ok(receipt)
}

fn validate_unit_prefix(unit_prefix: &str) -> Result<(), SysGovernorError> {
    let valid = !unit_prefix.is_empty()
        && unit_prefix.len() <= 32
        && unit_prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if !valid {
        return Err(SysGovernorError::new(
            "ERR_UNIT_PREFIX",
            format!("unit prefix '{unit_prefix}' must match [a-zA-Z0-9_-]{{1,32}}"),
        ));
    }
    Ok(())
}

fn is_shell_metachar(c: char) -> bool {
    matches!(
        c,
        ';' | '&'
            | '|'
            | '$'
            | '`'
            | '\\'
            | '"'
            | '\''
            | '<'
            | '>'
            | '('
            | ')'
            | '{'
            | '}'
            | '['
            | ']'
            | '*'
            | '?'
            | '!'
            | '~'
            | '#'
    ) || c.is_control()
}

/// Builds the exact argv for a transient cgroup v2 scope:
/// `/usr/bin/systemd-run --user --scope --unit=<unit> -p CPUQuota=<N>% -p MemoryHigh=<M>M
/// -p TasksMax=<T> -- <program> <args...>` after strict bounds and metacharacter validation.
pub fn build_cgroup_v2_scope_args(
    unit_prefix: &str,
    cpu_quota_pct: u32,
    memory_high_mib: u32,
    tasks_max: u32,
    program: &str,
    args: &[String],
) -> Result<Vec<String>, SysGovernorError> {
    validate_unit_prefix(unit_prefix)?;
    if !(10..=200).contains(&cpu_quota_pct) {
        return Err(SysGovernorError::new(
            "ERR_CGROUP_CPU_QUOTA",
            format!("cpu_quota_pct {cpu_quota_pct} outside 10..=200"),
        ));
    }
    if !(64..=8192).contains(&memory_high_mib) {
        return Err(SysGovernorError::new(
            "ERR_CGROUP_MEMORY_HIGH",
            format!("memory_high_mib {memory_high_mib} outside 64..=8192"),
        ));
    }
    if !(8..=1024).contains(&tasks_max) {
        return Err(SysGovernorError::new(
            "ERR_CGROUP_TASKS_MAX",
            format!("tasks_max {tasks_max} outside 8..=1024"),
        ));
    }
    if !program.starts_with('/') || program.len() < 2 {
        return Err(SysGovernorError::new(
            "ERR_CGROUP_PROGRAM",
            format!("program '{program}' must be a non-empty absolute path"),
        ));
    }
    if program
        .chars()
        .any(|c| c.is_whitespace() || is_shell_metachar(c))
    {
        return Err(SysGovernorError::new(
            "ERR_CGROUP_PROGRAM",
            format!("program '{program}' contains whitespace or shell metacharacters"),
        ));
    }
    for arg in args {
        if arg.chars().any(is_shell_metachar) {
            return Err(SysGovernorError::new(
                "ERR_CGROUP_ARG",
                format!("argument rejected for shell metacharacter: '{arg}'"),
            ));
        }
    }
    let mut argv = vec![
        SYSTEMD_RUN_BIN.to_string(),
        "--user".to_string(),
        "--scope".to_string(),
        format!("--unit=wright-{unit_prefix}"),
        "-p".to_string(),
        format!("CPUQuota={cpu_quota_pct}%"),
        "-p".to_string(),
        format!("MemoryHigh={memory_high_mib}M"),
        "-p".to_string(),
        format!("TasksMax={tasks_max}"),
        "--".to_string(),
        program.to_string(),
    ];
    argv.extend(args.iter().cloned());
    Ok(argv)
}

/// Runs `/usr/bin/true` inside a real transient `systemd-run --user --scope` cgroup v2 slice
/// and proves exit code 0, i.e. live cgroup enforcement works on this host.
pub fn run_cgroup_scoped_probe(
    cpu_quota_pct: u32,
    memory_high_mib: u32,
) -> Result<CgroupProbeReceipt, SysGovernorError> {
    static PROBE_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let prefix = format!("probe-{}-{seq}", std::process::id());
    let argv =
        build_cgroup_v2_scope_args(&prefix, cpu_quota_pct, memory_high_mib, 16, TRUE_BIN, &[])?;
    let Some((program, rest)) = argv.split_first() else {
        return Err(SysGovernorError::new(
            "ERR_CGROUP_PROBE",
            "empty systemd-run argv",
        ));
    };
    let output = Command::new(program)
        .args(rest)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            SysGovernorError::new(
                "ERR_CGROUP_PROBE",
                format!("failed to execute {program}: {e}"),
            )
        })?;
    let exit_code = output.status.code().unwrap_or(-1);
    if !output.status.success() || exit_code != 0 {
        let stderr = sanitize_excerpt(&String::from_utf8_lossy(&output.stderr), STREAM_EXCERPT_MAX);
        return Err(SysGovernorError::new(
            "ERR_CGROUP_PROBE",
            format!("systemd-run scope probe exited {exit_code}: {stderr}"),
        ));
    }
    let unit = argv
        .iter()
        .find_map(|arg| arg.strip_prefix("--unit="))
        .map(str::to_string)
        .unwrap_or(prefix);
    let self_uid = read_proc_status(std::process::id())?.0;
    let mut receipt = CgroupProbeReceipt {
        unit,
        cpu_quota_pct,
        memory_high_mib,
        exit_code,
        cgroup_controllers: read_cgroup_controllers(self_uid),
        receipt_blake3: String::new(),
    };
    receipt.receipt_blake3 = compute_cgroup_probe_digest(&receipt);
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_hex_64(value: &str) -> bool {
        value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
    }

    #[test]
    fn t01_live_proc_sys_capture_is_real() {
        let snapshot = capture_live_sys_telemetry(8).expect("live capture");
        assert!(snapshot.mem_total_kib > 0);
        assert!(snapshot.mem_available_kib <= snapshot.mem_total_kib);
        assert!(!snapshot.top_processes.is_empty());
        assert!(snapshot.top_processes.len() <= 8);
        assert!(!snapshot.cgroup_controllers.is_empty());
        assert!(snapshot.thermal_peak_millic > 0);
        assert!(snapshot.cpu_count >= 1);
        assert!(is_hex_64(&snapshot.snapshot_blake3));
        for process in &snapshot.top_processes {
            assert!(process.cmdline_excerpt.len() <= CMDLINE_EXCERPT_MAX);
            assert!(process.cmdline_excerpt.is_ascii());
            assert!(process.pid > 0);
            assert!(
                process.lane_class == "LANE_A_PROTECTED"
                    || process.lane_class == "SYSTEM_CRITICAL"
                    || process.lane_class == "USER_BACKGROUND"
            );
            if process.lane_class == "LANE_A_PROTECTED" {
                assert!(!process.throttled_eligible);
            }
        }
        let self_sample = sample_process(std::process::id(), snapshot.self_uid).expect("self");
        assert_eq!(self_sample.pid, std::process::id());
        assert_eq!(self_sample.lane_class, "LANE_A_PROTECTED");
        assert!(!self_sample.throttled_eligible);

        let clamped_hi = capture_live_sys_telemetry(1000).expect("clamped capture");
        assert!(clamped_hi.top_processes.len() <= TOP_N_MAX);
        let clamped_lo = capture_live_sys_telemetry(0).expect("clamped capture");
        assert_eq!(clamped_lo.top_processes.len(), 1);
    }

    #[test]
    fn t02_protected_processes_fail_closed() {
        let self_uid = read_proc_status(std::process::id()).expect("self status").0;
        let other_uid = self_uid.wrapping_add(1);
        assert!(is_protected_process(1, 0, self_uid, "systemd"));
        assert!(is_protected_process(2, 0, self_uid, "kthreadd"));
        assert!(is_protected_process(
            std::process::id(),
            self_uid,
            self_uid,
            "any-worker"
        ));
        assert!(is_protected_process(
            424242,
            other_uid,
            self_uid,
            "other-user"
        ));
        for comm in [
            "wright-kerneld",
            "wright-ui",
            "tensa-s",
            "kwin_wayland",
            "plasmashell",
            "postgres",
            "konektikad",
            "systemd-journald",
            "bound-mcp",
            "Xwayland",
            "crowdsec",
        ] {
            assert!(
                is_protected_process(424242, self_uid, self_uid, comm),
                "expected protected: {comm}"
            );
        }
        assert!(!is_protected_process(
            424242,
            self_uid,
            self_uid,
            "wright-build-worker"
        ));
        for target in [1u32, std::process::id()] {
            let err = enforce_background_throttle(target, 10, false)
                .expect_err("protected throttle must fail closed");
            assert_eq!(err.code, "ERR_PROTECTED_PROCESS");
        }
    }

    #[test]
    fn t03_invalid_nice_levels_fail_closed() {
        for bad in [-1, 0, 20, i32::MAX, i32::MIN] {
            let err = enforce_background_throttle(std::process::id(), bad, false)
                .expect_err("invalid nice must be rejected");
            assert_eq!(err.code, "ERR_INVALID_NICE");
        }
    }

    #[test]
    fn t04_cgroup_scope_args_exact_and_bounded() {
        let args = build_cgroup_v2_scope_args("probe", 50, 256, 64, "/usr/bin/true", &[])
            .expect("scope args");
        let expected: Vec<String> = [
            "/usr/bin/systemd-run",
            "--user",
            "--scope",
            "--unit=wright-probe",
            "-p",
            "CPUQuota=50%",
            "-p",
            "MemoryHigh=256M",
            "-p",
            "TasksMax=64",
            "--",
            "/usr/bin/true",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert_eq!(args, expected);

        let with_args = build_cgroup_v2_scope_args(
            "probe-2",
            200,
            8192,
            1024,
            "/usr/bin/true",
            &["--quiet".to_string()],
        )
        .expect("scope args with passthrough");
        assert_eq!(with_args[3], "--unit=wright-probe-2");
        assert_eq!(with_args[5], "CPUQuota=200%");
        assert_eq!(with_args[7], "MemoryHigh=8192M");
        assert_eq!(with_args[9], "TasksMax=1024");
        assert_eq!(with_args.last().map(String::as_str), Some("--quiet"));

        assert!(build_cgroup_v2_scope_args("", 50, 256, 64, "/usr/bin/true", &[]).is_err());
        assert!(build_cgroup_v2_scope_args("bad unit", 50, 256, 64, "/usr/bin/true", &[]).is_err());
        let long_prefix = "a".repeat(33);
        assert!(
            build_cgroup_v2_scope_args(&long_prefix, 50, 256, 64, "/usr/bin/true", &[]).is_err()
        );
        assert!(build_cgroup_v2_scope_args("probe", 9, 256, 64, "/usr/bin/true", &[]).is_err());
        assert!(build_cgroup_v2_scope_args("probe", 201, 256, 64, "/usr/bin/true", &[]).is_err());
        assert!(build_cgroup_v2_scope_args("probe", 50, 63, 64, "/usr/bin/true", &[]).is_err());
        assert!(build_cgroup_v2_scope_args("probe", 50, 8193, 64, "/usr/bin/true", &[]).is_err());
        assert!(build_cgroup_v2_scope_args("probe", 50, 256, 7, "/usr/bin/true", &[]).is_err());
        assert!(build_cgroup_v2_scope_args("probe", 50, 256, 1025, "/usr/bin/true", &[]).is_err());
        assert!(build_cgroup_v2_scope_args("probe", 50, 256, 64, "usr/bin/true", &[]).is_err());
        assert!(
            build_cgroup_v2_scope_args("probe", 50, 256, 64, "/usr/bin/true; rm -rf /", &[])
                .is_err()
        );
        assert!(
            build_cgroup_v2_scope_args(
                "probe",
                50,
                256,
                64,
                "/usr/bin/true",
                &["$(id)".to_string()]
            )
            .is_err()
        );
        assert!(
            build_cgroup_v2_scope_args("probe", 50, 256, 64, "/usr/bin/true", &["a|b".to_string()])
                .is_err()
        );
    }

    #[test]
    fn t05_real_throttle_applies_nice_15_to_ephemeral_child() {
        let mut child = Command::new("/usr/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id();
        let before = read_proc_stat(pid).expect("stat before throttle").nice;
        let outcome = enforce_background_throttle(pid, 15, true);
        let _ = child.kill();
        let _ = child.wait();
        let receipt = outcome.expect("real throttle");
        assert_eq!(receipt.pid, pid);
        assert_eq!(receipt.previous_nice, before);
        assert_eq!(receipt.applied_nice, 15);
        assert!(receipt.idle_io_applied);
        assert!(is_hex_64(&receipt.receipt_blake3));
    }

    #[test]
    fn t06_real_systemd_run_cgroup_scope_probe() {
        let receipt = run_cgroup_scoped_probe(50, 128).expect("real cgroup v2 scope probe");
        assert_eq!(receipt.exit_code, 0);
        assert!(receipt.unit.starts_with("wright-probe-"));
        assert_eq!(receipt.cpu_quota_pct, 50);
        assert_eq!(receipt.memory_high_mib, 128);
        assert!(is_hex_64(&receipt.receipt_blake3));
    }

    #[test]
    fn t07_telemetry_digest_is_deterministic_and_field_bound() {
        let snapshot = SysTelemetrySnapshot {
            mem_total_kib: 16_000_000,
            mem_available_kib: 8_000_000,
            swap_total_kib: 4_000_000,
            swap_free_kib: 3_000_000,
            cpu_count: 1,
            cpu_avg_mhz: 2100,
            cpu_mhz_per_core: vec![2100],
            thermal_peak_millic: 55_000,
            cgroup_controllers: vec!["cpu".to_string(), "memory".to_string()],
            top_processes: vec![ProcessSysSample {
                pid: 4242,
                uid: 1000,
                comm: "worker".to_string(),
                cmdline_excerpt: "/usr/bin/worker --job".to_string(),
                rss_kib: 1024,
                cpu_ticks: 7,
                nice: 5,
                lane_class: "USER_BACKGROUND".to_string(),
                throttled_eligible: true,
            }],
            self_uid: 1000,
            snapshot_blake3: String::new(),
        };
        let first = compute_telemetry_digest(&snapshot);
        let second = compute_telemetry_digest(&snapshot);
        assert_eq!(first, second);
        assert!(is_hex_64(&first));
        let mut mutated = snapshot.clone();
        mutated.mem_available_kib += 1;
        assert_ne!(first, compute_telemetry_digest(&mutated));
        let mut mutated_proc = snapshot.clone();
        mutated_proc.top_processes[0].nice = 6;
        assert_ne!(first, compute_telemetry_digest(&mutated_proc));
    }
}
