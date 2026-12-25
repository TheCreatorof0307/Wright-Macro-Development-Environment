use crate::CapabilityTier;
use crate::registry::{classify_tier, compute_confirm_token, sha256_file_hex};
use crate::wire::MsgValue;
use crate::wright_bus::{BusTopic, WrightBus};
use rusqlite::{Connection, OpenFlags, params};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::ffi::{CString, c_char, c_int};
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const MAX_CONCURRENT_JOBS: usize = 8;
pub const MAX_JOB_RING_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_COMPLETED_JOBS_RETAINED: usize = 64;

unsafe extern "C" {
    pub fn wright_spawn_job(
        exec_path: *const c_char,
        argv: *const *const c_char,
        envp: *const *const c_char,
        cwd: *const c_char,
        use_pty: c_int,
        cols: u16,
        rows: u16,
        out_pid: *mut c_int,
        out_master_or_stdout_fd: *mut c_int,
        out_stdin_fd: *mut c_int,
    ) -> c_int;
    pub fn wright_spawn_job_ex(
        exec_path: *const c_char,
        argv: *const *const c_char,
        envp: *const *const c_char,
        cwd: *const c_char,
        use_pty: c_int,
        airgap_seccomp: c_int,
        cols: u16,
        rows: u16,
        out_pid: *mut c_int,
        out_master_or_stdout_fd: *mut c_int,
        out_stdin_fd: *mut c_int,
    ) -> c_int;
    pub fn wright_pty_resize(master_fd: c_int, pgid: c_int, cols: u16, rows: u16) -> c_int;
    pub fn wright_kill_pgroup(pgid: c_int, sig: c_int) -> c_int;
    pub fn wright_waitpid_nohang(
        pid: c_int,
        out_exited: *mut c_int,
        out_exit_code: *mut c_int,
        out_signal: *mut c_int,
    ) -> c_int;
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum JobState {
    Running,
    Exited,
    Cancelled,
    TimedOut,
}

impl JobState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Exited => "exited",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Diagnostic {
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub severity: String,
    pub code: String,
    pub tool: String,
    pub message: String,
}

#[derive(Debug)]
pub enum SupervisorError {
    JobLimitReached,
    PolicyDenied(String),
    NotFound(String),
    InvalidArg(String),
    Syscall(i32),
}

impl std::fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::JobLimitReached => {
                write!(f, "JOB_LIMIT_REACHED: max {MAX_CONCURRENT_JOBS} concurrent jobs")
            }
            Self::PolicyDenied(msg) => write!(f, "policy denied: {msg}"),
            Self::NotFound(msg) => write!(f, "job or tool not found: {msg}"),
            Self::InvalidArg(msg) => write!(f, "invalid argument: {msg}"),
            Self::Syscall(rc) => write!(f, "OS syscall error code {rc}"),
        }
    }
}

impl std::error::Error for SupervisorError {}

pub const MAX_JOB_READ_BYTES: usize = 262_144;
pub const MAX_JOB_WRITE_BYTES: usize = 65_536;
pub const MAX_DIAG_SEEN: usize = 4096;

#[derive(Default)]
struct OutputRing {
    buf: VecDeque<u8>,
    head_offset: u64,
    total_bytes: u64,
    dropped_bytes: u64,
    pending_line: Vec<u8>,
    diag_state: DiagStreamState,
    diagnostics: Vec<Diagnostic>,
    diag_seen: BTreeSet<(String, u32, u32, String, String, String)>,
}

impl OutputRing {
    fn append(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        if chunk.len() >= MAX_JOB_RING_BYTES {
            let keep_from = chunk.len() - MAX_JOB_RING_BYTES;
            let evicted = self.buf.len() as u64 + keep_from as u64;
            self.buf.clear();
            self.buf.extend(&chunk[keep_from..]);
            self.dropped_bytes += evicted;
            self.head_offset = self.dropped_bytes;
        } else {
            let new_len = self.buf.len() + chunk.len();
            if new_len > MAX_JOB_RING_BYTES {
                let excess = new_len - MAX_JOB_RING_BYTES;
                self.buf.drain(..excess);
                self.dropped_bytes += excess as u64;
                self.head_offset = self.dropped_bytes;
            }
            self.buf.extend(chunk);
        }
        self.total_bytes += chunk.len() as u64;

        // Incrementally feed complete lines into the diagnostic parser using
        // slice-based scanning instead of per-byte dispatch. Each segment ends
        // with '\n' except possibly the trailing segment.
        const PENDING_LINE_CAP: usize = 16 * 1024;
        for segment in chunk.split_inclusive(|&b| b == b'\n') {
            let has_newline = segment.last() == Some(&b'\n');
            let body = if has_newline {
                &segment[..segment.len() - 1]
            } else {
                segment
            };
            if !body.is_empty() && self.pending_line.len() < PENDING_LINE_CAP {
                let room = PENDING_LINE_CAP - self.pending_line.len();
                let take = body.len().min(room);
                self.pending_line.extend_from_slice(&body[..take]);
            }
            if has_newline {
                let line = String::from_utf8_lossy(&self.pending_line).into_owned();
                self.pending_line.clear();
                self.feed_diag_line(&line);
            }
        }
    }

    fn flush_pending_diag(&mut self) {
        if !self.pending_line.is_empty() {
            let line = String::from_utf8_lossy(&self.pending_line).into_owned();
            self.pending_line.clear();
            self.feed_diag_line(&line);
        }
    }

    fn feed_diag_line(&mut self, raw_line: &str) {
        let clean = strip_ansi_sequences(raw_line);
        if let Some(d) = self.diag_state.process_line(&clean) {
            if self.diagnostics.len() >= 2048 || self.diag_seen.len() >= MAX_DIAG_SEEN {
                return;
            }
            let key = (
                d.file.clone(),
                d.line,
                d.col,
                d.severity.clone(),
                d.code.clone(),
                d.message.clone(),
            );
            if self.diag_seen.insert(key) {
                self.diagnostics.push(d);
            }
        }
    }

    fn read_since(&self, since_offset: u64, max_bytes: usize) -> (Vec<u8>, u64) {
        let effective = since_offset.max(self.head_offset).min(self.total_bytes);
        let start_idx = (effective - self.head_offset) as usize;
        let avail = self.buf.len().saturating_sub(start_idx);
        let take = avail.min(max_bytes.clamp(1, MAX_JOB_READ_BYTES));
        let (s1, s2) = self.buf.as_slices();
        let mut data = Vec::with_capacity(take);
        if take > 0 {
            if start_idx < s1.len() {
                let first_take = (s1.len() - start_idx).min(take);
                data.extend_from_slice(&s1[start_idx..start_idx + first_take]);
                let rem = take - first_take;
                if rem > 0 {
                    data.extend_from_slice(&s2[..rem.min(s2.len())]);
                }
            } else {
                let s2_start = start_idx - s1.len();
                if s2_start < s2.len() {
                    data.extend_from_slice(&s2[s2_start..(s2_start + take).min(s2.len())]);
                }
            }
        }
        let next_offset = effective + data.len() as u64;
        (data, next_offset)
    }
}

struct JobRecord {
    job_id: u64,
    pid: i32,
    use_pty: bool,
    master_or_stdout_fd: RawFd,
    stdin_fd: RawFd,
    wake_fd: RawFd,
    tool: String,
    args: Vec<String>,
    tier: CapabilityTier,
    sha256: String,
    state: JobState,
    exit_code: Option<i32>,
    signal: Option<i32>,
    deadline: Option<Instant>,
    cancel_requested: bool,
    ring: OutputRing,
}

impl JobRecord {
    fn signal_wake(&self) {
        if self.wake_fd >= 0 {
            let val: u64 = 1;
            // SAFETY: `self.wake_fd` is a valid non-blocking eventfd owned by `JobRecord`.
            unsafe {
                let _ = libc::write(
                    self.wake_fd,
                    (&val as *const u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                );
            }
        }
    }

    fn close_fds(&mut self) {
        if self.master_or_stdout_fd >= 0 {
            // SAFETY: owned parent descriptor, closed once on EOF/reap.
            unsafe { libc::close(self.master_or_stdout_fd) };
            self.master_or_stdout_fd = -1;
        }
        if self.stdin_fd >= 0 {
            // SAFETY: owned pipe write descriptor, closed once.
            unsafe { libc::close(self.stdin_fd) };
            self.stdin_fd = -1;
        }
    }
}

impl Drop for JobRecord {
    fn drop(&mut self) {
        self.close_fds();
        if self.wake_fd >= 0 {
            // SAFETY: `self.wake_fd` is owned exclusively by this `JobRecord`.
            unsafe { libc::close(self.wake_fd) };
            self.wake_fd = -1;
        }
    }
}

#[derive(Clone, Debug)]
pub struct JobSpawnInfo {
    pub job_id: u64,
    pub pid: i32,
    pub tool: String,
    pub tier: CapabilityTier,
    pub sha256: String,
    pub use_pty: bool,
}

#[derive(Clone, Debug)]
pub struct JobReadInfo {
    pub job_id: u64,
    pub state: JobState,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub data: Vec<u8>,
    pub next_offset: u64,
    pub stream_offset: u64,
    pub head_offset: u64,
    pub dropped_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct JobSummary {
    pub job_id: u64,
    pub pid: i32,
    pub tool: String,
    pub args: Vec<String>,
    pub tier: CapabilityTier,
    pub sha256: String,
    pub use_pty: bool,
    pub state: JobState,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub stream_offset: u64,
    pub dropped_bytes: u64,
    pub diag_count: usize,
}

struct SupervisorInner {
    db_path: PathBuf,
    confirm_secret: [u8; 32],
    jobs: Mutex<HashMap<u64, JobRecord>>,
    completed_order: Mutex<VecDeque<u64>>,
    bus: Mutex<Option<Arc<WrightBus>>>,
    notify_fd: RawFd,
    shutdown: AtomicBool,
    next_job_id: AtomicU64,
    starting_jobs: AtomicUsize,
    lock_poison_recoveries: AtomicU64,
}

struct SpawnReservation {
    inner: Arc<SupervisorInner>,
}

impl Drop for SpawnReservation {
    fn drop(&mut self) {
        self.inner.starting_jobs.fetch_sub(1, Ordering::AcqRel);
    }
}

impl SupervisorInner {
    fn lock_jobs(&self) -> MutexGuard<'_, HashMap<u64, JobRecord>> {
        self.jobs.lock().unwrap_or_else(|e| {
            self.lock_poison_recoveries.fetch_add(1, Ordering::Relaxed);
            eprintln!("wright-kerneld supervisor: recovered poisoned jobs lock");
            e.into_inner()
        })
    }

    fn lock_completed_order(&self) -> MutexGuard<'_, VecDeque<u64>> {
        self.completed_order.lock().unwrap_or_else(|e| {
            self.lock_poison_recoveries.fetch_add(1, Ordering::Relaxed);
            eprintln!("wright-kerneld supervisor: recovered poisoned completion-order lock");
            e.into_inner()
        })
    }

    fn emit_job_bus(&self, event: &str, job_id: u64, tool: &str, pid: i32, exit_code: Option<i32>) {
        let bus_opt = self
            .bus
            .lock()
            .unwrap_or_else(|e| {
                self.lock_poison_recoveries.fetch_add(1, Ordering::Relaxed);
                e.into_inner()
            })
            .clone();
        if let Some(bus) = bus_opt {
            let summary = match exit_code {
                Some(c) => format!("{event} job#{job_id} ({tool}) exit={c}"),
                None => format!("{event} job#{job_id} ({tool}) pid={pid}"),
            };
            let mut fields = vec![
                (MsgValue::Str("event".into()), MsgValue::Str(event.into())),
                (MsgValue::Str("job_id".into()), MsgValue::Uint(job_id)),
                (MsgValue::Str("tool".into()), MsgValue::Str(tool.into())),
                (MsgValue::Str("pid".into()), MsgValue::Int(i64::from(pid))),
            ];
            if let Some(c) = exit_code {
                fields.push((MsgValue::Str("exit_code".into()), MsgValue::Int(i64::from(c))));
            }
            bus.publish(BusTopic::JobEvent, "supervisor", summary, MsgValue::Map(fields));
        }
    }

    fn reserve_job(self: &Arc<Self>) -> Result<SpawnReservation, SupervisorError> {
        let guard = self.lock_jobs();
        let active = guard.values().filter(|job| job.state == JobState::Running).count();
        let starting = self.starting_jobs.load(Ordering::Acquire);
        if active + starting >= MAX_CONCURRENT_JOBS {
            return Err(SupervisorError::JobLimitReached);
        }
        self.starting_jobs.fetch_add(1, Ordering::AcqRel);
        drop(guard);
        Ok(SpawnReservation { inner: self.clone() })
    }
}

impl Drop for SupervisorInner {
    fn drop(&mut self) {
        {
            let mut guard = self.lock_jobs();
            for (_, j) in guard.iter_mut() {
                j.close_fds();
            }
        }
        if self.notify_fd >= 0 {
            // SAFETY: `self.notify_fd` is owned exclusively by `SupervisorInner`.
            unsafe { libc::close(self.notify_fd) };
        }
    }
}

/// Async multithreaded process & PTY supervisor with `eventfd`-idle polling and `2 MiB` bounded rings.
pub struct JobSupervisor {
    inner: Arc<SupervisorInner>,
    worker: Option<JoinHandle<()>>,
}

impl JobSupervisor {
    pub fn new(db_path: PathBuf, confirm_secret: [u8; 32]) -> Result<Self, SupervisorError> {
        // SAFETY: Creates non-blocking close-on-exec eventfd for zero-CPU idle wakeup.
        let notify_fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if notify_fd < 0 {
            return Err(SupervisorError::Syscall(-unsafe { *libc::__errno_location() }));
        }
        let inner = Arc::new(SupervisorInner {
            db_path,
            confirm_secret,
            jobs: Mutex::new(HashMap::new()),
            completed_order: Mutex::new(VecDeque::new()),
            bus: Mutex::new(None),
            notify_fd,
            shutdown: AtomicBool::new(false),
            next_job_id: AtomicU64::new(1),
            starting_jobs: AtomicUsize::new(0),
            lock_poison_recoveries: AtomicU64::new(0),
        });
        let bg = Arc::clone(&inner);
        let worker = thread::spawn(move || supervisor_loop(bg));
        Ok(Self {
            inner,
            worker: Some(worker),
        })
    }

    pub fn set_bus(&self, bus: Arc<WrightBus>) {
        let mut g = self.inner.bus.lock().unwrap_or_else(|e| {
            self.inner
                .lock_poison_recoveries
                .fetch_add(1, Ordering::Relaxed);
            e.into_inner()
        });
        *g = Some(bus);
    }

    pub fn lock_poison_recoveries(&self) -> u64 {
        self.inner.lock_poison_recoveries.load(Ordering::Acquire)
    }

    fn wake(&self) {
        let val: u64 = 1;
        // SAFETY: `self.inner.notify_fd` is a valid eventfd.
        unsafe {
            libc::write(
                self.inner.notify_fd,
                (&val as *const u64).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn spawn_job(
        &self,
        name_or_path: &str,
        args: &[String],
        cwd: Option<&Path>,
        use_pty: bool,
        cols: u16,
        rows: u16,
        confirm_token: Option<&str>,
        timeout_ms: Option<u64>,
    ) -> Result<JobSpawnInfo, SupervisorError> {
        let _reservation = self.inner.reserve_job()?;

        let (base_name, canon_path, tier) = resolve_capability_checked(
            &self.inner.db_path,
            name_or_path,
            args,
            confirm_token,
            &self.inner.confirm_secret,
        )?;
        let sha256 = sha256_file_hex(&canon_path).map_err(|_| SupervisorError::NotFound(name_or_path.into()))?;

        // Materialize all C strings cleanly BEFORE entering C fork()/execve().
        let exec_c = CString::new(canon_path.to_string_lossy().as_bytes())
            .map_err(|_| SupervisorError::InvalidArg("NUL byte in exec path".into()))?;
        let mut argv_strs = Vec::with_capacity(args.len() + 1);
        argv_strs.push(exec_c.clone());
        for a in args {
            argv_strs.push(
                CString::new(a.as_bytes())
                    .map_err(|_| SupervisorError::InvalidArg("NUL byte in arg".into()))?,
            );
        }
        let mut argv_ptrs: Vec<*const c_char> = argv_strs.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let env_strs = build_safe_envp();
        let mut env_ptrs: Vec<*const c_char> = env_strs.iter().map(|s| s.as_ptr()).collect();
        env_ptrs.push(std::ptr::null());

        let cwd_c = match cwd {
            Some(p) => {
                if !p.is_dir() {
                    return Err(SupervisorError::InvalidArg(format!(
                        "cwd is not a directory: {}",
                        p.display()
                    )));
                }
                Some(
                    CString::new(p.to_string_lossy().as_bytes())
                        .map_err(|_| SupervisorError::InvalidArg("NUL byte in cwd".into()))?,
                )
            }
            None => None,
        };
        let cwd_ptr = cwd_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());

        let mut pid: c_int = -1;
        let mut out_fd: c_int = -1;
        let mut in_fd: c_int = -1;

        // SAFETY: Creates non-blocking close-on-exec eventfd for push PTY/job wakeup.
        let wake_fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if wake_fd < 0 {
            return Err(SupervisorError::Syscall(-unsafe { *libc::__errno_location() }));
        }

        // SAFETY: All strings, pointer arrays, and out pointers remain alive and NUL-terminated across call.
        let rc = unsafe {
            wright_spawn_job(
                exec_c.as_ptr(),
                argv_ptrs.as_ptr(),
                env_ptrs.as_ptr(),
                cwd_ptr,
                i32::from(use_pty),
                if use_pty { cols.max(20) } else { cols },
                if use_pty { rows.max(8) } else { rows },
                &mut pid,
                &mut out_fd,
                &mut in_fd,
            )
        };
        if rc != 0 || pid <= 1 || out_fd < 0 {
            // SAFETY: `wake_fd` is valid and owned here.
            unsafe { libc::close(wake_fd) };
            return Err(SupervisorError::Syscall(rc));
        }

        let job_id = self.inner.next_job_id.fetch_add(1, Ordering::Relaxed);
        let deadline = timeout_ms
            .filter(|&ms| ms > 0)
            .map(|ms| Instant::now() + Duration::from_millis(ms));

        {
            let mut guard = self.inner.lock_jobs();
            guard.insert(
                job_id,
                JobRecord {
                    job_id,
                    pid,
                    use_pty,
                    master_or_stdout_fd: out_fd,
                    stdin_fd: in_fd,
                    wake_fd,
                    tool: base_name.clone(),
                    args: args.to_vec(),
                    tier,
                    sha256: sha256.clone(),
                    state: JobState::Running,
                    exit_code: None,
                    signal: None,
                    deadline,
                    cancel_requested: false,
                    ring: OutputRing::default(),
                },
            );
        }
        self.wake();
        self.inner.emit_job_bus("JobSpawned", job_id, &base_name, pid, None);

        Ok(JobSpawnInfo {
            job_id,
            pid,
            tool: base_name,
            tier,
            sha256,
            use_pty,
        })
    }

    /// Spawns a persistent interactive POSIX shell (`$SHELL`, fallback `/bin/bash`, `/bin/sh`)
    /// inside an isolated PTY process group (`use_pty=true`, zero auto-timeout).
    pub fn spawn_shell(
        &self,
        cwd: Option<&Path>,
        cols: u16,
        rows: u16,
    ) -> Result<JobSpawnInfo, SupervisorError> {
        self.spawn_shell_profile(cwd, cols, rows, None)
    }

    /// `spawn_shell` with an optional `shell_profile`. `shell_profile`, when
    /// present, MUST match an allowlisted discovered profile (by id or canonical
    /// path); arbitrary executables / `..` traversal are rejected. Falls back to
    /// the operator default shell (or `/usr/bin/bash`) when `None`.
    pub fn spawn_shell_profile(
        &self,
        cwd: Option<&Path>,
        cols: u16,
        rows: u16,
        shell_profile: Option<&str>,
    ) -> Result<JobSpawnInfo, SupervisorError> {
        let _reservation = self.inner.reserve_job()?;

        let (base_name, canon_shell) = match shell_profile {
            None => resolve_interactive_shell()?,
            Some(profile) => resolve_named_shell_profile(profile)?,
        };
        let sha256 = sha256_file_hex(&canon_shell)
            .map_err(|_| SupervisorError::NotFound(base_name.clone()))?;

        let exec_c = CString::new(canon_shell.to_string_lossy().as_bytes())
            .map_err(|_| SupervisorError::InvalidArg("NUL byte in shell path".into()))?;
        let arg_i = CString::new("-i").expect("valid cstr");
        let argv_ptrs: [*const c_char; 3] = [exec_c.as_ptr(), arg_i.as_ptr(), std::ptr::null()];

        let env_strs = build_safe_envp_for_mode(true);
        let mut env_ptrs: Vec<*const c_char> = env_strs.iter().map(|s| s.as_ptr()).collect();
        env_ptrs.push(std::ptr::null());

        let cwd_c = match cwd {
            Some(p) => {
                if !p.is_dir() {
                    return Err(SupervisorError::InvalidArg(format!(
                        "cwd is not a directory: {}",
                        p.display()
                    )));
                }
                Some(
                    CString::new(p.to_string_lossy().as_bytes())
                        .map_err(|_| SupervisorError::InvalidArg("NUL byte in cwd".into()))?,
                )
            }
            None => None,
        };
        let cwd_ptr = cwd_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());

        let mut pid: c_int = -1;
        let mut out_fd: c_int = -1;
        let mut in_fd: c_int = -1;

        // SAFETY: Creates non-blocking close-on-exec eventfd for push PTY/job wakeup.
        let wake_fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if wake_fd < 0 {
            return Err(SupervisorError::Syscall(-unsafe { *libc::__errno_location() }));
        }

        // SAFETY: All C strings remain alive and NUL-terminated across `wright_spawn_job`.
        let rc = unsafe {
            wright_spawn_job(
                exec_c.as_ptr(),
                argv_ptrs.as_ptr(),
                env_ptrs.as_ptr(),
                cwd_ptr,
                1,
                cols.max(20),
                rows.max(8),
                &mut pid,
                &mut out_fd,
                &mut in_fd,
            )
        };
        if rc != 0 || pid <= 1 || out_fd < 0 {
            // SAFETY: `wake_fd` is valid and owned here.
            unsafe { libc::close(wake_fd) };
            return Err(SupervisorError::Syscall(rc));
        }

        let job_id = self.inner.next_job_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut guard = self.inner.lock_jobs();
            guard.insert(
                job_id,
                JobRecord {
                    job_id,
                    pid,
                    use_pty: true,
                    master_or_stdout_fd: out_fd,
                    stdin_fd: in_fd,
                    wake_fd,
                    tool: base_name.clone(),
                    args: vec!["-i".into()],
                    tier: CapabilityTier::Tier0Read,
                    sha256: sha256.clone(),
                    state: JobState::Running,
                    exit_code: None,
                    signal: None,
                    deadline: None,
                    cancel_requested: false,
                    ring: OutputRing::default(),
                },
            );
        }
        self.wake();
        self.inner.emit_job_bus("JobSpawned", job_id, &base_name, pid, None);

        Ok(JobSpawnInfo {
            job_id,
            pid,
            tool: base_name,
            tier: CapabilityTier::Tier0Read,
            sha256,
            use_pty: true,
        })
    }

    /// Sends SIGINT cleanly to the foreground process (`\x03` ETX over PTY line discipline,
    /// preserving the persistent interactive shell itself).
    pub fn interrupt_job(&self, job_id: u64) -> Result<(), SupervisorError> {
        let (use_pty, pid) = {
            let guard = self.inner.lock_jobs();
            let job = guard
                .get(&job_id)
                .ok_or_else(|| SupervisorError::NotFound(format!("job {job_id}")))?;
            if job.state != JobState::Running {
                return Err(SupervisorError::InvalidArg("job is not running".into()));
            }
            (job.use_pty, job.pid)
        };
        if use_pty {
            let _ = self.write_job(job_id, b"\x03")?;
        } else {
            // SAFETY: Sends SIGINT strictly to the isolated non-PTY job pgroup.
            unsafe { wright_kill_pgroup(pid, libc::SIGINT) };
        }
        Ok(())
    }

    pub fn read_job(
        &self,
        job_id: u64,
        since_offset: u64,
        max_bytes: usize,
    ) -> Result<JobReadInfo, SupervisorError> {
        let capped_bytes = max_bytes.clamp(1, MAX_JOB_READ_BYTES);
        let guard = self.inner.lock_jobs();
        let job = guard
            .get(&job_id)
            .ok_or_else(|| SupervisorError::NotFound(format!("job {job_id}")))?;
        let (data, next_offset) = job.ring.read_since(since_offset, capped_bytes);
        Ok(JobReadInfo {
            job_id,
            state: job.state,
            exit_code: job.exit_code,
            signal: job.signal,
            data,
            next_offset,
            stream_offset: job.ring.total_bytes,
            head_offset: job.ring.head_offset,
            dropped_bytes: job.ring.dropped_bytes,
        })
    }

    pub fn write_job(&self, job_id: u64, data: &[u8]) -> Result<usize, SupervisorError> {
        if data.len() > MAX_JOB_WRITE_BYTES {
            return Err(SupervisorError::InvalidArg(format!(
                "job_write payload {} bytes exceeds {} byte cap",
                data.len(),
                MAX_JOB_WRITE_BYTES
            )));
        }
        // K6-07: duplicate the descriptor while holding the jobs lock so cancel_job
        // closing/recycling the JobRecord's numeric fd can never turn this write into
        // a use-after-close or cross-job write. The owned duplicate keeps the original
        // open file description alive until this call finishes.
        let write_fd = {
            let guard = self.inner.lock_jobs();
            let job = guard
                .get(&job_id)
                .ok_or_else(|| SupervisorError::NotFound(format!("job {job_id}")))?;
            if job.state != JobState::Running {
                return Err(SupervisorError::InvalidArg("job is not running".into()));
            }
            let raw_fd = if job.use_pty {
                job.master_or_stdout_fd
            } else {
                job.stdin_fd
            };
            if raw_fd < 0 {
                return Err(SupervisorError::InvalidArg("stdin unavailable".into()));
            }
            dup_owned_fd_cloexec(raw_fd)?
        };
        let write_fd = write_fd.as_raw_fd();
        let mut written = 0usize;
        // Keep the kernel write retry window brief (5 ms) so a stalled PTY
        // cannot starve the FastControl IPC lane; PtyWritePump retries short
        // writes asynchronously without blocking sibling RPCs.
        let deadline = Instant::now() + Duration::from_millis(5);
        while written < data.len() {
            // SAFETY: `write_fd` is a live dup'd descriptor owned by the OwnedFd guard
            // above; `data[written..]` is a valid readable slice.
            let n = unsafe {
                libc::write(
                    write_fd,
                    data[written..].as_ptr().cast::<libc::c_void>(),
                    data.len() - written,
                )
            };
            if n > 0 {
                written += n as usize;
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(1));
                    continue;
                }
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
        }
        Ok(written)
    }

    pub fn resize_pty(&self, job_id: u64, cols: u16, rows: u16) -> Result<(), SupervisorError> {
        if cols == 0 || rows == 0 {
            return Err(SupervisorError::InvalidArg(
                "cols and rows must be non-zero".into(),
            ));
        }
        // K6-07: duplicate the PTY master under the jobs lock; never hand a bare fd
        // number to the C ioctl after releasing the lock.
        let (fd, pid) = {
            let guard = self.inner.lock_jobs();
            let job = guard
                .get(&job_id)
                .ok_or_else(|| SupervisorError::NotFound(format!("job {job_id}")))?;
            if !job.use_pty {
                return Err(SupervisorError::InvalidArg("job was spawned without PTY".into()));
            }
            if job.state != JobState::Running {
                return Err(SupervisorError::InvalidArg("job is not running".into()));
            }
            if job.master_or_stdout_fd < 0 {
                return Err(SupervisorError::InvalidArg("PTY master already closed".into()));
            }
            (dup_owned_fd_cloexec(job.master_or_stdout_fd)?, job.pid)
        };
        // SAFETY: `fd` is a live owned duplicate of the PTY master and `pid` is its pgid.
        let rc = unsafe { wright_pty_resize(fd.as_raw_fd(), pid, cols, rows) };
        if rc != 0 {
            return Err(SupervisorError::Syscall(rc));
        }
        Ok(())
    }

    pub fn cancel_job(&self, job_id: u64, force: bool) -> Result<(bool, Option<i32>), SupervisorError> {
        let (pid, pty_master_dup) = {
            let mut guard = self.inner.lock_jobs();
            let job = guard
                .get_mut(&job_id)
                .ok_or_else(|| SupervisorError::NotFound(format!("job {job_id}")))?;
            if job.state != JobState::Running {
                return Ok((true, job.exit_code));
            }
            job.cancel_requested = true;
            let pty_dup = if job.use_pty && job.master_or_stdout_fd >= 0 {
                dup_owned_fd_cloexec(job.master_or_stdout_fd).ok()
            } else {
                None
            };
            (job.pid, pty_dup)
        };
        let pty_fd = pty_master_dup.as_ref().map(AsRawFd::as_raw_fd);

        let first_sig = if force { libc::SIGKILL } else { libc::SIGTERM };
        kill_session_tree(pid, pty_fd, first_sig);

        let mut reaped_code: Option<i32> = None;
        let mut reaped_sig: Option<i32> = None;
        let mut exited = false;

        if !force {
            for _ in 0..20 {
                let (done, code, sig) = poll_reap_pid(pid);
                if done {
                    exited = true;
                    reaped_code = Some(code);
                    reaped_sig = if sig > 0 { Some(sig) } else { None };
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }

        if !exited {
            // Escalate SIGKILL across entire session tree so job-control shells
            // and backgrounded grandchildren in child process groups cannot survive.
            kill_session_tree(pid, pty_fd, libc::SIGKILL);
            for _ in 0..50 {
                let (done, code, sig) = poll_reap_pid(pid);
                if done {
                    exited = true;
                    reaped_code = Some(code);
                    reaped_sig = if sig > 0 { Some(sig) } else { None };
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
        }
        // Final sweep for any sub-pgroup job-control descendants left alive after leader exit.
        if session_has_live_members(pid) {
            kill_session_tree(pid, pty_fd, libc::SIGKILL);
        }
        drop(pty_master_dup);

        {
            let mut guard = self.inner.lock_jobs();
            if let Some(job) = guard.get_mut(&job_id) {
                drain_fd_nonblocking(job);
                job.close_fds();
                job.ring.flush_pending_diag();
                if job.state == JobState::Running {
                    job.state = JobState::Cancelled;
                    job.exit_code = reaped_code.or(Some(128 + libc::SIGKILL));
                    job.signal = reaped_sig.or(Some(first_sig));
                    job.signal_wake();
                    if job.wake_fd >= 0 {
                        // SAFETY: owned eventfd descriptor; clients hold dup'd fds.
                        unsafe { libc::close(job.wake_fd) };
                        job.wake_fd = -1;
                    }
                    record_completed(&self.inner, &mut guard, job_id);
                }
            }
        }
        self.wake();
        Ok((exited, reaped_code))
    }

    /// Deterministic immediate force-kill (M22 System 1 & System 3):
    /// Sends `SIGKILL` unconditionally to the entire isolated session tree (session leader
    /// pgroup plus any job-control child process groups), reaps the leader and waits until
    /// zero non-zombie session members remain, signals `wake_fd`, and closes descriptors.
    pub fn force_kill_job_immediate(&self, job_id: u64) -> Result<(bool, Option<i32>), SupervisorError> {
        let (pid, pty_master_dup) = {
            let mut guard = self.inner.lock_jobs();
            let job = guard
                .get_mut(&job_id)
                .ok_or_else(|| SupervisorError::NotFound(format!("job {job_id}")))?;
            if job.state != JobState::Running {
                job.close_fds();
                if job.wake_fd >= 0 {
                    job.signal_wake();
                    // SAFETY: owned eventfd descriptor, closed deterministically once.
                    unsafe { libc::close(job.wake_fd) };
                    job.wake_fd = -1;
                }
                return Ok((true, job.exit_code));
            }
            job.cancel_requested = true;
            let pty_dup = if job.use_pty && job.master_or_stdout_fd >= 0 {
                dup_owned_fd_cloexec(job.master_or_stdout_fd).ok()
            } else {
                None
            };
            (job.pid, pty_dup)
        };
        let pty_fd = pty_master_dup.as_ref().map(AsRawFd::as_raw_fd);

        kill_session_tree(pid, pty_fd, libc::SIGKILL);

        let mut reaped_code: Option<i32> = None;
        let mut reaped_sig: Option<i32> = None;
        let mut exited = false;

        for iter in 0..200 {
            if !exited {
                let (done, code, sig) = poll_reap_pid(pid);
                if done {
                    exited = true;
                    reaped_code = Some(code);
                    reaped_sig = if sig > 0 { Some(sig) } else { Some(libc::SIGKILL) };
                }
            }
            let members_alive = session_has_live_members(pid);
            if exited && !members_alive {
                break;
            }
            if members_alive && iter % 10 == 5 {
                kill_session_tree(pid, pty_fd, libc::SIGKILL);
            }
            thread::sleep(Duration::from_micros(250));
        }
        drop(pty_master_dup);

        {
            let mut guard = self.inner.lock_jobs();
            if let Some(job) = guard.get_mut(&job_id) {
                drain_fd_nonblocking(job);
                job.close_fds();
                job.ring.flush_pending_diag();
                job.state = JobState::Cancelled;
                job.exit_code = reaped_code.or(Some(128 + libc::SIGKILL));
                job.signal = reaped_sig.or(Some(libc::SIGKILL));
                job.signal_wake();
                if job.wake_fd >= 0 {
                    // SAFETY: owned eventfd descriptor; clients hold their own dup'd fd which
                    // already received the final wake counter increment above.
                    unsafe { libc::close(job.wake_fd) };
                    job.wake_fd = -1;
                }
                record_completed(&self.inner, &mut guard, job_id);
            }
        }
        self.wake();
        Ok((exited, reaped_code))
    }

    /// Returns the OS PID/PGID of a tracked job (for zero-orphan verification).
    pub fn job_pid(&self, job_id: u64) -> Option<i32> {
        let guard = self.inner.lock_jobs();
        guard.get(&job_id).map(|j| j.pid)
    }

    /// Returns whether the kernel-side `wake_fd` for `job_id` is still open.
    pub fn job_wake_fd_is_open(&self, job_id: u64) -> bool {
        let guard = self.inner.lock_jobs();
        guard.get(&job_id).is_some_and(|j| j.wake_fd >= 0)
    }

    /// Spawns a bounded, air-gapped CI/CD stage process inside an isolated `setpgid(0, 0)`
    /// process group with offline environment variables (`NO_PROXY=*`, `CARGO_NET_OFFLINE=true`,
    /// etc.), hard deadline enforcement, and `eventfd` push wake-up for live log streaming.
    pub fn spawn_cicd_stage_job(
        &self,
        command: &str,
        args: &[String],
        cwd: &Path,
        extra_env: &[(&str, &str)],
        timeout_ms: u64,
    ) -> Result<JobSpawnInfo, SupervisorError> {
        let _reservation = self.inner.reserve_job()?;
        if command.is_empty() || command.contains('\0') {
            return Err(SupervisorError::InvalidArg("empty or invalid CI command".into()));
        }
        if !cwd.is_dir() {
            return Err(SupervisorError::InvalidArg(format!(
                "CI stage cwd is not a directory: {}",
                cwd.display()
            )));
        }

        let canon_path = resolve_cicd_executable(command, args)?;
        let base_name = canon_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(command)
            .to_string();
        let sha256 = sha256_file_hex(&canon_path).unwrap_or_default();

        let exec_c = CString::new(canon_path.to_string_lossy().as_bytes())
            .map_err(|_| SupervisorError::InvalidArg("NUL byte in exec path".into()))?;
        let mut argv_strs = Vec::with_capacity(args.len() + 1);
        argv_strs.push(exec_c.clone());
        for a in args {
            argv_strs.push(
                CString::new(a.as_bytes())
                    .map_err(|_| SupervisorError::InvalidArg("NUL byte in arg".into()))?,
            );
        }
        let mut argv_ptrs: Vec<*const c_char> = argv_strs.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let mut env_map: HashMap<String, String> = HashMap::new();
        for c in build_safe_envp_for_mode(false) {
            if let Ok(s) = c.into_string()
                && let Some((k, v)) = s.split_once('=')
            {
                env_map.insert(k.to_string(), v.to_string());
            }
        }
        // Mandatory air-gapped CI/CD environment defaults.
        env_map.insert("NO_PROXY".into(), "*".into());
        env_map.insert("no_proxy".into(), "*".into());
        env_map.insert("HTTP_PROXY".into(), String::new());
        env_map.insert("HTTPS_PROXY".into(), String::new());
        env_map.insert("ALL_PROXY".into(), String::new());
        env_map.insert("CARGO_NET_OFFLINE".into(), "true".into());
        env_map.insert("WRIGHT_CI_OFFLINE".into(), "1".into());
        for (k, v) in extra_env {
            env_map.insert((*k).to_string(), (*v).to_string());
        }
        let mut env_strs: Vec<CString> = Vec::with_capacity(env_map.len());
        for (k, v) in env_map {
            if let Ok(cs) = CString::new(format!("{k}={v}")) {
                env_strs.push(cs);
            }
        }
        let mut env_ptrs: Vec<*const c_char> = env_strs.iter().map(|s| s.as_ptr()).collect();
        env_ptrs.push(std::ptr::null());

        let cwd_c = CString::new(cwd.to_string_lossy().as_bytes())
            .map_err(|_| SupervisorError::InvalidArg("NUL byte in cwd".into()))?;

        let mut pid: c_int = -1;
        let mut out_fd: c_int = -1;
        let mut in_fd: c_int = -1;

        // SAFETY: Creates non-blocking close-on-exec eventfd for push CI/CD log streaming.
        let wake_fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if wake_fd < 0 {
            return Err(SupervisorError::Syscall(-unsafe { *libc::__errno_location() }));
        }

        // SAFETY: All C strings remain alive and NUL-terminated across `wright_spawn_job_ex`.
        // `airgap_seccomp = 1` installs PR_SET_NO_NEW_PRIVS + x86_64 cBPF filter returning EPERM
        // on all network socket syscalls inside the CI/CD stage child and its descendants.
        let rc = unsafe {
            wright_spawn_job_ex(
                exec_c.as_ptr(),
                argv_ptrs.as_ptr(),
                env_ptrs.as_ptr(),
                cwd_c.as_ptr(),
                0,
                1,
                120,
                32,
                &mut pid,
                &mut out_fd,
                &mut in_fd,
            )
        };
        if rc != 0 || pid <= 1 || out_fd < 0 {
            // SAFETY: `wake_fd` is valid and owned here.
            unsafe { libc::close(wake_fd) };
            return Err(SupervisorError::Syscall(rc));
        }

        let job_id = self.inner.next_job_id.fetch_add(1, Ordering::Relaxed);
        let deadline = Some(Instant::now() + Duration::from_millis(timeout_ms.clamp(1_000, 300_000)));
        {
            let mut guard = self.inner.lock_jobs();
            guard.insert(
                job_id,
                JobRecord {
                    job_id,
                    pid,
                    use_pty: false,
                    master_or_stdout_fd: out_fd,
                    stdin_fd: in_fd,
                    wake_fd,
                    tool: base_name.clone(),
                    args: args.to_vec(),
                    tier: CapabilityTier::Tier1Build,
                    sha256: sha256.clone(),
                    state: JobState::Running,
                    exit_code: None,
                    signal: None,
                    deadline,
                    cancel_requested: false,
                    ring: OutputRing::default(),
                },
            );
        }
        self.wake();
        self.inner.emit_job_bus("JobSpawned", job_id, &base_name, pid, None);

        Ok(JobSpawnInfo {
            job_id,
            pid,
            tool: base_name,
            tier: CapabilityTier::Tier1Build,
            sha256,
            use_pty: false,
        })
    }

    /// Duplicates the job's non-blocking close-on-exec `eventfd` so a UI client can
    /// receive zero-CPU push wake-ups whenever PTY/stdout bytes arrive or the job exits.
    pub fn dup_job_wake_fd(&self, job_id: u64) -> Result<OwnedFd, SupervisorError> {
        let guard = self.inner.lock_jobs();
        let job = guard
            .get(&job_id)
            .ok_or_else(|| SupervisorError::NotFound(format!("job {job_id}")))?;
        if job.wake_fd < 0 {
            return Err(SupervisorError::InvalidArg("job wake_fd unavailable".into()));
        }
        // SAFETY: `job.wake_fd` is valid while `guard` holds the map lock.
        let dup_fd = unsafe { libc::fcntl(job.wake_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(SupervisorError::Syscall(-unsafe { *libc::__errno_location() }));
        }
        if job.ring.total_bytes > 0 || job.state != JobState::Running {
            job.signal_wake();
        }
        // SAFETY: `dup_fd` is a newly created owned descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(dup_fd) })
    }

    pub fn diagnostics(&self, job_id: u64) -> Result<Vec<Diagnostic>, SupervisorError> {
        let mut guard = self.inner.lock_jobs();
        let job = guard
            .get_mut(&job_id)
            .ok_or_else(|| SupervisorError::NotFound(format!("job {job_id}")))?;
        if job.state != JobState::Running {
            job.ring.flush_pending_diag();
        }
        Ok(job.ring.diagnostics.clone())
    }

    pub fn list_jobs(&self) -> Vec<JobSummary> {
        let guard = self.inner.lock_jobs();
        let mut out: Vec<JobSummary> = guard
            .values()
            .map(|j| JobSummary {
                job_id: j.job_id,
                pid: j.pid,
                tool: j.tool.clone(),
                args: j.args.clone(),
                tier: j.tier,
                sha256: j.sha256.clone(),
                use_pty: j.use_pty,
                state: j.state,
                exit_code: j.exit_code,
                signal: j.signal,
                stream_offset: j.ring.total_bytes,
                dropped_bytes: j.ring.dropped_bytes,
                diag_count: j.ring.diagnostics.len(),
            })
            .collect();
        out.sort_by_key(|s| s.job_id);
        out
    }

    pub fn shutdown_all(&self) {
        let running_ids: Vec<u64> = {
            let guard = self.inner.lock_jobs();
            guard
                .values()
                .filter(|j| j.state == JobState::Running)
                .map(|j| j.job_id)
                .collect()
        };
        for jid in running_ids {
            let _ = self.cancel_job(jid, false);
        }
        self.inner.shutdown.store(true, Ordering::SeqCst);
        self.wake();
    }
}

impl Drop for JobSupervisor {
    fn drop(&mut self) {
        self.shutdown_all();
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

/// Enumerates non-zombie `(pid, pgid)` members of POSIX session `sid` using
/// the host OS's process table when available (Linux `/proc`). On platforms
/// without Linux procfs this returns an empty list and `kill_session_tree`
/// relies on portable POSIX `kill(-sid, sig)` + `tcgetpgrp(master_fd)`.
#[cfg(target_os = "linux")]
fn session_members(sid: i32) -> Vec<(i32, i32)> {
    if sid <= 1 {
        return Vec::new();
    }
    let self_pid = std::process::id() as i32;
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<i32>() else {
            continue;
        };
        if pid <= 1 || pid == self_pid {
            continue;
        }
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(close_paren) = stat.rfind(')') else {
            continue;
        };
        let rest = stat[close_paren + 1..].trim_start();
        let mut fields = rest.split_ascii_whitespace();
        let Some(state) = fields.next() else {
            continue;
        };
        if state == "Z" {
            continue;
        }
        let _ppid = fields.next();
        let Some(pgrp_str) = fields.next() else {
            continue;
        };
        let Some(sess_str) = fields.next() else {
            continue;
        };
        if let (Ok(pgrp), Ok(sess)) = (pgrp_str.parse::<i32>(), sess_str.parse::<i32>())
            && sess == sid
        {
            out.push((pid, pgrp));
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn session_members(_sid: i32) -> Vec<(i32, i32)> {
    Vec::new()
}

/// Signals an entire isolated job session cleanly across POSIX kernels:
/// 1. Portable POSIX `kill(-sid, sig)` for the session leader's process group.
/// 2. Portable POSIX `tcgetpgrp(pty_master_fd)` for any foreground job-control
///    child process group (works on Linux, macOS, BSD, Solaris without `/proc`).
/// 3. Host-OS session-member enumeration (when available) for backgrounded
///    job-control sub-pgroups still belonging to session `sid`.
fn kill_session_tree(sid: i32, pty_master_fd: Option<c_int>, sig: i32) {
    if sid <= 1 {
        return;
    }
    // SAFETY: kills the session leader's process group (`sid > 1`).
    unsafe { wright_kill_pgroup(sid, sig) };
    // SAFETY: reads daemon's own process group so we never signal ourselves.
    let self_pgid = unsafe { libc::getpgrp() };
    let self_pid = std::process::id() as i32;
    if let Some(mfd) = pty_master_fd
        && mfd >= 0
    {
        // SAFETY: POSIX `tcgetpgrp` queries the PTY foreground process group.
        let fg = unsafe { libc::tcgetpgrp(mfd) };
        if fg > 1 && fg != sid && fg != self_pgid {
            // SAFETY: kills the PTY's foreground job-control process group.
            unsafe { libc::kill(-fg, sig) };
        }
    }
    for (member_pid, member_pgid) in session_members(sid) {
        if member_pgid > 1 && member_pgid != sid && member_pgid != self_pgid {
            // SAFETY: kills child job-control process group belonging strictly to `sid`.
            unsafe { libc::kill(-member_pgid, sig) };
        }
        if member_pid > 1 && member_pid != self_pid {
            // SAFETY: kills individual member belonging strictly to session `sid`.
            unsafe { libc::kill(member_pid, sig) };
        }
    }
}

fn session_has_live_members(sid: i32) -> bool {
    if sid <= 1 {
        return false;
    }
    if !session_members(sid).is_empty() {
        return true;
    }
    // SAFETY: signal 0 probes process group existence without sending a signal.
    let rc = unsafe { libc::kill(-sid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

fn supervisor_loop(inner: Arc<SupervisorInner>) {
    while !inner.shutdown.load(Ordering::Acquire) {
        let mut pfds = Vec::with_capacity(1 + MAX_CONCURRENT_JOBS);
        pfds.push(libc::pollfd {
            fd: inner.notify_fd,
            events: libc::POLLIN,
            revents: 0,
        });

        let mut fd_to_job: Vec<(usize, u64)> = Vec::new();
        let mut timeout_ms: i32 = -1;
        let now = Instant::now();

        {
            let guard = inner.lock_jobs();
            for j in guard.values() {
                if j.state != JobState::Running {
                    continue;
                }
                if j.master_or_stdout_fd >= 0 {
                    let slot = pfds.len();
                    pfds.push(libc::pollfd {
                        fd: j.master_or_stdout_fd,
                        events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                        revents: 0,
                    });
                    fd_to_job.push((slot, j.job_id));
                } else {
                    // Child closed stdout/PTY but has not exited yet: poll
                    // waitpid periodically without busy-spinning on POLLHUP.
                    timeout_ms = if timeout_ms < 0 { 50 } else { timeout_ms.min(50) };
                }
                if let Some(dl) = j.deadline {
                    let rem = dl.saturating_duration_since(now).as_millis() as i32;
                    let clamped = rem.clamp(1, 500);
                    timeout_ms = if timeout_ms < 0 { clamped } else { timeout_ms.min(clamped) };
                }
            }
        }

        // SAFETY: `pfds` points to contiguous `pollfd` array; blocks with 0% CPU when `timeout_ms == -1`.
        let ready = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        if (pfds[0].revents & libc::POLLIN) != 0 {
            let mut val: u64 = 0;
            // SAFETY: Drains eventfd counter cleanly.
            unsafe {
                libc::read(
                    inner.notify_fd,
                    (&mut val as *mut u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                );
            }
        }

        if inner.shutdown.load(Ordering::Acquire) {
            break;
        }

        // Handle readable/closed job outputs and check exits/timeouts cleanly.
        let mut timed_out_jobs: Vec<(u64, i32, Option<OwnedFd>)> = Vec::new();
        let mut exited_bus_events: Vec<(u64, String, i32, i32)> = Vec::new();
        {
            let mut guard = inner.lock_jobs();
            let now2 = Instant::now();
            let active_ids: Vec<u64> = guard
                .values()
                .filter(|j| j.state == JobState::Running)
                .map(|j| j.job_id)
                .collect();

            for jid in active_ids {
                let mut mark_finished: Option<(JobState, i32, Option<i32>)> = None;
                let mut hup_seen = false;
                for &(slot, map_jid) in &fd_to_job {
                    if map_jid == jid && (pfds[slot].revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
                        hup_seen = true;
                    }
                }
                if let Some(job) = guard.get_mut(&jid) {
                    let eof = drain_fd_bounded(job, MAX_DRAIN_BYTES_PER_TICK);
                    let (done, code, sig) = poll_reap_pid(job.pid);
                    if done {
                        let st = if job.cancel_requested {
                            JobState::Cancelled
                        } else {
                            JobState::Exited
                        };
                        mark_finished = Some((st, code, if sig > 0 { Some(sig) } else { None }));
                    } else if (eof || hup_seen) && job.master_or_stdout_fd >= 0 {
                        // Drain once more and check waitpid cleanly
                        let _ = drain_fd_nonblocking(job);
                        let (done2, code2, sig2) = poll_reap_pid(job.pid);
                        if done2 {
                            let st = if job.cancel_requested {
                                JobState::Cancelled
                            } else {
                                JobState::Exited
                            };
                            mark_finished =
                                Some((st, code2, if sig2 > 0 { Some(sig2) } else { None }));
                        } else {
                            // Close the hung-up descriptor so poll() stops returning
                            // POLLHUP immediately and spinning at 100% CPU while the
                            // child continues executing without stdout/PTY.
                            job.close_fds();
                        }
                    } else if let Some(dl) = job.deadline
                        && now2 >= dl
                    {
                        let pty_dup = if job.use_pty && job.master_or_stdout_fd >= 0 {
                            dup_owned_fd_cloexec(job.master_or_stdout_fd).ok()
                        } else {
                            None
                        };
                        timed_out_jobs.push((jid, job.pid, pty_dup));
                    }
                }
                if let Some((st, code, sig_opt)) = mark_finished
                    && let Some(job) = guard.get_mut(&jid)
                {
                    // The process is reaped; consume the remaining kernel-buffered
                    // tail before the descriptors close so the per-tick read
                    // budget can never truncate final output.
                    let _ = drain_fd_nonblocking(job);
                    job.close_fds();
                    job.ring.flush_pending_diag();
                    job.state = st;
                    job.exit_code = Some(code);
                    job.signal = sig_opt;
                    job.signal_wake();
                    if job.wake_fd >= 0 {
                        // SAFETY: owned eventfd descriptor; clients hold dup'd fds.
                        unsafe { libc::close(job.wake_fd) };
                        job.wake_fd = -1;
                    }
                    exited_bus_events.push((jid, job.tool.clone(), job.pid, code));
                    record_completed(&inner, &mut guard, jid);
                }
            }
        }
        for (jid, tool, pid, code) in exited_bus_events {
            inner.emit_job_bus("JobExited", jid, &tool, pid, Some(code));
        }

        for (jid, pid, pty_dup) in timed_out_jobs {
            kill_session_tree(pid, pty_dup.as_ref().map(AsRawFd::as_raw_fd), libc::SIGKILL);
            drop(pty_dup);
            let mut reaped_code = 128 + libc::SIGKILL;
            let mut reaped_sig = Some(libc::SIGKILL);
            for _ in 0..40 {
                let (done, code, sig) = poll_reap_pid(pid);
                if done {
                    reaped_code = code;
                    reaped_sig = if sig > 0 { Some(sig) } else { Some(libc::SIGKILL) };
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
            let mut guard = inner.lock_jobs();
            if let Some(job) = guard.get_mut(&jid) {
                drain_fd_nonblocking(job);
                job.close_fds();
                job.ring.flush_pending_diag();
                job.state = JobState::TimedOut;
                job.exit_code = Some(reaped_code);
                job.signal = reaped_sig;
                job.signal_wake();
                if job.wake_fd >= 0 {
                    // SAFETY: owned eventfd descriptor; clients hold dup'd fds.
                    unsafe { libc::close(job.wake_fd) };
                    job.wake_fd = -1;
                }
                record_completed(&inner, &mut guard, jid);
            }
        }
    }
}

fn record_completed(
    inner: &SupervisorInner,
    jobs: &mut HashMap<u64, JobRecord>,
    job_id: u64,
) {
    let mut order = inner.lock_completed_order();
    if !order.contains(&job_id) {
        order.push_back(job_id);
    }
    while order.len() > MAX_COMPLETED_JOBS_RETAINED {
        if let Some(evict_id) = order.pop_front()
            && let Some(old) = jobs.get(&evict_id)
            && old.state != JobState::Running
        {
            jobs.remove(&evict_id);
        }
    }
}

/// Per-tick read budget for one job descriptor. A child that writes
/// continuously would otherwise keep the drain loop -- and the jobs lock --
/// busy indefinitely, starving readers and every other job in the poll set.
/// Leftover kernel-buffered data is picked up by the next poll tick, which
/// returns immediately while the descriptor stays readable.
const MAX_DRAIN_BYTES_PER_TICK: usize = 256 * 1024;

/// Unbounded drain used where the producer is already gone or being killed
/// (reap/cancel paths) and only a finite kernel-buffered tail can remain.
fn drain_fd_nonblocking(job: &mut JobRecord) -> bool {
    drain_fd_bounded(job, usize::MAX)
}

/// Reads until EOF, would-block, or `max_bytes` have been consumed; returns
/// whether EOF was observed. The budget bounds how long one sustained-output
/// child can hold the supervisor thread and the jobs lock in a single pass.
fn drain_fd_bounded(job: &mut JobRecord, max_bytes: usize) -> bool {
    if job.master_or_stdout_fd < 0 {
        return true;
    }
    let mut tmp = [0u8; 8192];
    let mut saw_eof = false;
    let mut read_any = false;
    let mut budget = max_bytes;
    loop {
        if budget == 0 {
            break;
        }
        let want = tmp.len().min(budget);
        // SAFETY: `job.master_or_stdout_fd` is non-blocking and valid; `tmp` is writable.
        let n = unsafe {
            libc::read(
                job.master_or_stdout_fd,
                tmp.as_mut_ptr().cast::<libc::c_void>(),
                want,
            )
        };
        if n > 0 {
            let n = n as usize;
            job.ring.append(&tmp[..n]);
            read_any = true;
            budget -= n;
        } else if n == 0 {
            saw_eof = true;
            break;
        } else {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == std::io::ErrorKind::WouldBlock {
                break;
            }
            // PTY slave close yields EIO on Linux once last writer closes.
            saw_eof = true;
            break;
        }
    }
    if read_any {
        job.signal_wake();
    }
    saw_eof
}

/// Duplicates an open descriptor owned by a `JobRecord` under the jobs lock so callers
/// can perform blocking/retrying I/O without keeping the lock or touching a raw fd that
/// `cancel_job`/the poll loop may close and the kernel may recycle concurrently.
fn dup_owned_fd_cloexec(fd: RawFd) -> Result<OwnedFd, SupervisorError> {
    if fd < 0 {
        return Err(SupervisorError::InvalidArg("descriptor unavailable".into()));
    }
    // SAFETY: caller holds the jobs lock and `fd` is an open descriptor at this instant.
    let dup_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(SupervisorError::Syscall(-unsafe { *libc::__errno_location() }));
    }
    // SAFETY: `dup_fd` is a newly created owned descriptor with CLOEXEC set.
    Ok(unsafe { OwnedFd::from_raw_fd(dup_fd) })
}

fn poll_reap_pid(pid: i32) -> (bool, i32, i32) {
    let mut exited: c_int = 0;
    let mut code: c_int = 0;
    let mut sig: c_int = 0;
    // SAFETY: `exited`, `code`, and `sig` point to valid local `c_int` variables.
    let rc = unsafe { wright_waitpid_nohang(pid, &mut exited, &mut code, &mut sig) };
    if rc < 0 {
        if rc == -libc::ECHILD {
            return (true, 0, 0);
        }
        return (false, 0, 0);
    }
    (exited != 0, code, sig)
}

fn resolve_cicd_executable(command: &str, args: &[String]) -> Result<PathBuf, SupervisorError> {
    let trimmed = command.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(SupervisorError::InvalidArg("empty CI/CD command".into()));
    }
    let check_exec = |p: &Path| -> Result<PathBuf, SupervisorError> {
        let canon = fs::canonicalize(p)
            .map_err(|_| SupervisorError::NotFound(format!("executable not found: {trimmed}")))?;
        let meta = fs::metadata(&canon)
            .map_err(|_| SupervisorError::NotFound(format!("executable unreadable: {trimmed}")))?;
        let mode = meta.permissions().mode();
        if !meta.is_file() || (mode & 0o111) == 0 {
            return Err(SupervisorError::InvalidArg(format!(
                "CI/CD command is not an executable file: {}",
                canon.display()
            )));
        }
        if (mode & 0o002) != 0 {
            return Err(SupervisorError::PolicyDenied(format!(
                "POLICY_BLOCKED: refusing world-writable CI/CD executable: {}",
                canon.display()
            )));
        }
        if let Some(parent) = canon.parent()
            && let Ok(pmeta) = fs::metadata(parent)
        {
            let pmode = pmeta.permissions().mode();
            if (pmode & 0o002) != 0 && (pmode & 0o1000) == 0 {
                return Err(SupervisorError::PolicyDenied(format!(
                    "POLICY_BLOCKED: refusing CI/CD executable in world-writable non-sticky directory: {}",
                    parent.display()
                )));
            }
        }
        let base = canon
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(
            base.as_str(),
            "curl"
                | "wget"
                | "ssh"
                | "scp"
                | "sftp"
                | "nc"
                | "netcat"
                | "ncat"
                | "socat"
                | "telnet"
                | "ftp"
                | "rsync"
                | "nmap"
                | "dig"
                | "nslookup"
                | "ping"
        ) {
            return Err(SupervisorError::PolicyDenied(format!(
                "AIRGAP_BLOCKED: network tool '{base}' is prohibited in air-gapped CI/CD stages"
            )));
        }
        if matches!(
            base.as_str(),
            "sudo" | "su" | "doas" | "pkexec" | "iptables" | "nft" | "mount" | "umount"
        ) {
            return Err(SupervisorError::PolicyDenied(format!(
                "POLICY_BLOCKED: privileged binary '{base}' is prohibited in CI/CD stages"
            )));
        }
        let mut has_r_flag = false;
        let mut has_f_flag = false;
        for a in args {
            let low = a.to_ascii_lowercase();
            if low == "--recursive" {
                has_r_flag = true;
            } else if low == "--force" {
                has_f_flag = true;
            } else if low.starts_with('-') && !low.starts_with("--") {
                if low.contains('r') {
                    has_r_flag = true;
                }
                if low.contains('f') {
                    has_f_flag = true;
                }
            }
        }
        if has_r_flag && has_f_flag && (base == "rm" || args.iter().any(|a| a == "rm")) {
            return Err(SupervisorError::PolicyDenied(
                "POLICY_BLOCKED: rm -rf / --recursive --force is strictly prohibited in CI/CD stages"
                    .into(),
            ));
        }
        // Also block shell inline scripts embedding `rm -rf`, privileged wrappers, or network tools.
        if matches!(base.as_str(), "sh" | "bash" | "dash" | "zsh" | "fish") {
            for a in args {
                let low = a.to_ascii_lowercase();
                if low.contains("rm -rf")
                    || low.contains("rm -fr")
                    || low.contains("rm -r -f")
                    || low.contains("rm -f -r")
                    || (low.contains("rm ") && low.contains("--recursive") && low.contains("--force"))
                    || low.contains("sudo ")
                    || low.contains("doas ")
                    || low.contains("pkexec ")
                {
                    return Err(SupervisorError::PolicyDenied(
                        "POLICY_BLOCKED: destructive or privileged command inside shell CI/CD stage is prohibited"
                            .into(),
                    ));
                }
                for net_tool in ["curl ", "wget ", "nc ", "ncat ", "socat ", "ssh ", "scp "] {
                    if low.contains(net_tool) {
                        return Err(SupervisorError::PolicyDenied(format!(
                            "AIRGAP_BLOCKED: network tool '{}' inside shell CI/CD stage is prohibited",
                            net_tool.trim()
                        )));
                    }
                }
            }
        }
        Ok(canon)
    };

    if trimmed.contains('/') {
        let p = Path::new(trimmed);
        if !p.is_absolute()
            || p.components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(SupervisorError::InvalidArg(format!(
                "CI/CD command path must be absolute without '..': {trimmed}"
            )));
        }
        return check_exec(p);
    }

    let path_env = std::env::var("PATH")
        .unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".to_string());
    for dir in path_env.split(':').filter(|d| !d.is_empty()) {
        let cand = Path::new(dir).join(trimmed);
        if cand.exists() {
            return check_exec(&cand);
        }
    }
    Err(SupervisorError::NotFound(format!(
        "CI/CD command not found in PATH: {trimmed}"
    )))
}

fn resolve_capability_checked(
    db_path: &Path,
    name_or_path: &str,
    args: &[String],
    confirm_token: Option<&str>,
    confirm_secret: &[u8; 32],
) -> Result<(String, PathBuf, CapabilityTier), SupervisorError> {
    let pre_base = Path::new(name_or_path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| name_or_path.to_string());

    if args
        .iter()
        .any(|a| a == "-rf" || a == "-fr" || (a.starts_with('-') && a.contains('r') && a.contains('f')))
        && (pre_base == "rm" || args.iter().any(|a| a == "rm"))
    {
        return Err(SupervisorError::PolicyDenied(
            "rm -rf is strictly prohibited at the kernel boundary".into(),
        ));
    }
    if pre_base == "sqlite3" {
        let touches_db = args.iter().any(|a| a.contains(".db") || a.contains(".sqlite"));
        let has_ro = args.iter().any(|a| a.contains("mode=ro") || a == "-readonly");
        if touches_db && !has_ro {
            return Err(SupervisorError::PolicyDenied(
                "sqlite3 database access requires mode=ro or -readonly".into(),
            ));
        }
    }

    let check_tier = |base: &str, tier: CapabilityTier| -> Result<(), SupervisorError> {
        if tier == CapabilityTier::Tier3Quarantine {
            if matches!(base, "rm" | "sudo" | "su" | "doas") {
                return Err(SupervisorError::PolicyDenied(format!(
                    "Tier 3 quarantined binary '{base}' is hard-blocked"
                )));
            }
            let expected = compute_confirm_token(confirm_secret, name_or_path, args);
            let ok = confirm_token.is_some_and(|tok| tok == expected);
            if !ok {
                return Err(SupervisorError::PolicyDenied(format!(
                    "Tier 3 quarantined binary '{base}' requires a valid interactive confirmation token"
                )));
            }
        }
        Ok(())
    };

    check_tier(&pre_base, classify_tier(&pre_base))?;

    let resolved = if name_or_path.contains('/') {
        let p = PathBuf::from(name_or_path);
        if !p.exists() {
            return Err(SupervisorError::NotFound(name_or_path.into()));
        }
        let canon = fs::canonicalize(&p).map_err(|_| SupervisorError::NotFound(name_or_path.into()))?;
        (pre_base.clone(), canon, classify_tier(&pre_base))
    } else {
        let mut from_db = None;
        if db_path.exists()
            && let Ok(conn) = Connection::open_with_flags(
                db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            && let Ok((canon, t)) = conn.query_row(
                "SELECT canonical_path, tier FROM capabilities WHERE name = ?1 AND source = 'path' ORDER BY id ASC LIMIT 1",
                params![name_or_path],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )
        {
            let tier = match t {
                0 => CapabilityTier::Tier0Read,
                1 => CapabilityTier::Tier1Build,
                2 => CapabilityTier::Tier2Debug,
                _ => CapabilityTier::Tier3Quarantine,
            };
            from_db = Some((pre_base.clone(), PathBuf::from(canon), tier));
        }
        if let Some(res) = from_db {
            res
        } else if let Ok(path_env) = std::env::var("PATH") {
            let mut found = None;
            for dir in path_env.split(':').filter(|s| !s.is_empty()) {
                let cand = Path::new(dir).join(name_or_path);
                if let Ok(meta) = fs::metadata(&cand)
                    && meta.is_file()
                    && (meta.permissions().mode() & 0o111) != 0
                {
                    let canon = fs::canonicalize(&cand).unwrap_or(cand);
                    found = Some((pre_base.clone(), canon, classify_tier(&pre_base)));
                    break;
                }
            }
            found.ok_or_else(|| SupervisorError::NotFound(name_or_path.into()))?
        } else {
            return Err(SupervisorError::NotFound(name_or_path.into()));
        }
    };

    check_tier(&resolved.0, resolved.2)?;
    Ok(resolved)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellProfile {
    pub id: String,
    pub label: String,
    pub path: String,
    pub is_default: bool,
}

const CANDIDATE_SHELLS: &[&str] = &[
    "/usr/bin/bash", "/bin/bash", "/usr/bin/zsh", "/bin/zsh", "/usr/bin/fish", "/usr/bin/nu", "/usr/bin/pwsh", "/bin/sh", "/usr/bin/sh",
];

/// Discover installed canonical local shells, dedup by canonical path. Operator `$SHELL` (or bash) is default. Offline; no network.
pub fn list_shell_profiles() -> Vec<ShellProfile> {
    let operator_shell = std::env::var("SHELL").ok().filter(|s| !s.trim().is_empty());
    let operator_canon = operator_shell.as_deref().and_then(|s| fs::canonicalize(s.trim()).ok()).map(|p| p.to_string_lossy().into_owned());
    let bash_canon = fs::canonicalize("/usr/bin/bash").or_else(|_| fs::canonicalize("/bin/bash")).ok().map(|p| p.to_string_lossy().into_owned());

    let mut seen: Vec<String> = Vec::new();
    let mut profiles: Vec<ShellProfile> = Vec::new();
    let push_profile = |canon: PathBuf, seen: &mut Vec<String>, profiles: &mut Vec<ShellProfile>| {
        let path = canon.to_string_lossy().into_owned();
        if seen.iter().any(|p| p == &path) { return; }
        if !(canon.is_file() && (canon.metadata().map(|m| m.permissions().mode() & 0o111 != 0).unwrap_or(false))) { return; }
        seen.push(path.clone());
        let id = canon.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| path.clone());
        let is_default = operator_canon.as_deref() == Some(path.as_str()) || (operator_canon.is_none() && bash_canon.as_deref() == Some(path.as_str()));
        profiles.push(ShellProfile { id: id.clone(), label: id, path, is_default });
    };

    // Operator shell first if present.
    if let Some(op) = operator_canon.as_deref().and_then(|p| fs::canonicalize(p).ok().or_else(|| Some(PathBuf::from(p)))) {
        push_profile(op, &mut seen, &mut profiles);
    }
    for cand in CANDIDATE_SHELLS {
        if let Ok(meta) = fs::metadata(cand) {
            if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                let canon = fs::canonicalize(cand).unwrap_or_else(|_| PathBuf::from(cand));
                push_profile(canon, &mut seen, &mut profiles);
            }
        }
    }
    // Ensure exactly one default.
    if !profiles.iter().any(|p| p.is_default) {
        if let Some(first) = profiles.first_mut() { first.is_default = true; }
    }
    profiles
}

/// Resolve `profile` (id or canonical path) strictly against discovered allowlisted shells. Reject `..`/arbitrary paths.
fn resolve_named_shell_profile(profile: &str) -> Result<(String, PathBuf), SupervisorError> {
    let profile = profile.trim();
    if profile.is_empty() { return Err(SupervisorError::InvalidArg("empty shell profile".into())); }
    if profile.contains("..") { return Err(SupervisorError::InvalidArg(format!("shell profile path traversal rejected: {profile}"))); }
    let profiles = list_shell_profiles();
    let needle_canon = fs::canonicalize(profile).ok().map(|p| p.to_string_lossy().into_owned());
    for p in &profiles {
        if p.id == profile || p.path == profile || needle_canon.as_deref() == Some(p.path.as_str()) {
            let canon = PathBuf::from(&p.path);
            let base = canon.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| p.id.clone());
            return Ok((base, canon));
        }
    }
    Err(SupervisorError::InvalidArg(format!("shell profile not allowlisted/discovered: {profile}")))
}

fn resolve_interactive_shell() -> Result<(String, PathBuf), SupervisorError> {
    let mut candidates = Vec::new();
    if let Ok(sh) = std::env::var("SHELL") {
        let trimmed = sh.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    candidates.push(PathBuf::from("/bin/bash"));
    candidates.push(PathBuf::from("/usr/bin/bash"));
    candidates.push(PathBuf::from("/bin/sh"));

    for cand in candidates {
        if let Ok(meta) = fs::metadata(&cand)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            let canon = fs::canonicalize(&cand).unwrap_or(cand);
            let base = canon
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "sh".into());
            return Ok((base, canon));
        }
    }
    Err(SupervisorError::NotFound("POSIX shell ($SHELL / /bin/bash / /bin/sh)".into()))
}

fn build_safe_envp() -> Vec<CString> {
    build_safe_envp_for_mode(false)
}

fn build_safe_envp_for_mode(include_interactive_session: bool) -> Vec<CString> {
    let mut vars: Vec<(String, String)> = Vec::new();
    for key in ["PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR"] {
        if let Ok(val) = std::env::var(key) {
            vars.push((key.to_string(), val));
        }
    }
    if include_interactive_session {
        for key in [
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "DISPLAY",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_CACHE_HOME",
            "SHELL",
            "SSH_AUTH_SOCK",
            "DBUS_SESSION_BUS_ADDRESS",
            "LC_CTYPE",
            "CARGO_TARGET_DIR",
            "GOPATH",
            "GOMODCACHE",
            "GOCACHE",
            "EDITOR",
            "VISUAL",
            "TERMINFO",
        ] {
            if let Ok(val) = std::env::var(key) {
                vars.push((key.to_string(), val));
            }
        }
    }
    if !vars.iter().any(|(k, _)| k == "PATH") {
        vars.push(("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into()));
    }
    vars.push(("TERM".into(), "xterm-256color".into()));
    vars.push(("COLORTERM".into(), "truecolor".into()));
    vars.push(("PS1".into(), "wright:\\w$ ".into()));
    vars.push(("CARGO_BUILD_JOBS".into(), "2".into()));
    vars.push(("GOMAXPROCS".into(), "2".into()));
    vars.push(("MAKEFLAGS".into(), "-j2".into()));

    vars.into_iter()
        .filter_map(|(k, v)| CString::new(format!("{k}={v}").as_bytes()).ok())
        .collect()
}

/// Deterministically strips ANSI CSI/OSC escape sequences and `\r` CR characters.
pub fn strip_ansi_sequences(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0x1b {
            if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                // CSI: ESC [ ... <0x40..=0x7E>
                i += 2;
                while i < bytes.len() {
                    let c = bytes[i];
                    i += 1;
                    if (0x40..=0x7e).contains(&c) {
                        break;
                    }
                }
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b']' {
                // OSC: ESC ] ... (BEL or ST `ESC \`)
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b != b'\r' {
            out.push(b);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Default)]
struct DiagStreamState {
    rust_pending: Option<(String, String, String)>,
    gfortran_pending: Option<(String, u32, u32)>,
    py_pending: Option<(String, u32)>,
}

impl DiagStreamState {
    fn process_line(&mut self, line: &str) -> Option<Diagnostic> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }

        // 1. Rust span line following `error[E...]: msg`: `--> file:line:col`
        if let Some(loc) = trimmed.strip_prefix("--> ") {
            if let Some((sev, code, msg)) = self.rust_pending.take() {
                if let Some((file, l, c)) = parse_file_line_col(loc) {
                    return Some(Diagnostic {
                        file,
                        line: l,
                        col: c,
                        severity: sev,
                        code,
                        tool: "rustc".into(),
                        message: msg,
                    });
                }
            }
        }

        // 2. Python exception line following `File "<file>", line <N>, in <sym>`
        if let Some((py_file, py_line)) = self.py_pending.take() {
            if !line.starts_with(' ') && !line.starts_with('\t') {
                if let Some((exc, msg)) = trimmed.split_once(':') {
                    let exc_t = exc.trim();
                    if is_python_exception_name(exc_t) {
                        return Some(Diagnostic {
                            file: py_file,
                            line: py_line,
                            col: 0,
                            severity: "error".into(),
                            code: exc_t.to_string(),
                            tool: "python".into(),
                            message: msg.trim().to_string(),
                        });
                    }
                } else if is_python_exception_name(trimmed) {
                    return Some(Diagnostic {
                        file: py_file,
                        line: py_line,
                        col: 0,
                        severity: "error".into(),
                        code: trimmed.to_string(),
                        tool: "python".into(),
                        message: trimmed.to_string(),
                    });
                }
                self.py_pending = Some((py_file, py_line));
            } else {
                self.py_pending = Some((py_file, py_line));
            }
        }

        // 3. Python Traceback frame: `File "path.py", line 42, in func`
        if let Some(rest) = trimmed.strip_prefix("File \"") {
            if let Some((file_part, after_quote)) = rest.split_once("\", line ") {
                let line_digits: String = after_quote
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(l) = line_digits.parse::<u32>() {
                    self.py_pending = Some((file_part.to_string(), l));
                    return None;
                }
            }
        }

        // 4. Rust header: `error[E0308]: mismatched types` or `warning: unused`
        if let Some((sev, code, msg)) = parse_rust_header(trimmed) {
            if !msg.starts_with("could not compile ") && !msg.starts_with("aborting due to ") {
                self.rust_pending = Some((sev, code, msg));
            }
            return None;
        }

        // 5. Gfortran pending `Error:` / `Warning:` following `file.f90:line:col:`
        if let Some((gf_file, gf_line, gf_col)) = self.gfortran_pending.take() {
            if let Some(msg) = trimmed.strip_prefix("Error: ") {
                return Some(Diagnostic {
                    file: gf_file,
                    line: gf_line,
                    col: gf_col,
                    severity: "error".into(),
                    code: String::new(),
                    tool: "gfortran".into(),
                    message: msg.trim().to_string(),
                });
            }
            if let Some(msg) = trimmed.strip_prefix("Warning: ") {
                return Some(Diagnostic {
                    file: gf_file,
                    line: gf_line,
                    col: gf_col,
                    severity: "warning".into(),
                    code: String::new(),
                    tool: "gfortran".into(),
                    message: msg.trim().to_string(),
                });
            }
            self.gfortran_pending = Some((gf_file, gf_line, gf_col));
        }

        // 6. Standard colon formats: clang/gcc, gfortran header, go, pytest
        if let Some(d) = parse_colon_diagnostic(trimmed) {
            return Some(d);
        }
        if let Some(loc_raw) = trimmed.strip_suffix(':')
            && let Some((f, l, c)) = parse_file_line_col(loc_raw)
        {
            self.gfortran_pending = Some((f, l, c));
        }
        None
    }
}

/// Parses an entire raw (possibly ANSI-colored) compiler output string into canonical deduplicated diagnostics.
pub fn parse_diagnostics(raw_output: &str) -> Vec<Diagnostic> {
    let mut state = DiagStreamState::default();
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for line in raw_output.lines() {
        let clean = strip_ansi_sequences(line);
        if let Some(d) = state.process_line(&clean) {
            let key = (
                d.file.clone(),
                d.line,
                d.col,
                d.severity.clone(),
                d.code.clone(),
                d.message.clone(),
            );
            if seen.insert(key) {
                out.push(d);
            }
        }
    }
    out.sort();
    out
}

fn is_python_exception_name(s: &str) -> bool {
    !s.contains(' ')
        && (s.ends_with("Error")
            || s.ends_with("Exception")
            || s.ends_with("Warning")
            || s == "SystemExit")
}

fn parse_file_line_col(s: &str) -> Option<(String, u32, u32)> {
    let parts: Vec<&str> = s.trim().rsplitn(3, ':').collect();
    if parts.len() != 3 {
        return None;
    }
    let col = parts[0].trim().parse::<u32>().ok()?;
    let line = parts[1].trim().parse::<u32>().ok()?;
    let file = parts[2].trim();
    if file.is_empty() {
        return None;
    }
    Some((file.to_string(), line, col))
}

fn parse_rust_header(trimmed: &str) -> Option<(String, String, String)> {
    for sev in ["error", "warning"] {
        if let Some(rest) = trimmed.strip_prefix(sev) {
            if let Some(after) = rest.strip_prefix('[') {
                if let Some((code, msg_part)) = after.split_once("]: ") {
                    return Some((sev.to_string(), code.to_string(), msg_part.trim().to_string()));
                }
            } else if let Some(msg) = rest.strip_prefix(": ") {
                return Some((sev.to_string(), String::new(), msg.trim().to_string()));
            }
        }
    }
    None
}

fn parse_colon_diagnostic(line: &str) -> Option<Diagnostic> {
    // Expect `<file>:<line>[:<col>]: <rest>`
    let (file_raw, after_file) = line.split_once(':')?;
    if file_raw.is_empty() || file_raw.contains(' ') {
        return None;
    }
    let (line_raw, after_line) = after_file.split_once(':')?;
    let line_num = line_raw.trim().parse::<u32>().ok()?;

    let after_trim = after_line.trim_start();
    let (col_num, msg_body) = if let Some((col_raw, rest)) = after_trim.split_once(':') {
        if let Ok(c) = col_raw.trim().parse::<u32>() {
            (c, rest.trim())
        } else {
            (0, after_trim.trim())
        }
    } else {
        (0, after_trim.trim())
    };
    if msg_body.is_empty() {
        return None;
    }

    // Check explicit C/C++/Fortran severity prefix: `fatal error: `, `error: `, `warning: `, `note: `
    for (prefix, sev) in [
        ("fatal error: ", "error"),
        ("error: ", "error"),
        ("warning: ", "warning"),
        ("note: ", "note"),
    ] {
        if let Some(rest) = msg_body.strip_prefix(prefix) {
            let tool = if file_raw.ends_with(".f90")
                || file_raw.ends_with(".f95")
                || file_raw.ends_with(".f03")
                || file_raw.ends_with(".f")
            {
                "gfortran"
            } else {
                "clang/gcc"
            };
            return Some(Diagnostic {
                file: file_raw.to_string(),
                line: line_num,
                col: col_num,
                severity: sev.into(),
                code: String::new(),
                tool: tool.into(),
                message: rest.trim().to_string(),
            });
        }
    }

    // Pytest/ruff single-line `.py:line: ExceptionName: msg`
    if file_raw.ends_with(".py") {
        if let Some((code, msg)) = msg_body.split_once(':') {
            let code_t = code.trim();
            if is_python_exception_name(code_t) || code_t.starts_with('E') || code_t.starts_with('F') {
                return Some(Diagnostic {
                    file: file_raw.to_string(),
                    line: line_num,
                    col: col_num,
                    severity: "error".into(),
                    code: code_t.to_string(),
                    tool: "pytest".into(),
                    message: msg.trim().to_string(),
                });
            }
        }
    }

    // Go compiler `file.go:line:col: msg`
    if file_raw.ends_with(".go") {
        return Some(Diagnostic {
            file: file_raw.to_string(),
            line: line_num,
            col: col_num,
            severity: "error".into(),
            code: String::new(),
            tool: "go".into(),
            message: msg_body.to_string(),
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::index_capabilities;
    use std::os::unix::net::UnixListener;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct M9Sandbox(PathBuf);

    impl M9Sandbox {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = PathBuf::from(format!("/tmp/wright-m9-{name}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for M9Sandbox {
        fn drop(&mut self) {
            if self.0.to_string_lossy().starts_with("/tmp/wright-m9-") {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    fn setup_sup(sb: &M9Sandbox) -> JobSupervisor {
        let db = sb.0.join("capabilities.db");
        index_capabilities(&db, None).unwrap();
        JobSupervisor::new(db, [0x77u8; 32]).unwrap()
    }

    fn wait_job_done(sup: &JobSupervisor, job_id: u64, timeout: Duration) -> JobReadInfo {
        let deadline = Instant::now() + timeout;
        let mut all = Vec::new();
        let mut off = 0u64;
        loop {
            let mut r = sup.read_job(job_id, off, 65536).unwrap();
            all.extend_from_slice(&r.data);
            off = r.next_offset;
            if r.state != JobState::Running {
                // Drain remaining bytes
                loop {
                    let tail = sup.read_job(job_id, off, 65536).unwrap();
                    if tail.data.is_empty() {
                        break;
                    }
                    all.extend_from_slice(&tail.data);
                    off = tail.next_offset;
                }
                r.data = all;
                return r;
            }
            assert!(Instant::now() < deadline, "job {job_id} timed out waiting");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn test_m9_f1_zero_fd_leakage_audit() {
        let sb = M9Sandbox::new("f1_fds");
        // Hold extra open sockets/files in parent to prove child inherits ZERO fds >= 3.
        let _leaked_sock = UnixListener::bind(sb.0.join("parent_guard.sock")).unwrap();
        let _leaked_file = fs::File::create(sb.0.join("parent_guard.txt")).unwrap();
        let sup = setup_sup(&sb);

        let info = sup
            .spawn_job(
                "/usr/bin/sh",
                &["-c".into(), "ls -1 /proc/$$/fd".into()],
                Some(&sb.0),
                false,
                80,
                24,
                None,
                Some(5000),
            )
            .unwrap();
        let res = wait_job_done(&sup, info.job_id, Duration::from_secs(5));
        assert_eq!(res.exit_code, Some(0));
        let txt = String::from_utf8_lossy(&res.data);
        let fds: Vec<u32> = txt
            .lines()
            .filter_map(|l| l.trim().parse::<u32>().ok())
            .collect();
        assert!(!fds.is_empty(), "expected fd list, got {txt:?}");
        assert!(
            fds.iter().all(|&fd| fd <= 3),
            "FD LEAK DETECTED in child /proc/$$/fd: {fds:?}"
        );
    }

    #[test]
    fn test_m9_f2_grandchild_pgroup_kill_and_zero_zombies() {
        let sb = M9Sandbox::new("f2_pgkill");
        let sup = setup_sup(&sb);

        // Safety checks on invalid pgids 0 and 1
        assert_eq!(unsafe { wright_kill_pgroup(0, libc::SIGTERM) }, -libc::EINVAL);
        assert_eq!(unsafe { wright_kill_pgroup(1, libc::SIGTERM) }, -libc::EINVAL);

        let info = sup
            .spawn_job(
                "/usr/bin/sh",
                &[
                    "-c".into(),
                    "sleep 30 & echo CHILD_PID=$!; wait".into(),
                ],
                Some(&sb.0),
                true,
                80,
                24,
                None,
                None,
            )
            .unwrap();

        let mut acc = String::new();
        let mut off = 0u64;
        let mut child_pid: Option<i32> = None;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let r = sup.read_job(info.job_id, off, 4096).unwrap();
            off = r.next_offset;
            acc.push_str(&String::from_utf8_lossy(&r.data));
            for line in acc.lines() {
                if let Some(num) = line.trim().strip_prefix("CHILD_PID=")
                    && let Ok(p) = num.trim().parse::<i32>()
                {
                    child_pid = Some(p);
                }
            }
            if child_pid.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        let gpid = child_pid.expect("expected CHILD_PID in job output");
        assert!(gpid > 1);

        let (reaped, _) = sup.cancel_job(info.job_id, false).unwrap();
        assert!(reaped, "leader should have been reaped");

        // Verify leader PID and grandchild PID are completely dead (`ESRCH`)
        // and reaped (zero zombies). SIGKILL delivery, process death and the
        // orphaned grandchild's reaping by init take a moment under load, so
        // wait for the condition with a bounded deadline instead of assuming
        // it already holds at this instant.
        for p in [info.pid, gpid] {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let krc = unsafe { libc::kill(p, 0) };
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if krc == -1 && err == libc::ESRCH {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "process {p} still alive or zombie after 3s (kill rc={krc}, errno={err})"
                );
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    #[test]
    fn test_m9_f3_pty_bidirectional_io_and_resize() {
        let sb = M9Sandbox::new("f3_pty");
        let sup = setup_sup(&sb);

        let info = sup
            .spawn_job("/usr/bin/sh", &[], Some(&sb.0), true, 80, 24, None, Some(5000))
            .unwrap();
        sup.resize_pty(info.job_id, 132, 43).unwrap();
        thread::sleep(Duration::from_millis(20));
        let cmd = b"stty size\necho WRIGHT_PTY_OK\nexit 0\n";
        let wrote = sup.write_job(info.job_id, cmd).unwrap();
        assert_eq!(wrote, cmd.len());

        let res = wait_job_done(&sup, info.job_id, Duration::from_secs(5));
        assert_eq!(res.exit_code, Some(0));
        let out = strip_ansi_sequences(&String::from_utf8_lossy(&res.data));
        assert!(out.contains("43 132"), "expected '43 132' from stty size, got:\n{out}");
        assert!(out.contains("WRIGHT_PTY_OK"), "missing WRIGHT_PTY_OK in:\n{out}");
    }

    #[test]
    fn test_m9_f4_bounded_2mib_ring_oom_protection() {
        let sb = M9Sandbox::new("f4_ring");
        let sup = setup_sup(&sb);

        let info = sup
            .spawn_job(
                "/usr/bin/python3",
                &[
                    "-c".into(),
                    "import sys; sys.stdout.write(('A'*1023 + '\\n')*4500)".into(),
                ],
                Some(&sb.0),
                false,
                80,
                24,
                None,
                Some(10000),
            )
            .unwrap();
        let res = wait_job_done(&sup, info.job_id, Duration::from_secs(10));
        assert_eq!(res.exit_code, Some(0));
        assert!(res.dropped_bytes > 0, "expected dropped_bytes > 0");
        assert!(res.stream_offset >= 4500 * 1024);
        assert!(res.stream_offset - res.head_offset <= MAX_JOB_RING_BYTES as u64);
    }

    #[test]
    fn test_m9_f5_policy_thermal_env_and_concurrency_cap() {
        let sb = M9Sandbox::new("f5_policy");
        let sup = setup_sup(&sb);

        assert!(matches!(
            sup.spawn_job("sqlmap", &["--help".into()], None, false, 80, 24, None, None),
            Err(SupervisorError::PolicyDenied(_))
        ));
        assert!(matches!(
            sup.spawn_job("rm", &["-rf".into(), "/tmp/x".into()], None, false, 80, 24, None, None),
            Err(SupervisorError::PolicyDenied(_))
        ));

        let env_job = sup
            .spawn_job("/usr/bin/env", &[], Some(&sb.0), false, 80, 24, None, Some(5000))
            .unwrap();
        let env_res = wait_job_done(&sup, env_job.job_id, Duration::from_secs(5));
        let env_txt = String::from_utf8_lossy(&env_res.data);
        assert!(env_txt.contains("CARGO_BUILD_JOBS=2"), "missing CARGO_BUILD_JOBS=2");
        assert!(env_txt.contains("GOMAXPROCS=2"), "missing GOMAXPROCS=2");
        assert!(env_txt.contains("MAKEFLAGS=-j2"), "missing MAKEFLAGS=-j2");

        // Spawn MAX_CONCURRENT_JOBS (8) sleepers and verify 9th is rejected with JOB_LIMIT_REACHED
        let mut active_ids = Vec::new();
        for _ in 0..MAX_CONCURRENT_JOBS {
            let j = sup
                .spawn_job("/usr/bin/sleep", &["10".into()], None, false, 80, 24, None, None)
                .unwrap();
            active_ids.push(j.job_id);
        }
        let ninth = sup.spawn_job("/usr/bin/true", &[], None, false, 80, 24, None, None);
        assert!(
            matches!(ninth, Err(SupervisorError::JobLimitReached)),
            "expected JobLimitReached, got {ninth:?}"
        );
        for jid in active_ids {
            let _ = sup.cancel_job(jid, true);
        }
    }

    #[test]
    fn test_m9_f6_multi_compiler_ansi_diagnostics_proof() {
        let sample = concat!(
            "\x1b[1m\x1b[31merror[E0308]\x1b[0m: mismatched types\n",
            " \x1b[34m-->\x1b[0m src/lib.rs:14:9\n",
            "\x1b[1msrc/ffi.c:22:5: \x1b[31merror:\x1b[0m use of undeclared identifier 'x'\n",
            "src/solver.f90:9:4:\n",
            "    Error: Symbol 'z' has no IMPLICIT type\n",
            "pkg/calc.go:31:12: undefined: missingVar\n",
            "  File \"tests/test_mod.py\", line 44, in test_run\n",
            "AssertionError: expected 1 == 2\n",
            "tests/test_inline.py:12: ValueError: negative domain\n",
        );

        let diags = parse_diagnostics(sample);
        assert!(diags.iter().all(|d| !d.message.contains('\x1b') && !d.file.contains('\x1b')));
        assert!(diags.iter().any(|d| d.tool == "rustc" && d.file == "src/lib.rs" && d.line == 14 && d.col == 9 && d.code == "E0308"));
        assert!(diags.iter().any(|d| d.tool == "clang/gcc" && d.file == "src/ffi.c" && d.line == 22 && d.col == 5));
        assert!(diags.iter().any(|d| d.tool == "gfortran" && d.file == "src/solver.f90" && d.line == 9 && d.col == 4));
        assert!(diags.iter().any(|d| d.tool == "go" && d.file == "pkg/calc.go" && d.line == 31 && d.col == 12));
        assert!(diags.iter().any(|d| d.tool == "python" && d.file == "tests/test_mod.py" && d.line == 44 && d.code == "AssertionError"));
        assert!(diags.iter().any(|d| d.tool == "pytest" && d.file == "tests/test_inline.py" && d.line == 12 && d.code == "ValueError"));
    }

    #[test]
    fn test_m9_bench_latency_sla() {
        let mut sample_1k = String::with_capacity(64 * 1024);
        for i in 0..200 {
            sample_1k.push_str(&format!(
                "\x1b[31merror[E0425]\x1b[0m: missing var v{i}\n --> src/m{i}.rs:{}:5\nsrc/c{i}.c:{}:3: warning: unused\npkg/g{i}.go:{}:2: bad\n  File \"t{i}.py\", line {}, in run\nRuntimeError: boom\n",
                i + 1,
                i + 2,
                i + 3,
                i + 4
            ));
        }

        // Warmup parse
        for _ in 0..5 {
            let _ = parse_diagnostics(&sample_1k);
        }
        let mut t_diag = Vec::with_capacity(100);
        for _ in 0..100 {
            let t0 = Instant::now();
            let ds = parse_diagnostics(&sample_1k);
            t_diag.push(t0.elapsed().as_micros() as u64);
            assert!(ds.len() >= 800);
        }

        let sb = M9Sandbox::new("bench_spawn");
        let sup = setup_sup(&sb);
        for _ in 0..5 {
            let j = sup.spawn_job("/usr/bin/true", &[], None, false, 80, 24, None, Some(5000)).unwrap();
            while sup.read_job(j.job_id, 0, 1).unwrap().state == JobState::Running {
                thread::yield_now();
            }
        }
        let mut t_spawn = Vec::with_capacity(50);
        for _ in 0..50 {
            let t0 = Instant::now();
            let j = sup.spawn_job("/usr/bin/true", &[], None, false, 80, 24, None, Some(5000)).unwrap();
            while sup.read_job(j.job_id, 0, 1).unwrap().state == JobState::Running {
                thread::yield_now();
            }
            t_spawn.push(t0.elapsed().as_micros() as u64);
        }

        let pct = |v: &mut Vec<u64>| -> (u64, u64) {
            v.sort_unstable();
            (v[v.len() / 2], v[(v.len() * 99) / 100])
        };
        let (dp50, dp99) = pct(&mut t_diag);
        let (sp50, sp99) = pct(&mut t_spawn);
        println!(
            "M9_RELEASE_BENCH: parse_diag_1k p50={dp50}us p99={dp99}us | job_spawn_reap p50={sp50}us p99={sp99}us"
        );
    }

    #[test]
    fn test_m185_persistent_shell_cd_pipes_and_sigint() {
        struct M185ShellSandbox {
            root: PathBuf,
        }
        impl M185ShellSandbox {
            fn new() -> Self {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let root = PathBuf::from(format!("/tmp/wright-m185-shell-{nanos}"));
                fs::create_dir_all(root.join("subdir")).expect("mkdir m185");
                Self { root }
            }
        }
        impl Drop for M185ShellSandbox {
            fn drop(&mut self) {
                if self.root.to_string_lossy().starts_with("/tmp/wright-m185-") {
                    let _ = fs::remove_dir_all(&self.root);
                }
            }
        }

        let sb = M185ShellSandbox::new();
        let db = sb.root.join("caps.db");
        let sup = JobSupervisor::new(db, [0x42; 32]).expect("start supervisor");
        let sh = sup
            .spawn_shell(Some(&sb.root), 100, 30)
            .expect("spawn persistent shell");
        assert!(sh.use_pty);

        let mut offset = 0u64;
        let mut acc = String::new();
        let read_until = |sup: &JobSupervisor, jid: u64, off: &mut u64, acc: &mut String, needle: &str| {
            let dl = Instant::now() + Duration::from_secs(4);
            while Instant::now() < dl {
                if let Ok(r) = sup.read_job(jid, *off, 65536) {
                    *off = r.next_offset;
                    if !r.data.is_empty() {
                        acc.push_str(&strip_ansi_sequences(&String::from_utf8_lossy(&r.data)));
                    }
                    if acc.contains(needle) {
                        return true;
                    }
                }
                thread::sleep(Duration::from_millis(20));
            }
            false
        };

        // 1. Stateful `cd subdir` + subsequent separate `pwd`
        sup.write_job(sh.job_id, b"cd subdir\n").expect("write cd");
        thread::sleep(Duration::from_millis(80));
        sup.write_job(sh.job_id, b"pwd\n").expect("write pwd");
        let expected_sub = sb.root.join("subdir").to_string_lossy().into_owned();
        assert!(
            read_until(&sup, sh.job_id, &mut offset, &mut acc, &expected_sub),
            "persistent shell lost cd cwd: {acc}"
        );

        // 2. POSIX pipes + count
        sup.write_job(sh.job_id, b"printf \"a\\nb\\nc\\n\" | wc -l | awk '{print \"PIPE_CNT=\"$1}'\n")
            .expect("write pipe");
        assert!(
            read_until(&sup, sh.job_id, &mut offset, &mut acc, "PIPE_CNT=3"),
            "pipe failed in shell: {acc}"
        );

        // 3. Ctrl+C (\x03) interrupts long-running child without killing persistent shell
        sup.write_job(sh.job_id, b"sleep 30\n").expect("write sleep");
        thread::sleep(Duration::from_millis(120));
        sup.interrupt_job(sh.job_id).expect("send ctrl-c");
        thread::sleep(Duration::from_millis(120));
        sup.write_job(sh.job_id, b"echo ALIVE_AFTER_CTRL_C\n")
            .expect("write echo after ctrl-c");
        assert!(
            read_until(&sup, sh.job_id, &mut offset, &mut acc, "ALIVE_AFTER_CTRL_C"),
            "shell died on Ctrl+C: {acc}"
        );
        assert_eq!(sup.read_job(sh.job_id, offset, 64).unwrap().state, JobState::Running);

        // 4. Clean exit & 0 zombies
        sup.write_job(sh.job_id, b"exit 0\n").expect("exit shell");
        let wait_dl = Instant::now() + Duration::from_secs(3);
        while Instant::now() < wait_dl {
            if sup.read_job(sh.job_id, offset, 64).unwrap().state != JobState::Running {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_ne!(sup.read_job(sh.job_id, offset, 64).unwrap().state, JobState::Running);
    }

    #[test]
    fn test_m20_pty_resize_and_vt100_alt_screen_stream() {
        struct M20PtyDir(PathBuf);
        impl Drop for M20PtyDir {
            fn drop(&mut self) {
                if self.0.to_string_lossy().starts_with("/tmp/wright-m20-") {
                    let _ = fs::remove_dir_all(&self.0);
                }
            }
        }
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = M20PtyDir(PathBuf::from(format!(
            "/tmp/wright-m20-pty-{}-{nanos}",
            std::process::id()
        )));
        fs::create_dir_all(&dir.0).expect("mkdir");
        let db = dir.0.join("caps.db");
        let sup = JobSupervisor::new(db, [7u8; 32]).expect("supervisor");
        let sh = sup
            .spawn_shell(Some(&dir.0), 80, 24)
            .expect("spawn interactive shell");

        sup.resize_pty(sh.job_id, 100, 30).expect("resize 100x30");
        thread::sleep(Duration::from_millis(60));
        sup.write_job(
            sh.job_id,
            b"stty size && printf '\\033[38;5;196mRED256\\033[38;2;10;200;120mTC\\033[?1049hALT_ON\\033[?1049lALT_OFF\\n'\n",
        )
        .expect("write vt100 test");

        let mut offset = 0u64;
        let mut raw_bytes = Vec::new();
        let dl = Instant::now() + Duration::from_secs(4);
        while Instant::now() < dl {
            let rd = sup.read_job(sh.job_id, offset, 32768).expect("read pty");
            if !rd.data.is_empty() {
                raw_bytes.extend_from_slice(&rd.data);
                offset = rd.next_offset;
            }
            let text = String::from_utf8_lossy(&raw_bytes);
            if text.contains("30 100") && text.contains("ALT_OFF") {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let text = String::from_utf8_lossy(&raw_bytes);
        assert!(text.contains("30 100"), "TIOCSWINSZ resize missing: {text}");
        assert!(text.contains("\x1b[38;5;196mRED256"), "256-color sequence stripped: {text}");
        assert!(text.contains("\x1b[38;2;10;200;120mTC"), "TrueColor sequence stripped: {text}");
        assert!(text.contains("\x1b[?1049hALT_ON"), "alt-screen enter stripped: {text}");
        assert!(text.contains("\x1b[?1049lALT_OFF"), "alt-screen leave stripped: {text}");

        sup.write_job(sh.job_id, b"exit 0\n").ok();
        sup.shutdown_all();
    }

    #[test]
    fn test_m21_pty_eventfd_delayed_wake_past_320ms() {
        use std::os::fd::AsRawFd;
        let sb = M9Sandbox::new("pty_evfd_wake");
        let sup = setup_sup(&sb);
        let sh = sup.spawn_shell(Some(&sb.0), 80, 24).expect("spawn shell");
        let wake_fd = sup.dup_job_wake_fd(sh.job_id).expect("dup wake_fd");

        sup.write_job(sh.job_id, b"sleep 0.45 && echo WAKE_AFTER_450MS_OK\n")
            .expect("write delayed cmd");

        let mut offset = 0u64;
        let mut acc = String::new();
        let mut wakes = 0u32;
        let dl = Instant::now() + Duration::from_secs(4);
        while Instant::now() < dl {
            let mut pfd = libc::pollfd {
                fd: wake_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let rem_ms = dl.saturating_duration_since(Instant::now()).as_millis().min(2000) as i32;
            let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
            assert!(rc > 0, "eventfd poll timed out before delayed PTY output arrived; acc={acc:?}");
            let mut val: u64 = 0;
            unsafe {
                let _ = libc::read(
                    wake_fd.as_raw_fd(),
                    (&mut val as *mut u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                );
            }
            wakes += 1;
            let rd = sup.read_job(sh.job_id, offset, 32768).expect("read pty");
            offset = rd.next_offset;
            acc.push_str(&String::from_utf8_lossy(&rd.data));
            if acc.split(['\r', '\n']).any(|l| l.trim() == "WAKE_AFTER_450MS_OK") {
                break;
            }
        }
        assert!(
            acc.split(['\r', '\n']).any(|l| l.trim() == "WAKE_AFTER_450MS_OK"),
            "delayed PTY output missing after 450ms pause (wakes={wakes}): {acc:?}"
        );
        let _ = sup.cancel_job(sh.job_id, true);
    }

    fn ring_content(ring: &OutputRing) -> Vec<u8> {
        ring.buf.iter().copied().collect()
    }

    #[test]
    fn test_m29_output_ring_exact_cap_boundary_and_one_byte_eviction() {
        let mut ring = OutputRing::default();
        ring.append(&vec![b'A'; MAX_JOB_RING_BYTES]);
        assert_eq!(ring.head_offset, 0);
        assert_eq!(ring.dropped_bytes, 0);
        assert_eq!(ring.total_bytes, MAX_JOB_RING_BYTES as u64);
        assert_eq!(ring.buf.len(), MAX_JOB_RING_BYTES);

        // One byte past the cap evicts exactly one byte from the head.
        ring.append(b"B");
        assert_eq!(ring.total_bytes, MAX_JOB_RING_BYTES as u64 + 1);
        assert_eq!(ring.dropped_bytes, 1);
        assert_eq!(ring.head_offset, 1);
        assert_eq!(ring.buf.len(), MAX_JOB_RING_BYTES);
        assert_eq!(ring.buf.back(), Some(&b'B'));

        let (data, next) = ring.read_since(0, MAX_JOB_READ_BYTES);
        assert_eq!(data.len(), MAX_JOB_READ_BYTES);
        assert_eq!(data[0], b'A');
        assert_eq!(next, 1 + data.len() as u64);
        assert!(next >= ring.head_offset, "read must never rewind behind head");
        assert!(next <= ring.total_bytes);
    }

    #[test]
    fn test_m29_output_ring_oversized_chunk_keeps_newest_tail() {
        let mut ring = OutputRing::default();
        ring.append(b"old");
        let big: Vec<u8> = (0..MAX_JOB_RING_BYTES + 100).map(|i| (i % 251) as u8).collect();
        ring.append(&big);

        assert_eq!(ring.buf.len(), MAX_JOB_RING_BYTES);
        assert_eq!(ring.dropped_bytes, 3 + 100);
        assert_eq!(ring.head_offset, ring.dropped_bytes);
        assert_eq!(ring.total_bytes, 3 + big.len() as u64);

        let mut expected = Vec::new();
        expected.extend_from_slice(b"old");
        expected.extend_from_slice(&big);
        let tail = &expected[expected.len() - MAX_JOB_RING_BYTES..];
        assert_eq!(ring_content(&ring).as_slice(), tail);

        let (data, next) = ring.read_since(ring.head_offset, MAX_JOB_READ_BYTES);
        assert_eq!(data.as_slice(), &tail[..MAX_JOB_READ_BYTES]);
        assert_eq!(next, ring.head_offset + MAX_JOB_READ_BYTES as u64);
    }

    #[test]
    fn test_m29_output_ring_mid_chunk_reads_are_contiguous_and_monotonic() {
        let mut ring = OutputRing::default();
        let chunks: [&[u8]; 3] = [b"first-", b"second-chunk-", b"third"];
        let mut expected = Vec::new();
        for c in chunks {
            ring.append(c);
            expected.extend_from_slice(c);
        }

        let mut collected = Vec::new();
        let mut off = 0u64;
        loop {
            let (data, next) = ring.read_since(off, 5);
            assert!(next >= off, "next_offset rewound below the requested offset");
            assert!(next <= ring.total_bytes);
            if data.is_empty() {
                break;
            }
            collected.extend_from_slice(&data);
            off = next;
        }
        assert_eq!(collected, expected);
        assert_eq!(off, ring.total_bytes);

        // Tail read at the stream end is idempotent.
        let (tail, next) = ring.read_since(off, 5);
        assert!(tail.is_empty());
        assert_eq!(next, off);
    }

    #[test]
    fn test_m29_output_ring_stale_offset_clamps_to_head_without_rewind() {
        let mut ring = OutputRing::default();
        ring.append(&vec![b'a'; MAX_JOB_RING_BYTES + 64]);
        let (early, off1) = ring.read_since(0, 32);
        assert_eq!(early.len(), 32);
        // The oversized append already evicted its first 64 bytes, so a stale
        // offset 0 is clamped to head_offset before the read advances 32 bytes.
        assert_eq!(ring.head_offset, 64);
        assert_eq!(off1, ring.head_offset + 32);

        ring.append(&vec![b'b'; 128]);
        assert!(ring.head_offset > off1, "consumer offset must now be stale");

        let (data, next) = ring.read_since(off1, 64);
        assert_eq!(data.len(), 64);
        assert_eq!(next, ring.head_offset + 64);
        assert!(next > off1, "stale offset must advance, never rewind");
        assert!(next <= ring.total_bytes);
    }

    #[test]
    fn test_m29_output_ring_offset_accounting_invariant_across_appends() {
        let mut ring = OutputRing::default();
        let sizes = [
            1usize,
            7,
            4096,
            MAX_JOB_RING_BYTES / 2,
            MAX_JOB_RING_BYTES,
            MAX_JOB_RING_BYTES + 1,
            3,
        ];
        let mut appended = 0u64;
        for (i, &n) in sizes.iter().enumerate() {
            ring.append(&vec![(i % 251) as u8; n]);
            appended += n as u64;
            assert_eq!(ring.total_bytes, appended);
            assert_eq!(ring.head_offset, ring.dropped_bytes);
            assert_eq!(ring.head_offset, ring.total_bytes - ring.buf.len() as u64);
            assert!(ring.buf.len() <= MAX_JOB_RING_BYTES);
        }

        // Reading [head, total) yields exactly the retained bytes.
        let mut collected = Vec::new();
        let mut off = ring.head_offset;
        while off < ring.total_bytes {
            let (data, next) = ring.read_since(off, 1000);
            assert!(!data.is_empty());
            assert!(next > off);
            collected.extend_from_slice(&data);
            off = next;
        }
        assert_eq!(off, ring.total_bytes);
        assert_eq!(collected, ring_content(&ring));
    }

    #[test]
    fn test_m29_job_read_offsets_monotonic_across_live_eviction() {
        let sb = M9Sandbox::new("f7_offsets");
        let sup = setup_sup(&sb);
        let info = sup
            .spawn_job(
                "/usr/bin/python3",
                &[
                    "-c".into(),
                    "import sys\nfor _ in range(64): sys.stdout.write('x'*65536)".into(),
                ],
                Some(&sb.0),
                false,
                80,
                24,
                None,
                Some(10000),
            )
            .unwrap();

        let mut off = 0u64;
        let mut prev_stream = 0u64;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let r = sup.read_job(info.job_id, off, 4096).unwrap();
            assert!(
                r.next_offset >= off,
                "job_read rewound a valid consumer offset: off={off} next={}",
                r.next_offset
            );
            assert!(r.next_offset >= r.head_offset);
            assert!(r.next_offset <= r.stream_offset);
            assert!(r.stream_offset >= prev_stream, "stream offset regressed");
            assert_eq!(r.dropped_bytes, r.head_offset);
            assert!(r.stream_offset - r.head_offset <= MAX_JOB_RING_BYTES as u64);
            prev_stream = r.stream_offset;
            off = r.next_offset;
            if r.state != JobState::Running && r.data.is_empty() {
                break;
            }
            assert!(Instant::now() < deadline, "job read loop timed out");
            thread::sleep(Duration::from_millis(1));
        }
        // 4 MiB written through a 2 MiB ring: eviction necessarily occurred.
        assert!(prev_stream > MAX_JOB_RING_BYTES as u64);
    }

    #[test]
    fn test_pty_transport_burst_varied_chunks_exact_tail_and_offsets() {
        let mut ring = OutputRing::default();
        let chunk_sizes = [4096usize, 131_072, 65_537];
        let total_target = 3 * 1024 * 1024 + 123;
        let mut expected = Vec::with_capacity(total_target);
        let mut written = 0usize;
        let mut ci = 0usize;
        let mut prev_head = 0u64;
        let mut prev_dropped = 0u64;
        while written < total_target {
            let want = chunk_sizes[ci % chunk_sizes.len()].min(total_target - written);
            let chunk: Vec<u8> = (written..written + want)
                .map(|i| ((i * 31 + (i >> 8) * 17) % 251) as u8)
                .collect();
            ring.append(&chunk);
            expected.extend_from_slice(&chunk);
            written += want;
            ci += 1;
            assert_eq!(ring.total_bytes, written as u64);
            assert_eq!(ring.head_offset, ring.dropped_bytes);
            assert!(ring.head_offset >= prev_head, "head_offset must not regress");
            assert!(ring.dropped_bytes >= prev_dropped, "dropped_bytes must not regress");
            assert!(ring.buf.len() <= MAX_JOB_RING_BYTES);
            prev_head = ring.head_offset;
            prev_dropped = ring.dropped_bytes;
        }
        assert!(ring.dropped_bytes > 0, "multi-megabyte burst must evict bytes");
        assert_eq!(ring.head_offset, ring.total_bytes - ring.buf.len() as u64);
        let tail = &expected[expected.len() - MAX_JOB_RING_BYTES..];
        assert_eq!(ring_content(&ring).as_slice(), tail);
        let (data, next) = ring.read_since(0, MAX_JOB_READ_BYTES);
        assert_eq!(data.as_slice(), &tail[..MAX_JOB_READ_BYTES]);
        assert_eq!(next, ring.head_offset + MAX_JOB_READ_BYTES as u64);
    }

    #[test]
    fn test_pty_transport_read_since_clamps_and_monotonic_under_eviction() {
        let mut ring = OutputRing::default();
        let mut expected = Vec::new();
        let first: Vec<u8> = (0..MAX_JOB_RING_BYTES + 300_000)
            .map(|i| (i % 241) as u8)
            .collect();
        ring.append(&first);
        expected.extend_from_slice(&first);
        assert_eq!(ring.head_offset, 300_000);

        // A stale offset behind head is clamped forward, never rewound.
        let (clamped, off0) = ring.read_since(0, 65_536);
        assert_eq!(clamped.len(), 65_536);
        assert_eq!(clamped[0], expected[ring.head_offset as usize]);
        assert_eq!(off0, ring.head_offset + 65_536);
        assert!(off0 > ring.head_offset);

        // Read while the producer keeps evicting; the consumer offset must
        // advance monotonically and stay within [head_offset, total_bytes].
        let mut off = off0;
        let mut prev_off = off0;
        for round in 0..8u8 {
            let chunk: Vec<u8> = (0..200_000usize)
                .map(|i| ((i * 7 + round as usize) % 239) as u8)
                .collect();
            ring.append(&chunk);
            expected.extend_from_slice(&chunk);
            assert!(ring.head_offset > off, "producer must overtake consumer");
            assert_eq!(ring.head_offset, ring.total_bytes - ring.buf.len() as u64);

            let (data, next) = ring.read_since(off, 65_536);
            assert!(!data.is_empty());
            assert!(next >= off, "read_since returned next_offset below requested offset");
            assert!(next >= prev_off, "next_offset must be monotonic under eviction");
            assert!(next >= ring.head_offset);
            assert!(next <= ring.total_bytes);
            let start = off.max(ring.head_offset);
            let expected_slice = &expected[start as usize..start as usize + data.len()];
            assert_eq!(data.as_slice(), expected_slice);
            prev_off = next;
            off = next;
        }

        // At the stream end, a read returns empty data and an idempotent offset.
        let (end_data, end_next) = ring.read_since(ring.total_bytes, 1024);
        assert!(end_data.is_empty());
        assert_eq!(end_next, ring.total_bytes);
    }

    #[test]
    fn test_pty_transport_cross_chunk_diagnostics_parsing_and_dedup() {
        let sample = concat!(
            "\x1b[1m\x1b[31merror[E0308]\x1b[0m: mismatched types\n",
            " \x1b[34m-->\x1b[0m src/lib.rs:14:9\n",
            "\x1b[1msrc/ffi.c:22:5: \x1b[31merror:\x1b[0m use of undeclared identifier 'x'\n",
            "pkg/calc.go:31:12: undefined: missingVar\n",
            "  File \"tests/test_mod.py\", line 44, in test_run\n",
            "AssertionError: expected 1 == 2\n",
            "tests/test_inline.py:12: ValueError: negative domain\n",
        );
        let bytes = sample.as_bytes();
        let mut ring = OutputRing::default();
        // Split across chunk boundaries that fall mid-line and mid-ANSI escape.
        let cuts = [3usize, 1, 11, 29, 64, 5, 97, 13, 200, 7];
        let mut pos = 0usize;
        let mut ci = 0usize;
        while pos < bytes.len() {
            let take = cuts[ci % cuts.len()].min(bytes.len() - pos);
            ring.append(&bytes[pos..pos + take]);
            pos += take;
            ci += 1;
        }
        assert!(ring.pending_line.is_empty());
        assert_eq!(ring.diagnostics.len(), 5);
        let diags = &ring.diagnostics;
        assert!(diags.iter().any(|d| d.tool == "rustc" && d.file == "src/lib.rs" && d.line == 14 && d.col == 9 && d.code == "E0308"));
        assert!(diags.iter().any(|d| d.tool == "clang/gcc" && d.file == "src/ffi.c" && d.line == 22 && d.col == 5));
        assert!(diags.iter().any(|d| d.tool == "go" && d.file == "pkg/calc.go" && d.line == 31 && d.col == 12));
        assert!(diags.iter().any(|d| d.tool == "python" && d.file == "tests/test_mod.py" && d.line == 44 && d.code == "AssertionError"));
        assert!(diags.iter().any(|d| d.tool == "pytest" && d.file == "tests/test_inline.py" && d.line == 12 && d.code == "ValueError"));

        // Re-feeding the same diagnostics in a single chunk dedups unchanged.
        ring.append(bytes);
        assert_eq!(ring.diagnostics.len(), 5);
        assert_eq!(ring.diag_seen.len(), 5);
    }

    #[test]
    fn test_pty_transport_pending_line_16k_cap_truncation_preserved() {
        const CAP: usize = 16 * 1024;
        let prefix = "src/huge.c:7:3: error: ";
        let mut line = Vec::with_capacity(prefix.len() + 20 * 1024);
        line.extend_from_slice(prefix.as_bytes());
        line.resize(prefix.len() + 20 * 1024, b'x');
        let mut ring = OutputRing::default();
        // Feed the oversized line in two chunks without the newline.
        let split = 10_000usize;
        ring.append(&line[..split]);
        assert_eq!(ring.pending_line.len(), split);
        ring.append(&line[split..]);
        assert_eq!(ring.pending_line.len(), CAP, "pending_line must cap at 16 KiB");
        assert_eq!(&ring.pending_line[..prefix.len()], prefix.as_bytes());
        assert!(ring.pending_line[prefix.len()..].iter().all(|&b| b == b'x'));

        // A trailing segment beyond the cap is ignored, including extra bytes
        // before the newline that finally flushes the buffered line.
        ring.append(b"IGNORED-TAIL\n");
        assert!(ring.pending_line.is_empty());
        assert_eq!(ring.diagnostics.len(), 1);
        assert_eq!(ring.diagnostics[0].file, "src/huge.c");
        assert_eq!(ring.diagnostics[0].line, 7);
        assert_eq!(ring.diagnostics[0].col, 3);
        assert_eq!(ring.diagnostics[0].severity, "error");
        assert_eq!(ring.diagnostics[0].message.len(), CAP - prefix.len());
        assert!(ring.diagnostics[0].message.bytes().all(|b| b == b'x'));

        // A trailing segment without a newline also appends up to the cap only.
        let mut trailing = OutputRing::default();
        trailing.append(&vec![b'z'; CAP + 512]);
        assert_eq!(trailing.pending_line.len(), CAP);
        trailing.append(b"more");
        assert_eq!(trailing.pending_line.len(), CAP);
        trailing.flush_pending_diag();
        assert!(trailing.pending_line.is_empty());
        assert!(trailing.diagnostics.is_empty());
    }

    #[test]
    fn test_k6_07_dup_owned_fd_survives_close_and_reuse() {
        use std::os::fd::AsRawFd;
        let sb = M9Sandbox::new("k6_07_dup_fd");
        let mut pipe_fds = [-1i32; 2];
        // SAFETY: `pipe_fds` is a valid two-element stack array.
        let rc = unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) };
        assert_eq!(rc, 0, "pipe2 failed: {}", std::io::Error::last_os_error());

        let dup = dup_owned_fd_cloexec(pipe_fds[1]).expect("duplicate pipe write end");
        // Close the original descriptor exactly as close_fds() does, then allocate a new
        // file descriptor that can occupy the recycled slot.
        // SAFETY: `pipe_fds[1]` is the owned original write end, closed once.
        unsafe { libc::close(pipe_fds[1]) };
        let target = sb.0.join("reused_fd_target.bin");
        let reused = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&target)
            .expect("create descriptor-reuse target");
        let _ = reused.as_raw_fd();

        let marker = b"K6_07_DUP_SAFE\n";
        // SAFETY: `dup` is an owned open pipe write end; marker bytes are valid.
        let n = unsafe {
            libc::write(
                dup.as_raw_fd(),
                marker.as_ptr().cast::<libc::c_void>(),
                marker.len(),
            )
        };
        assert_eq!(n as usize, marker.len(), "dup write failed: {}", std::io::Error::last_os_error());
        let mut buf = [0u8; 64];
        // SAFETY: `pipe_fds[0]` is the owned read end; buf is valid writable memory.
        let n = unsafe {
            libc::read(
                pipe_fds[0],
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        assert_eq!(n as usize, marker.len());
        assert_eq!(&buf[..marker.len()], marker);
        assert_eq!(
            reused.metadata().expect("target metadata").len(),
            0,
            "write through dup must not land in a recycled descriptor"
        );
        // SAFETY: `pipe_fds[0]` is the owned read end, closed once.
        unsafe { libc::close(pipe_fds[0]) };
    }

    #[test]
    fn test_k6_07_concurrent_write_resize_cancel_never_leaks_into_reused_fd() {
        let sb = M9Sandbox::new("k6_07_fd_race");
        let sup = setup_sup(&sb);
        const ROUNDS: usize = 12;
        const OLD_MARKER: &[u8] = b"K6_07_FOREIGN_MARKER\n";
        const NEW_PAYLOAD: &[u8] = b"K6_07_NEW_JOB_OK\n";

        for round in 0..ROUNDS {
            let old = sup
                .spawn_shell(Some(&sb.0), 80, 24)
                .expect("spawn old PTY shell");
            let barrier = std::sync::Barrier::new(2);
            std::thread::scope(|scope| {
                let writer = scope.spawn(|| {
                    barrier.wait();
                    for i in 0..2000usize {
                        if sup.write_job(old.job_id, OLD_MARKER).is_err() {
                            break;
                        }
                        if sup
                            .resize_pty(old.job_id, 80 + (i % 20) as u16, 24)
                            .is_err()
                        {
                            break;
                        }
                    }
                });
                barrier.wait();
                // Let the writer enter write_job/resize_pty before cancel closes the fds.
                std::thread::yield_now();
                let _ = sup.cancel_job(old.job_id, true);
                let new_job = sup
                    .spawn_job(
                        "/usr/bin/cat",
                        &[],
                        Some(&sb.0),
                        false,
                        80,
                        24,
                        None,
                        None,
                    )
                    .expect("spawn replacement cat");
                let wrote = sup
                    .write_job(new_job.job_id, NEW_PAYLOAD)
                    .expect("write replacement job");
                assert_eq!(wrote, NEW_PAYLOAD.len());

                let mut data = Vec::new();
                let mut off = 0u64;
                let deadline = Instant::now() + Duration::from_secs(3);
                while Instant::now() < deadline {
                    let rd = sup
                        .read_job(new_job.job_id, off, 65536)
                        .expect("read replacement job");
                    off = rd.next_offset;
                    data.extend_from_slice(&rd.data);
                    if data.windows(NEW_PAYLOAD.len()).any(|w| w == NEW_PAYLOAD) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                assert!(
                    data.windows(NEW_PAYLOAD.len()).any(|w| w == NEW_PAYLOAD),
                    "round {round}: replacement job missing payload: {:?}",
                    String::from_utf8_lossy(&data)
                );
                assert!(
                    !data.windows(OLD_MARKER.len()).any(|w| w == OLD_MARKER),
                    "round {round}: fd reuse leaked old job write into replacement job: {:?}",
                    String::from_utf8_lossy(&data)
                );
                let _ = sup.cancel_job(new_job.job_id, true);
                let _ = writer.join();
            });
        }
    }

    #[test]
    fn test_round2_cancel_kills_interactive_shell_foreground_and_background_children() {
        let sb = M9Sandbox::new("r2_session_kill");
        let sup = setup_sup(&sb);
        let sh = sup
            .spawn_shell_profile(Some(&sb.0), 80, 24, Some("bash"))
            .expect("spawn interactive bash");
        let cmd = b"sleep 60 & BG=$!; echo BG_PID=$BG; sleep 60\n";
        let _ = sup.write_job(sh.job_id, cmd).expect("write shell command");

        let mut acc = String::new();
        let mut off = 0u64;
        let mut bg_pid: Option<i32> = None;
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline && bg_pid.is_none() {
            let rd = sup.read_job(sh.job_id, off, 65536).expect("read shell");
            off = rd.next_offset;
            acc.push_str(&String::from_utf8_lossy(&rd.data));
            for line in acc.lines() {
                if let Some(rest) = line.trim().strip_prefix("BG_PID=")
                    && let Ok(p) = rest.trim().parse::<i32>()
                    && p > 1
                {
                    bg_pid = Some(p);
                    break;
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        let bg_pid = bg_pid.expect("interactive bash did not report BG_PID");
        // Give the foreground `sleep 60` time to enter its own job-control pgroup.
        thread::sleep(Duration::from_millis(150));

        let (reaped, _) = sup.cancel_job(sh.job_id, true).expect("cancel interactive bash");
        assert!(reaped, "interactive bash leader was not reaped");
        assert!(
            !sup.job_wake_fd_is_open(sh.job_id),
            "cancel_job leaked kernel wake_fd"
        );

        let mut bg_dead = false;
        for _ in 0..50 {
            let rc = unsafe { libc::kill(bg_pid, 0) };
            if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                bg_dead = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            bg_dead,
            "background child pid={bg_pid} survived cancel_job on interactive bash session"
        );
    }

    #[test]
    fn test_round2_pollhup_does_not_hang_and_closes_wake_fd_on_exit() {
        let sb = M9Sandbox::new("r2_pollhup");
        let sup = setup_sup(&sb);
        let job = sup
            .spawn_job(
                "/usr/bin/sh",
                &[
                    "-c".into(),
                    "exec 1>&- 2>&-; sleep 0.2; exit 0".into(),
                ],
                Some(&sb.0),
                false,
                80,
                24,
                None,
                Some(5000),
            )
            .expect("spawn fd-closing sh");
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut exited = false;
        while Instant::now() < deadline {
            let rd = sup.read_job(job.job_id, 0, 4096).expect("read job");
            if rd.state == JobState::Exited {
                assert_eq!(rd.exit_code, Some(0));
                exited = true;
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(exited, "child that closed stdout before exit was not reaped");
        assert!(
            !sup.job_wake_fd_is_open(job.job_id),
            "normal job exit leaked kernel wake_fd"
        );
    }

    #[test]
    fn test_round2_resize_pty_rejects_zero_dimensions() {
        let sb = M9Sandbox::new("r2_resize_zero");
        let sup = setup_sup(&sb);
        let sh = sup.spawn_shell(Some(&sb.0), 80, 24).expect("spawn shell");
        assert!(sup.resize_pty(sh.job_id, 0, 24).is_err());
        assert!(sup.resize_pty(sh.job_id, 80, 0).is_err());
        assert!(sup.resize_pty(sh.job_id, 40, 12).is_ok());
        let _ = sup.cancel_job(sh.job_id, true);
    }

    #[test]
    fn test_round2_interactive_env_forwards_portable_toolchain_vars() {
        let env = build_safe_envp_for_mode(true);
        let keys: Vec<String> = env
            .iter()
            .filter_map(|c| c.to_str().ok())
            .filter_map(|s| s.split_once('=').map(|(k, _)| k.to_string()))
            .collect();
        assert!(keys.contains(&"TERM".to_string()));
        assert!(keys.contains(&"COLORTERM".to_string()));
        // If host sets CARGO_TARGET_DIR or GOPATH, interactive shells inherit them.
        if std::env::var("CARGO_TARGET_DIR").is_ok() {
            assert!(keys.contains(&"CARGO_TARGET_DIR".to_string()));
        }
        if std::env::var("GOPATH").is_ok() {
            assert!(keys.contains(&"GOPATH".to_string()));
        }
    }
}
