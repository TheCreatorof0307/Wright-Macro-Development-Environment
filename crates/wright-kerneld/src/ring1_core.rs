//! Capability-Scoped Process-Isolated Ring 1 Cognitive Plane (M23–M25 Wave 1 Hardening).
//!
//! Architecture & Isolation Boundary:
//! - Runs cognitive workloads (locality prewarming, Module C thermal/load optimizer, and
//!   Module D neuro-symbolic Maia IR analysis) inside a dedicated out-of-process OS child
//!   (`wright-kerneld --internal-ring1-worker --ipc-fd 3`) with MMU address-space isolation:
//!   - Communicates exclusively over an anonymous `socketpair(AF_UNIX)` (fd 3); inherited
//!     descriptors `>= 4` are closed via `close_range`, `PR_SET_PDEATHSIG(SIGKILL)` guarantees
//!     zero orphans on parent exit, and `setpgid(0, 0)` isolates the worker process group.
//!   - Enforces a fail-closed x86_64 cBPF `seccomp` filter (`PR_SET_NO_NEW_PRIVS`,
//!     `AUDIT_ARCH_X86_64`, x32 `>= 0x40000000 -> EPERM`) blocking all network/socket,
//!     `io_uring`, `ptrace`, `execve`/`fork`, and destructive filesystem syscalls.
//!   - Holds zero Ring 0 memory references or `Tier3Commit` write handles; if killed via
//!     `SIGKILL` or `SIGABRT`, Ring 0 suffers `0 ms` critical-path stall, reaps cleanly
//!     (`0` zombies), and auto-respawns a fresh worker PID.
//!   - The Ring 0 supervisor thread (`wright-ring1-sup`) bridges `Ring1BusHandle`,
//!     `Ring1LeaseHandle`, and verified-session containment callbacks (H12).

use crate::ffi_arena::{OwnedBuffer, detect_language, extract_fallback_proximity};
use crate::rbac::VerifiedSessionIdentity;
use crate::resource_lease::{ExecutionLane, LeaseError, LeaseGuard, ResourceLeaseManager};
use crate::vcs::{blake3_hash_parts, blake3_hex};
use crate::wire::{MsgValue, decode_frame, encode_frame};
use crate::workspace_scan::{
    is_hard_excluded_file_name, is_hard_excluded_rel, is_unbounded_workspace_root,
};
use crate::wright_bus::{BusEnvelope, BusPollResult, BusTopic, WrightBus, clock_monotonic_ns};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const RING1_MAX_IPC_FRAME_BYTES: usize = 1024 * 1024;
pub const RING1_IPC_TIMEOUT_MS: i32 = 500;

pub const RING1_LRU_CAPACITY: usize = 512;
pub const RING1_MAX_PREWARM_FILE_BYTES: usize = 256 * 1024;
pub const RING1_MAX_NEIGHBORS_PER_EVENT: usize = 4;
pub const RING1_ANOMALY_WINDOW_NS: u64 = 60_000_000_000; // 60 seconds
pub const RING1_POLICY_BURST_THRESHOLD: usize = 3;
pub const OPTIMIZER_HORIZON_SEC: f64 = 5.0;
pub const OPTIMIZER_PREDICTIVE_TEMP_C: f64 = 87.0;
pub const OPTIMIZER_PREDICTIVE_SLOPE_C_PER_S: f64 = 1.5;
pub const OPTIMIZER_THERMAL_CLAMP_C: f64 = 88.0;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OptimizerRegime {
    Nominal,
    PredictivePacing,
    ThermalClamp,
}

impl OptimizerRegime {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "NOMINAL",
            Self::PredictivePacing => "PREDICTIVE_PACING",
            Self::ThermalClamp => "THERMAL_CLAMP",
        }
    }
}

#[derive(Clone, Debug)]
pub struct OptimizerTaskHint {
    pub task_id: String,
    pub estimated_cost_ms: u64,
    pub thermal_weight: u8,
    pub critical_path_depth: u32,
}

#[derive(Clone, Debug)]
pub struct OptimizerPlan {
    pub regime: OptimizerRegime,
    pub temp_c: f64,
    pub thermal_slope_c_per_s: f64,
    pub predicted_temp_c: f64,
    pub recommended_concurrency: u8,
    pub ordered_task_ids: Vec<String>,
    pub schedules_computed: u64,
    pub predictive_throttles_total: u64,
}

#[derive(Clone, Debug)]
pub struct WarmedFileEntry {
    pub path: String,
    pub lang: String,
    pub blake3_hash: String,
    pub symbol_count: usize,
    pub warmed_epoch_ms: u64,
}

#[derive(Clone, Debug)]
pub struct AnomalyAlertRecord {
    pub actor_id: String,
    pub reason: String,
    pub burst_count: usize,
    pub containment_action: String,
    pub epoch_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeuroSymbolicProposal {
    pub violation_code: String,
    pub target_node: String,
    pub severity: String,
    pub proposed_tier: String,
    pub action_summary: String,
    pub patch_guidance: String,
    pub proof_blake3: String,
}

#[derive(Clone, Debug)]
pub struct Ring1StatusSnapshot {
    pub state: String,
    pub isolation_mode: String,
    pub worker_pid: u32,
    pub worker_respawns: u64,
    pub seccomp_enforced: bool,
    pub events_processed: u64,
    pub cache_warmed_total: u64,
    pub cache_entries: usize,
    pub anomaly_alerts_total: u64,
    pub thermal_yields: u64,
    pub isolated_panics: u64,
    pub last_latency_us: u64,
    pub optimizer_regime: String,
    pub thermal_slope_c_per_s: f64,
    pub predicted_temp_c: f64,
    pub schedules_computed: u64,
    pub predictive_throttles_total: u64,
    pub recent_warmed: Vec<WarmedFileEntry>,
    pub recent_alerts: Vec<AnomalyAlertRecord>,
}

/// Ring 0 containment hook. Arguments: `(verified_anchor_session_id, reason)`.
/// The receiver MUST re-resolve the anchor from the authenticated session table before
/// revoking anything; Ring 1 only ever forwards a verified session id here.
pub type NonHumanContainFn = Arc<dyn Fn(&str, &str) -> usize + Send + Sync>;

/// Ring 0 identity resolver: maps a bus-claimed session id to its live authenticated
/// identity, or `None` when the session is missing, revoked, or otherwise unverifiable.
pub type ResolveSignalIdentityFn =
    Arc<dyn Fn(&str) -> Option<VerifiedSessionIdentity> + Send + Sync>;

struct Ring1Memory {
    lru_order: VecDeque<String>,
    lru_map: HashMap<String, WarmedFileEntry>,
    recent_warmed: VecDeque<WarmedFileEntry>,
    recent_alerts: VecDeque<AnomalyAlertRecord>,
    /// Sliding `PolicyBlocked` windows keyed by Ring-0-verified `session_id`.
    policy_windows_by_session: HashMap<String, VecDeque<u64>>,
    /// Containment de-duplication keyed by Ring-0-verified `session_id`.
    contained_sessions: HashMap<String, u64>,
    state_label: String,
    last_optimizer_regime: OptimizerRegime,
}

impl Ring1Memory {
    fn new() -> Self {
        Self {
            lru_order: VecDeque::with_capacity(RING1_LRU_CAPACITY),
            lru_map: HashMap::with_capacity(RING1_LRU_CAPACITY),
            recent_warmed: VecDeque::with_capacity(32),
            recent_alerts: VecDeque::with_capacity(32),
            policy_windows_by_session: HashMap::new(),
            contained_sessions: HashMap::new(),
            state_label: "ACTIVE".to_string(),
            last_optimizer_regime: OptimizerRegime::Nominal,
        }
    }

    fn insert_warmed(&mut self, entry: WarmedFileEntry) {
        if self.lru_map.contains_key(&entry.path) {
            self.lru_order.retain(|k| k != &entry.path);
        } else if self.lru_map.len() >= RING1_LRU_CAPACITY
            && let Some(oldest) = self.lru_order.pop_front()
        {
            self.lru_map.remove(&oldest);
        }
        self.lru_order.push_back(entry.path.clone());
        self.lru_map.insert(entry.path.clone(), entry.clone());
        if self.recent_warmed.len() >= 32 {
            self.recent_warmed.pop_front();
        }
        self.recent_warmed.push_back(entry);
    }

    fn record_alert(&mut self, alert: AnomalyAlertRecord) {
        if self.recent_alerts.len() >= 32 {
            self.recent_alerts.pop_front();
        }
        self.recent_alerts.push_back(alert);
    }
}

/// Capability-scoped bus facade for Ring 1:
/// - Hardcodes `actor_id = "wright-ring1"` on every publish (prevents actor spoofing).
/// - Allowlists only Ring 1 advisory topics (`Ring1CacheWarmed`, `AnomalyAlert`, `OptimizerPlanUpdated`).
struct Ring1BusHandle {
    inner: Arc<WrightBus>,
}

impl Ring1BusHandle {
    fn new(inner: Arc<WrightBus>) -> Self {
        Self { inner }
    }

    fn subscribe_ring1(&self) -> Result<(u64, u64, OwnedFd), String> {
        let topics = vec![
            BusTopic::EditorFocus,
            BusTopic::CrudMutated,
            BusTopic::PolicyBlocked,
            BusTopic::QueuePressure,
        ];
        self.inner.subscribe(Some(topics))
    }

    fn poll_since(
        &self,
        cursor_seq: u64,
        limit: usize,
        topics: Option<&[BusTopic]>,
        sub_id: Option<u64>,
    ) -> BusPollResult {
        self.inner.poll_since(cursor_seq, limit, topics, sub_id)
    }

    fn unsubscribe(&self, sub_id: u64) -> bool {
        self.inner.unsubscribe(sub_id)
    }

    fn publish_advisory(&self, topic: BusTopic, summary: String, payload: MsgValue) -> Result<u64, &'static str> {
        match topic {
            BusTopic::Ring1CacheWarmed
            | BusTopic::AnomalyAlert
            | BusTopic::OptimizerPlanUpdated => Ok(self.inner.publish(topic, "wright-ring1", summary, payload)),
            _ => Err("Ring1BusHandle: non-advisory topic blocked"),
        }
    }
}

/// Capability-scoped hardware lease facade for Ring 1:
/// - Read-only thermal telemetry.
/// - Bounded lease acquisition restricted strictly to `ExecutionLane::Ring1Cognitive`.
/// - Exposes zero thermal override or Ring 0 mutation controls.
struct Ring1LeaseHandle {
    inner: Arc<ResourceLeaseManager>,
}

impl Ring1LeaseHandle {
    fn new(inner: Arc<ResourceLeaseManager>) -> Self {
        Self { inner }
    }

    fn current_thermal_velocity(&self) -> (f64, f64, bool, u8) {
        self.inner.current_thermal_velocity()
    }

    fn acquire_cognitive(
        &self,
        mem_bytes: u64,
        io_bytes: u64,
        ttl_ms: u64,
    ) -> Result<LeaseGuard, LeaseError> {
        self.inner.acquire(
            "wright-ring1",
            ExecutionLane::Ring1Cognitive,
            0,
            mem_bytes,
            io_bytes,
            ttl_ms,
        )
    }
}

struct Ring1WorkerProcess {
    child: Child,
    stream: UnixStream,
    pid: u32,
    seccomp_enforced: bool,
}

impl Ring1WorkerProcess {
    fn shutdown_reap(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        let pid = self.pid as libc::pid_t;
        if pid > 0 {
            // SAFETY: Terminate only the isolated worker process group owned by this handle.
            unsafe {
                let _ = libc::kill(-pid, libc::SIGKILL);
                let _ = libc::kill(pid, libc::SIGKILL);
            }
        }
        let _ = self.child.wait();
    }
}

impl Drop for Ring1WorkerProcess {
    fn drop(&mut self) {
        self.shutdown_reap();
    }
}

struct Ring1ProcessSupervisor {
    worker_exe: Option<PathBuf>,
    proc: Mutex<Option<Ring1WorkerProcess>>,
    worker_pid: AtomicU32,
    worker_respawns: AtomicU64,
    seccomp_enforced: AtomicBool,
}

impl Ring1ProcessSupervisor {
    fn new(worker_exe: Option<PathBuf>) -> Self {
        let sup = Self {
            worker_exe,
            proc: Mutex::new(None),
            worker_pid: AtomicU32::new(0),
            worker_respawns: AtomicU64::new(0),
            seccomp_enforced: AtomicBool::new(false),
        };
        let _ = sup.ensure_started(false);
        sup
    }

    fn isolation_mode(&self) -> String {
        if self.worker_pid.load(Ordering::Acquire) > 0 {
            if self.seccomp_enforced.load(Ordering::Acquire) {
                "PROCESS_SECCOMP_MMU".to_string()
            } else {
                "PROCESS_MMU".to_string()
            }
        } else {
            "IN_PROCESS_FALLBACK".to_string()
        }
    }

    fn spawn_child(&self) -> Result<Ring1WorkerProcess, String> {
        let Some(ref exe) = self.worker_exe else {
            return Err("ring1 worker executable unavailable".to_string());
        };
        let mut fds = [-1i32; 2];
        // SAFETY: `fds` is a valid 2-int stack buffer for an anonymous AF_UNIX socketpair.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(format!("socketpair failed: {}", std::io::Error::last_os_error()));
        }
        let parent_fd = fds[0];
        let child_fd = fds[1];

        let mut cmd = Command::new(exe);
        cmd.arg("--internal-ring1-worker")
            .arg("--ipc-fd")
            .arg(child_fd.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        // SAFETY: Async-signal-safe pre_exec closure: clears FD_CLOEXEC ONLY on `child_fd`,
        // isolates process group, and binds PR_SET_PDEATHSIG(SIGKILL). All other inherited fds
        // are closed immediately on worker entry before seccomp installation.
        unsafe {
            cmd.pre_exec(move || {
                let flags = libc::fcntl(child_fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let _ = libc::setpgid(0, 0);
                let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
                Ok(())
            });
        }

        let spawn_res = cmd.spawn();
        // SAFETY: Parent closes its copy of `child_fd` unconditionally.
        unsafe { libc::close(child_fd) };
        let mut child = match spawn_res {
            Ok(c) => c,
            Err(e) => {
                // SAFETY: Close `parent_fd` on spawn error.
                unsafe { libc::close(parent_fd) };
                return Err(format!("spawn ring1 worker failed: {e}"));
            }
        };
        let pid = child.id();
        // SAFETY: `parent_fd` is an exclusively owned AF_UNIX stream socket.
        let mut stream = unsafe { UnixStream::from_raw_fd(parent_fd) };

        // Handshake ping to confirm worker started & installed seccomp.
        let ping_req = MsgValue::Map(vec![(
            MsgValue::Str("op".into()),
            MsgValue::Str("ping".into()),
        )]);
        let resp = match ring1_ipc_roundtrip(&mut stream, &ping_req, RING1_IPC_TIMEOUT_MS) {
            Ok(r) => r,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("ring1 handshake failed: {e}"));
            }
        };
        let seccomp = matches!(msg_map_get(&resp, "seccomp"), Some(MsgValue::Bool(true)));
        Ok(Ring1WorkerProcess {
            child,
            stream,
            pid,
            seccomp_enforced: seccomp,
        })
    }

    fn ensure_started(&self, count_respawn: bool) -> Result<u32, String> {
        let mut guard = self.proc.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut wp) = *guard {
            match wp.child.try_wait() {
                Ok(None) => return Ok(wp.pid),
                Ok(Some(_)) | Err(_) => {
                    *guard = None;
                    self.worker_pid.store(0, Ordering::Release);
                    self.seccomp_enforced.store(false, Ordering::Release);
                }
            }
        }
        let wp = self.spawn_child()?;
        let pid = wp.pid;
        let seccomp = wp.seccomp_enforced;
        *guard = Some(wp);
        self.worker_pid.store(pid, Ordering::Release);
        self.seccomp_enforced.store(seccomp, Ordering::Release);
        if count_respawn {
            self.worker_respawns.fetch_add(1, Ordering::AcqRel);
        }
        Ok(pid)
    }

    fn call_worker(&self, req: &MsgValue) -> Result<MsgValue, String> {
        let mut guard = self.proc.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let wp = self.spawn_child()?;
            self.worker_pid.store(wp.pid, Ordering::Release);
            self.seccomp_enforced.store(wp.seccomp_enforced, Ordering::Release);
            *guard = Some(wp);
        }
        if let Some(ref mut wp) = *guard {
            match ring1_ipc_roundtrip(&mut wp.stream, req, RING1_IPC_TIMEOUT_MS) {
                Ok(resp) => return Ok(resp),
                Err(first_err) => {
                    // Reap dead/wedged child immediately, increment respawns, and retry once on fresh PID.
                    wp.shutdown_reap();
                    *guard = None;
                    self.worker_pid.store(0, Ordering::Release);
                    self.seccomp_enforced.store(false, Ordering::Release);
                    if matches!(msg_map_str(req, "op"), Some("inject_crash")) {
                        // Respawn fresh worker after intentional crash test.
                        let fresh = self.spawn_child()?;
                        self.worker_pid.store(fresh.pid, Ordering::Release);
                        self.seccomp_enforced.store(fresh.seccomp_enforced, Ordering::Release);
                        self.worker_respawns.fetch_add(1, Ordering::AcqRel);
                        *guard = Some(fresh);
                        return Err(first_err);
                    }
                    let mut fresh = self.spawn_child()?;
                    let resp = ring1_ipc_roundtrip(&mut fresh.stream, req, RING1_IPC_TIMEOUT_MS);
                    self.worker_pid.store(fresh.pid, Ordering::Release);
                    self.seccomp_enforced.store(fresh.seccomp_enforced, Ordering::Release);
                    self.worker_respawns.fetch_add(1, Ordering::AcqRel);
                    *guard = Some(fresh);
                    return resp;
                }
            }
        }
        Err("ring1 worker unavailable".to_string())
    }

    fn kill_and_respawn(&self) -> Result<(u32, u32, u64), String> {
        let mut guard = self.proc.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let wp = self.spawn_child()?;
            self.worker_pid.store(wp.pid, Ordering::Release);
            self.seccomp_enforced.store(wp.seccomp_enforced, Ordering::Release);
            *guard = Some(wp);
        }
        let old_pid = guard.as_ref().map(|w| w.pid).unwrap_or(0);
        if let Some(mut wp) = guard.take() {
            wp.shutdown_reap();
        }
        self.worker_pid.store(0, Ordering::Release);
        self.seccomp_enforced.store(false, Ordering::Release);

        let fresh = self.spawn_child()?;
        let new_pid = fresh.pid;
        self.worker_pid.store(new_pid, Ordering::Release);
        self.seccomp_enforced.store(fresh.seccomp_enforced, Ordering::Release);
        let respawns = self.worker_respawns.fetch_add(1, Ordering::AcqRel) + 1;
        *guard = Some(fresh);
        Ok((old_pid, new_pid, respawns))
    }

    fn shutdown(&self) {
        let mut guard = self.proc.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut wp) = guard.take() {
            wp.shutdown_reap();
        }
        self.worker_pid.store(0, Ordering::Release);
        self.seccomp_enforced.store(false, Ordering::Release);
    }
}

fn discover_ring1_worker_exe() -> Option<PathBuf> {
    if let Ok(cur) = std::env::current_exe()
        && cur.file_name().and_then(|n| n.to_str()) == Some("wright-kerneld")
        && cur.is_file()
    {
        return Some(cur);
    }
    if let Ok(explicit) = std::env::var("WRIGHT_RING1_WORKER_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    // Check sibling debug/release binary in the current Cargo target dir or canonical release path.
    if let Ok(cur) = std::env::current_exe()
        && let Some(deps_dir) = cur.parent()
        && let Some(profile_dir) = deps_dir.parent()
    {
        let sibling = profile_dir.join("wright-kerneld");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    let canonical = PathBuf::from("/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld");
    if canonical.is_file() {
        return Some(canonical);
    }
    None
}

struct Ring1Shared {
    bus: Ring1BusHandle,
    leases: Ring1LeaseHandle,
    resolve_identity: ResolveSignalIdentityFn,
    contain_nonhuman: NonHumanContainFn,
    proc_sup: Ring1ProcessSupervisor,
    mem: Mutex<Ring1Memory>,
    stop: AtomicBool,
    inject_panic_flag: AtomicBool,
    panic_ack: (Mutex<u64>, Condvar),
    control_fd: OwnedFd,
    events_processed: AtomicU64,
    cache_warmed_total: AtomicU64,
    anomaly_alerts_total: AtomicU64,
    thermal_yields: AtomicU64,
    isolated_panics: AtomicU64,
    last_latency_us: AtomicU64,
    schedules_computed: AtomicU64,
    predictive_throttles_total: AtomicU64,
}

impl Ring1Shared {
    fn signal_control(&self) {
        let val: u64 = 1;
        // SAFETY: `self.control_fd` is a valid owned non-blocking eventfd.
        unsafe {
            let _ = libc::write(
                self.control_fd.as_raw_fd(),
                (&val as *const u64).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            );
        }
    }
}

pub struct Ring1Core {
    shared: Arc<Ring1Shared>,
    sub_id: u64,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl Ring1Core {
    /// Compatibility constructor without a Ring 0 identity resolver.
    ///
    /// Because the WrightBus carries no sender authentication, the sentinel cannot verify
    /// any identity through this entrypoint and therefore fails closed: it never counts
    /// `PolicyBlocked` events and never signals containment. Production wiring must use
    /// [`Ring1Core::start_with_identity_resolver`].
    pub fn start(
        bus: Arc<WrightBus>,
        leases: Arc<ResourceLeaseManager>,
        contain_nonhuman: NonHumanContainFn,
    ) -> Arc<Self> {
        let no_identity: ResolveSignalIdentityFn =
            Arc::new(|_: &str| Option::<VerifiedSessionIdentity>::None);
        Self::start_with_identity_resolver(bus, leases, no_identity, contain_nonhuman)
    }

    /// Authenticated constructor: `resolve_identity` is the Ring 0 verifier consulted for
    /// every `PolicyBlocked` signal before it is attributed to an authority window.
    pub fn start_with_identity_resolver(
        bus: Arc<WrightBus>,
        leases: Arc<ResourceLeaseManager>,
        resolve_identity: ResolveSignalIdentityFn,
        contain_nonhuman: NonHumanContainFn,
    ) -> Arc<Self> {
        Self::start_with_worker_exe(
            bus,
            leases,
            resolve_identity,
            contain_nonhuman,
            discover_ring1_worker_exe(),
        )
    }

    pub fn start_with_worker_exe(
        bus: Arc<WrightBus>,
        leases: Arc<ResourceLeaseManager>,
        resolve_identity: ResolveSignalIdentityFn,
        contain_nonhuman: NonHumanContainFn,
        worker_exe: Option<PathBuf>,
    ) -> Arc<Self> {
        let bus_handle = Ring1BusHandle::new(bus);
        let lease_handle = Ring1LeaseHandle::new(leases);
        let (sub_id, start_seq, bus_wake_fd) = bus_handle
            .subscribe_ring1()
            .expect("subscribe wright-ring1 to WrightBus");

        // SAFETY: Creates non-blocking close-on-exec eventfd for stop/panic-injection wakeups.
        let ctl_raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(ctl_raw >= 0, "failed creating ring1 control eventfd");
        // SAFETY: `ctl_raw` is a newly created valid fd.
        let control_fd = unsafe { OwnedFd::from_raw_fd(ctl_raw) };

        let proc_sup = Ring1ProcessSupervisor::new(worker_exe);

        let shared = Arc::new(Ring1Shared {
            bus: bus_handle,
            leases: lease_handle,
            resolve_identity,
            contain_nonhuman,
            proc_sup,
            mem: Mutex::new(Ring1Memory::new()),
            stop: AtomicBool::new(false),
            inject_panic_flag: AtomicBool::new(false),
            panic_ack: (Mutex::new(0), Condvar::new()),
            control_fd,
            events_processed: AtomicU64::new(0),
            cache_warmed_total: AtomicU64::new(0),
            anomaly_alerts_total: AtomicU64::new(0),
            thermal_yields: AtomicU64::new(0),
            isolated_panics: AtomicU64::new(0),
            last_latency_us: AtomicU64::new(0),
            schedules_computed: AtomicU64::new(0),
            predictive_throttles_total: AtomicU64::new(0),
        });

        let sh_thread = Arc::clone(&shared);
        let jh = thread::Builder::new()
            .name("wright-ring1".to_string())
            .spawn(move || ring1_worker_loop(sh_thread, sub_id, start_seq, bus_wake_fd))
            .expect("spawn wright-ring1 thread");

        Arc::new(Self {
            shared,
            sub_id,
            worker: Mutex::new(Some(jh)),
        })
    }

    pub fn status(&self) -> Ring1StatusSnapshot {
        let (temp_c, slope, thermal_clamped, _) = self.shared.leases.current_thermal_velocity();
        let predicted_temp_c = temp_c + OPTIMIZER_HORIZON_SEC * slope.max(0.0);
        let regime = classify_optimizer_regime(temp_c, slope, predicted_temp_c, thermal_clamped);
        let m = self.shared.mem.lock().unwrap_or_else(|e| e.into_inner());
        Ring1StatusSnapshot {
            state: m.state_label.clone(),
            isolation_mode: self.shared.proc_sup.isolation_mode(),
            worker_pid: self.shared.proc_sup.worker_pid.load(Ordering::Acquire),
            worker_respawns: self.shared.proc_sup.worker_respawns.load(Ordering::Acquire),
            seccomp_enforced: self.shared.proc_sup.seccomp_enforced.load(Ordering::Acquire),
            events_processed: self.shared.events_processed.load(Ordering::Acquire),
            cache_warmed_total: self.shared.cache_warmed_total.load(Ordering::Acquire),
            cache_entries: m.lru_map.len(),
            anomaly_alerts_total: self.shared.anomaly_alerts_total.load(Ordering::Acquire),
            thermal_yields: self.shared.thermal_yields.load(Ordering::Acquire),
            isolated_panics: self.shared.isolated_panics.load(Ordering::Acquire),
            last_latency_us: self.shared.last_latency_us.load(Ordering::Acquire),
            optimizer_regime: regime.as_str().to_string(),
            thermal_slope_c_per_s: slope,
            predicted_temp_c,
            schedules_computed: self.shared.schedules_computed.load(Ordering::Acquire),
            predictive_throttles_total: self
                .shared
                .predictive_throttles_total
                .load(Ordering::Acquire),
            recent_warmed: m.recent_warmed.iter().cloned().collect(),
            recent_alerts: m.recent_alerts.iter().cloned().collect(),
        }
    }

    /// Queries the live isolated Ring 1 child process to dynamically probe seccomp denials:
    /// returns `(af_inet_errno, af_unix_errno, x32_errno, unlinkat_errno)` (all `EPERM == 1`).
    pub fn probe_worker_seccomp(&self) -> Result<(i32, i32, i32, i32), String> {
        let req = MsgValue::Map(vec![(
            MsgValue::Str("op".into()),
            MsgValue::Str("probe_seccomp".into()),
        )]);
        let resp = self.shared.proc_sup.call_worker(&req)?;
        let e_inet = msg_map_i64(&resp, "af_inet_errno").unwrap_or(-1) as i32;
        let e_unix = msg_map_i64(&resp, "af_unix_errno").unwrap_or(-1) as i32;
        let e_x32 = msg_map_i64(&resp, "x32_errno").unwrap_or(-1) as i32;
        let e_unlink = msg_map_i64(&resp, "unlinkat_errno").unwrap_or(-1) as i32;
        Ok((e_inet, e_unix, e_x32, e_unlink))
    }

    /// Probes `openat2` inside the isolated Ring 1 child process; must return `EPERM`
    /// because Ring 1's default-deny allowlist intentionally excludes all filesystem access.
    pub fn probe_worker_seccomp_openat2(&self) -> Result<i32, String> {
        let req = MsgValue::Map(vec![(
            MsgValue::Str("op".into()),
            MsgValue::Str("probe_seccomp".into()),
        )]);
        let resp = self.shared.proc_sup.call_worker(&req)?;
        Ok(msg_map_i64(&resp, "openat2_errno").unwrap_or(-1) as i32)
    }

    /// Sends real `SIGKILL` to the isolated Ring 1 child process, verifies zero-zombie reap
    /// and automatic respawn of a fresh distinct OS PID (`(old_pid, new_pid, worker_respawns)`).
    pub fn kill_isolated_worker_for_test(&self) -> Result<(u32, u32, u64), String> {
        self.shared.proc_sup.kill_and_respawn()
    }

    /// Module D — Neuro-Symbolic Advisory Reasoner (M25): analyzes Maia IR cross-domain
    /// violation tuples `(code, severity, from_node, to_node, detail)` strictly as `Tier1Propose`
    /// advisory repair proposals inside the isolated Ring 1 worker process (0 disk bytes mutated).
    pub fn analyze_cross_domain_violations(
        &self,
        violations: &[(String, String, String, String, String)],
    ) -> Vec<NeuroSymbolicProposal> {
        let items: Vec<MsgValue> = violations
            .iter()
            .take(64)
            .map(|(code, severity, from_node, to_node, detail)| {
                MsgValue::Map(vec![
                    (MsgValue::Str("code".into()), MsgValue::Str(code.clone())),
                    (MsgValue::Str("severity".into()), MsgValue::Str(severity.clone())),
                    (MsgValue::Str("from_node".into()), MsgValue::Str(from_node.clone())),
                    (MsgValue::Str("to_node".into()), MsgValue::Str(to_node.clone())),
                    (MsgValue::Str("detail".into()), MsgValue::Str(detail.clone())),
                ])
            })
            .collect();
        let req = MsgValue::Map(vec![
            (
                MsgValue::Str("op".into()),
                MsgValue::Str("neuro_symbolic_analyze".into()),
            ),
            (MsgValue::Str("violations".into()), MsgValue::Array(items)),
        ]);
        if let Ok(resp) = self.shared.proc_sup.call_worker(&req)
            && let Some(MsgValue::Array(arr)) = msg_map_get(&resp, "proposals")
        {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(NeuroSymbolicProposal {
                    violation_code: msg_map_str(item, "violation_code").unwrap_or("").to_string(),
                    target_node: msg_map_str(item, "target_node").unwrap_or("").to_string(),
                    severity: msg_map_str(item, "severity").unwrap_or("HIGH").to_string(),
                    proposed_tier: msg_map_str(item, "proposed_tier")
                        .unwrap_or("Tier1Propose")
                        .to_string(),
                    action_summary: msg_map_str(item, "action_summary").unwrap_or("").to_string(),
                    patch_guidance: msg_map_str(item, "patch_guidance").unwrap_or("").to_string(),
                    proof_blake3: msg_map_str(item, "proof_blake3").unwrap_or("").to_string(),
                });
            }
            return out;
        }
        // Safe deterministic fallback if worker is momentarily respawning.
        compute_neuro_symbolic_proposals_local(violations)
    }

    /// Module C — Combinatorial Thermal/Load Optimizer (`dT/dt`, M24 v2.4.0).
    /// Strictly advisory (Tier 0 Observe) and wrapped inside `catch_unwind` so a panic inside
    /// Ring 1 optimization can never stall or crash Ring 0 execution.
    pub fn compute_optimizer_plan(
        &self,
        tasks: &[OptimizerTaskHint],
        publish_bus: bool,
    ) -> OptimizerPlan {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (temp_c, slope, thermal_clamped, ring0_max_slots) =
                self.shared.leases.current_thermal_velocity();
            let predicted_temp_c = temp_c + OPTIMIZER_HORIZON_SEC * slope.max(0.0);
            let regime =
                classify_optimizer_regime(temp_c, slope, predicted_temp_c, thermal_clamped);

            let recommended_concurrency = match regime {
                OptimizerRegime::ThermalClamp => 1,
                OptimizerRegime::PredictivePacing => 1,
                OptimizerRegime::Nominal => 2u8.min(ring0_max_slots.max(1)),
            };

            let schedules_computed = self
                .shared
                .schedules_computed
                .fetch_add(1, Ordering::AcqRel)
                + 1;
            let predictive_throttles_total = if regime == OptimizerRegime::PredictivePacing {
                self.shared
                    .predictive_throttles_total
                    .fetch_add(1, Ordering::AcqRel)
                    + 1
            } else {
                self.shared
                    .predictive_throttles_total
                    .load(Ordering::Acquire)
            };

            let mut ordered: Vec<&OptimizerTaskHint> = tasks.iter().collect();
            match regime {
                OptimizerRegime::ThermalClamp | OptimizerRegime::PredictivePacing => {
                    // Cool/verification tasks (`thermal_weight == 1`) run ahead of heavy builds (`3`)
                    ordered.sort_by(|a, b| {
                        a.thermal_weight
                            .cmp(&b.thermal_weight)
                            .then_with(|| a.estimated_cost_ms.cmp(&b.estimated_cost_ms))
                            .then_with(|| a.task_id.cmp(&b.task_id))
                    });
                }
                OptimizerRegime::Nominal => {
                    // Longest remaining DAG critical-path depth first; shortest cost tie-break
                    ordered.sort_by(|a, b| {
                        b.critical_path_depth
                            .cmp(&a.critical_path_depth)
                            .then_with(|| a.estimated_cost_ms.cmp(&b.estimated_cost_ms))
                            .then_with(|| a.task_id.cmp(&b.task_id))
                    });
                }
            }
            let ordered_task_ids: Vec<String> =
                ordered.into_iter().map(|t| t.task_id.clone()).collect();

            let regime_changed = {
                let mut m = self.shared.mem.lock().unwrap_or_else(|e| e.into_inner());
                let changed = m.last_optimizer_regime != regime;
                m.last_optimizer_regime = regime;
                changed
            };

            if publish_bus || regime_changed {
                let _ = self.shared.bus.publish_advisory(
                    BusTopic::OptimizerPlanUpdated,
                    format!(
                        "regime={} conc={} T={:.1}C dT/dt={:+.2}C/s T_pred={:.1}C tasks={}",
                        regime.as_str(),
                        recommended_concurrency,
                        temp_c,
                        slope,
                        predicted_temp_c,
                        ordered_task_ids.len()
                    ),
                    MsgValue::Map(vec![
                        (
                            MsgValue::Str("regime".into()),
                            MsgValue::Str(regime.as_str().into()),
                        ),
                        (
                            MsgValue::Str("temp_c".into()),
                            MsgValue::Str(format!("{temp_c:.1}")),
                        ),
                        (
                            MsgValue::Str("thermal_slope_c_per_s".into()),
                            MsgValue::Str(format!("{slope:.2}")),
                        ),
                        (
                            MsgValue::Str("predicted_temp_c".into()),
                            MsgValue::Str(format!("{predicted_temp_c:.1}")),
                        ),
                        (
                            MsgValue::Str("recommended_concurrency".into()),
                            MsgValue::Uint(recommended_concurrency as u64),
                        ),
                        (
                            MsgValue::Str("schedules_computed".into()),
                            MsgValue::Uint(schedules_computed),
                        ),
                        (
                            MsgValue::Str("predictive_throttles_total".into()),
                            MsgValue::Uint(predictive_throttles_total),
                        ),
                    ]),
                );
            }

            OptimizerPlan {
                regime,
                temp_c,
                thermal_slope_c_per_s: slope,
                predicted_temp_c,
                recommended_concurrency,
                ordered_task_ids,
                schedules_computed,
                predictive_throttles_total,
            }
        }));

        match res {
            Ok(plan) => plan,
            Err(_) => {
                let count = self.shared.isolated_panics.fetch_add(1, Ordering::AcqRel) + 1;
                record_isolated_panic_alert(
                    &self.shared,
                    "Ring 1 optimizer panic contained; fell back to ThermalClamp schedule",
                    "OPTIMIZER_PANIC_CONTAINED",
                    count as usize,
                );
                let mut ids: Vec<String> = tasks.iter().map(|t| t.task_id.clone()).collect();
                ids.sort();
                OptimizerPlan {
                    regime: OptimizerRegime::ThermalClamp,
                    temp_c: 88.0,
                    thermal_slope_c_per_s: 0.0,
                    predicted_temp_c: 88.0,
                    recommended_concurrency: 1,
                    ordered_task_ids: ids,
                    schedules_computed: self.shared.schedules_computed.load(Ordering::Acquire),
                    predictive_throttles_total: self
                        .shared
                        .predictive_throttles_total
                        .load(Ordering::Acquire),
                }
            }
        }
    }

    /// Controlled falsification hook: injects a deterministic panic inside `wright-ring1` and
    /// waits up to 250 ms for `isolated_panics` to increment and Ring 1 to recover to `ACTIVE`.
    pub fn inject_test_panic(&self) -> Ring1StatusSnapshot {
        let before = self.shared.isolated_panics.load(Ordering::Acquire);
        self.shared.inject_panic_flag.store(true, Ordering::Release);
        self.shared.signal_control();

        let (lock, cvar) = &self.shared.panic_ack;
        let deadline = Instant::now() + Duration::from_millis(250);
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        while *g <= before {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (ng, res) = cvar
                .wait_timeout(g, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            g = ng;
            if res.timed_out() {
                break;
            }
        }
        drop(g);
        self.status()
    }

    pub fn shutdown(&self) {
        self.shared.stop.store(true, Ordering::Release);
        self.shared.signal_control();
        let _ = self.shared.bus.unsubscribe(self.sub_id);
        let handle = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(h) = handle {
            let _ = h.join();
        }
        self.shared.proc_sup.shutdown();
        let mut m = self.shared.mem.lock().unwrap_or_else(|e| e.into_inner());
        m.state_label = "STOPPED".to_string();
    }
}

impl Drop for Ring1Core {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn drain_eventfd(fd: i32) {
    let mut val: u64 = 0;
    loop {
        // SAFETY: draining non-blocking eventfd counter.
        let n = unsafe {
            libc::read(
                fd,
                (&mut val as *mut u64).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            )
        };
        if n <= 0 {
            break;
        }
    }
}

fn ring1_worker_loop(
    shared: Arc<Ring1Shared>,
    sub_id: u64,
    mut cursor_seq: u64,
    bus_wake_fd: OwnedFd,
) {
    let topics = [
        BusTopic::EditorFocus,
        BusTopic::CrudMutated,
        BusTopic::PolicyBlocked,
        BusTopic::QueuePressure,
    ];

    while !shared.stop.load(Ordering::Acquire) {
        let mut pfds = [
            libc::pollfd {
                fd: bus_wake_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: shared.control_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        // Blocks cleanly with 0.0% idle CPU until bus event, panic test, or stop arrives.
        // SAFETY: `pfds` is a valid stack array of 2 pollfds.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if (pfds[0].revents & libc::POLLIN) != 0 {
            drain_eventfd(bus_wake_fd.as_raw_fd());
        }
        if (pfds[1].revents & libc::POLLIN) != 0 {
            drain_eventfd(shared.control_fd.as_raw_fd());
        }
        if shared.stop.load(Ordering::Acquire) {
            break;
        }

        // Handle injected panic/crash falsification: crashes real isolated Ring 1 process if active
        // (and auto-respawns a fresh PID) or exercises catch_unwind fallback.
        if shared.inject_panic_flag.swap(false, Ordering::AcqRel) {
            let crashed = if shared.proc_sup.worker_pid.load(Ordering::Acquire) > 0 {
                let req = MsgValue::Map(vec![(
                    MsgValue::Str("op".into()),
                    MsgValue::Str("inject_crash".into()),
                )]);
                shared.proc_sup.call_worker(&req).is_err()
            } else {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    panic!("ring1_inject_test_panic: controlled Ring 1 fault-isolation proof");
                }))
                .is_err()
            };
            if crashed {
                let count = shared.isolated_panics.fetch_add(1, Ordering::AcqRel) + 1;
                {
                    let mut m = shared.mem.lock().unwrap_or_else(|e| e.into_inner());
                    m.state_label = "ACTIVE".to_string();
                }
                record_isolated_panic_alert(
                    &shared,
                    "Ring 1 isolated worker crash/panic contained and respawned with 0ms Ring 0 stall",
                    "RING1_CRASH_RESPAWNED",
                    count as usize,
                );
                let (lock, cvar) = &shared.panic_ack;
                let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                *g = count;
                cvar.notify_all();
            }
        }

        let polled = shared
            .bus
            .poll_since(cursor_seq, 64, Some(&topics), Some(sub_id));
        if polled.latest_seq > cursor_seq && polled.events.is_empty() {
            cursor_seq = polled.latest_seq;
        }
        for env in polled.events {
            cursor_seq = cursor_seq.max(env.bus_seq);
            let t0 = Instant::now();
            let iter_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                handle_ring1_event(&shared, &env);
            }));
            if iter_res.is_err() {
                let count = shared.isolated_panics.fetch_add(1, Ordering::AcqRel) + 1;
                {
                    let mut m = shared.mem.lock().unwrap_or_else(|e| e.into_inner());
                    m.state_label = "ACTIVE".to_string();
                }
                record_isolated_panic_alert(
                    &shared,
                    "Ring 1 event-handler panic contained; supervisor loop kept ACTIVE",
                    "RING1_EVENT_PANIC_CONTAINED",
                    count as usize,
                );
            }
            shared.events_processed.fetch_add(1, Ordering::AcqRel);
            shared
                .last_latency_us
                .store(t0.elapsed().as_micros() as u64, Ordering::Release);
        }
    }
}

fn payload_str<'a>(payload: &'a MsgValue, key: &str) -> Option<&'a str> {
    let MsgValue::Map(entries) = payload else {
        return None;
    };
    for (k, v) in entries {
        if let MsgValue::Str(ks) = k
            && ks == key
            && let MsgValue::Str(vs) = v
        {
            return Some(vs.as_str());
        }
    }
    None
}

fn record_isolated_panic_alert(
    shared: &Ring1Shared,
    reason: &str,
    action: &str,
    panic_count: usize,
) {
    let alert = AnomalyAlertRecord {
        actor_id: "ring1-supervisor".to_string(),
        reason: reason.to_string(),
        burst_count: panic_count,
        containment_action: action.to_string(),
        epoch_ms: epoch_ms(),
    };
    {
        let mut m = shared.mem.lock().unwrap_or_else(|e| e.into_inner());
        m.record_alert(alert);
    }
    shared.anomaly_alerts_total.fetch_add(1, Ordering::AcqRel);
    let _ = shared.bus.publish_advisory(
        BusTopic::AnomalyAlert,
        format!("ring1 fault isolated: {action} (panics={panic_count})"),
        MsgValue::Map(vec![
            (MsgValue::Str("actor_id".into()), MsgValue::Str("ring1-supervisor".into())),
            (MsgValue::Str("action".into()), MsgValue::Str(action.into())),
            (MsgValue::Str("isolated_panics".into()), MsgValue::Uint(panic_count as u64)),
        ]),
    );
}

fn handle_ring1_event(shared: &Arc<Ring1Shared>, env: &BusEnvelope) {
    match env.topic {
        BusTopic::EditorFocus | BusTopic::CrudMutated => {
            let Some(ws_str) = payload_str(&env.payload, "workspace_root") else {
                return;
            };
            let rel_path = payload_str(&env.payload, "rel_path")
                .or_else(|| payload_str(&env.payload, "path"))
                .unwrap_or("");
            if ws_str.is_empty() || rel_path.is_empty() {
                return;
            }
            run_locality_prewarmer(shared, Path::new(ws_str), rel_path);
        }
        BusTopic::PolicyBlocked => {
            // The bus actor string is self-asserted and unauthenticated: only the
            // Ring-0-resolvable session id may feed the anomaly sentinel.
            if let Some(session_id) = payload_str(&env.payload, "verified_session_id")
                .filter(|s| !s.is_empty())
            {
                run_anomaly_sentinel(shared, session_id, &env.summary);
            }
        }
        BusTopic::QueuePressure => {}
        _ => {}
    }
}

fn run_locality_prewarmer(shared: &Arc<Ring1Shared>, ws_root: &Path, focus_rel: &str) {
    let Ok(canon_root) = fs::canonicalize(ws_root) else {
        return;
    };
    if !canon_root.is_dir() || is_unbounded_workspace_root(&canon_root) {
        return;
    }
    let rel_path = Path::new(focus_rel);
    if focus_rel.is_empty()
        || rel_path.is_absolute()
        || rel_path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        return;
    }

    // Acquire Ring1Cognitive lease; immediately yields under >= 88.0 C thermal clamp or slot saturation!
    let lease = match shared.leases.acquire_cognitive(16 * 1024 * 1024, 1024 * 1024, 500) {
        Ok(l) => l,
        Err(e) => {
            if e.code == "LEASE_THERMAL_YIELD" {
                shared.thermal_yields.fetch_add(1, Ordering::AcqRel);
            }
            return;
        }
    };

    let Ok(focus_abs) = fs::canonicalize(canon_root.join(rel_path)) else {
        return;
    };
    if !focus_abs.starts_with(&canon_root) || !focus_abs.is_file() {
        return;
    }
    let Ok(focus_rel_canon) = focus_abs.strip_prefix(&canon_root) else {
        return;
    };
    let focus_fname = focus_abs.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if is_hard_excluded_file_name(focus_fname) || is_hard_excluded_rel(focus_rel_canon, false) {
        return;
    }
    let mut candidates: Vec<PathBuf> = Vec::new();

    // 1. Parse lightweight local imports (`mod foo;`, `#include "foo.hpp"`, `import foo`) from focused file
    if let Ok((buf, _, false)) = OwnedBuffer::open_bounded(&focus_abs, RING1_MAX_PREWARM_FILE_BYTES)
    {
        let text = String::from_utf8_lossy(buf.as_bytes());
        let parent = focus_abs.parent().unwrap_or(&canon_root);
        for line in text.lines().take(120) {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("mod ") {
                let name = rest.trim_end_matches(';').trim();
                if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    let cand = parent.join(format!("{name}.rs"));
                    if cand.is_file() {
                        candidates.push(cand);
                    }
                }
            } else if let Some(rest) = trimmed.strip_prefix("#include \"")
                && let Some(end) = rest.find('"')
            {
                let inc = &rest[..end];
                if !inc.contains("..") && !Path::new(inc).is_absolute() {
                    let cand = parent.join(inc);
                    if cand.is_file() {
                        candidates.push(cand);
                    }
                }
            } else if let Some(rest) = trimmed.strip_prefix("import ") {
                let name = rest.split_whitespace().next().unwrap_or("").trim_end_matches(';');
                if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    let cand = parent.join(format!("{name}.py"));
                    if cand.is_file() {
                        candidates.push(cand);
                    }
                }
            }
        }
    }

    // 2. Sibling code files in the same confined directory
    if let Some(parent) = focus_abs.parent()
        && let Ok(canon_parent) = fs::canonicalize(parent)
        && canon_parent.starts_with(&canon_root)
        && let Ok(rd) = fs::read_dir(&canon_parent)
    {
        let mut sibs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p != &focus_abs)
            .collect();
        sibs.sort();
        candidates.extend(sibs);
    }

    let mut warmed_count = 0usize;
    let mut warmed_rels: Vec<String> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();

    for cand in candidates {
        if warmed_count >= RING1_MAX_NEIGHBORS_PER_EVENT {
            break;
        }
        if lease.check_deadline().is_err() {
            break;
        }
        let Ok(canon_cand) = fs::canonicalize(&cand) else {
            continue;
        };
        if !canon_cand.starts_with(&canon_root) || !seen.insert(canon_cand.clone()) {
            continue;
        }
        let Ok(rel) = canon_cand.strip_prefix(&canon_root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let fname = canon_cand
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if is_hard_excluded_file_name(fname) || is_hard_excluded_rel(Path::new(&rel_str), false) {
            continue;
        }
        let Ok((buf, _, truncated)) = OwnedBuffer::open_bounded(&canon_cand, RING1_MAX_PREWARM_FILE_BYTES)
        else {
            continue;
        };
        if truncated {
            continue;
        }
        let bytes = buf.as_bytes();
        let lang = detect_language(&canon_cand, bytes);
        let spans = extract_fallback_proximity(bytes, 0);
        let b3 = blake3_hex(bytes);
        let entry = WarmedFileEntry {
            path: rel_str.clone(),
            lang,
            blake3_hash: b3,
            symbol_count: spans.len(),
            warmed_epoch_ms: epoch_ms(),
        };
        {
            let mut m = shared.mem.lock().unwrap_or_else(|e| e.into_inner());
            m.insert_warmed(entry);
        }
        shared.cache_warmed_total.fetch_add(1, Ordering::AcqRel);
        warmed_rels.push(rel_str);
        warmed_count += 1;
    }

    if warmed_count > 0 {
        let _ = shared.bus.publish_advisory(
            BusTopic::Ring1CacheWarmed,
            format!("pre-warmed {warmed_count} neighbor(s) for {focus_rel}"),
            MsgValue::Map(vec![
                (MsgValue::Str("focus".into()), MsgValue::Str(focus_rel.to_string())),
                (MsgValue::Str("count".into()), MsgValue::Uint(warmed_count as u64)),
                (
                    MsgValue::Str("files".into()),
                    MsgValue::Array(warmed_rels.into_iter().map(MsgValue::Str).collect()),
                ),
            ]),
        );
    }
}

fn run_anomaly_sentinel(shared: &Arc<Ring1Shared>, claimed_session_id: &str, detail: &str) {
    // Wave C H12: the bus carries no sender authentication, so `claimed_session_id` is only
    // an index into the authenticated session table. Ring 0 must confirm the session is live
    // and non-revoked before Ring 1 attributes anything; actor names are never trusted.
    let Some(identity) = (shared.resolve_identity)(claimed_session_id) else {
        return;
    };
    // No magic-string exemptions: HumanOperator protection is enforced by role/tier in
    // Ring 0 containment, never by an actor name an attacker could choose at mint time.
    if identity.session_id.is_empty()
        || identity.actor_id.is_empty()
        || identity.root_authority_id.is_empty()
    {
        return;
    }
    let verified_session_id = identity.session_id.clone();
    let now_ns = clock_monotonic_ns();
    let trigger_burst = {
        let mut m = shared.mem.lock().unwrap_or_else(|e| e.into_inner());
        if m.policy_windows_by_session.len() > 64 {
            m.policy_windows_by_session.retain(|_, w| {
                while let Some(&front) = w.front() {
                    if now_ns.saturating_sub(front) > RING1_ANOMALY_WINDOW_NS {
                        w.pop_front();
                    } else {
                        break;
                    }
                }
                !w.is_empty()
            });
        }
        if m.contained_sessions.len() > 64 {
            m.contained_sessions
                .retain(|_, &mut ts| now_ns.saturating_sub(ts) <= RING1_ANOMALY_WINDOW_NS);
        }
        if m.policy_windows_by_session.len() >= 4096
            && !m.policy_windows_by_session.contains_key(&verified_session_id)
        {
            return;
        }
        let win = m
            .policy_windows_by_session
            .entry(verified_session_id.clone())
            .or_default();
        win.push_back(now_ns);
        while let Some(&front) = win.front() {
            if now_ns.saturating_sub(front) > RING1_ANOMALY_WINDOW_NS {
                win.pop_front();
            } else {
                break;
            }
        }
        let burst = win.len();
        let already_contained = m
            .contained_sessions
            .get(&verified_session_id)
            .is_some_and(|&ts| now_ns.saturating_sub(ts) <= RING1_ANOMALY_WINDOW_NS);
        if burst >= RING1_POLICY_BURST_THRESHOLD && !already_contained {
            m.contained_sessions.insert(verified_session_id.clone(), now_ns);
            Some(burst)
        } else {
            None
        }
    };

    if let Some(burst_count) = trigger_burst {
        let reason = format!(
            "POLICY_BLOCKED burst ({burst_count} denials within 60s for session '{verified_session_id}' (authority '{}'); last: {detail})",
            identity.root_authority_id
        );
        // Ring 1 only signals. The Ring 0 callback re-resolves this verified session id
        // against the authenticated session table before revoking anything; HumanOperator
        // and Tier 2/3 sessions are protected by role/tier, never by actor name.
        let revoked_count = (shared.contain_nonhuman)(&verified_session_id, &reason);
        let containment_action = if revoked_count > 0 {
            format!("CONTAINED_REVOKED_{revoked_count}_NONHUMAN_SESSION")
        } else {
            "FLAGGED_ALERT_ONLY".to_string()
        };
        let alert = AnomalyAlertRecord {
            actor_id: identity.actor_id.clone(),
            reason: reason.clone(),
            burst_count,
            containment_action: containment_action.clone(),
            epoch_ms: epoch_ms(),
        };
        {
            let mut m = shared.mem.lock().unwrap_or_else(|e| e.into_inner());
            m.record_alert(alert);
        }
        shared.anomaly_alerts_total.fetch_add(1, Ordering::AcqRel);
        let _ = shared.bus.publish_advisory(
            BusTopic::AnomalyAlert,
            format!(
                "anomaly on session '{verified_session_id}' (actor '{}'): {containment_action} (burst={burst_count})",
                identity.actor_id
            ),
            MsgValue::Map(vec![
                (
                    MsgValue::Str("verified_session_id".into()),
                    MsgValue::Str(verified_session_id),
                ),
                (
                    MsgValue::Str("actor_id".into()),
                    MsgValue::Str(identity.actor_id),
                ),
                (
                    MsgValue::Str("root_authority_id".into()),
                    MsgValue::Str(identity.root_authority_id),
                ),
                (MsgValue::Str("reason".into()), MsgValue::Str(reason)),
                (MsgValue::Str("burst_count".into()), MsgValue::Uint(burst_count as u64)),
                (
                    MsgValue::Str("containment_action".into()),
                    MsgValue::Str(containment_action),
                ),
                (MsgValue::Str("revoked_sessions".into()), MsgValue::Uint(revoked_count as u64)),
            ]),
        );
    }
}

fn classify_optimizer_regime(
    temp_c: f64,
    slope_c_per_s: f64,
    predicted_temp_c: f64,
    thermal_clamped: bool,
) -> OptimizerRegime {
    if thermal_clamped || temp_c >= OPTIMIZER_THERMAL_CLAMP_C {
        OptimizerRegime::ThermalClamp
    } else if predicted_temp_c >= OPTIMIZER_PREDICTIVE_TEMP_C
        || slope_c_per_s >= OPTIMIZER_PREDICTIVE_SLOPE_C_PER_S
    {
        OptimizerRegime::PredictivePacing
    } else {
        OptimizerRegime::Nominal
    }
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ============================================================================
// Wave 1: Out-of-Process Ring 1 IPC, x32-Guarded cBPF Seccomp & Worker Entry
// ============================================================================

fn msg_map_get<'a>(val: &'a MsgValue, key: &str) -> Option<&'a MsgValue> {
    let MsgValue::Map(entries) = val else {
        return None;
    };
    for (k, v) in entries {
        if let MsgValue::Str(ks) = k
            && ks == key
        {
            return Some(v);
        }
    }
    None
}

fn msg_map_str<'a>(val: &'a MsgValue, key: &str) -> Option<&'a str> {
    match msg_map_get(val, key) {
        Some(MsgValue::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn msg_map_i64(val: &MsgValue, key: &str) -> Option<i64> {
    match msg_map_get(val, key) {
        Some(MsgValue::Int(i)) => Some(*i),
        Some(MsgValue::Uint(u)) => i64::try_from(*u).ok(),
        _ => None,
    }
}

fn poll_fd_ready(fd: RawFd, events: i16, timeout_ms: i32) -> Result<(), String> {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    loop {
        // SAFETY: Valid stack `pollfd`.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc > 0 {
            if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
                && (pfd.revents & events) == 0
            {
                return Err("ring1 socketpair closed".to_string());
            }
            return Ok(());
        }
        if rc == 0 {
            return Err("ring1 IPC timeout".to_string());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(format!("ring1 poll error: {err}"));
    }
}

fn read_exact_timed(stream: &mut UnixStream, buf: &mut [u8], timeout_ms: i32) -> Result<(), String> {
    let fd = stream.as_raw_fd();
    let mut off = 0usize;
    let deadline = if timeout_ms >= 0 {
        Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
    } else {
        None
    };
    while off < buf.len() {
        let rem_ms = match deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now()).as_millis();
                if rem == 0 {
                    return Err("ring1 IPC read deadline exceeded".to_string());
                }
                rem.min(i32::MAX as u128) as i32
            }
            None => -1,
        };
        poll_fd_ready(fd, libc::POLLIN, rem_ms)?;
        // SAFETY: Valid slice pointer & length on owned socketpair fd; uses raw `read(2)` so
        // `recvfrom(2)` remains blocked in Ring 1's seccomp filter.
        let n = unsafe {
            libc::read(
                fd,
                buf[off..].as_mut_ptr().cast::<libc::c_void>(),
                buf.len() - off,
            )
        };
        if n == 0 {
            return Err("ring1 IPC EOF".to_string());
        }
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("ring1 IPC read failed: {e}"));
        }
        off += n as usize;
    }
    Ok(())
}

fn ring1_write_frame(
    stream: &mut UnixStream,
    msg: &MsgValue,
    timeout_ms: i32,
) -> Result<(), String> {
    let framed = encode_frame(msg).map_err(|e| format!("ring1 encode failed: {e}"))?;
    if framed.len() > RING1_MAX_IPC_FRAME_BYTES + 4 {
        return Err("ring1 frame exceeds RING1_MAX_IPC_FRAME_BYTES".to_string());
    }
    let fd = stream.as_raw_fd();
    let deadline = if timeout_ms > 0 {
        Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
    } else {
        None
    };
    let mut off = 0usize;
    while off < framed.len() {
        let wait_ms = match deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err("ring1 IPC write timeout".to_string());
                }
                rem.as_millis().min(i32::MAX as u128) as i32
            }
            None => -1,
        };
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let pr = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
        if pr < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("ring1 poll(POLLOUT) failed: {e}"));
        }
        if pr == 0 {
            return Err("ring1 IPC write timeout".to_string());
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            return Err("ring1 IPC peer closed during write".to_string());
        }
        // SAFETY: Valid slice pointer & length on owned socketpair fd; uses raw `write(2)` so
        // `sendto(2)` remains blocked in Ring 1's seccomp filter.
        let n = unsafe {
            libc::write(
                fd,
                framed[off..].as_ptr().cast::<libc::c_void>(),
                framed.len() - off,
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("ring1 IPC write failed: {e}"));
        }
        if n == 0 {
            return Err("ring1 IPC short write EOF".to_string());
        }
        off += n as usize;
    }
    Ok(())
}

fn ring1_read_frame(stream: &mut UnixStream, timeout_ms: i32) -> Result<MsgValue, String> {
    let mut hdr = [0u8; 4];
    read_exact_timed(stream, &mut hdr, timeout_ms)?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > RING1_MAX_IPC_FRAME_BYTES {
        return Err(format!("ring1 invalid frame length: {len}"));
    }
    let mut framed = vec![0u8; 4 + len];
    framed[..4].copy_from_slice(&hdr);
    read_exact_timed(stream, &mut framed[4..], timeout_ms)?;
    decode_frame(&framed).map_err(|e| format!("ring1 decode failed: {e}"))
}

fn ring1_ipc_roundtrip(
    stream: &mut UnixStream,
    req: &MsgValue,
    timeout_ms: i32,
) -> Result<MsgValue, String> {
    ring1_write_frame(stream, req, timeout_ms)?;
    ring1_read_frame(stream, timeout_ms)
}

fn compute_neuro_symbolic_proposals_local(
    violations: &[(String, String, String, String, String)],
) -> Vec<NeuroSymbolicProposal> {
    violations
        .iter()
        .take(64)
        .map(|(code, severity, from_node, to_node, detail)| {
            let (action_summary, patch_guidance) = if code.contains("PRECISION") {
                (
                    format!("Elevate narrowed numeric precision on '{to_node}' to match '{from_node}'"),
                    format!(
                        "Preserve quad/fixed-point contract across {from_node} -> {to_node}: replace narrowed type with REAL(16)/f128/Decimal and stage via Tier1Propose quarantine ({detail})"
                    ),
                )
            } else if code.contains("UNIT") {
                (
                    format!("Insert explicit SI dimensional/scale conversion on edge '{from_node}' -> '{to_node}'"),
                    format!(
                        "Align physical units/scale between {from_node} and {to_node} at the boundary without mutating canonical precision ({detail})"
                    ),
                )
            } else if code.contains("CAD") || code.contains("TOLERANCE") {
                (
                    format!("Tighten numeric representation on '{to_node}' to satisfy CAD tolerance from '{from_node}'"),
                    format!(
                        "CAD tolerance invariant violated between {from_node} and {to_node}; upgrade numeric representation to f64/f128 and re-verify N-hop blast radius ({detail})"
                    ),
                )
            } else {
                (
                    format!("Align cross-domain ABI/schema contract on '{from_node}' -> '{to_node}'"),
                    format!(
                        "Generate matched ABI shim or schema bridge between {from_node} and {to_node} strictly inside Tier1Propose quarantine ({detail})"
                    ),
                )
            };
            let proof_blake3 = blake3_hex(&blake3_hash_parts(&[
                b"wright-ring1-neuro-symbolic-v1",
                code.as_bytes(),
                severity.as_bytes(),
                from_node.as_bytes(),
                to_node.as_bytes(),
                action_summary.as_bytes(),
            ]));
            NeuroSymbolicProposal {
                violation_code: code.clone(),
                target_node: to_node.clone(),
                severity: severity.clone(),
                proposed_tier: "Tier1Propose".to_string(),
                action_summary,
                patch_guidance,
                proof_blake3,
            }
        })
        .collect()
}

#[repr(C)]
#[derive(Copy, Clone)]
struct Ring1SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct Ring1SockFprog {
    len: u16,
    filter: *const Ring1SockFilter,
}

/// Builds the strict fail-closed x86_64 cBPF allowlist for the isolated Ring 1 worker process:
/// - Enforces `AUDIT_ARCH_X86_64` (non-x86_64 -> `SECCOMP_RET_KILL_PROCESS`).
/// - Blocks x32 ABI (`nr >= 0x4000_0000 -> EPERM`).
/// - Default-denies every syscall not in the pure-IPC + allocator + exit allowlist,
///   including all filesystem resolution (`open`, `openat`, `openat2`), network/socket,
///   `io_uring`, `ptrace`, and `execve`/`fork` -> `EPERM`.
///
/// `SYS_openat2` is intentionally NOT allowlisted here: Ring 1 has no filesystem
/// confinement role and must stay unable to resolve paths at all. C2 dirfd-relative
/// path resolution runs in default-allow profiles (`install_strict_plugin_seccomp` /
/// `install_net_seccomp_filter`) where `SYS_openat2` is permitted.
#[cfg(target_arch = "x86_64")]
fn build_ring1_seccomp_filter_program() -> Vec<Ring1SockFilter> {
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_JMP_JGE_K: u16 = 0x35;
    const BPF_RET_K: u16 = 0x06;
    const AUDIT_ARCH_X86_64: u32 = 62 | 0x8000_0000 | 0x4000_0000;
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);

    // Strict default-DENY x86_64 cBPF allowlist: ONLY pure IPC + allocator + exit syscalls
    // are permitted. Every filesystem (open/openat/openat2/creat/unlink*/rename*/pwrite*/writev),
    // network/socket/IPC creation (socket/connect/sendto/recvfrom/sendmsg/recvmsg/memfd_create),
    // process/signal/ptrace (fork/vfork/clone/clone3/execve*/kill/tgkill/tkill/pidfd_*/process_vm_*),
    // io_uring, and mprotect syscall returns EPERM by default.
    const ALLOWED: &[i64] = &[
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_close,
        libc::SYS_poll,
        libc::SYS_ppoll,
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_sigaltstack,
        libc::SYS_clock_gettime,
        libc::SYS_gettimeofday,
        libc::SYS_getrandom,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_sched_yield,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ];

    let total_len = 5 + ALLOWED.len() + 2;
    let deny_idx = total_len - 2;
    let allow_idx = total_len - 1;
    let mut prog = Vec::with_capacity(total_len);
    // 0: load seccomp_data.arch (offset 4)
    prog.push(Ring1SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 4 });
    // 1: require AUDIT_ARCH_X86_64
    prog.push(Ring1SockFilter { code: BPF_JMP_JEQ_K, jt: 1, jf: 0, k: AUDIT_ARCH_X86_64 });
    // 2: kill wrong arch
    prog.push(Ring1SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS });
    // 3: load seccomp_data.nr (offset 0)
    prog.push(Ring1SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 0 });
    // 4: deny x32 high bit (>= 0x4000_0000) -> deny_idx
    prog.push(Ring1SockFilter {
        code: BPF_JMP_JGE_K,
        jt: (deny_idx - 5) as u8,
        jf: 0,
        k: X32_SYSCALL_BIT,
    });
    for (i, &nr) in ALLOWED.iter().enumerate() {
        let cur = 5 + i;
        prog.push(Ring1SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: (allow_idx - cur - 1) as u8,
            jf: 0,
            k: nr as u32,
        });
    }
    // deny_idx (default-deny fail closed!)
    prog.push(Ring1SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EPERM });
    // allow_idx
    prog.push(Ring1SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });
    prog
}

#[cfg(target_arch = "x86_64")]
unsafe fn install_ring1_seccomp_filter() -> bool {
    const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
    const PR_SET_SECCOMP: libc::c_int = 22;
    const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

    let prog = build_ring1_seccomp_filter_program();
    let fprog = Ring1SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    // SAFETY: Installs PR_SET_NO_NEW_PRIVS + validated cBPF seccomp filter.
    unsafe {
        if libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return false;
        }
        libc::prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            (&fprog as *const Ring1SockFprog).cast::<libc::c_void>(),
            0,
            0,
        ) == 0
    }
}

#[cfg(not(target_arch = "x86_64"))]
unsafe fn install_ring1_seccomp_filter() -> bool {
    false
}

/// Entrypoint for `wright-kerneld --internal-ring1-worker --ipc-fd <fd>`.
/// Executes strictly inside its own OS process + seccomp sandbox with zero Ring 0 write handles.
pub fn run_internal_ring1_worker(args: &[String]) -> i32 {
    let mut ipc_fd: RawFd = -1;
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--ipc-fd"
            && let Some(val) = args.get(i + 1)
            && let Ok(parsed) = val.parse::<RawFd>()
        {
            ipc_fd = parsed;
            i += 2;
            continue;
        }
        i += 1;
    }
    if ipc_fd < 0 {
        return 2;
    }

    // Belt-and-suspenders post-exec cleanup: close EVERY descriptor >= 3 except ipc_fd via close_range.
    unsafe {
        let mut r1 = 0i64;
        if ipc_fd > 3 {
            r1 = libc::syscall(436, 3u32, (ipc_fd - 1) as u32, 0u32);
        }
        let r2 = libc::syscall(436, (ipc_fd as u32).saturating_add(1), u32::MAX, 0u32);
        if r1 < 0 || r2 < 0 {
            let mut rl = libc::rlimit {
                rlim_cur: 4096,
                rlim_max: 4096,
            };
            let _ = libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl);
            let max_fd = (rl.rlim_cur.min(65536)) as RawFd;
            for fd in 3..max_fd {
                if fd != ipc_fd {
                    libc::close(fd);
                }
            }
        }
    }

    // SAFETY: Install strict default-deny seccomp allowlist before processing a single byte from IPC.
    let seccomp_ok = unsafe { install_ring1_seccomp_filter() };
    if !seccomp_ok {
        return 3;
    }

    // SAFETY: `ipc_fd` was exclusively inherited via anonymous socketpair from Ring 0.
    let mut stream = unsafe { UnixStream::from_raw_fd(ipc_fd) };
    loop {
        let req = match ring1_read_frame(&mut stream, -1) {
            Ok(v) => v,
            Err(_) => return 0,
        };
        let op = msg_map_str(&req, "op").unwrap_or("");
        let resp = match op {
            "ping" => MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("pid".into()), MsgValue::Uint(std::process::id() as u64)),
                (MsgValue::Str("seccomp".into()), MsgValue::Bool(seccomp_ok)),
            ]),
            "probe_seccomp" => {
                // Dynamically exercise blocked syscalls inside the sandboxed Ring 1 process.
                let e_inet = unsafe {
                    let rc = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
                    if rc >= 0 {
                        libc::close(rc);
                        0
                    } else {
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                    }
                };
                let e_unix = unsafe {
                    let rc = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
                    if rc >= 0 {
                        libc::close(rc);
                        0
                    } else {
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                    }
                };
                let e_x32 = unsafe {
                    let rc = libc::syscall((libc::SYS_getpid as i64) | 0x4000_0000);
                    if rc >= 0 {
                        0
                    } else {
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                    }
                };
                let e_unlink = unsafe {
                    let dummy = b"/nonexistent_ring1_probe\0";
                    let rc = libc::unlinkat(
                        libc::AT_FDCWD,
                        dummy.as_ptr().cast::<libc::c_char>(),
                        0,
                    );
                    if rc == 0 {
                        0
                    } else {
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                    }
                };
                let e_openat = unsafe {
                    let path = b"/etc/hostname\0";
                    let fd = libc::openat(
                        libc::AT_FDCWD,
                        path.as_ptr().cast::<libc::c_char>(),
                        libc::O_RDONLY,
                    );
                    if fd >= 0 {
                        libc::close(fd);
                        0
                    } else {
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                    }
                };
                let e_openat2 = unsafe {
                    #[repr(C)]
                    struct OpenHow {
                        flags: u64,
                        mode: u64,
                        resolve: u64,
                    }
                    let how = OpenHow {
                        flags: 0,
                        mode: 0,
                        resolve: 0,
                    };
                    let rc = libc::syscall(
                        libc::SYS_openat2,
                        libc::AT_FDCWD,
                        b"/dev/null\0".as_ptr().cast::<libc::c_char>(),
                        (&how as *const OpenHow).cast::<libc::c_void>(),
                        std::mem::size_of::<OpenHow>(),
                    );
                    if rc >= 0 {
                        libc::close(rc as i32);
                        0
                    } else {
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                    }
                };
                let e_kill = unsafe {
                    let rc = libc::kill(libc::getpid(), 0);
                    if rc == 0 {
                        0
                    } else {
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                    }
                };
                MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("af_inet_errno".into()), MsgValue::Int(e_inet as i64)),
                    (MsgValue::Str("af_unix_errno".into()), MsgValue::Int(e_unix as i64)),
                    (MsgValue::Str("x32_errno".into()), MsgValue::Int(e_x32 as i64)),
                    (MsgValue::Str("unlinkat_errno".into()), MsgValue::Int(e_unlink as i64)),
                    (MsgValue::Str("openat_errno".into()), MsgValue::Int(e_openat as i64)),
                    (MsgValue::Str("openat2_errno".into()), MsgValue::Int(e_openat2 as i64)),
                    (MsgValue::Str("kill_errno".into()), MsgValue::Int(e_kill as i64)),
                ])
            }
            "neuro_symbolic_analyze" => {
                let mut tuples = Vec::new();
                if let Some(MsgValue::Array(items)) = msg_map_get(&req, "violations") {
                    for it in items.iter().take(64) {
                        tuples.push((
                            msg_map_str(it, "code").unwrap_or("").to_string(),
                            msg_map_str(it, "severity").unwrap_or("HIGH").to_string(),
                            msg_map_str(it, "from_node").unwrap_or("").to_string(),
                            msg_map_str(it, "to_node").unwrap_or("").to_string(),
                            msg_map_str(it, "detail").unwrap_or("").to_string(),
                        ));
                    }
                }
                let proposals = compute_neuro_symbolic_proposals_local(&tuples);
                let arr: Vec<MsgValue> = proposals
                    .into_iter()
                    .map(|p| {
                        MsgValue::Map(vec![
                            (MsgValue::Str("violation_code".into()), MsgValue::Str(p.violation_code)),
                            (MsgValue::Str("target_node".into()), MsgValue::Str(p.target_node)),
                            (MsgValue::Str("severity".into()), MsgValue::Str(p.severity)),
                            (MsgValue::Str("proposed_tier".into()), MsgValue::Str(p.proposed_tier)),
                            (MsgValue::Str("action_summary".into()), MsgValue::Str(p.action_summary)),
                            (MsgValue::Str("patch_guidance".into()), MsgValue::Str(p.patch_guidance)),
                            (MsgValue::Str("proof_blake3".into()), MsgValue::Str(p.proof_blake3)),
                        ])
                    })
                    .collect();
                MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("proposals".into()), MsgValue::Array(arr)),
                ])
            }
            "inject_crash" => {
                std::process::abort();
            }
            _ => MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                (MsgValue::Str("error".into()), MsgValue::Str(format!("unknown ring1 op: {op}"))),
            ]),
        };
        if ring1_write_frame(&mut stream, &resp, 5_000).is_err() {
            return 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rbac::RbacBroker;

    fn wait_for_alert(ring1: &Ring1Core) -> Ring1StatusSnapshot {
        for _ in 0..200 {
            let snap = ring1.status();
            if snap.anomaly_alerts_total >= 1 {
                return snap;
            }
            thread::sleep(Duration::from_millis(10));
        }
        ring1.status()
    }

    #[test]
    fn test_ring1_containment_keys_on_verified_session_not_claimed_actor() {
        let bus = Arc::new(WrightBus::new());
        let leases = ResourceLeaseManager::new(Arc::clone(&bus));
        crate::vcs::ensure_test_machine_anchor_key();
        let rbac = Arc::new(RbacBroker::new());
        assert_eq!(rbac.init_error(), None);
        assert_eq!(rbac.audit_persistence_error(), None);

        // Victim owns two non-human sessions; the caller owns one non-human session.
        let victim_t1 = rbac
            .open_session("victim", "NmiWorker", 1, "victim-t1", false)
            .expect("victim t1");
        let victim_t0 = rbac
            .open_session("victim", "ReadOnlyObserver", 0, "victim-t0", false)
            .expect("victim t0");
        let caller = rbac
            .open_session("caller", "NmiWorker", 1, "caller-t1", false)
            .expect("caller");

        let anchors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let resolver = {
            let r = Arc::clone(&rbac);
            Arc::new(move |sid: &str| r.resolve_verified_session_identity(sid))
        };
        let contain = {
            let r = Arc::clone(&rbac);
            let anchors = Arc::clone(&anchors);
            Arc::new(move |anchor: &str, reason: &str| -> usize {
                anchors.lock().unwrap_or_else(|e| e.into_inner()).push(anchor.to_string());
                usize::from(r.contain_nonhuman_session(anchor, reason).is_some())
            })
        };
        let ring1 = Ring1Core::start_with_identity_resolver(
            Arc::clone(&bus),
            Arc::clone(&leases),
            resolver,
            contain,
        );

        // The caller claims actor_id="victim" on every request, while each bus event
        // carries the caller's Ring-0-verified session id.
        for _ in 0..RING1_POLICY_BURST_THRESHOLD {
            bus.publish(
                BusTopic::PolicyBlocked,
                "victim", // self-asserted claim: MUST be ignored
                "POLICY_BLOCKED rde_session_open (victim): requested Tier3Commit exceeds role max",
                MsgValue::Map(vec![
                    (
                        MsgValue::Str("verified_session_id".into()),
                        MsgValue::Str(caller.session_id.clone()),
                    ),
                    (
                        MsgValue::Str("method".into()),
                        MsgValue::Str("rde_session_open".into()),
                    ),
                ]),
            );
        }

        let snap = wait_for_alert(&ring1);
        let sessions = rbac.list_sessions();
        let revoked = |sid: &str| {
            sessions
                .iter()
                .find(|s| s.session_id == sid)
                .map(|s| s.revoked)
        };
        let recorded = anchors.lock().unwrap_or_else(|e| e.into_inner()).clone();

        assert_eq!(
            revoked(&victim_t1.session_id),
            Some(false),
            "victim Tier1 session MUST NOT be revoked by a spoofed actor claim"
        );
        assert_eq!(
            revoked(&victim_t0.session_id),
            Some(false),
            "victim Tier0 session MUST NOT be revoked by a spoofed actor claim"
        );
        assert_eq!(
            revoked(&caller.session_id),
            Some(true),
            "the verified caller's own session must be contained"
        );
        assert_eq!(
            recorded,
            vec![caller.session_id.clone()],
            "Ring 1 must forward only the Ring-0-verified session id to containment"
        );
        assert!(snap.anomaly_alerts_total >= 1, "expected an AnomalyAlert");
        assert!(
            snap.recent_alerts.iter().any(|a| a.actor_id == "caller"),
            "AnomalyAlert must be attributed to the verified caller: {:?}",
            snap.recent_alerts
        );
        assert!(
            snap.recent_alerts.iter().all(|a| a.actor_id != "victim"),
            "AnomalyAlert must never be attributed to the claimed actor: {:?}",
            snap.recent_alerts
        );

        ring1.shutdown();
        bus.shutdown_all();
    }

    #[test]
    fn test_wave1_ring1_process_isolation_seccomp_sigkill_respawn_and_neuro_symbolic() {
        let Some(exe) = discover_ring1_worker_exe() else {
            panic!("expected built wright-kerneld executable for Ring 1 process isolation proof");
        };
        let bus = Arc::new(WrightBus::new());
        let leases = ResourceLeaseManager::new(Arc::clone(&bus));
        crate::vcs::ensure_test_machine_anchor_key();
        let rbac = Arc::new(RbacBroker::new());
        assert_eq!(rbac.init_error(), None);
        assert_eq!(rbac.audit_persistence_error(), None);
        let resolver = {
            let r = Arc::clone(&rbac);
            Arc::new(move |sid: &str| r.resolve_verified_session_identity(sid))
        };
        let contain = {
            let r = Arc::clone(&rbac);
            Arc::new(move |anchor: &str, reason: &str| -> usize {
                usize::from(r.contain_nonhuman_session(anchor, reason).is_some())
            })
        };
        let ring1 = Ring1Core::start_with_worker_exe(
            Arc::clone(&bus),
            Arc::clone(&leases),
            resolver,
            contain,
            Some(exe.clone()),
        );
        ring1
            .shared
            .proc_sup
            .ensure_started(false)
            .unwrap_or_else(|e| panic!("ring1 spawn failed for exe {}: {e}", exe.display()));

        let st0 = ring1.status();
        assert_eq!(st0.isolation_mode, "PROCESS_SECCOMP_MMU");
        assert!(st0.seccomp_enforced, "Ring 1 worker must enforce cBPF seccomp");
        assert!(
            st0.worker_pid > 0 && st0.worker_pid != std::process::id(),
            "Ring 1 must execute in a separate OS PID"
        );

        // 1. Dynamically prove live seccomp denials inside the isolated Ring 1 worker.
        let (e_inet, e_unix, e_x32, e_unlink) = ring1.probe_worker_seccomp().expect("probe_seccomp");
        assert_eq!(e_inet, libc::EPERM, "socket(AF_INET) must fail with EPERM");
        assert_eq!(e_unix, libc::EPERM, "socket(AF_UNIX) must fail with EPERM");
        assert_eq!(e_x32, libc::EPERM, "x32 syscall bit must fail with EPERM");
        assert_eq!(e_unlink, libc::EPERM, "unlinkat must fail with EPERM");
        assert_eq!(
            ring1
                .probe_worker_seccomp_openat2()
                .expect("probe_seccomp openat2"),
            libc::EPERM,
            "openat2 must fail with EPERM (Ring 1 has no filesystem access)"
        );

        // 2. Kill isolated Ring 1 PID via SIGKILL; verify instant reap + respawn to distinct PID.
        let t0 = Instant::now();
        let (old_pid, new_pid, respawns) =
            ring1.kill_isolated_worker_for_test().expect("kill and respawn");
        assert_eq!(old_pid, st0.worker_pid);
        assert!(new_pid > 0 && new_pid != old_pid, "respawned PID must differ");
        assert!(respawns >= 1);
        assert!(t0.elapsed() < Duration::from_secs(2));

        // 3. Controlled out-of-process crash injection (SIGABRT) increments isolated_panics + respawns.
        let st_crash = ring1.inject_test_panic();
        assert_eq!(st_crash.state, "ACTIVE");
        assert!(st_crash.isolated_panics >= 1);
        assert!(st_crash.worker_respawns >= 2);
        assert!(st_crash.worker_pid > 0 && st_crash.worker_pid != new_pid);

        // 4. Module D Neuro-Symbolic Reasoner runs inside the isolated Ring 1 process (Tier1Propose only).
        let props = ring1.analyze_cross_domain_violations(&[(
            "MAIA_PRECISION_NARROWING".to_string(),
            "CRITICAL".to_string(),
            "rust::manifold::step".to_string(),
            "cpp::ui::display".to_string(),
            "QuadF128 narrowed to Float32".to_string(),
        )]);
        assert_eq!(props.len(), 1);
        assert_eq!(props[0].proposed_tier, "Tier1Propose");
        assert_eq!(props[0].proof_blake3.len(), 64);

        ring1.shutdown();
        bus.shutdown_all();
    }

    #[cfg(target_arch = "x86_64")]
    fn eval_ring1_seccomp_program(prog: &[Ring1SockFilter], arch: u32, nr: u32) -> u32 {
        const BPF_LD_W_ABS: u16 = 0x20;
        const BPF_JMP_JEQ_K: u16 = 0x15;
        const BPF_JMP_JGE_K: u16 = 0x35;
        const BPF_RET_K: u16 = 0x06;
        let mut a: u32 = 0;
        let mut pc: usize = 0;
        for _ in 0..1024 {
            assert!(pc < prog.len(), "Ring 1 BPF pc out of bounds: {pc}");
            let ins = prog[pc];
            match ins.code {
                BPF_LD_W_ABS => {
                    a = match ins.k {
                        0 => nr,
                        4 => arch,
                        other => panic!("unsupported Ring 1 BPF load offset {other}"),
                    };
                    pc += 1;
                }
                BPF_JMP_JEQ_K => {
                    let cond = a == ins.k;
                    pc += 1 + if cond { ins.jt as usize } else { ins.jf as usize };
                }
                BPF_JMP_JGE_K => {
                    let cond = a >= ins.k;
                    pc += 1 + if cond { ins.jt as usize } else { ins.jf as usize };
                }
                BPF_RET_K => return ins.k,
                other => panic!("unsupported Ring 1 BPF opcode {other:#x}"),
            }
        }
        panic!("Ring 1 BPF program did not terminate");
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_r10_ring1_seccomp_allowlist_denies_openat2_and_keeps_pure_ipc() {
        const AUDIT_ARCH_X86_64: u32 = 62 | 0x8000_0000 | 0x4000_0000;
        const X32_SYSCALL_BIT: u32 = 0x4000_0000;
        const RET_KILL_PROCESS: u32 = 0x8000_0000;
        const RET_ALLOW: u32 = 0x7FFF_0000;
        const RET_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);

        let prog = build_ring1_seccomp_filter_program();
        // Pure IPC + allocator + exit allowlist stays intact.
        for nr in [libc::SYS_read, libc::SYS_write, libc::SYS_close, libc::SYS_exit_group] {
            assert_eq!(
                eval_ring1_seccomp_program(&prog, AUDIT_ARCH_X86_64, nr as u32),
                RET_ALLOW,
                "allowed Ring 1 nr {nr}"
            );
        }
        // Filesystem resolution (including openat2), network, io_uring, exec/fork all stay
        // default-denied; do not weaken Ring 1 to allow C2 openat2.
        for nr in [
            libc::SYS_open,
            libc::SYS_openat,
            libc::SYS_openat2,
            libc::SYS_socket,
            libc::SYS_io_uring_setup,
            libc::SYS_execve,
            libc::SYS_fork,
            libc::SYS_unlinkat,
        ] {
            assert_eq!(
                eval_ring1_seccomp_program(&prog, AUDIT_ARCH_X86_64, nr as u32),
                RET_EPERM,
                "Ring 1 nr {nr} must be default-denied"
            );
        }
        assert_eq!(
            eval_ring1_seccomp_program(&prog, 0xdead_beef, libc::SYS_read as u32),
            RET_KILL_PROCESS
        );
        assert_eq!(
            eval_ring1_seccomp_program(
                &prog,
                AUDIT_ARCH_X86_64,
                (libc::SYS_read as u32) | X32_SYSCALL_BIT
            ),
            RET_EPERM
        );
    }
}
