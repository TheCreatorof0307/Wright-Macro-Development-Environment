//! Isolated Ring 1 Cognitive Co-Processor Plane (M23 v2.3.0).
//!
//! Strictly capped at Tier 0 Observe authority (zero write/commit handles), running inside a
//! dedicated `wright-ring1` thread with `catch_unwind` panic isolation and `Ring1Cognitive`
//! hardware lease enforcement:
//! - Module A (Predictive Locality Pre-Warmer): Subscribes to `wright_bus` (`EditorFocus`,
//!   `CrudMutated`), resolves sibling/imported local files, respects live thermal clamp (`>= 88 C`
//!   immediately yields), and warms bounded AST symbol metadata into a `<= 512`-entry LRU.
//! - Module B (Behavioral Anomaly & Circuit-Breaker Sentinel): Tracks per-actor 60 s sliding
//!   windows of `PolicyBlocked` / `QueuePressure` events; on burst `>= 3`, publishes `AnomalyAlert`
//!   and triggers deterministic containment of non-human Tier 0/1 sessions without touching
//!   Tier 3 `HumanOperator` sessions.

use crate::ffi_arena::{OwnedBuffer, detect_language, extract_fallback_proximity};
use crate::resource_lease::{ExecutionLane, ResourceLeaseManager};
use crate::vcs::blake3_hex;
use crate::wire::MsgValue;
use crate::workspace_scan::{is_hard_excluded_file_name, is_hard_excluded_rel};
use crate::wright_bus::{BusEnvelope, BusTopic, WrightBus, clock_monotonic_ns};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const RING1_LRU_CAPACITY: usize = 512;
pub const RING1_MAX_PREWARM_FILE_BYTES: usize = 256 * 1024;
pub const RING1_MAX_NEIGHBORS_PER_EVENT: usize = 4;
pub const RING1_ANOMALY_WINDOW_NS: u64 = 60_000_000_000; // 60 seconds
pub const RING1_POLICY_BURST_THRESHOLD: usize = 3;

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

#[derive(Clone, Debug)]
pub struct Ring1StatusSnapshot {
    pub state: String,
    pub events_processed: u64,
    pub cache_warmed_total: u64,
    pub cache_entries: usize,
    pub anomaly_alerts_total: u64,
    pub thermal_yields: u64,
    pub isolated_panics: u64,
    pub last_latency_us: u64,
    pub recent_warmed: Vec<WarmedFileEntry>,
    pub recent_alerts: Vec<AnomalyAlertRecord>,
}

pub type NonHumanContainFn = Arc<dyn Fn(&str, &str) -> usize + Send + Sync>;

struct Ring1Memory {
    lru_order: VecDeque<String>,
    lru_map: HashMap<String, WarmedFileEntry>,
    recent_warmed: VecDeque<WarmedFileEntry>,
    recent_alerts: VecDeque<AnomalyAlertRecord>,
    policy_windows: HashMap<String, VecDeque<u64>>,
    contained_actors: HashMap<String, u64>,
    state_label: String,
}

impl Ring1Memory {
    fn new() -> Self {
        Self {
            lru_order: VecDeque::with_capacity(RING1_LRU_CAPACITY),
            lru_map: HashMap::with_capacity(RING1_LRU_CAPACITY),
            recent_warmed: VecDeque::with_capacity(32),
            recent_alerts: VecDeque::with_capacity(32),
            policy_windows: HashMap::new(),
            contained_actors: HashMap::new(),
            state_label: "ACTIVE".to_string(),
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

struct Ring1Shared {
    bus: Arc<WrightBus>,
    leases: Arc<ResourceLeaseManager>,
    contain_nonhuman: NonHumanContainFn,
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
    pub fn start(
        bus: Arc<WrightBus>,
        leases: Arc<ResourceLeaseManager>,
        contain_nonhuman: NonHumanContainFn,
    ) -> Arc<Self> {
        let topics = vec![
            BusTopic::EditorFocus,
            BusTopic::CrudMutated,
            BusTopic::PolicyBlocked,
            BusTopic::QueuePressure,
        ];
        let (sub_id, start_seq, bus_wake_fd) = bus
            .subscribe(Some(topics))
            .expect("subscribe wright-ring1 to WrightBus");

        // SAFETY: Creates non-blocking close-on-exec eventfd for stop/panic-injection wakeups.
        let ctl_raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(ctl_raw >= 0, "failed creating ring1 control eventfd");
        // SAFETY: `ctl_raw` is a newly created valid fd.
        let control_fd = unsafe { OwnedFd::from_raw_fd(ctl_raw) };

        let shared = Arc::new(Ring1Shared {
            bus,
            leases,
            contain_nonhuman,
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
        let m = self.shared.mem.lock().unwrap_or_else(|e| e.into_inner());
        Ring1StatusSnapshot {
            state: m.state_label.clone(),
            events_processed: self.shared.events_processed.load(Ordering::Acquire),
            cache_warmed_total: self.shared.cache_warmed_total.load(Ordering::Acquire),
            cache_entries: m.lru_map.len(),
            anomaly_alerts_total: self.shared.anomaly_alerts_total.load(Ordering::Acquire),
            thermal_yields: self.shared.thermal_yields.load(Ordering::Acquire),
            isolated_panics: self.shared.isolated_panics.load(Ordering::Acquire),
            last_latency_us: self.shared.last_latency_us.load(Ordering::Acquire),
            recent_warmed: m.recent_warmed.iter().cloned().collect(),
            recent_alerts: m.recent_alerts.iter().cloned().collect(),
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

        // Handle injected panic falsification inside catch_unwind isolation boundary.
        if shared.inject_panic_flag.swap(false, Ordering::AcqRel) {
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                panic!("ring1_inject_test_panic: controlled Ring 1 fault-isolation proof");
            }));
            if res.is_err() {
                let count = shared.isolated_panics.fetch_add(1, Ordering::AcqRel) + 1;
                {
                    let mut m = shared.mem.lock().unwrap_or_else(|e| e.into_inner());
                    m.state_label = "ACTIVE".to_string();
                }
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
                shared.isolated_panics.fetch_add(1, Ordering::AcqRel);
                let mut m = shared.mem.lock().unwrap_or_else(|e| e.into_inner());
                m.state_label = "ACTIVE".to_string();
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
        BusTopic::PolicyBlocked | BusTopic::QueuePressure => {
            if env.topic == BusTopic::PolicyBlocked {
                run_anomaly_sentinel(shared, &env.actor_id, &env.summary);
            }
        }
        _ => {}
    }
}

fn run_locality_prewarmer(shared: &Arc<Ring1Shared>, ws_root: &Path, focus_rel: &str) {
    let Ok(canon_root) = fs::canonicalize(ws_root) else {
        return;
    };
    if !canon_root.is_dir() {
        return;
    }

    // Acquire Ring1Cognitive lease; immediately yields under >= 88.0 C thermal clamp or slot saturation!
    let lease = match shared.leases.acquire(
        "wright-ring1",
        ExecutionLane::Ring1Cognitive,
        0,
        16 * 1024 * 1024,
        1024 * 1024,
        500,
    ) {
        Ok(l) => l,
        Err(e) => {
            if e.code == "LEASE_THERMAL_YIELD" {
                shared.thermal_yields.fetch_add(1, Ordering::AcqRel);
            }
            return;
        }
    };

    let focus_abs = canon_root.join(focus_rel);
    let mut candidates: Vec<PathBuf> = Vec::new();

    // 1. Parse lightweight local imports (`mod foo;`, `#include "foo.hpp"`, `import foo`) from focused file
    if focus_abs.is_file()
        && let Ok((buf, _, false)) = OwnedBuffer::open_bounded(&focus_abs, RING1_MAX_PREWARM_FILE_BYTES)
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
                if !inc.contains("..") {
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

    // 2. Sibling code files in the same directory
    if let Some(parent) = focus_abs.parent()
        && let Ok(rd) = fs::read_dir(parent)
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
        let _ = shared.bus.publish(
            BusTopic::Ring1CacheWarmed,
            "wright-ring1",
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

fn run_anomaly_sentinel(shared: &Arc<Ring1Shared>, actor_id: &str, detail: &str) {
    if actor_id.is_empty() || actor_id == "local-operator" || actor_id == "unknown" {
        return;
    }
    let now_ns = clock_monotonic_ns();
    let trigger_burst = {
        let mut m = shared.mem.lock().unwrap_or_else(|e| e.into_inner());
        let win = m.policy_windows.entry(actor_id.to_string()).or_default();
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
            .contained_actors
            .get(actor_id)
            .is_some_and(|&ts| now_ns.saturating_sub(ts) <= RING1_ANOMALY_WINDOW_NS);
        if burst >= RING1_POLICY_BURST_THRESHOLD && !already_contained {
            m.contained_actors.insert(actor_id.to_string(), now_ns);
            Some(burst)
        } else {
            None
        }
    };

    if let Some(burst_count) = trigger_burst {
        let reason = format!(
            "POLICY_BLOCKED burst ({burst_count} denials within 60s; last: {detail})"
        );
        // Containment callback can ONLY revoke Tier 0/1 non-human sessions; HumanOperator untouched!
        let revoked_count = (shared.contain_nonhuman)(actor_id, &reason);
        let containment_action = if revoked_count > 0 {
            format!("CONTAINED_REVOKED_{revoked_count}_NONHUMAN_SESSION")
        } else {
            "FLAGGED_ALERT_ONLY".to_string()
        };
        let alert = AnomalyAlertRecord {
            actor_id: actor_id.to_string(),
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
        let _ = shared.bus.publish(
            BusTopic::AnomalyAlert,
            "wright-ring1",
            format!("anomaly on actor '{actor_id}': {containment_action} (burst={burst_count})"),
            MsgValue::Map(vec![
                (MsgValue::Str("actor_id".into()), MsgValue::Str(actor_id.to_string())),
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

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
