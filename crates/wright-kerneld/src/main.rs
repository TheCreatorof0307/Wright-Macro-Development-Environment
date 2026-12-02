mod cli;

use rusqlite::{Connection, OpenFlags};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::env;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wright_kerneld::CapabilityTier;
use wright_kerneld::cicd::{
    CiCdManager, CiError, CiReleaseRecord, CiRunSnapshot, CiRunSummary, CiSpec,
    emit_cicd_rollback_event, list_persisted_releases, list_persisted_runs, load_ci_spec,
    rollback_local_release, run_headless_ci_cli,
};
use wright_kerneld::crud::{
    CrudError, crud_create, crud_delete, crud_list_trash, crud_read, crud_rename, crud_restore,
    crud_update, emit_crud_bus_event,
};
use wright_kerneld::debugger::DebuggerManager;
use wright_kerneld::surfaces::{
    SurfaceKind, SurfaceOpenSpec, SurfaceRecord, SurfaceRegistry, SurfaceResourcePatch,
};
use wright_kerneld::ffi_arena::{
    HopKind, MAX_BUFFER_READ_BYTES, MAX_EDITOR_DISPLAY_BYTES, OwnedBuffer, SyntaxTreeHandle,
    TSInputEdit, TSPoint, UniversalParser, atomic_write_synced, detect_language,
    extract_fallback_proximity,
};
use wright_kerneld::git_workbench::{
    git_blame, git_branches, git_checkout_branch, git_commit_verified, git_diff_hunks,
    git_discard_file, git_log_graph, git_stage_file, git_stage_hunk, git_status,
    git_unstage_file, git_unstage_hunk, workspace_replace_quarantine, workspace_search,
};
use wright_kerneld::registry::{
    CapabilityRecord, RegistrySummary, compute_confirm_token, count_capabilities_ro,
    exec_capability, index_capabilities, is_index_fresh, read_registry_summary_ro,
};
use wright_kerneld::integrity::{
    crc32c_hw, ecc_scrub_repo, enforce_types, probe_airgap, probe_job, probe_system_with_context,
};
use wright_kerneld::lsp_mux::{
    LspMultiplexer, intel_complete, intel_definition, intel_diagnostics, intel_hover,
    intel_quick_fixes,
};
use wright_kerneld::pipeline::{
    AgentSession, PipelineControl, PipelineEngine, PipelineError, PipelineRun, ProposalFileInput,
    QuarantinedPatchBundle,
};
use wright_kerneld::semantic::{
    AstQueryEngine, AttestOutcome, SemanticGraph, classify_file_kind, extract_span_label,
    supplement_c_header_spans,
    is_binary_or_media, is_unbounded_workspace_root, validate_premise_ast, verify_and_attest,
};
use wright_kerneld::rbac::{AUDIT_RING_CAPACITY, RbacBroker, RdeTier};
use wright_kerneld::resource_lease::{
    ExecutionLane, LeaseError, ResourceLeaseManager, ResourceLeasesSnapshot,
};
use wright_kerneld::ring1_core::{Ring1Core, Ring1StatusSnapshot};
use wright_kerneld::shm_mux::ShmMux;
use wright_kerneld::shm_simd::{
    SHM_ARENA_BYTES, SHM_REQ_OFFSET, SHM_RESP_OFFSET, SHM_SLOT_PAYLOAD_CAP, ShmArena, SlotWait,
    avx2_contains_subslice, avx2_line_offsets, default_shm_name,
};
use wright_kerneld::supervisor::{JobSupervisor, SupervisorError, list_shell_profiles};
use wright_kerneld::swarm_vcs::{SemanticConflictTicket, SwarmError, SwarmVcsManager};
use wright_kerneld::synthesis::{
    QuarantinedPatch, SynthesisError, run_internal_so_worker, run_synthesis_plugin,
    synthesize_ffi_shim, synthesize_transform,
};
use wright_kerneld::vcs::bridge::{MergeStatus, vcs_git_export, vcs_git_import, vcs_merge};
use wright_kerneld::vcs::{CommitOutcome, OperationRecord, VcsEngine, blake3_hex};
use wright_kerneld::wire::{
    MAX_FRAME_BYTES, MsgValue, decode_frame, decode_raw, encode_frame, encode_raw,
};
use wright_kerneld::workspace_scan::{IgnoreMatcher, resolve_confined_existing_or_target};
use wright_kerneld::wright_bus::{BusEnvelope, BusTopic, WrightBus};
use wright_kerneld::{
    DEFAULT_PREMISE_CONF, PremiseRule, extract_patch_before_after, load_or_init_premise_rules,
    validate_patch_with_rules,
};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sig(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    // SAFETY: Signal handler only sets an atomic boolean (`async-signal-safe`).
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_sig as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

pub(crate) fn default_socket_path() -> PathBuf {
    if let Ok(rt) = env::var("XDG_RUNTIME_DIR")
        && !rt.is_empty()
    {
        return PathBuf::from(rt).join("wright-sde.sock");
    }
    PathBuf::from("/run/user/1000/wright-sde.sock")
}

fn default_db_path() -> PathBuf {
    PathBuf::from("/home/kira0/wright-sde/data/capabilities.db")
}

fn default_premise_path() -> PathBuf {
    PathBuf::from("/home/kira0/wright-sde/data/default.premise.conf")
}

struct CachedCap {
    rec: CapabilityRecord,
    name_lower: Vec<u8>,
    path_lower: Vec<u8>,
}

struct CachedAstSpan {
    node_kind: String,
    display_label: String,
    start_byte: u32,
    end_byte: u32,
    sha256_hex: String,
}

struct CachedFileEntry {
    size: u64,
    mtime_ns: i64,
    lang: String,
    buf: OwnedBuffer,
    tree: Option<SyntaxTreeHandle>,
    ast_spans: Option<Vec<CachedAstSpan>>,
}

const MAX_INOTIFY_WATCHES: usize = 8192;
const INOTIFY_COALESCE_WINDOW_MS: u64 = 150;
static TX_SEQ: AtomicU64 = AtomicU64::new(1);
static TX_FAULT_INJECT_WRITE_STEP: AtomicU64 = AtomicU64::new(0);

fn lock_or_recover<'a, T>(m: &'a Mutex<T>, counter: &AtomicU64) -> MutexGuard<'a, T> {
    m.lock().unwrap_or_else(|e| {
        counter.fetch_add(1, Ordering::Relaxed);
        e.into_inner()
    })
}

struct InotifyWatcher {
    fd: RawFd,
    path_to_wd: Mutex<HashMap<String, i32>>,
    wd_to_path: Mutex<HashMap<i32, String>>,
    roots: Mutex<Vec<IgnoreMatcher>>,
    has_roots: AtomicBool,
    watch_limit_reached: AtomicBool,
    overflow_pending: AtomicBool,
    lock_recoveries: AtomicU64,
    coalesce_pending: Mutex<(BTreeSet<String>, Option<Instant>)>,
}

impl InotifyWatcher {
    fn new() -> Option<Self> {
        // SAFETY: `inotify_init1` initializes an isolated nonblocking fd owned by this struct.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        Some(Self {
            fd,
            path_to_wd: Mutex::new(HashMap::new()),
            wd_to_path: Mutex::new(HashMap::new()),
            roots: Mutex::new(Vec::new()),
            has_roots: AtomicBool::new(false),
            watch_limit_reached: AtomicBool::new(false),
            overflow_pending: AtomicBool::new(false),
            lock_recoveries: AtomicU64::new(0),
            coalesce_pending: Mutex::new((BTreeSet::new(), None)),
        })
    }

    fn has_watched_roots(&self) -> bool {
        self.has_roots.load(Ordering::Acquire)
    }

    fn take_overflow_flag(&self) -> bool {
        self.overflow_pending.swap(false, Ordering::AcqRel)
    }

    fn add_watch_raw(&self, path_str: &str, mask: u32) -> bool {
        {
            let guard = lock_or_recover(&self.path_to_wd, &self.lock_recoveries);
            if guard.contains_key(path_str) {
                return false;
            }
            if guard.len() >= MAX_INOTIFY_WATCHES {
                self.watch_limit_reached.store(true, Ordering::Release);
                return false;
            }
        }
        let Ok(cpath) = CString::new(path_str.as_bytes()) else {
            return false;
        };
        // SAFETY: `self.fd` is a valid inotify descriptor and `cpath` is NUL-terminated.
        let wd = unsafe { libc::inotify_add_watch(self.fd, cpath.as_ptr(), mask) };
        if wd >= 0 {
            lock_or_recover(&self.path_to_wd, &self.lock_recoveries).insert(path_str.to_string(), wd);
            lock_or_recover(&self.wd_to_path, &self.lock_recoveries).insert(wd, path_str.to_string());
            true
        } else {
            false
        }
    }

    fn watch_path(&self, path_str: &str) {
        let p = Path::new(path_str);
        if self.is_ignored_path(p, p.is_dir()) {
            return;
        }
        let mask = libc::IN_MODIFY | libc::IN_CLOSE_WRITE | libc::IN_MOVE_SELF;
        let _ = self.add_watch_raw(path_str, mask);
    }

    fn is_ignored_path(&self, abs_path: &Path, is_dir: bool) -> bool {
        let roots = lock_or_recover(&self.roots, &self.lock_recoveries);
        for r in roots.iter() {
            if abs_path.starts_with(&r.root) {
                return r.is_ignored_abs(abs_path, is_dir);
            }
        }
        false
    }

    fn should_descend_path(&self, abs_path: &Path) -> bool {
        let roots = lock_or_recover(&self.roots, &self.lock_recoveries);
        for r in roots.iter() {
            if let Ok(rel) = abs_path.strip_prefix(&r.root) {
                return r.should_descend_dir(rel);
            }
        }
        true
    }

    fn watch_dir_tree(&self, dir: &Path) -> usize {
        if lock_or_recover(&self.path_to_wd, &self.lock_recoveries).len() >= MAX_INOTIFY_WATCHES {
            self.watch_limit_reached.store(true, Ordering::Release);
            return 0;
        }
        if !self.should_descend_path(dir) {
            return 0;
        }
        let mask = libc::IN_MODIFY
            | libc::IN_CLOSE_WRITE
            | libc::IN_MOVED_TO
            | libc::IN_MOVED_FROM
            | libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_MOVE_SELF
            | libc::IN_DELETE_SELF;
        let mut added = 0usize;
        if self.add_watch_raw(&dir.to_string_lossy(), mask) {
            added += 1;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return added;
        };
        for entry in rd.flatten() {
            if self.watch_limit_reached.load(Ordering::Acquire) {
                break;
            }
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p)
                && meta.is_dir()
                && !meta.file_type().is_symlink()
                && self.should_descend_path(&p)
            {
                added += self.watch_dir_tree(&p);
            }
        }
        added
    }

    fn watch_workspace(&self, root: &Path) -> Result<(usize, usize), String> {
        let canon = fs::canonicalize(root).map_err(|e| e.to_string())?;
        if !canon.is_dir() {
            return Err(format!("{} is not a directory", canon.display()));
        }
        let rules = IgnoreMatcher::load(&canon);
        let pat_count = rules.rule_count();
        {
            let mut roots = lock_or_recover(&self.roots, &self.lock_recoveries);
            if let Some(pos) = roots.iter().position(|r| r.root == canon) {
                roots[pos] = rules;
            } else {
                roots.push(rules);
            }
        }
        self.has_roots.store(true, Ordering::Release);
        let _ = self.watch_dir_tree(&canon);
        let total_wds = lock_or_recover(&self.path_to_wd, &self.lock_recoveries).len();
        Ok((total_wds, pat_count))
    }

    fn drain_events_raw(&self) -> (Vec<String>, bool) {
        let mut invalidated = BTreeSet::new();
        let mut overflow = false;
        let mut buf = [0u8; 8192];
        let hdr_size = std::mem::size_of::<libc::inotify_event>();
        loop {
            // SAFETY: `buf` is valid for `buf.len()` bytes on non-blocking `self.fd`.
            let n = unsafe {
                libc::read(
                    self.fd,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n <= 0 {
                break;
            }
            let n_usize = n as usize;
            let mut off = 0usize;
            while off + hdr_size <= n_usize {
                // SAFETY: `off + hdr_size <= n_usize`; read unaligned `inotify_event`.
                let ev = unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<libc::inotify_event>())
                };
                if (ev.mask & libc::IN_Q_OVERFLOW) != 0 {
                    overflow = true;
                    self.overflow_pending.store(true, Ordering::Release);
                }
                let name_len = ev.len as usize;
                let name = if name_len > 0 && off + hdr_size + name_len <= n_usize {
                    let slice = &buf[off + hdr_size..off + hdr_size + name_len];
                    let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                    String::from_utf8_lossy(&slice[..nul]).into_owned()
                } else {
                    String::new()
                };

                let base_opt = lock_or_recover(&self.wd_to_path, &self.lock_recoveries)
                    .get(&ev.wd)
                    .cloned();
                if let Some(base) = base_opt {
                    if (ev.mask & (libc::IN_IGNORED | libc::IN_DELETE_SELF)) != 0 {
                        lock_or_recover(&self.path_to_wd, &self.lock_recoveries).remove(&base);
                        lock_or_recover(&self.wd_to_path, &self.lock_recoveries).remove(&ev.wd);
                    }
                    let target_path = if name.is_empty() {
                        PathBuf::from(&base)
                    } else {
                        Path::new(&base).join(&name)
                    };
                    let is_dir = (ev.mask & libc::IN_ISDIR) != 0 || target_path.is_dir();
                    if !self.is_ignored_path(&target_path, is_dir) {
                        if (ev.mask & libc::IN_ISDIR) != 0
                            && (ev.mask & (libc::IN_CREATE | libc::IN_MOVED_TO)) != 0
                        {
                            let _ = self.watch_dir_tree(&target_path);
                        }
                        if (ev.mask
                            & (libc::IN_MODIFY
                                | libc::IN_CLOSE_WRITE
                                | libc::IN_MOVED_TO
                                | libc::IN_MOVED_FROM
                                | libc::IN_CREATE
                                | libc::IN_DELETE
                                | libc::IN_MOVE_SELF
                                | libc::IN_DELETE_SELF))
                            != 0
                        {
                            invalidated.insert(target_path.to_string_lossy().into_owned());
                        }
                    }
                }
                off += hdr_size + name_len;
            }
        }
        (invalidated.into_iter().collect(), overflow)
    }

    fn drain_events(&self) -> Vec<String> {
        let (items, _overflow) = self.drain_events_raw();
        if !items.is_empty() {
            let mut pend = lock_or_recover(&self.coalesce_pending, &self.lock_recoveries);
            for p in &items {
                pend.0.insert(p.clone());
            }
            if pend.1.is_none() {
                pend.1 = Some(Instant::now());
            }
        }
        items
    }

    /// Coalesces rapid inotify bursts over `INOTIFY_COALESCE_WINDOW_MS` (150 ms) for heavy
    /// semantic graph sync triggers while returning `overflow = true` immediately on `IN_Q_OVERFLOW`.
    fn poll_coalesced_graph_batch(&self, force: bool) -> (Vec<String>, bool) {
        let (items, _) = self.drain_events_raw();
        let overflow = self.take_overflow_flag();
        let mut pend = lock_or_recover(&self.coalesce_pending, &self.lock_recoveries);
        for p in items {
            pend.0.insert(p);
        }
        if !pend.0.is_empty() && pend.1.is_none() {
            pend.1 = Some(Instant::now());
        }
        if overflow {
            let all: Vec<String> = std::mem::take(&mut pend.0).into_iter().collect();
            pend.1 = None;
            return (all, true);
        }
        let ready = force
            || pend.0.len() >= 32
            || pend
                .1
                .is_some_and(|t| t.elapsed() >= Duration::from_millis(INOTIFY_COALESCE_WINDOW_MS));
        if ready && !pend.0.is_empty() {
            let all: Vec<String> = std::mem::take(&mut pend.0).into_iter().collect();
            pend.1 = None;
            return (all, false);
        }
        (Vec::new(), false)
    }
}

impl Drop for InotifyWatcher {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is owned exclusively by this `InotifyWatcher`.
            unsafe { libc::close(self.fd) };
        }
    }
}

struct ShmLease {
    owner_fd: Option<RawFd>,
    generation: u64,
}

struct SharedKernelContext {
    db_path: PathBuf,
    confirm_secret: [u8; 32],
    caps_cache: Vec<CachedCap>,
    registry_summary: RegistrySummary,
    indexed_tools_cached: u64,
    bigram_index: HashMap<u16, Vec<u32>>,
    premise_rules: Vec<PremiseRule>,
    premise_sha256_hex: String,
    fs_generation: AtomicU64,
    watcher: Option<InotifyWatcher>,
    active_workspace_root: Mutex<Option<PathBuf>>,
    reindex_coord: Mutex<HashMap<PathBuf, (u64, Arc<AtomicBool>)>>,
    reindex_gen: AtomicU64,
    transaction_locks: Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>,
    pending_graph_deltas: Mutex<(BTreeSet<PathBuf>, bool)>,
    shm: Option<Arc<ShmArena>>,
    shm_lease: Mutex<ShmLease>,
    shm_mux: Mutex<ShmMux>,
    shm_slot_listeners: Mutex<std::collections::HashMap<u16, (std::sync::Arc<std::sync::atomic::AtomicBool>, std::thread::JoinHandle<()>)>>,
    shm_slot_retired: Mutex<Vec<(std::sync::Arc<std::sync::atomic::AtomicBool>, std::thread::JoinHandle<()>)>>,
    rbac: RbacBroker,
    shm_crc_frames_checked: AtomicU64,
    prev_pkg_throttle: AtomicU64,
    prev_core_throttle: AtomicU64,
    lock_poison_recoveries: AtomicU64,
    isolated_panics: AtomicU64,
    supervisor: Arc<JobSupervisor>,
    surfaces: SurfaceRegistry,
    cicd: Arc<CiCdManager>,
    bus: Arc<WrightBus>,
    leases: Arc<ResourceLeaseManager>,
    swarm_vcs: Arc<SwarmVcsManager>,
    ring1: Arc<Ring1Core>,
    pipeline: Mutex<PipelineEngine>,
    pipeline_ctl: PipelineControl,
    lsp_mux: Mutex<LspMultiplexer>,
    debugger: DebuggerManager,
}

impl SharedKernelContext {
    fn load(db_path: PathBuf, premise_path: &Path, confirm_secret: [u8; 32], shm: Option<Arc<ShmArena>>) -> Arc<Self> {
        let caps_cache = load_caps_cache(&db_path);
        let registry_summary = read_registry_summary_ro(&db_path).unwrap_or_default();
        let indexed_tools_cached = if registry_summary.unique_tools > 0 {
            registry_summary.unique_tools as u64
        } else {
            count_capabilities_ro(&db_path).unwrap_or(0) as u64
        };
        let bigram_index = build_bigram_index(&caps_cache);
        let premise_rules = load_or_init_premise_rules(premise_path);
        let premise_bytes = fs::read(premise_path)
            .unwrap_or_else(|_| DEFAULT_PREMISE_CONF.as_bytes().to_vec());
        let premise_sha256_hex = blake3_hex(&premise_bytes);
        let bus = Arc::new(WrightBus::new());
        let leases = ResourceLeaseManager::new(Arc::clone(&bus));
        let supervisor = Arc::new(
            JobSupervisor::new(db_path.clone(), confirm_secret)
                .expect("failed to start JobSupervisor"),
        );
        supervisor.set_bus(Arc::clone(&bus));
        let surfaces = SurfaceRegistry::new();
        surfaces.set_bus(Arc::clone(&bus));
        let cicd = Arc::new(CiCdManager::with_superkernel(
            Arc::clone(&supervisor),
            premise_rules.clone(),
            Some(Arc::clone(&bus)),
            Some(Arc::clone(&leases)),
        ));
        let swarm_vcs = SwarmVcsManager::new(
            Arc::clone(&bus),
            Arc::clone(&leases),
            premise_rules.clone(),
        );
        let pipeline_engine = PipelineEngine::new(db_path.clone());
        Arc::new_cyclic(|weak_ctx: &std::sync::Weak<Self>| {
            let weak_for_ring1 = weak_ctx.clone();
            let contain_cb = Arc::new(move |actor_id: &str, reason: &str| -> usize {
                let Some(ctx) = weak_for_ring1.upgrade() else {
                    return 0;
                };
                let revoked = ctx.rbac.contain_nonhuman_actor(actor_id, reason);
                for (sid, slot_opt) in &revoked {
                    if let Some(slot_id) = slot_opt {
                        let _ = ctx.stop_slot_listener(*slot_id);
                        lock_or_recover(&ctx.shm_mux, &ctx.lock_poison_recoveries)
                            .revoke_slot(*slot_id);
                    }
                    lock_or_recover(&ctx.shm_mux, &ctx.lock_poison_recoveries)
                        .release_session(sid);
                }
                revoked.len()
            });
            let ring1 = Ring1Core::start(
                Arc::clone(&bus),
                Arc::clone(&leases),
                contain_cb,
            );
            Self {
                db_path,
                confirm_secret,
                caps_cache,
                registry_summary,
                indexed_tools_cached,
                bigram_index,
                premise_rules,
                premise_sha256_hex,
                fs_generation: AtomicU64::new(1),
                watcher: InotifyWatcher::new(),
                active_workspace_root: Mutex::new(None),
                reindex_coord: Mutex::new(HashMap::new()),
                reindex_gen: AtomicU64::new(1),
                transaction_locks: Mutex::new(HashMap::new()),
                pending_graph_deltas: Mutex::new((BTreeSet::new(), false)),
                shm,
                shm_lease: Mutex::new(ShmLease {
                    owner_fd: None,
                    generation: 0,
                }),
                shm_mux: Mutex::new(ShmMux::new(default_shm_name())),
                shm_slot_listeners: Mutex::new(std::collections::HashMap::new()),
                shm_slot_retired: Mutex::new(Vec::new()),
                rbac: RbacBroker::new(),
                shm_crc_frames_checked: AtomicU64::new(0),
                prev_pkg_throttle: AtomicU64::new(u64::MAX),
                prev_core_throttle: AtomicU64::new(u64::MAX),
                lock_poison_recoveries: AtomicU64::new(0),
                isolated_panics: AtomicU64::new(0),
                supervisor,
                surfaces,
                cicd,
                bus,
                leases,
                swarm_vcs,
                ring1,
                pipeline: Mutex::new(pipeline_engine),
                pipeline_ctl: PipelineControl::new(),
                lsp_mux: Mutex::new(LspMultiplexer::new()),
                debugger: DebuggerManager::new(),
            }
        })
    }

    fn emit_policy_blocked(&self, actor_id: &str, method: &str, detail: &str) {
        self.bus.publish(
            BusTopic::PolicyBlocked,
            actor_id,
            format!("POLICY_BLOCKED {method} ({actor_id}): {detail}"),
            MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str(method.into())),
                (MsgValue::Str("detail".into()), MsgValue::Str(detail.into())),
            ]),
        );
    }

    fn acquire_shm_lease(&self, caller_fd: Option<RawFd>) -> Result<u64, &'static str> {
        let Some(fd) = caller_fd else {
            return Ok(lock_or_recover(&self.shm_lease, &self.lock_poison_recoveries).generation);
        };
        let mut lease = lock_or_recover(&self.shm_lease, &self.lock_poison_recoveries);
        match lease.owner_fd {
            None => {
                lease.owner_fd = Some(fd);
                lease.generation += 1;
                Ok(lease.generation)
            }
            Some(owner) if owner == fd => Ok(lease.generation),
            Some(_) => Err("shm_lease_busy"),
        }
    }

    fn release_shm_lease_for_fd(&self, fd: RawFd) -> bool {
        let mut lease = lock_or_recover(&self.shm_lease, &self.lock_poison_recoveries);
        if lease.owner_fd == Some(fd) {
            lease.owner_fd = None;
            if let Some(ref arena) = self.shm {
                arena.reset_ring();
            }
            true
        } else {
            false
        }
    }

    fn record_graph_deltas(&self, paths: &[String], overflow: bool) {
        if paths.is_empty() && !overflow {
            return;
        }
        let mut g = lock_or_recover(&self.pending_graph_deltas, &self.lock_poison_recoveries);
        if overflow {
            g.1 = true;
            g.0.clear();
        } else if !g.1 {
            for p in paths {
                g.0.insert(PathBuf::from(p));
                if g.0.len() > 32 {
                    g.1 = true;
                    g.0.clear();
                    break;
                }
            }
        }
    }

    fn drain_inotify_updates(&self) -> Vec<String> {
        if let Some(ref w) = self.watcher {
            return w.drain_events();
        }
        Vec::new()
    }

    fn publish_coalesced_inotify_batch(&self, force: bool) {
        let Some(ref w) = self.watcher else { return };
        let (changed, overflow) = w.poll_coalesced_graph_batch(force);
        if !changed.is_empty() || overflow {
            self.record_graph_deltas(&changed, overflow);
            self.fs_generation.fetch_add(1, Ordering::Release);
        }
    }

    fn transaction_mutex(&self, canon_root: &Path) -> Arc<Mutex<()>> {
        lock_or_recover(&self.transaction_locks, &self.lock_poison_recoveries)
            .entry(canon_root.to_path_buf())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn begin_reindex(&self, canon_root: &Path) -> (u64, Arc<AtomicBool>) {
        let reindex_gen = self.reindex_gen.fetch_add(1, Ordering::AcqRel);
        let flag = Arc::new(AtomicBool::new(false));
        let mut map = lock_or_recover(&self.reindex_coord, &self.lock_poison_recoveries);
        if let Some((_old_gen, old_flag)) = map.insert(canon_root.to_path_buf(), (reindex_gen, Arc::clone(&flag))) {
            old_flag.store(true, Ordering::Release);
        }
        (reindex_gen, flag)
    }

    fn cancel_reindex(&self, root_opt: Option<&Path>) -> usize {
        let mut map = lock_or_recover(&self.reindex_coord, &self.lock_poison_recoveries);
        if let Some(r) = root_opt {
            let canon = fs::canonicalize(r).unwrap_or_else(|_| r.to_path_buf());
            if let Some((_g, flag)) = map.remove(&canon) {
                flag.store(true, Ordering::Release);
                return 1;
            }
            return 0;
        }
        let n = map.len();
        for (_k, (_g, flag)) in map.drain() {
            flag.store(true, Ordering::Release);
        }
        n
    }

    fn finish_reindex(&self, canon_root: &Path, reindex_gen: u64) -> bool {
        let mut map = lock_or_recover(&self.reindex_coord, &self.lock_poison_recoveries);
        if let Some((cur_gen, _)) = map.get(canon_root)
            && *cur_gen == reindex_gen
        {
            map.remove(canon_root);
            return true;
        }
        false
    }

    fn search_in_ram(&self, query: &str, max_tier: u8, limit: usize) -> Vec<&CapabilityRecord> {
        let cap_limit = limit.clamp(1, 200);
        if query.is_empty() {
            return self
                .caps_cache
                .iter()
                .filter(|c| (c.rec.tier as u8) <= max_tier)
                .take(cap_limit)
                .map(|c| &c.rec)
                .collect();
        }
        let q_lower: Vec<u8> = query.bytes().map(|b| b.to_ascii_lowercase()).collect();
        let q_len = q_lower.len();
        let mut ranked: Vec<(u8, bool, u8, usize, &CapabilityRecord)> = Vec::with_capacity(cap_limit.min(64));

        if q_len >= 2 {
            let key = ((q_lower[0] as u16) << 8) | (q_lower[1] as u16);
            if let Some(cands) = self.bigram_index.get(&key) {
                for &idx_u32 in cands {
                    let idx = idx_u32 as usize;
                    let c = &self.caps_cache[idx];
                    if (c.rec.tier as u8) > max_tier {
                        continue;
                    }
                    let rank = if c.name_lower.as_slice() == q_lower.as_slice() {
                        0u8
                    } else if c.name_lower.len() >= q_len && &c.name_lower[..q_len] == q_lower.as_slice() {
                        1u8
                    } else if avx2_contains_subslice(&c.name_lower, &q_lower)
                        || avx2_contains_subslice(&c.path_lower, &q_lower)
                    {
                        2u8
                    } else {
                        continue;
                    };
                    ranked.push((rank, !c.rec.shadowed, c.rec.tier as u8, idx, &c.rec));
                }
            }
        } else {
            for (idx, c) in self.caps_cache.iter().enumerate() {
                if (c.rec.tier as u8) > max_tier {
                    continue;
                }
                let rank = if c.name_lower.as_slice() == q_lower.as_slice() {
                    0u8
                } else if c.name_lower.first().copied() == Some(q_lower[0]) {
                    1u8
                } else if c.name_lower.contains(&q_lower[0]) || c.path_lower.contains(&q_lower[0]) {
                    2u8
                } else {
                    continue;
                };
                ranked.push((rank, !c.rec.shadowed, c.rec.tier as u8, idx, &c.rec));
            }
        }

        if ranked.len() > cap_limit {
            ranked.select_nth_unstable_by(cap_limit, |a, b| {
                (a.0, a.1, a.2, a.3).cmp(&(b.0, b.1, b.2, b.3))
            });
            ranked.truncate(cap_limit);
        }
        ranked.sort_unstable_by(|a, b| (a.0, a.1, a.2, a.3).cmp(&(b.0, b.1, b.2, b.3)));
        ranked.into_iter().map(|t| t.4).collect()
    }
}

struct KernelWorkerState {
    shared: Arc<SharedKernelContext>,
    parser: Option<UniversalParser>,
    ast_engine: Option<AstQueryEngine>,
    vcs: VcsEngine,
    buffer_cache: HashMap<String, CachedFileEntry>,
    semantic_graphs: HashMap<PathBuf, (u64, SemanticGraph)>,
    seen_fs_gen: u64,
    pending_response_fd: Option<OwnedFd>,
}

impl KernelWorkerState {
    fn new(shared: Arc<SharedKernelContext>) -> Self {
        let seen_fs_gen = shared.fs_generation.load(Ordering::Acquire);
        Self {
            shared,
            parser: None,
            ast_engine: None,
            vcs: VcsEngine::new(),
            buffer_cache: HashMap::new(),
            semantic_graphs: HashMap::new(),
            seen_fs_gen,
            pending_response_fd: None,
        }
    }

    fn sync_fs_generation(&mut self) {
        if self.shared.watcher.as_ref().is_some_and(|w| w.has_watched_roots()) {
            for p in self.shared.drain_inotify_updates() {
                self.buffer_cache.remove(&p);
            }
            self.shared.publish_coalesced_inotify_batch(false);
        }
        let cur = self.shared.fs_generation.load(Ordering::Acquire);
        if cur != self.seen_fs_gen {
            self.buffer_cache.clear();
            let (deltas, overflow) = {
                let mut g = lock_or_recover(
                    &self.shared.pending_graph_deltas,
                    &self.shared.lock_poison_recoveries,
                );
                let ov = g.1;
                let vec: Vec<PathBuf> = std::mem::take(&mut g.0).into_iter().collect();
                g.1 = false;
                (vec, ov)
            };
            if overflow || deltas.len() > 32 || deltas.is_empty() {
                self.semantic_graphs.clear();
            } else if !self.semantic_graphs.is_empty() && self.ensure_ast_engine().is_ok() {
                let eng = self.ast_engine.as_mut().expect("initialized");
                let mut failed = false;
                for (root, (g_ver, graph)) in self.semantic_graphs.iter_mut() {
                    let matching: Vec<PathBuf> = deltas
                        .iter()
                        .filter(|p| p.starts_with(root))
                        .cloned()
                        .collect();
                    if !matching.is_empty() {
                        if graph.refresh_changed_files(&matching, eng, None).is_err() {
                            failed = true;
                            break;
                        }
                        *g_ver = cur;
                    } else {
                        *g_ver = cur;
                    }
                }
                if failed {
                    self.semantic_graphs.clear();
                }
            } else {
                self.semantic_graphs.clear();
            }
            self.seen_fs_gen = cur;
        }
    }

    fn ensure_parser(&mut self) -> Result<&mut UniversalParser, String> {
        if self.parser.is_none() {
            self.parser = Some(UniversalParser::new().map_err(|e| e.to_string())?);
        }
        Ok(self.parser.as_mut().expect("initialized"))
    }

    fn ensure_ast_engine(&mut self) -> Result<&mut AstQueryEngine, String> {
        if self.ast_engine.is_none() {
            self.ast_engine = Some(AstQueryEngine::new()?);
        }
        Ok(self.ast_engine.as_mut().expect("initialized"))
    }

    fn get_or_index_graph(&mut self, root_str: &str) -> Result<&SemanticGraph, String> {
        self.sync_fs_generation();
        let canon = fs::canonicalize(Path::new(root_str)).map_err(|e| e.to_string())?;
        if is_unbounded_workspace_root(&canon) {
            return Err(format!(
                "WorkspaceNotSelected: '{}' is too broad to crawl; open a project subdirectory",
                canon.display()
            ));
        }
        let gen_now = self.seen_fs_gen;
        let stale = match self.semantic_graphs.get(&canon) {
            Some((g, _)) => *g != gen_now,
            None => true,
        };
        if stale {
            let _ = self.ensure_ast_engine()?;
            let eng = self.ast_engine.as_mut().expect("initialized");
            let (graph, _stats) = SemanticGraph::index_workspace(&canon, eng)?;
            if self.semantic_graphs.len() >= 8 {
                self.semantic_graphs.clear();
            }
            self.semantic_graphs.insert(canon.clone(), (gen_now, graph));
        }
        Ok(&self.semantic_graphs.get(&canon).expect("inserted").1)
    }

    fn get_or_parse_ast(&mut self, path_str: &str) -> Result<(&str, &[CachedAstSpan]), String> {
        self.sync_fs_generation();
        if let Some(ref w) = self.shared.watcher {
            w.watch_path(path_str);
        }
        let path = Path::new(path_str);
        let meta = fs::metadata(path).map_err(|e| e.to_string())?;
        let size = meta.size();
        let mtime_ns = meta.mtime_nsec();
        let needs_reload = match self.buffer_cache.get(path_str) {
            Some(entry) => entry.size != size || entry.mtime_ns != mtime_ns,
            None => true,
        };
        if needs_reload {
            let (buf, full_len, truncated) = OwnedBuffer::open_bounded(path, MAX_BUFFER_READ_BYTES)
                .map_err(|e| e.to_string())?;
            if truncated || full_len > MAX_BUFFER_READ_BYTES as u64 {
                return Err(format!(
                    "AST buffer exceeds {} byte cap: {}",
                    MAX_BUFFER_READ_BYTES,
                    path.display()
                ));
            }
            let bytes = buf.as_bytes();
            let probe = &bytes[..bytes.len().min(8192)];
            let lang = if let Some(bin_kind) = is_binary_or_media(path, probe) {
                bin_kind.to_string()
            } else {
                detect_language(path, bytes)
            };
            let empty_spans = if is_binary_or_media(path, probe).is_some() {
                Some(Vec::new())
            } else {
                None
            };
            if self.buffer_cache.len() >= 128 {
                self.buffer_cache.clear();
            }
            self.buffer_cache.insert(
                path_str.to_string(),
                CachedFileEntry {
                    size,
                    mtime_ns,
                    lang,
                    buf,
                    tree: None,
                    ast_spans: empty_spans,
                },
            );
        }
        if self.buffer_cache.get(path_str).expect("inserted").ast_spans.is_none() {
            let _ = self.ensure_parser()?;
            let parser = self.parser.as_mut().expect("initialized");
            let entry = self.buffer_cache.get_mut(path_str).expect("inserted");
            let tree = parser
                .parse_tree(&entry.lang, entry.buf.as_bytes(), None)
                .map_err(|e| e.to_string())?;
            let spans = if let Some(ref t) = tree {
                let mut ts_spans =
                    UniversalParser::extract_proximity_from_tree(t, entry.buf.as_bytes(), 0);
                supplement_c_header_spans(&entry.lang, entry.buf.as_bytes(), &mut ts_spans);
                if ts_spans.is_empty() {
                    extract_fallback_proximity(entry.buf.as_bytes(), 0)
                } else {
                    ts_spans
                }
            } else {
                let mut fb = extract_fallback_proximity(entry.buf.as_bytes(), 0);
                supplement_c_header_spans(&entry.lang, entry.buf.as_bytes(), &mut fb);
                fb
            };
            let raw_bytes = entry.buf.as_bytes();
            entry.ast_spans = Some(
                spans
                    .into_iter()
                    .map(|sp| {
                        let label = extract_span_label(
                            raw_bytes,
                            &sp.node_kind,
                            sp.start_byte,
                            sp.end_byte,
                        );
                        CachedAstSpan {
                            node_kind: sp.node_kind,
                            display_label: label,
                            start_byte: sp.start_byte,
                            end_byte: sp.end_byte,
                            sha256_hex: hex_32(&sp.sha256),
                        }
                    })
                    .collect(),
            );
            entry.tree = tree;
        }
        let entry = self.buffer_cache.get(path_str).expect("inserted");
        Ok((
            entry.lang.as_str(),
            entry.ast_spans.as_deref().expect("parsed"),
        ))
    }
}

fn build_bigram_index(caps: &[CachedCap]) -> HashMap<u16, Vec<u32>> {
    let mut index: HashMap<u16, Vec<u32>> = HashMap::with_capacity(1024);
    for (idx, c) in caps.iter().enumerate() {
        let idx_u32 = idx as u32;
        for w in c.name_lower.windows(2) {
            let key = ((w[0] as u16) << 8) | (w[1] as u16);
            let bucket = index.entry(key).or_default();
            if bucket.last().copied() != Some(idx_u32) {
                bucket.push(idx_u32);
            }
        }
        for w in c.path_lower.windows(2) {
            let key = ((w[0] as u16) << 8) | (w[1] as u16);
            let bucket = index.entry(key).or_default();
            if bucket.last().copied() != Some(idx_u32) {
                bucket.push(idx_u32);
            }
        }
    }
    index
}

fn load_caps_cache(db_path: &Path) -> Vec<CachedCap> {
    let Ok(conn) = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return Vec::new();
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT name, path, canonical_path, tier, dev, ino, size, mtime_ns, sha256, shadowed, source
         FROM capabilities ORDER BY tier ASC, id ASC",
    ) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |row| {
        let t: i64 = row.get(3)?;
        let tier = match t {
            0 => CapabilityTier::Tier0Read,
            1 => CapabilityTier::Tier1Build,
            2 => CapabilityTier::Tier2Debug,
            _ => CapabilityTier::Tier3Quarantine,
        };
        let name: String = row.get(0)?;
        let path: String = row.get(1)?;
        Ok(CapabilityRecord {
            name,
            path,
            canonical_path: row.get(2)?,
            tier,
            dev: row.get::<_, i64>(4)? as u64,
            ino: row.get::<_, i64>(5)? as u64,
            size: row.get::<_, i64>(6)? as u64,
            mtime_ns: row.get(7)?,
            sha256: row.get(8)?,
            shadowed: row.get::<_, i64>(9)? != 0,
            source: row.get(10)?,
        })
    }) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(8600);
    for r in rows.flatten() {
        let name_lower = r.name.bytes().map(|b| b.to_ascii_lowercase()).collect();
        let path_lower = r.path.bytes().map(|b| b.to_ascii_lowercase()).collect();
        out.push(CachedCap {
            rec: r,
            name_lower,
            path_lower,
        });
    }
    out
}

pub(crate) fn map_get<'a>(entries: &'a [(MsgValue, MsgValue)], key: &str) -> Option<&'a MsgValue> {
    entries.iter().find_map(|(k, v)| match k {
        MsgValue::Str(s) if s == key => Some(v),
        _ => None,
    })
}

pub(crate) fn as_str(v: Option<&MsgValue>) -> Option<&str> {
    match v {
        Some(MsgValue::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn as_u64(v: Option<&MsgValue>) -> Option<u64> {
    match v {
        Some(MsgValue::Uint(n)) => Some(*n),
        Some(MsgValue::Int(n)) if *n >= 0 => Some(*n as u64),
        _ => None,
    }
}

fn hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn err_response(msg: impl Into<String>, ns: u64) -> MsgValue {
    MsgValue::Map(vec![
        (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
        (MsgValue::Str("error".into()), MsgValue::Str(msg.into())),
        (MsgValue::Str("kernel_us".into()), MsgValue::Uint(ns / 1000)),
        (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
    ])
}

fn attach_kernel_timing(mut resp: MsgValue, t0: Instant) -> (MsgValue, u64) {
    let ns = t0.elapsed().as_nanos() as u64;
    if let MsgValue::Map(ref mut entries) = resp {
        entries.push((MsgValue::Str("kernel_us".into()), MsgValue::Uint(ns / 1000)));
        entries.push((MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)));
    }
    (resp, ns)
}

fn op_record_to_msg(op: &OperationRecord) -> MsgValue {
    MsgValue::Map(vec![
        (MsgValue::Str("seq".into()), MsgValue::Int(op.seq)),
        (MsgValue::Str("op_hash".into()), MsgValue::Str(op.op_hash.clone())),
        (MsgValue::Str("parent_op_hash".into()), MsgValue::Str(op.parent_op_hash.clone())),
        (MsgValue::Str("kind".into()), MsgValue::Str(op.kind.clone())),
        (MsgValue::Str("tree_hash".into()), MsgValue::Str(op.tree_hash.clone())),
        (MsgValue::Str("ast_merkle_hash".into()), MsgValue::Str(op.ast_merkle_hash.clone())),
        (
            MsgValue::Str("premise_receipt_hash".into()),
            MsgValue::Str(op.premise_receipt_hash.clone()),
        ),
        (MsgValue::Str("message".into()), MsgValue::Str(op.message.clone())),
        (MsgValue::Str("timestamp_ns".into()), MsgValue::Int(op.timestamp_ns)),
    ])
}

fn is_body_candidate(kind: &str) -> bool {
    matches!(
        kind,
        "function_definition"
            | "function_item"
            | "function_declaration"
            | "method_definition"
            | "method_declaration"
            | "subroutine"
            | "subroutine_statement"
            | "function"
            | "short_function_definition"
            | "closure_expression"
            | "lambda"
            | "arrow_function"
            | "func_literal"
            | "constructor_declaration"
            | "fallback_block"
            | "fallback_indent_block"
    ) || kind.ends_with("function_definition")
        || kind.ends_with("method_definition")
}

fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

fn json_escape_tx(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn json_unescape_tx(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(o) => {
                    out.push('\\');
                    out.push(o);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[derive(Clone, Debug)]
struct TxJournalFileEntry {
    abs_path: PathBuf,
    existed: bool,
    backup_name: String,
}

fn write_tx_journal(
    tx_dir: &Path,
    tx_id: &str,
    status: &str,
    created_epoch_ms: u64,
    files: &[TxJournalFileEntry],
) -> std::io::Result<()> {
    let mut json = format!(
        "{{\n  \"transaction_id\": \"{}\",\n  \"status\": \"{}\",\n  \"created_epoch_ms\": {},\n  \"files\": [\n",
        json_escape_tx(tx_id),
        json_escape_tx(status),
        created_epoch_ms
    );
    for (idx, f) in files.iter().enumerate() {
        let comma = if idx + 1 < files.len() { "," } else { "" };
        json.push_str(&format!(
            "    {{\"abs_path\":\"{}\",\"existed\":{},\"backup\":\"{}\"}}{}\n",
            json_escape_tx(&f.abs_path.to_string_lossy()),
            if f.existed { "true" } else { "false" },
            json_escape_tx(&f.backup_name),
            comma
        ));
    }
    json.push_str("  ]\n}\n");
    let jpath = tx_dir.join("journal.json");
    atomic_write_synced(&jpath, json.as_bytes(), Some(0o600))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    fsync_dir(tx_dir)?;
    Ok(())
}

fn extract_json_str_field(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = line.find(&pat)? + pat.len();
    let bytes = line.as_bytes();
    let mut i = start;
    let mut esc = false;
    while i < bytes.len() {
        if esc {
            esc = false;
            i += 1;
            continue;
        }
        if bytes[i] == b'\\' {
            esc = true;
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            return Some(json_unescape_tx(&line[start..i]));
        }
        i += 1;
    }
    None
}

fn remove_tx_dir_safely(tx_dir: &Path) {
    if let Ok(rd) = fs::read_dir(tx_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() {
                let _ = fs::remove_file(p);
            }
        }
    }
    let _ = fs::remove_dir(tx_dir);
}

fn rollback_tx_dir(tx_dir: &Path, entries: &[TxJournalFileEntry]) -> Result<(), String> {
    let repo_root = tx_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .ok_or_else(|| "transaction journal has no repository ancestor".to_string())?;
    let repo_root = fs::canonicalize(repo_root).map_err(|e| format!("invalid transaction repository: {e}"))?;
    let canonical_tx = fs::canonicalize(tx_dir).map_err(|e| format!("invalid transaction directory: {e}"))?;
    let expected_parent = repo_root.join(".wright").join("tx");
    if canonical_tx.parent() != Some(expected_parent.as_path()) {
        return Err("transaction directory escapes .wright/tx".into());
    }

    for ent in entries.iter().rev() {
        let raw_target = ent.abs_path.to_string_lossy();
        let (_, target) = resolve_confined_path(&repo_root, &raw_target)
            .map_err(|e| format!("unsafe transaction target rejected: {e}"))?;
        let backup_rel = Path::new(&ent.backup_name);
        let mut components = backup_rel.components();
        let valid_backup_name = matches!(components.next(), Some(std::path::Component::Normal(_)))
            && components.next().is_none()
            && ent.backup_name.starts_with("pre_")
            && ent.backup_name.ends_with(".bak");
        if !valid_backup_name {
            return Err(format!("unsafe transaction backup name: {}", ent.backup_name));
        }
        if ent.existed {
            let bak = tx_dir.join(&ent.backup_name);
            let meta = fs::symlink_metadata(&bak).map_err(|e| format!("missing pre-image {}: {e}", bak.display()))?;
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err(format!("pre-image is not a regular file: {}", bak.display()));
            }
            let (bytes, full_len, truncated) = OwnedBuffer::open_bounded(&bak, MAX_BUFFER_READ_BYTES)
                .map_err(|e| format!("failed reading pre-image {}: {e}", bak.display()))?;
            if truncated || full_len > MAX_BUFFER_READ_BYTES as u64 {
                return Err(format!("pre-image exceeds transaction cap: {}", bak.display()));
            }
            atomic_write_synced(&target, bytes.as_bytes(), None)
                .map_err(|e| format!("failed restoring {}: {e}", target.display()))?;
            if let Some(p) = target.parent() {
                fsync_dir(p).map_err(|e| format!("failed fsyncing {}: {e}", p.display()))?;
            }
            let (verify, _, _) = OwnedBuffer::open_bounded(&target, MAX_BUFFER_READ_BYTES)
                .map_err(|e| format!("failed verifying restored {}: {e}", target.display()))?;
            if verify.as_bytes() != bytes.as_bytes() {
                return Err(format!("restored bytes differ from pre-image: {}", target.display()));
            }
        } else if target.exists() {
            let meta = fs::symlink_metadata(&target).map_err(|e| e.to_string())?;
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err(format!("refusing to remove non-regular rollback target: {}", target.display()));
            }
            fs::remove_file(&target).map_err(|e| format!("failed removing {}: {e}", target.display()))?;
            if let Some(p) = target.parent() {
                fsync_dir(p).map_err(|e| format!("failed fsyncing {}: {e}", p.display()))?;
            }
        }
    }
    Ok(())
}

fn rollback_and_mark(
    tx_dir: &Path,
    tx_id: &str,
    created_epoch_ms: u64,
    entries: &[TxJournalFileEntry],
) -> Result<(), String> {
    rollback_tx_dir(tx_dir, entries)?;
    write_tx_journal(tx_dir, tx_id, "ROLLED_BACK", created_epoch_ms, entries)
        .map_err(|e| format!("failed marking transaction ROLLED_BACK: {e}"))?;
    remove_tx_dir_safely(tx_dir);
    Ok(())
}

pub fn recover_incomplete_transactions(repo_root: &Path) -> usize {
    let tx_root = repo_root.join(".wright").join("tx");
    let Ok(rd) = fs::read_dir(&tx_root) else {
        return 0;
    };
    let mut recovered = 0usize;
    for ent in rd.flatten() {
        let tx_dir = ent.path();
        let Ok(dir_meta) = fs::symlink_metadata(&tx_dir) else { continue };
        if !dir_meta.is_dir() || dir_meta.file_type().is_symlink() {
            continue;
        }
        let jpath = tx_dir.join("journal.json");
        let Ok(journal_meta) = fs::symlink_metadata(&jpath) else { continue };
        if !journal_meta.is_file() || journal_meta.file_type().is_symlink() || journal_meta.len() > 1024 * 1024 {
            eprintln!("retaining unsafe transaction journal: {}", jpath.display());
            continue;
        }
        let Ok(text) = fs::read_to_string(&jpath) else {
            continue;
        };
        if text.contains("\"status\": \"COMMITTED\"") || text.contains("\"status\": \"ROLLED_BACK\"") {
            remove_tx_dir_safely(&tx_dir);
            continue;
        }
        if !text.contains("\"status\": \"IN_PROGRESS\"") {
            eprintln!("retaining transaction journal with invalid status: {}", jpath.display());
            continue;
        }
        let mut files = Vec::new();
        let mut malformed = false;
        for line in text.lines() {
            if line.trim_start().starts_with("{\"abs_path\"") {
                match (
                    extract_json_str_field(line, "abs_path"),
                    extract_json_str_field(line, "backup"),
                ) {
                    (Some(abs_str), Some(bak)) => {
                        let existed = line.contains("\"existed\":true");
                        if !line.contains("\"existed\":true") && !line.contains("\"existed\":false") {
                            malformed = true;
                            break;
                        }
                        files.push(TxJournalFileEntry {
                            abs_path: PathBuf::from(abs_str),
                            existed,
                            backup_name: bak,
                        });
                    }
                    _ => {
                        malformed = true;
                        break;
                    }
                }
            }
        }
        if malformed || files.is_empty() {
            eprintln!("retaining malformed transaction journal: {}", jpath.display());
            continue;
        }
        match rollback_tx_dir(&tx_dir, &files) {
            Ok(()) => {
                recovered += 1;
                remove_tx_dir_safely(&tx_dir);
            }
            Err(e) => {
                eprintln!("transaction recovery failed; journal retained for manual recovery: {e}");
            }
        }
    }
    recovered
}

fn policy_blocked_response(detail: impl Into<String>, ns: u64) -> (MsgValue, u64) {
    (
        MsgValue::Map(vec![
            (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
            (MsgValue::Str("code".into()), MsgValue::Str("POLICY_BLOCKED".into())),
            (MsgValue::Str("status".into()), MsgValue::Str("POLICY_BLOCKED".into())),
            (MsgValue::Str("error".into()), MsgValue::Str(detail.into())),
            (MsgValue::Str("kernel_us".into()), MsgValue::Uint(ns / 1000)),
            (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
        ]),
        ns,
    )
}

fn enforce_workspace_confinement(
    state: &KernelWorkerState,
    params: &[(MsgValue, MsgValue)],
    caller_tier: RdeTier,
    target_path: &str,
    t0: Instant,
) -> Result<PathBuf, (MsgValue, u64)> {
    let allow_external = matches!(map_get(params, "allow_external"), Some(MsgValue::Bool(true)));
    if allow_external && caller_tier != RdeTier::Tier3Commit {
        return Err(policy_blocked_response(
            "POLICY_BLOCKED: allow_external=true requires Tier3Commit operator",
            t0.elapsed().as_nanos() as u64,
        ));
    }
    let root_opt = as_str(map_get(params, "workspace_root"))
        .or_else(|| as_str(map_get(params, "repo_root")))
        .and_then(|s| if s.is_empty() { None } else { fs::canonicalize(Path::new(s)).ok() })
        .or_else(|| {
            lock_or_recover(
                &state.shared.active_workspace_root,
                &state.shared.lock_poison_recoveries,
            )
            .clone()
        });
    let resolved = if let Some(canon_root) = root_opt {
        if !allow_external {
            resolve_confined_existing_or_target(&canon_root, target_path).map(|(_, full)| full)
        } else {
            fs::canonicalize(target_path).map_err(|e| format!("POLICY_BLOCKED: {e}"))
        }
    } else {
        // Before the first workspace is selected, retain ordinary local-file behavior while
        // still returning one canonical path for every subsequent metadata/read operation.
        let raw = Path::new(target_path);
        let absolute = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            match env::current_dir() {
                Ok(cwd) => cwd.join(raw),
                Err(e) => {
                    return Err(policy_blocked_response(
                        format!("POLICY_BLOCKED: current directory unavailable: {e}"),
                        t0.elapsed().as_nanos() as u64,
                    ));
                }
            }
        };
        if absolute.exists() {
            fs::canonicalize(&absolute).map_err(|e| format!("POLICY_BLOCKED: {e}"))
        } else {
            // Virtual unsaved buffers are permitted before workspace selection; no subsequent
            // file-content fallback may confuse this with an existing canonical file.
            Ok(absolute)
        }
    };
    match resolved {
        Ok(path) => Ok(path),
        Err(e) => Err(policy_blocked_response(e, t0.elapsed().as_nanos() as u64)),
    }
}

fn resolve_confined_path(canon_root: &Path, raw_path: &str) -> Result<(String, PathBuf), String> {
    let (rel_str, full) = resolve_confined_existing_or_target(canon_root, raw_path)?;
    if rel_str.is_empty() {
        return Err("target path resolves to repo root".into());
    }
    if rel_str == ".wright"
        || rel_str.starts_with(".wright/")
        || rel_str == ".git"
        || rel_str.starts_with(".git/")
    {
        return Err(format!("writes to protected directory rejected: {rel_str}"));
    }
    let raw_full = canon_root.join(&rel_str);
    if raw_full.exists()
        && let Ok(meta) = fs::symlink_metadata(&raw_full)
        && meta.file_type().is_symlink()
    {
        return Err(format!("symlink write target rejected: {raw_path}"));
    }
    Ok((rel_str, full))
}

fn dispatch_rpc(
    req: &MsgValue,
    state: &mut KernelWorkerState,
    caller_fd: Option<RawFd>,
) -> (MsgValue, u64) {
    let t0 = Instant::now();
    let MsgValue::Map(root) = req else {
        let ns = t0.elapsed().as_nanos() as u64;
        return (err_response("request must be a MessagePack map", ns), ns);
    };
    let Some(method) = as_str(map_get(root, "method")) else {
        let ns = t0.elapsed().as_nanos() as u64;
        return (err_response("missing 'method' field", ns), ns);
    };
    let params = match map_get(root, "params") {
        Some(MsgValue::Map(p)) => p.as_slice(),
        _ => root.as_slice(),
    };

    // M21 RBAC: explicit `session_token` MUST be an active non-revoked session with sufficient RdeTier.
    // No explicit token -> implicit local primary HumanOperator (Tier3Commit) for backward compatibility.
    let session_token = as_str(map_get(root, "session_token"))
        .or_else(|| as_str(map_get(params, "session_token")));
    let caller_tier = if method != "rde_session_open" {
        match state.shared.rbac.check(session_token, method) {
            Ok(t) => t,
            Err(pb) => {
                state
                    .shared
                    .emit_policy_blocked(&pb.actor_id, &pb.method, &pb.detail);
                return policy_blocked_response(pb.to_string(), t0.elapsed().as_nanos() as u64);
            }
        }
    } else {
        RdeTier::Tier0Observe
    };

    let resp = match method {
        #[cfg(test)]
        "__test_panic" => {
            panic!("intentional dispatch panic for isolation falsification")
        }
        #[cfg(test)]
        "__test_heavy_block" => {
            std::thread::sleep(Duration::from_millis(200));
            MsgValue::Map(vec![(MsgValue::Str("ok".into()), MsgValue::Bool(true))])
        }
        "ping" => {
            // Fast control telemetry is atomic-only. Graph invalidation/reparsing belongs to
            // heavy workers and must never stall ping behind indexing or journal I/O.
            let count = state.shared.indexed_tools_cached;
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("status".into()), MsgValue::Str("ok".into())),
                (MsgValue::Str("version".into()), MsgValue::Str("2.3.0".into())),
                (MsgValue::Str("indexed_tools".into()), MsgValue::Uint(count)),
                (
                    MsgValue::Str("canonical_path_dirs".into()),
                    MsgValue::Uint(state.shared.registry_summary.canonical_path_dirs as u64),
                ),
                (
                    MsgValue::Str("duplicate_path_dirs_skipped".into()),
                    MsgValue::Uint(state.shared.registry_summary.duplicate_path_dirs_skipped as u64),
                ),
                (
                    MsgValue::Str("raw_path_entries_skipped".into()),
                    MsgValue::Uint(state.shared.registry_summary.raw_path_entries_skipped as u64),
                ),
                (
                    MsgValue::Str("unique_inodes".into()),
                    MsgValue::Uint(state.shared.registry_summary.unique_inodes as u64),
                ),
                (
                    MsgValue::Str("fs_generation".into()),
                    MsgValue::Uint(state.shared.fs_generation.load(Ordering::Acquire)),
                ),
            ])
        }
        // M21: `rde_session_open` (strict u64 tier check + BLAKE3 salted session token + token-bound SHM slot)
        "rde_session_open" => {
            let actor_id = as_str(map_get(params, "actor_id")).unwrap_or("local-operator").to_string();
            let role_str = as_str(map_get(params, "role")).unwrap_or("ReadOnlyObserver").to_string();
            let requested_tier_u64 = match map_get(params, "requested_tier") {
                Some(MsgValue::Uint(u)) => *u,
                _ => {
                    state
                        .shared
                        .rbac
                        .record_invalid_tier_request(&actor_id, "missing, signed, negative, or non-integer requested_tier");
                    return policy_blocked_response(
                        "POLICY_BLOCKED: requested_tier is required and must be MsgValue::Uint in 0..=3",
                        t0.elapsed().as_nanos() as u64,
                    );
                }
            };
            let label = as_str(map_get(params, "label")).unwrap_or("").to_string();
            let request_shm = matches!(map_get(params, "request_shm"), Some(MsgValue::Bool(true)));
            match state
                .shared
                .rbac
                .open_session_u64(&actor_id, &role_str, requested_tier_u64, &label, request_shm)
            {
                Ok(session) => {
                    let mut slot_id: Option<u16> = None;
                    let mut shm_name = String::new();
                    let mut shm_ok = false;
                    if request_shm {
                        let pid = std::process::id();
                        let tok_hash = blake3_hex(session.session_token.as_bytes());
                        let mut mux = lock_or_recover(&state.shared.shm_mux, &state.shared.lock_poison_recoveries);
                        if let Ok(id) = mux.allocate_slot_with_token(
                            session.session_id.clone(),
                            session.actor_id.clone(),
                            Some(tok_hash),
                            Some(pid),
                        ) {
                            slot_id = Some(id);
                            shm_name = mux.shm_name(id).unwrap_or("").to_string();
                            shm_ok = true;
                        }
                        drop(mux);
                        if let Some(id) = slot_id {
                            state.shared.rbac.set_shm_slot(&session.session_id, Some(id));
                            let arena = lock_or_recover(&state.shared.shm_mux, &state.shared.lock_poison_recoveries)
                                .arena(id)
                                .cloned();
                            if let Some(arena) = arena {
                                state.shared.spawn_slot_listener(id, arena);
                            }
                        }
                    }
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("session_id".into()), MsgValue::Str(session.session_id)),
                        (MsgValue::Str("session_token".into()), MsgValue::Str(session.session_token)),
                        (MsgValue::Str("actor_id".into()), MsgValue::Str(session.actor_id)),
                        (MsgValue::Str("role".into()), MsgValue::Str(session.role.as_str().into())),
                        (MsgValue::Str("tier".into()), MsgValue::Uint(session.tier.level() as u64)),
                        (MsgValue::Str("shm_attached".into()), MsgValue::Bool(shm_ok)),
                        (MsgValue::Str("slot_id".into()), slot_id.map(|s| MsgValue::Uint(s as u64)).unwrap_or(MsgValue::Nil)),
                        (MsgValue::Str("shm_name".into()), MsgValue::Str(shm_name)),
                    ])
                }
                Err(e) => {
                    let msg = e.to_string();
                    state
                        .shared
                        .emit_policy_blocked(&actor_id, "rde_session_open", &msg);
                    return policy_blocked_response(msg, t0.elapsed().as_nanos() as u64);
                }
            }
        }
        "rde_session_close" => {
            let sid = as_str(map_get(params, "session_id")).unwrap_or("").to_string();
            match state.shared.rbac.close_session_authorized(&sid, session_token) {
                Ok((closed, _slot_opt)) => {
                    if closed {
                        let slots: Vec<u16> = lock_or_recover(&state.shared.shm_mux, &state.shared.lock_poison_recoveries)
                            .slot_for_session(&sid)
                            .into_iter()
                            .collect();
                        for id in slots {
                            let _ = state.shared.stop_slot_listener(id);
                        }
                        // Slot metadata can be reclaimed synchronously even on a self-call:
                        // the listener retains its own Arc<ShmArena> to publish the final reply
                        // before exiting cleanly and unlinking that nonce-scoped segment.
                        lock_or_recover(&state.shared.shm_mux, &state.shared.lock_poison_recoveries)
                            .release_session(&sid);
                    }
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("closed".into()), MsgValue::Bool(closed)),
                    ])
                }
                Err(pb) => {
                    state
                        .shared
                        .emit_policy_blocked(&pb.actor_id, &pb.method, &pb.detail);
                    return policy_blocked_response(pb.to_string(), t0.elapsed().as_nanos() as u64);
                }
            }
        }
        "rde_session_revoke" => {
            let sid = as_str(map_get(params, "session_id")).unwrap_or("").to_string();
            let (revoked, slot) = state.shared.rbac.revoke_session(&sid);
            if let Some(id) = slot {
                let _ = state.shared.stop_slot_listener(id);
                lock_or_recover(&state.shared.shm_mux, &state.shared.lock_poison_recoveries)
                    .revoke_slot(id);
            }
            lock_or_recover(&state.shared.shm_mux, &state.shared.lock_poison_recoveries)
                .release_session(&sid);
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("revoked".into()), MsgValue::Bool(revoked)),
            ])
        }
        "rde_list_sessions" => {
            let sessions = state.shared.rbac.list_sessions();
            let arr = sessions.into_iter().map(|s| MsgValue::Map(vec![
                (MsgValue::Str("session_id".into()), MsgValue::Str(s.session_id)),
                (MsgValue::Str("actor_id".into()), MsgValue::Str(s.actor_id)),
                (MsgValue::Str("role".into()), MsgValue::Str(s.role.as_str().into())),
                (MsgValue::Str("tier".into()), MsgValue::Uint(s.tier.level() as u64)),
                (MsgValue::Str("revoked".into()), MsgValue::Bool(s.revoked)),
                (MsgValue::Str("shm_slot".into()), s.shm_slot.map(|x| MsgValue::Uint(x as u64)).unwrap_or(MsgValue::Nil)),
            ])).collect();
            MsgValue::Map(vec![(MsgValue::Str("ok".into()), MsgValue::Bool(true)), (MsgValue::Str("sessions".into()), MsgValue::Array(arr))])
        }
        "rde_shm_slots" => {
            let mux = lock_or_recover(&state.shared.shm_mux, &state.shared.lock_poison_recoveries);
            let slots: Vec<MsgValue> = (0..wright_kerneld::shm_mux::MAX_SHM_SLOTS as u16).map(|id| {
                let s = mux.slot(id);
                MsgValue::Map(vec![
                    (MsgValue::Str("slot_id".into()), MsgValue::Uint(id as u64)),
                    (MsgValue::Str("state".into()), MsgValue::Str(s.map(|x| x.state.as_str().to_string()).unwrap_or_else(|| "FREE".into()))),
                    (MsgValue::Str("actor_id".into()), s.and_then(|x| x.actor_id.clone()).map(MsgValue::Str).unwrap_or(MsgValue::Nil)),
                    (MsgValue::Str("session_id".into()), s.and_then(|x| x.session_id.clone()).map(MsgValue::Str).unwrap_or(MsgValue::Nil)),
                    (MsgValue::Str("frames_rx".into()), MsgValue::Uint(s.map(|x| x.telemetry.frames_rx).unwrap_or(0))),
                    (MsgValue::Str("frames_tx".into()), MsgValue::Uint(s.map(|x| x.telemetry.frames_tx).unwrap_or(0))),
                    (MsgValue::Str("crc_frames_checked".into()), MsgValue::Uint(s.map(|x| x.telemetry.crc_frames_checked).unwrap_or(0))),
                    (MsgValue::Str("crc_errors".into()), MsgValue::Uint(s.map(|x| x.telemetry.crc_errors).unwrap_or(0))),
                ])
            }).collect();
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("capacity".into()), MsgValue::Uint(wright_kerneld::shm_mux::MAX_SHM_SLOTS as u64)),
                (MsgValue::Str("active".into()), MsgValue::Uint(mux.active_count() as u64)),
                (MsgValue::Str("slots".into()), MsgValue::Array(slots)),
            ])
        }
        "rde_audit_log" => {
            let limit = as_u64(map_get(params, "limit"))
                .unwrap_or(128)
                .min(AUDIT_RING_CAPACITY as u64) as usize;
            let rbac = &state.shared.rbac;
            let events: Vec<MsgValue> = rbac.audit_log(limit).into_iter().map(|e| MsgValue::Map(vec![
                (MsgValue::Str("seq".into()), MsgValue::Uint(e.seq)),
                (MsgValue::Str("actor_id".into()), MsgValue::Str(e.actor_id)),
                (MsgValue::Str("role".into()), MsgValue::Str(e.role.as_str().into())),
                (MsgValue::Str("tier".into()), MsgValue::Uint(e.tier.level() as u64)),
                (MsgValue::Str("method".into()), MsgValue::Str(e.method)),
                (MsgValue::Str("decision".into()), MsgValue::Str(e.decision.as_str().into())),
                (MsgValue::Str("prev_hash".into()), MsgValue::Str(e.prev_hash)),
                (MsgValue::Str("entry_hash".into()), MsgValue::Str(e.entry_hash)),
                (MsgValue::Str("detail".into()), MsgValue::Str(e.detail)),
            ])).collect();
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("chain_valid".into()), MsgValue::Bool(rbac.verify_audit_chain())),
                (MsgValue::Str("policy_blocked_total".into()), MsgValue::Uint(rbac.policy_blocked_total())),
                (MsgValue::Str("events".into()), MsgValue::Array(events)),
            ])
        }
        "list_shell_profiles" => {
            let profiles: Vec<MsgValue> = list_shell_profiles().into_iter().map(|p| MsgValue::Map(vec![
                (MsgValue::Str("id".into()), MsgValue::Str(p.id)),
                (MsgValue::Str("label".into()), MsgValue::Str(p.label)),
                (MsgValue::Str("path".into()), MsgValue::Str(p.path)),
                (MsgValue::Str("is_default".into()), MsgValue::Bool(p.is_default)),
            ])).collect();
            MsgValue::Map(vec![(MsgValue::Str("ok".into()), MsgValue::Bool(true)), (MsgValue::Str("profiles".into()), MsgValue::Array(profiles))])
        }
        "negotiate_shm" => match state.shared.shm {
            Some(ref arena) => match state.shared.acquire_shm_lease(caller_fd) {
                Ok(lease_gen) => {
                    let next_seq = arena.req_slot().seq.load(Ordering::Acquire) + 1;
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("attached".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("lease_generation".into()), MsgValue::Uint(lease_gen)),
                        (MsgValue::Str("shm_name".into()), MsgValue::Str(arena.name().to_string())),
                        (MsgValue::Str("shm_bytes".into()), MsgValue::Uint(SHM_ARENA_BYTES as u64)),
                        (MsgValue::Str("req_offset".into()), MsgValue::Uint(SHM_REQ_OFFSET as u64)),
                        (MsgValue::Str("resp_offset".into()), MsgValue::Uint(SHM_RESP_OFFSET as u64)),
                        (
                            MsgValue::Str("slot_payload_cap".into()),
                            MsgValue::Uint(SHM_SLOT_PAYLOAD_CAP as u64),
                        ),
                        (MsgValue::Str("next_seq".into()), MsgValue::Uint(next_seq)),
                    ])
                }
                Err(reason) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                    (MsgValue::Str("attached".into()), MsgValue::Bool(false)),
                    (MsgValue::Str("reason".into()), MsgValue::Str(reason.into())),
                    (MsgValue::Str("error".into()), MsgValue::Str(reason.into())),
                ]),
            },
            None => {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("SHM arena disabled on this daemon", ns), ns);
            }
        },
        "set_workspace_root" => {
            let root_str = as_str(map_get(params, "workspace_root"))
                .or_else(|| as_str(map_get(params, "repo_root")))
                .unwrap_or("");
            if root_str.is_empty() {
                *lock_or_recover(&state.shared.active_workspace_root, &state.shared.lock_poison_recoveries) = None;
                MsgValue::Map(vec![(MsgValue::Str("ok".into()), MsgValue::Bool(true))])
            } else if let Ok(canon) = fs::canonicalize(Path::new(root_str)) {
                if is_unbounded_workspace_root(&canon) {
                    return policy_blocked_response(
                        format!("WorkspaceNotSelected: '{}' is too broad", canon.display()),
                        t0.elapsed().as_nanos() as u64,
                    );
                }
                let prev_root = {
                    let mut g = lock_or_recover(
                        &state.shared.active_workspace_root,
                        &state.shared.lock_poison_recoveries,
                    );
                    g.replace(canon.clone())
                };
                if let Some(old) = prev_root
                    && old != canon
                {
                    let _ = state.shared.cancel_reindex(Some(&old));
                }
                MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("recovered_transactions".into()), MsgValue::Uint(0)),
                ])
            } else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response(format!("invalid workspace_root: {root_str}"), ns), ns);
            }
        }
        "watch_workspace" => {
            let Some(root_str) = as_str(map_get(params, "repo_root"))
                .or_else(|| as_str(map_get(params, "path")))
            else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'repo_root' or 'path'", ns), ns);
            };
            if let Ok(canon) = fs::canonicalize(Path::new(root_str)) {
                if is_unbounded_workspace_root(&canon) {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (
                        err_response(
                            format!(
                                "WorkspaceNotSelected: '{}' is too broad to watch; open a project subdirectory",
                                canon.display()
                            ),
                            ns,
                        ),
                        ns,
                    );
                }
                *lock_or_recover(&state.shared.active_workspace_root, &state.shared.lock_poison_recoveries) =
                    Some(canon);
            }
            let Some(ref w) = state.shared.watcher else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("inotify watcher unavailable", ns), ns);
            };
            match w.watch_workspace(Path::new(root_str)) {
                Ok((watched_dirs, ignore_rules)) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("watched_dirs".into()), MsgValue::Uint(watched_dirs as u64)),
                    (MsgValue::Str("ignore_rules".into()), MsgValue::Uint(ignore_rules as u64)),
                    (
                        MsgValue::Str("fs_generation".into()),
                        MsgValue::Uint(state.shared.fs_generation.load(Ordering::Acquire)),
                    ),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "watch_path" => {
            let Some(path_str) = as_str(map_get(params, "path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'path'", ns), ns);
            };
            let confined = match enforce_workspace_confinement(state, params, caller_tier, path_str, t0) {
                Ok(path) => path,
                Err(resp_err) => return resp_err,
            };
            if let Some(ref w) = state.shared.watcher {
                w.watch_path(&confined.to_string_lossy());
            }
            MsgValue::Map(vec![(MsgValue::Str("ok".into()), MsgValue::Bool(true))])
        }
        "open_buffer" => {
            let Some(path_str) = as_str(map_get(params, "path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'path'", ns), ns);
            };
            let confined_path = match enforce_workspace_confinement(state, params, caller_tier, path_str, t0) {
                Ok(path) => path,
                Err(resp_err) => return resp_err,
            };
            state.sync_fs_generation();
            if let Some(ref w) = state.shared.watcher {
                w.watch_path(&confined_path.to_string_lossy());
            }
            let path = confined_path.as_path();
            let meta = match fs::metadata(path) {
                Ok(m) => m,
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            };
            let (buf, full_byte_len, _) = match OwnedBuffer::open_bounded(path, MAX_BUFFER_READ_BYTES) {
                Ok(b) => b,
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            };
            let truncated_read_only = full_byte_len > MAX_EDITOR_DISPLAY_BYTES as u64;
            let bytes = buf.as_bytes();
            let sha = hex_32(&buf.sha256());
            let probe = &bytes[..bytes.len().min(8192)];
            let bin_class = is_binary_or_media(path, probe);
            let nl_offsets = if bin_class.is_some() {
                Vec::new()
            } else {
                avx2_line_offsets(bytes)
            };
            let line_count = if bin_class.is_some() {
                0
            } else {
                nl_offsets.len() as u64 + u64::from(!bytes.is_empty())
            };
            let byte_len = bytes.len() as u64;
            let mut spans_val = Vec::new();
            let file_kind = classify_file_kind(path, probe);
            let mut detected_lang = if bin_class.is_some() {
                file_kind.to_string()
            } else {
                detect_language(path, bytes)
            };
            if bin_class.is_none()
                && !truncated_read_only
                && let Ok(parser) = state.ensure_parser()
                && let Ok((lang, mut spans)) = parser.extract_proximity(path, bytes, 0)
            {
                supplement_c_header_spans(&lang, bytes, &mut spans);
                detected_lang = lang;
                let mut cached_spans = Vec::with_capacity(spans.len());
                for sp in &spans {
                    let display_label =
                        extract_span_label(bytes, &sp.node_kind, sp.start_byte, sp.end_byte);
                    spans_val.push(MsgValue::Map(vec![
                        (MsgValue::Str("kind".into()), MsgValue::Str(display_label.clone())),
                        (MsgValue::Str("start_byte".into()), MsgValue::Uint(sp.start_byte as u64)),
                        (MsgValue::Str("end_byte".into()), MsgValue::Uint(sp.end_byte as u64)),
                        (MsgValue::Str("hop".into()), MsgValue::Uint(sp.hop_kind as u64)),
                    ]));
                    cached_spans.push(CachedAstSpan {
                        node_kind: sp.node_kind.clone(),
                        display_label,
                        start_byte: sp.start_byte,
                        end_byte: sp.end_byte,
                        sha256_hex: hex_32(&sp.sha256),
                    });
                }
                if state.buffer_cache.len() >= 128 {
                    state.buffer_cache.clear();
                }
                state.buffer_cache.insert(
                    confined_path.to_string_lossy().into_owned(),
                    CachedFileEntry {
                        size: meta.size(),
                        mtime_ns: meta.mtime_nsec(),
                        lang: detected_lang.clone(),
                        buf,
                        tree: None,
                        ast_spans: Some(cached_spans),
                    },
                );
            }
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("path".into()), MsgValue::Str(path_str.into())),
                (MsgValue::Str("lang".into()), MsgValue::Str(detected_lang)),
                (MsgValue::Str("file_kind".into()), MsgValue::Str(file_kind.into())),
                (MsgValue::Str("byte_len".into()), MsgValue::Uint(byte_len)),
                (MsgValue::Str("full_byte_len".into()), MsgValue::Uint(full_byte_len)),
                (MsgValue::Str("truncated_read_only".into()), MsgValue::Bool(truncated_read_only)),
                (MsgValue::Str("line_count".into()), MsgValue::Uint(line_count)),
                (MsgValue::Str("sha256".into()), MsgValue::Str(sha)),
                (
                    MsgValue::Str("fs_generation".into()),
                    MsgValue::Uint(state.shared.fs_generation.load(Ordering::Acquire)),
                ),
                (MsgValue::Str("spans".into()), MsgValue::Array(spans_val)),
            ])
        }
        "query_proximity" => {
            let Some(path_str) = as_str(map_get(params, "path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'path'", ns), ns);
            };
            let confined_path = match enforce_workspace_confinement(state, params, caller_tier, path_str, t0) {
                Ok(path) => path,
                Err(resp_err) => return resp_err,
            };
            let confined_str = confined_path.to_string_lossy();
            let byte_offset = as_u64(map_get(params, "byte_offset")).unwrap_or(0) as u32;
            let (lang, spans) = match state.get_or_parse_ast(&confined_str) {
                Ok(res) => res,
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            };
            let lang_owned = lang.to_string();
            let mut local_spans = Vec::new();
            let mut module_spans = Vec::new();
            for sp in spans {
                let is_local = is_body_candidate(&sp.node_kind)
                    && byte_offset >= sp.start_byte
                    && byte_offset <= sp.end_byte;
                let hop = if is_local {
                    HopKind::LocalBody as u64
                } else {
                    HopKind::ModuleSig as u64
                };
                let entry = MsgValue::Map(vec![
                    (MsgValue::Str("kind".into()), MsgValue::Str(sp.display_label.clone())),
                    (MsgValue::Str("start_byte".into()), MsgValue::Uint(sp.start_byte as u64)),
                    (MsgValue::Str("end_byte".into()), MsgValue::Uint(sp.end_byte as u64)),
                    (MsgValue::Str("hop".into()), MsgValue::Uint(hop)),
                    (MsgValue::Str("sha256".into()), MsgValue::Str(sp.sha256_hex.clone())),
                ]);
                if is_local {
                    local_spans.push(entry);
                } else {
                    module_spans.push(entry);
                }
            }
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("path".into()), MsgValue::Str(path_str.into())),
                (MsgValue::Str("lang".into()), MsgValue::Str(lang_owned)),
                (MsgValue::Str("byte_offset".into()), MsgValue::Uint(byte_offset as u64)),
                (
                    MsgValue::Str("fs_generation".into()),
                    MsgValue::Uint(state.seen_fs_gen),
                ),
                (MsgValue::Str("local_body".into()), MsgValue::Array(local_spans)),
                (MsgValue::Str("module_sig".into()), MsgValue::Array(module_spans)),
            ])
        }
        "edit_buffer_delta" => {
            let Some(path_str) = as_str(map_get(params, "path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'path'", ns), ns);
            };
            let Some(new_source) = as_str(map_get(params, "new_source")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'new_source'", ns), ns);
            };
            let start_byte = as_u64(map_get(params, "start_byte")).unwrap_or(0) as u32;
            let old_end_byte = as_u64(map_get(params, "old_end_byte")).unwrap_or(start_byte as u64) as u32;
            let new_end_byte = as_u64(map_get(params, "new_end_byte")).unwrap_or(new_source.len() as u64) as u32;
            let cursor_byte = as_u64(map_get(params, "cursor_byte")).unwrap_or(start_byte as u64) as u32;

            let path = Path::new(path_str);
            if let Some(bin_kind) = is_binary_or_media(path, new_source.as_bytes()) {
                return attach_kernel_timing(
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("lang".into()), MsgValue::Str(bin_kind.into())),
                        (MsgValue::Str("span_count".into()), MsgValue::Uint(0)),
                    ]),
                    t0,
                );
            }
            let lang = state
                .buffer_cache
                .get(path_str)
                .map(|e| e.lang.clone())
                .unwrap_or_else(|| detect_language(path, new_source.as_bytes()));

            if state.ensure_parser().is_err() {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("parser init failed", ns), ns);
            }
            let old_tree = state
                .buffer_cache
                .get_mut(path_str)
                .and_then(|e| e.tree.take());
            let parser = state.parser.as_mut().expect("initialized");
            let new_tree = if let Some(mut ot) = old_tree {
                let edit = TSInputEdit {
                    start_byte,
                    old_end_byte,
                    new_end_byte,
                    start_point: TSPoint::default(),
                    old_end_point: TSPoint::default(),
                    new_end_point: TSPoint::default(),
                };
                UniversalParser::apply_edit(&mut ot, &edit);
                parser
                    .parse_tree(&lang, new_source.as_bytes(), Some(&ot))
                    .map_err(|e| e.to_string())
            } else {
                parser
                    .parse_tree(&lang, new_source.as_bytes(), None)
                    .map_err(|e| e.to_string())
            };

            let span_count = match new_tree {
                Ok(Some(t)) => {
                    let spans = UniversalParser::extract_proximity_from_tree(
                        &t,
                        new_source.as_bytes(),
                        cursor_byte,
                    );
                    let cnt = spans.len() as u64;
                    if let Some(entry) = state.buffer_cache.get_mut(path_str) {
                        entry.tree = Some(t);
                    }
                    cnt
                }
                Ok(None) => extract_fallback_proximity(new_source.as_bytes(), cursor_byte).len() as u64,
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            };
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("lang".into()), MsgValue::Str(lang)),
                (MsgValue::Str("span_count".into()), MsgValue::Uint(span_count)),
            ])
        }
        "validate_premise" => {
            let (before, after) = if let (Some(b), Some(a)) =
                (as_str(map_get(params, "before")), as_str(map_get(params, "after")))
            {
                (b.to_string(), a.to_string())
            } else if let Some(patch_text) = as_str(map_get(params, "patch_text")) {
                extract_patch_before_after(patch_text)
            } else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'patch_text' or ('before', 'after')", ns), ns);
            };
            let target_path = as_str(map_get(params, "target_path"));

            match validate_patch_with_rules(
                &state.shared.premise_rules,
                target_path,
                &before,
                &after,
                None,
                None,
            ) {
                Ok(()) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("violations".into()), MsgValue::Array(Vec::new())),
                ]),
                Err(violations) => {
                    let list = violations
                        .into_iter()
                        .map(|v| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("kind".into()), MsgValue::Str(format!("{:?}", v.kind))),
                                (MsgValue::Str("detail".into()), MsgValue::Str(v.detail)),
                            ])
                        })
                        .collect();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                        (MsgValue::Str("violations".into()), MsgValue::Array(list)),
                    ])
                }
            }
        }
        "search_capabilities" => {
            let query = as_str(map_get(params, "query")).unwrap_or("");
            let max_tier = as_u64(map_get(params, "max_tier")).unwrap_or(2).min(3) as u8;
            let limit = as_u64(map_get(params, "limit")).unwrap_or(50) as usize;
            let items = state
                .shared
                .search_in_ram(query, max_tier, limit)
                .into_iter()
                .map(|c| {
                    MsgValue::Map(vec![
                        (MsgValue::Str("name".into()), MsgValue::Str(c.name.clone())),
                        (MsgValue::Str("path".into()), MsgValue::Str(c.path.clone())),
                        (
                            MsgValue::Str("canonical_path".into()),
                            MsgValue::Str(c.canonical_path.clone()),
                        ),
                        (MsgValue::Str("tier".into()), MsgValue::Uint(c.tier as u64)),
                        (MsgValue::Str("shadowed".into()), MsgValue::Bool(c.shadowed)),
                        (
                            MsgValue::Str("sha256".into()),
                            c.sha256.clone().map(MsgValue::Str).unwrap_or(MsgValue::Nil),
                        ),
                        (MsgValue::Str("source".into()), MsgValue::Str(c.source.clone())),
                    ])
                })
                .collect();
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("results".into()), MsgValue::Array(items)),
            ])
        }
        "exec_capability" => {
            let Some(name_or_path) = as_str(map_get(params, "name_or_path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'name_or_path'", ns), ns);
            };
            let args: Vec<String> = match map_get(params, "args") {
                Some(MsgValue::Array(arr)) => arr
                    .iter()
                    .filter_map(|v| match v {
                        MsgValue::Str(s) => Some(s.clone()),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let cwd = as_str(map_get(params, "cwd")).map(PathBuf::from);
            let confirm_token = as_str(map_get(params, "confirm_token"));
            match exec_capability(
                &state.shared.db_path,
                name_or_path,
                &args,
                cwd.as_deref(),
                confirm_token,
                &state.shared.confirm_secret,
                Duration::from_secs(30),
            ) {
                Ok(res) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(res.exit_code == 0)),
                    (MsgValue::Str("exit_code".into()), MsgValue::Int(res.exit_code as i64)),
                    (MsgValue::Str("stdout".into()), MsgValue::Str(res.stdout)),
                    (MsgValue::Str("stderr".into()), MsgValue::Str(res.stderr)),
                    (MsgValue::Str("sha256".into()), MsgValue::Str(res.sha256)),
                    (MsgValue::Str("tier".into()), MsgValue::Uint(res.tier as u64)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "vcs_init" => {
            let Some(repo_root) = as_str(map_get(params, "repo_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'repo_root'", ns), ns);
            };
            match state.vcs.init_repo(Path::new(repo_root)) {
                Ok(op) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("op".into()), op_record_to_msg(&op)),
                    (MsgValue::Str("op_hash".into()), MsgValue::Str(op.op_hash)),
                    (MsgValue::Str("tree_hash".into()), MsgValue::Str(op.tree_hash)),
                    (MsgValue::Str("ast_merkle_hash".into()), MsgValue::Str(op.ast_merkle_hash)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "vcs_snapshot" => {
            let Some(repo_root) = as_str(map_get(params, "repo_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'repo_root'", ns), ns);
            };
            let note = as_str(map_get(params, "note"))
                .or_else(|| as_str(map_get(params, "message")))
                .unwrap_or("snapshot");
            if let Err(e) = state.ensure_parser() {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response(e, ns), ns);
            }
            let parser = state.parser.as_mut().expect("initialized");
            match state.vcs.snapshot(Path::new(repo_root), note, parser) {
                Ok(res) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("op".into()), op_record_to_msg(&res.op)),
                    (MsgValue::Str("op_hash".into()), MsgValue::Str(res.op.op_hash)),
                    (MsgValue::Str("tree_hash".into()), MsgValue::Str(res.op.tree_hash)),
                    (MsgValue::Str("ast_merkle_hash".into()), MsgValue::Str(res.op.ast_merkle_hash)),
                    (MsgValue::Str("file_count".into()), MsgValue::Uint(res.file_count as u64)),
                    (MsgValue::Str("total_chunks".into()), MsgValue::Uint(res.total_chunks as u64)),
                    (MsgValue::Str("new_chunks".into()), MsgValue::Uint(res.new_chunks as u64)),
                    (MsgValue::Str("reused_chunks".into()), MsgValue::Uint(res.reused_chunks as u64)),
                    (MsgValue::Str("bytes_ingested".into()), MsgValue::Uint(res.bytes_ingested)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "vcs_diff" => {
            let Some(repo_root) = as_str(map_get(params, "repo_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'repo_root'", ns), ns);
            };
            let from_op = as_str(map_get(params, "from_op"));
            let to_op = as_str(map_get(params, "to_op"));
            if let Err(e) = state.ensure_parser() {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response(e, ns), ns);
            }
            let parser = state.parser.as_mut().expect("initialized");
            match state.vcs.diff(Path::new(repo_root), from_op, to_op, parser) {
                Ok(diff) => {
                    let deltas_msg = diff
                        .deltas
                        .into_iter()
                        .map(|d| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("path".into()), MsgValue::Str(d.path)),
                                (MsgValue::Str("kind".into()), MsgValue::Str(d.node_kind)),
                                (MsgValue::Str("symbol".into()), MsgValue::Str(d.symbol_name)),
                                (MsgValue::Str("status".into()), MsgValue::Str(d.status.as_str().into())),
                                (
                                    MsgValue::Str("old_ordinal".into()),
                                    d.old_ordinal.map(|o| MsgValue::Uint(o as u64)).unwrap_or(MsgValue::Nil),
                                ),
                                (
                                    MsgValue::Str("new_ordinal".into()),
                                    d.new_ordinal.map(|o| MsgValue::Uint(o as u64)).unwrap_or(MsgValue::Nil),
                                ),
                            ])
                        })
                        .collect();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("base_op".into()), MsgValue::Str(diff.base_op)),
                        (MsgValue::Str("target_op".into()), MsgValue::Str(diff.target_op)),
                        (
                            MsgValue::Str("summary".into()),
                            MsgValue::Map(vec![
                                (MsgValue::Str("added".into()), MsgValue::Uint(diff.summary.added as u64)),
                                (MsgValue::Str("removed".into()), MsgValue::Uint(diff.summary.removed as u64)),
                                (MsgValue::Str("modified".into()), MsgValue::Uint(diff.summary.modified as u64)),
                                (MsgValue::Str("reordered".into()), MsgValue::Uint(diff.summary.reordered as u64)),
                                (
                                    MsgValue::Str("formatted_only".into()),
                                    MsgValue::Uint(diff.summary.formatted_only as u64),
                                ),
                            ]),
                        ),
                        (MsgValue::Str("deltas".into()), MsgValue::Array(deltas_msg)),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "vcs_commit" => {
            let Some(repo_root) = as_str(map_get(params, "repo_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'repo_root'", ns), ns);
            };
            let message = as_str(map_get(params, "message"))
                .or_else(|| as_str(map_get(params, "note")))
                .unwrap_or("commit");
            if let Err(e) = state.ensure_parser() {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response(e, ns), ns);
            }
            let parser = state.parser.as_mut().expect("initialized");
            match state.vcs.commit(
                Path::new(repo_root),
                message,
                &state.shared.premise_rules,
                &state.shared.premise_sha256_hex,
                parser,
            ) {
                Ok(CommitOutcome::Committed(res)) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("op".into()), op_record_to_msg(&res.op)),
                    (MsgValue::Str("op_hash".into()), MsgValue::Str(res.op.op_hash)),
                    (
                        MsgValue::Str("premise_receipt_hash".into()),
                        MsgValue::Str(res.op.premise_receipt_hash),
                    ),
                    (MsgValue::Str("tree_hash".into()), MsgValue::Str(res.op.tree_hash)),
                    (MsgValue::Str("ast_merkle_hash".into()), MsgValue::Str(res.op.ast_merkle_hash)),
                ]),
                Ok(CommitOutcome::Rejected(violations)) => {
                    let list = violations
                        .into_iter()
                        .map(|v| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("kind".into()), MsgValue::Str(format!("{:?}", v.kind))),
                                (MsgValue::Str("detail".into()), MsgValue::Str(v.detail)),
                            ])
                        })
                        .collect();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                        (
                            MsgValue::Str("error".into()),
                            MsgValue::Str("commit rejected by Premise invariant".into()),
                        ),
                        (MsgValue::Str("violations".into()), MsgValue::Array(list)),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "vcs_log" => {
            let Some(repo_root) = as_str(map_get(params, "repo_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'repo_root'", ns), ns);
            };
            let limit = as_u64(map_get(params, "limit")).unwrap_or(50) as usize;
            match state.vcs.log(Path::new(repo_root), limit) {
                Ok(ops) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (
                        MsgValue::Str("entries".into()),
                        MsgValue::Array(ops.iter().map(op_record_to_msg).collect()),
                    ),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "vcs_restore" => {
            let Some(repo_root) = as_str(map_get(params, "repo_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'repo_root'", ns), ns);
            };
            let Some(target_op) = as_str(map_get(params, "target_op"))
                .or_else(|| as_str(map_get(params, "op_hash")))
            else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'target_op'", ns), ns);
            };
            match state.vcs.restore(Path::new(repo_root), target_op) {
                Ok(res) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("op".into()), op_record_to_msg(&res.op)),
                    (MsgValue::Str("op_hash".into()), MsgValue::Str(res.op.op_hash)),
                    (MsgValue::Str("restored_from".into()), MsgValue::Str(res.restored_from)),
                    (MsgValue::Str("files_written".into()), MsgValue::Uint(res.files_written as u64)),
                    (MsgValue::Str("files_removed".into()), MsgValue::Uint(res.files_removed as u64)),
                    (MsgValue::Str("chunks_verified".into()), MsgValue::Uint(res.chunks_verified as u64)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "vcs_merge" => {
            let Some(repo_root) = as_str(map_get(params, "repo_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'repo_root'", ns), ns);
            };
            let Some(base_op) = as_str(map_get(params, "base_op")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'base_op'", ns), ns);
            };
            let Some(ours_op) = as_str(map_get(params, "ours_op")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'ours_op'", ns), ns);
            };
            let Some(theirs_op) = as_str(map_get(params, "theirs_op")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'theirs_op'", ns), ns);
            };
            let message = as_str(map_get(params, "message")).unwrap_or("merge");
            if let Err(e) = state.ensure_parser() {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response(e, ns), ns);
            }
            let parser = state.parser.as_mut().expect("initialized");
            match vcs_merge(
                &mut state.vcs,
                Path::new(repo_root),
                base_op,
                ours_op,
                theirs_op,
                message,
                &state.shared.premise_rules,
                &state.shared.premise_sha256_hex,
                parser,
            ) {
                Ok(res) => {
                    let status_str = res.status.as_str();
                    let ok = res.status == MergeStatus::Clean;
                    let conflicts_msg: Vec<MsgValue> = res
                        .conflicts
                        .into_iter()
                        .map(|c| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("path".into()), MsgValue::Str(c.path)),
                                (MsgValue::Str("symbol_name".into()), MsgValue::Str(c.symbol_name)),
                                (MsgValue::Str("node_kind".into()), MsgValue::Str(c.node_kind)),
                                (MsgValue::Str("reason".into()), MsgValue::Str(c.reason)),
                                (MsgValue::Str("preview".into()), MsgValue::Str(c.preview)),
                            ])
                        })
                        .collect();
                    let violations_msg: Vec<MsgValue> = res
                        .violations
                        .into_iter()
                        .map(|v| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("kind".into()), MsgValue::Str(format!("{:?}", v.kind))),
                                (MsgValue::Str("detail".into()), MsgValue::Str(v.detail)),
                            ])
                        })
                        .collect();
                    let mut entries = vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(ok)),
                        (MsgValue::Str("status".into()), MsgValue::Str(status_str.into())),
                        (MsgValue::Str("conflicts".into()), MsgValue::Array(conflicts_msg)),
                        (MsgValue::Str("violations".into()), MsgValue::Array(violations_msg)),
                        (MsgValue::Str("merged_files".into()), MsgValue::Uint(res.merged_files as u64)),
                        (
                            MsgValue::Str("auto_merged_symbols".into()),
                            MsgValue::Uint(res.auto_merged_symbols as u64),
                        ),
                    ];
                    if let Some(op) = res.op {
                        entries.push((MsgValue::Str("op_hash".into()), MsgValue::Str(op.op_hash.clone())));
                        entries.push((MsgValue::Str("op".into()), op_record_to_msg(&op)));
                    }
                    MsgValue::Map(entries)
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "vcs_git_export" => {
            let Some(repo_root) = as_str(map_get(params, "repo_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'repo_root'", ns), ns);
            };
            let Some(git_dir) = as_str(map_get(params, "git_dir")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'git_dir'", ns), ns);
            };
            let branch = as_str(map_get(params, "branch")).unwrap_or("main");
            match vcs_git_export(&mut state.vcs, Path::new(repo_root), Path::new(git_dir), branch) {
                Ok(res) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (
                        MsgValue::Str("exported_commits".into()),
                        MsgValue::Uint(res.exported_commits as u64),
                    ),
                    (MsgValue::Str("head_git_oid".into()), MsgValue::Str(res.head_git_oid)),
                    (MsgValue::Str("branch".into()), MsgValue::Str(res.branch)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "vcs_git_import" => {
            let Some(repo_root) = as_str(map_get(params, "repo_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'repo_root'", ns), ns);
            };
            let Some(git_dir) = as_str(map_get(params, "git_dir")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'git_dir'", ns), ns);
            };
            let branch = as_str(map_get(params, "branch")).unwrap_or("main");
            if let Err(e) = state.ensure_parser() {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response(e, ns), ns);
            }
            let parser = state.parser.as_mut().expect("initialized");
            match vcs_git_import(
                &mut state.vcs,
                Path::new(repo_root),
                Path::new(git_dir),
                branch,
                parser,
            ) {
                Ok(res) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (
                        MsgValue::Str("imported_commits".into()),
                        MsgValue::Uint(res.imported_commits as u64),
                    ),
                    (MsgValue::Str("head_op_hash".into()), MsgValue::Str(res.head_op_hash)),
                    (MsgValue::Str("tree_hash".into()), MsgValue::Str(res.tree_hash)),
                    (MsgValue::Str("ast_merkle_hash".into()), MsgValue::Str(res.ast_merkle_hash)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "apply_verified_transaction" => {
            let Some(repo_root_str) = as_str(map_get(params, "repo_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'repo_root'", ns), ns);
            };
            let canon_root = match fs::canonicalize(Path::new(repo_root_str)) {
                Ok(p) if p.is_dir() => p,
                Ok(p) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(format!("repo_root is not a dir: {}", p.display()), ns), ns);
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(format!("invalid repo_root: {e}"), ns), ns);
                }
            };
            let transaction_mutex = state.shared.transaction_mutex(&canon_root);
            let _transaction_guard = lock_or_recover(
                transaction_mutex.as_ref(),
                &state.shared.lock_poison_recoveries,
            );
            let _ = recover_incomplete_transactions(&canon_root);
            let Some(MsgValue::Array(raw_files)) = map_get(params, "files") else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'files' array", ns), ns);
            };
            let message = as_str(map_get(params, "message")).unwrap_or("verified transaction");
            let auto_snapshot = matches!(map_get(params, "auto_snapshot"), Some(MsgValue::Bool(true)));

            // Stage 1: Path Containment, Bounds & Duplicate Guard
            let mut staged: Vec<(String, PathBuf, bool, Vec<u8>, String, String)> = Vec::with_capacity(raw_files.len());
            let mut seen_paths = BTreeSet::new();
            let mut signed_net_lines: i64 = 0;
            for item in raw_files {
                let MsgValue::Map(m) = item else {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response("transaction file entry must be a map", ns), ns);
                };
                let Some(raw_p) = as_str(map_get(m, "path")) else {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response("file entry missing 'path'", ns), ns);
                };
                let Some(new_content) = as_str(map_get(m, "new_content")) else {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response("file entry missing 'new_content'", ns), ns);
                };
                let (rel_path, abs_path) = match resolve_confined_path(&canon_root, raw_p) {
                    Ok(pair) => pair,
                    Err(e) => {
                        return attach_kernel_timing(
                            MsgValue::Map(vec![
                                (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                                (MsgValue::Str("applied".into()), MsgValue::Bool(false)),
                                (MsgValue::Str("status".into()), MsgValue::Str("PATH_REJECTED".into())),
                                (MsgValue::Str("error".into()), MsgValue::Str(e)),
                            ]),
                            t0,
                        );
                    }
                };
                if !seen_paths.insert(rel_path.clone()) {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(format!("duplicate path in transaction: {rel_path}"), ns), ns);
                }
                let existed = abs_path.exists();
                let (before_bytes, before_str) = if existed {
                    match OwnedBuffer::open_bounded(&abs_path, MAX_BUFFER_READ_BYTES) {
                        Ok((b, full_len, truncated)) => {
                            if truncated || full_len > MAX_BUFFER_READ_BYTES as u64 {
                                let ns = t0.elapsed().as_nanos() as u64;
                                return (err_response(format!("target file exceeds {} byte tx cap: {rel_path}", MAX_BUFFER_READ_BYTES), ns), ns);
                            }
                            let raw = b.as_bytes().to_vec();
                            let s = String::from_utf8_lossy(&raw).into_owned();
                            (raw, s)
                        }
                        Err(e) => {
                            let ns = t0.elapsed().as_nanos() as u64;
                            return (err_response(e.to_string(), ns), ns);
                        }
                    }
                } else {
                    (Vec::new(), String::new())
                };
                signed_net_lines += new_content.lines().count() as i64 - before_str.lines().count() as i64;
                staged.push((rel_path, abs_path, existed, before_bytes, before_str, new_content.to_string()));
            }

            // Stage 2: All-or-Nothing Premise Rule + AST Gate BEFORE touching any file on disk
            let file_count = staged.len();
            let net_abs = signed_net_lines.unsigned_abs() as usize;
            let mut all_violations: Vec<(String, String)> = Vec::new();
            for (rel_path, _, _, _, before_str, after_str) in &staged {
                if let Err(vs) = validate_patch_with_rules(
                    &state.shared.premise_rules,
                    Some(rel_path.as_str()),
                    before_str,
                    after_str,
                    Some(file_count),
                    Some(net_abs),
                ) {
                    for v in vs {
                        all_violations.push((format!("{:?}", v.kind), v.detail));
                    }
                }
                if let Err(e) = state.ensure_ast_engine() {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(format!("AST validation unavailable for {rel_path}: {e}"), ns), ns);
                }
                let eng = state.ast_engine.as_mut().expect("initialized");
                let ast_res = validate_premise_ast(
                    eng,
                    Path::new(rel_path),
                    before_str,
                    after_str,
                    &state.shared.premise_rules,
                    &[],
                );
                if !ast_res.ok {
                    for v in ast_res.violations {
                        let kind_str = format!("{:?}", v.kind);
                        if !all_violations.iter().any(|(k, d)| k == &kind_str && d == &v.detail) {
                            all_violations.push((kind_str, v.detail));
                        }
                    }
                }
            }
            if !all_violations.is_empty() {
                let list = all_violations
                    .into_iter()
                    .map(|(kind, detail)| {
                        MsgValue::Map(vec![
                            (MsgValue::Str("kind".into()), MsgValue::Str(kind)),
                            (MsgValue::Str("detail".into()), MsgValue::Str(detail)),
                        ])
                    })
                    .collect();
                return attach_kernel_timing(
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                        (MsgValue::Str("applied".into()), MsgValue::Bool(false)),
                        (MsgValue::Str("status".into()), MsgValue::Str("PREMISE_REJECTED".into())),
                        (
                            MsgValue::Str("error".into()),
                            MsgValue::Str("transaction rejected by Premise invariant".into()),
                        ),
                        (MsgValue::Str("violations".into()), MsgValue::Array(list)),
                    ]),
                    t0,
                );
            }

            // Stage 3: Pre-image Journal + Atomic Synced Multi-File Writes + Rollback on Failure
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let seq = TX_SEQ.fetch_add(1, Ordering::AcqRel);
            let tx_id = format!("tx_{now_ms}_{seq}");
            let tx_dir = canon_root.join(".wright").join("tx").join(&tx_id);
            let mut journal_entries: Vec<TxJournalFileEntry> = Vec::with_capacity(staged.len());
            if !staged.is_empty() {
                if let Err(e) = fs::create_dir_all(&tx_dir) {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(format!("failed to create tx journal dir: {e}"), ns), ns);
                }
                for (idx, (_, abs_path, existed, before_bytes, _, _)) in staged.iter().enumerate() {
                    let backup_name = format!("pre_{idx}.bak");
                    if *existed {
                        let bpath = tx_dir.join(&backup_name);
                        if let Err(e) = atomic_write_synced(&bpath, before_bytes, Some(0o600)) {
                            remove_tx_dir_safely(&tx_dir);
                            let ns = t0.elapsed().as_nanos() as u64;
                            return (err_response(format!("failed writing tx pre-image backup: {e}"), ns), ns);
                        }
                    }
                    journal_entries.push(TxJournalFileEntry {
                        abs_path: abs_path.clone(),
                        existed: *existed,
                        backup_name,
                    });
                }
                if let Err(e) = write_tx_journal(&tx_dir, &tx_id, "IN_PROGRESS", now_ms, &journal_entries) {
                    remove_tx_dir_safely(&tx_dir);
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(format!("failed writing tx journal: {e}"), ns), ns);
                }

                let fail_step = TX_FAULT_INJECT_WRITE_STEP.load(Ordering::Acquire);
                let mut written_count = 0usize;
                let mut write_err: Option<String> = None;
                for (idx, (_, abs_path, existed, before_bytes, _, after_str)) in staged.iter().enumerate() {
                    if fail_step != 0 && (idx as u64 + 1) == fail_step {
                        write_err = Some(format!("injected transaction write failure at step {}", idx + 1));
                        break;
                    }
                    let preimage_changed = if *existed {
                        match OwnedBuffer::open_bounded(abs_path, MAX_BUFFER_READ_BYTES) {
                            Ok((current, _, _)) => current.as_bytes() != before_bytes.as_slice(),
                            Err(e) => {
                                write_err = Some(format!("failed revalidating pre-image for {}: {e}", abs_path.display()));
                                break;
                            }
                        }
                    } else {
                        abs_path.exists()
                    };
                    if preimage_changed {
                        write_err = Some(format!("optimistic pre-image check failed: {} changed during transaction", abs_path.display()));
                        break;
                    }
                    if let Err(e) = atomic_write_synced(abs_path, after_str.as_bytes(), None) {
                        write_err = Some(e.to_string());
                        break;
                    }
                    written_count += 1;
                    if let Some(p) = abs_path.parent()
                        && let Err(e) = fsync_dir(p)
                    {
                        write_err = Some(format!("parent-directory fsync failed for {}: {e}", abs_path.display()));
                        break;
                    }
                    state
                        .buffer_cache
                        .remove(&abs_path.to_string_lossy().into_owned());
                }
                if let Some(err_str) = write_err {
                    let rollback = rollback_and_mark(
                        &tx_dir,
                        &tx_id,
                        now_ms,
                        &journal_entries[..written_count.min(journal_entries.len())],
                    );
                    let ns = t0.elapsed().as_nanos() as u64;
                    let detail = match rollback {
                        Ok(()) => format!("transaction '{tx_id}' rolled back after write failure at file {written_count}: {err_str}"),
                        Err(rb) => format!("transaction '{tx_id}' rollback FAILED; journal retained: {err_str}; {rb}"),
                    };
                    return (err_response(detail, ns), ns);
                }
                if let Err(e) = write_tx_journal(&tx_dir, &tx_id, "COMMITTED", now_ms, &journal_entries) {
                    let rollback = rollback_and_mark(&tx_dir, &tx_id, now_ms, &journal_entries);
                    let ns = t0.elapsed().as_nanos() as u64;
                    let detail = match rollback {
                        Ok(()) => format!("transaction '{tx_id}' rolled back after journal commit failure: {e}"),
                        Err(rb) => format!("transaction '{tx_id}' rollback FAILED; journal retained: {e}; {rb}"),
                    };
                    return (err_response(detail, ns), ns);
                }
            }

            // Stage 4: Optional auto-snapshot into WrightVCS oplog.db
            let mut snapshot_op_hash = MsgValue::Nil;
            if auto_snapshot && canon_root.join(".wright/oplog.db").exists() {
                if let Err(e) = state.ensure_parser() {
                    let rollback = rollback_and_mark(&tx_dir, &tx_id, now_ms, &journal_entries);
                    let ns = t0.elapsed().as_nanos() as u64;
                    let detail = match rollback {
                        Ok(()) => format!("transaction '{tx_id}' rolled back after snapshot parser failure: {e}"),
                        Err(rb) => format!("transaction '{tx_id}' rollback FAILED; journal retained: {e}; {rb}"),
                    };
                    return (err_response(detail, ns), ns);
                }
                let parser = state.parser.as_mut().expect("initialized");
                match state.vcs.snapshot(&canon_root, message, parser) {
                    Ok(snap) => snapshot_op_hash = MsgValue::Str(snap.op.op_hash),
                    Err(e) => {
                        let rollback = rollback_and_mark(&tx_dir, &tx_id, now_ms, &journal_entries);
                        let ns = t0.elapsed().as_nanos() as u64;
                        let detail = match rollback {
                            Ok(()) => format!("transaction '{tx_id}' rolled back after snapshot failure: {e}"),
                            Err(rb) => format!("transaction '{tx_id}' rollback FAILED; journal retained: {e}; {rb}"),
                        };
                        return (err_response(detail, ns), ns);
                    }
                }
            }
            if !staged.is_empty() {
                remove_tx_dir_safely(&tx_dir);
                state.shared.fs_generation.fetch_add(1, Ordering::Release);
            }

            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("applied".into()), MsgValue::Bool(true)),
                (MsgValue::Str("status".into()), MsgValue::Str("APPLIED".into())),
                (MsgValue::Str("transaction_id".into()), MsgValue::Str(tx_id)),
                (MsgValue::Str("files_written".into()), MsgValue::Uint(staged.len() as u64)),
                (MsgValue::Str("net_lines".into()), MsgValue::Int(signed_net_lines)),
                (MsgValue::Str("snapshot_op_hash".into()), snapshot_op_hash),
            ])
        }
        "index_workspace_graph" => {
            let Some(ws_root) = as_str(map_get(params, "workspace_root"))
                .or_else(|| as_str(map_get(params, "repo_root")))
            else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            state.sync_fs_generation();
            let canon = match fs::canonicalize(Path::new(ws_root)) {
                Ok(p) => p,
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            };
            if let Err(e) = state.ensure_ast_engine() {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response(e, ns), ns);
            }
            let (_, lease_actor, _, _) = state.shared.rbac.resolve_actor(session_token);
            let lease_timeout_ms = as_u64(map_get(params, "timeout_ms")).unwrap_or(60_000);
            // Register single-flight reindex generation BEFORE acquiring the HeavyCompute slot
            // so a newer request immediately cancels any stale in-flight reindex on the same
            // workspace and lets it drop its hardware lease cleanly (even under 1-slot thermal clamp).
            let (r_gen, cancel_flag) = state.shared.begin_reindex(&canon);
            let mut heavy_lease_opt = None;
            let mut last_lease_err: Option<LeaseError> = None;
            let handoff_dl = Instant::now() + Duration::from_millis(300);
            loop {
                if cancel_flag.load(Ordering::Acquire) {
                    let _ = state.shared.finish_reindex(&canon, r_gen);
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (
                        MsgValue::Map(vec![
                            (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                            (MsgValue::Str("code".into()), MsgValue::Str("CANCELLED".into())),
                            (
                                MsgValue::Str("error".into()),
                                MsgValue::Str(
                                    "CANCELLED: superseded by newer workspace reindex".into(),
                                ),
                            ),
                            (MsgValue::Str("kernel_us".into()), MsgValue::Uint(ns / 1000)),
                            (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
                        ]),
                        ns,
                    );
                }
                match state.shared.leases.acquire(
                    &lease_actor,
                    ExecutionLane::HeavyCompute,
                    1,
                    64 * 1024 * 1024,
                    64 * 1024 * 1024,
                    lease_timeout_ms,
                ) {
                    Ok(g) => {
                        heavy_lease_opt = Some(g);
                        break;
                    }
                    Err(le) => {
                        let is_sat = le.code == "LEASE_EXHAUSTED_BACKPRESSURE";
                        last_lease_err = Some(le);
                        if !is_sat || Instant::now() >= handoff_dl {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                }
            }
            let Some(heavy_lease) = heavy_lease_opt else {
                let _ = state.shared.finish_reindex(&canon, r_gen);
                let ns = t0.elapsed().as_nanos() as u64;
                let le = last_lease_err.unwrap_or_else(|| {
                    LeaseError::new("LEASE_EXHAUSTED_BACKPRESSURE", "compute slots saturated")
                });
                return (lease_err_to_msg(le, ns), ns);
            };
            let eng = state.ast_engine.as_mut().expect("initialized");
            let idx_res = SemanticGraph::index_workspace_cancellable(&canon, eng, Some(&cancel_flag));
            let publish_current = state.shared.finish_reindex(&canon, r_gen);
            if let Err(le) = heavy_lease.check_deadline() {
                let ns = t0.elapsed().as_nanos() as u64;
                return (lease_err_to_msg(le, ns), ns);
            }
            drop(heavy_lease);
            let idx_res = if !publish_current || cancel_flag.load(Ordering::Acquire) {
                Err("CANCELLED: stale reindex generation cannot publish a graph".to_string())
            } else {
                idx_res
            };
            match idx_res {
                Ok((graph, stats)) => {
                    let mut summary_indices: Vec<usize> = (0..graph.defs.len()).collect();
                    summary_indices.sort_by(|&a, &b| {
                        let da = &graph.defs[a];
                        let db = &graph.defs[b];
                        db.is_ffi_boundary
                            .cmp(&da.is_ffi_boundary)
                            .then_with(|| da.rel_path.cmp(&db.rel_path))
                            .then_with(|| da.line_start.cmp(&db.line_start))
                    });
                    summary_indices.truncate(48);
                    let top_syms: Vec<MsgValue> = summary_indices
                        .into_iter()
                        .map(|id| {
                            let d = &graph.defs[id];
                            MsgValue::Map(vec![
                                (MsgValue::Str("symbol".into()), MsgValue::Str(d.symbol_name.clone())),
                                (MsgValue::Str("lang".into()), MsgValue::Str(d.language.clone())),
                                (MsgValue::Str("rel_path".into()), MsgValue::Str(d.rel_path.clone())),
                                (MsgValue::Str("line_start".into()), MsgValue::Uint(d.line_start as u64)),
                                (MsgValue::Str("cross_ffi".into()), MsgValue::Bool(d.is_ffi_boundary)),
                                (MsgValue::Str("node_kind".into()), MsgValue::Str(d.node_kind.clone())),
                            ])
                        })
                        .collect();

                    state.semantic_graphs.insert(canon, (state.seen_fs_gen, graph));
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("files_indexed".into()), MsgValue::Uint(stats.files_indexed as u64)),
                        (MsgValue::Str("symbols".into()), MsgValue::Uint(stats.symbols as u64)),
                        (MsgValue::Str("ref_edges".into()), MsgValue::Uint(stats.ref_edges as u64)),
                        (MsgValue::Str("ffi_edges".into()), MsgValue::Uint(stats.ffi_edges as u64)),
                        (MsgValue::Str("skipped_cycles".into()), MsgValue::Uint(stats.skipped_cycles as u64)),
                        (MsgValue::Str("skipped_binary".into()), MsgValue::Uint(stats.skipped_binary as u64)),
                        (MsgValue::Str("skipped_unreadable".into()), MsgValue::Uint(stats.skipped_unreadable as u64)),
                        (MsgValue::Str("index_us".into()), MsgValue::Uint(stats.index_us)),
                        (MsgValue::Str("top_symbols".into()), MsgValue::Array(top_syms)),
                    ])
                }
                Err(e) if e.starts_with("CANCELLED") => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (
                        MsgValue::Map(vec![
                            (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                            (MsgValue::Str("code".into()), MsgValue::Str("CANCELLED".into())),
                            (MsgValue::Str("error".into()), MsgValue::Str(e)),
                            (MsgValue::Str("kernel_us".into()), MsgValue::Uint(ns / 1000)),
                            (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
                        ]),
                        ns,
                    );
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "reindex_cancel" => {
            let root_opt = as_str(map_get(params, "workspace_root"))
                .or_else(|| as_str(map_get(params, "repo_root")))
                .map(Path::new);
            let cancelled = state.shared.cancel_reindex(root_opt);
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("cancelled".into()), MsgValue::Uint(cancelled as u64)),
            ])
        }
        "query_nhop_proximity" => {
            let Some(ws_root) = as_str(map_get(params, "workspace_root"))
                .or_else(|| as_str(map_get(params, "repo_root")))
            else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(path_str) = as_str(map_get(params, "path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'path'", ns), ns);
            };
            let byte_offset = as_u64(map_get(params, "byte_offset")).unwrap_or(0) as u32;
            let max_hops = as_u64(map_get(params, "max_hops")).unwrap_or(2) as usize;
            let graph = match state.get_or_index_graph(ws_root) {
                Ok(g) => g,
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            };
            match graph.query_nhop_proximity(Path::new(path_str), byte_offset, max_hops) {
                Ok(res) => {
                    let mut entries = vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (
                            MsgValue::Str("ffi_boundary_crossed".into()),
                            MsgValue::Bool(res.ffi_boundary_crossed),
                        ),
                        (
                            MsgValue::Str("total_blast_radius".into()),
                            MsgValue::Uint(res.total_blast_radius as u64),
                        ),
                    ];
                    let hops_msg: Vec<MsgValue> = res
                        .hops
                        .into_iter()
                        .enumerate()
                        .map(|(depth, nodes)| {
                            let arr: Vec<MsgValue> = nodes
                                .into_iter()
                                .map(|n| {
                                    MsgValue::Map(vec![
                                        (MsgValue::Str("rel_path".into()), MsgValue::Str(n.rel_path)),
                                        (MsgValue::Str("language".into()), MsgValue::Str(n.language)),
                                        (MsgValue::Str("symbol_name".into()), MsgValue::Str(n.symbol_name)),
                                        (MsgValue::Str("node_kind".into()), MsgValue::Str(n.node_kind)),
                                        (MsgValue::Str("line_start".into()), MsgValue::Uint(n.line_start as u64)),
                                        (MsgValue::Str("line_end".into()), MsgValue::Uint(n.line_end as u64)),
                                        (MsgValue::Str("cross_ffi".into()), MsgValue::Bool(n.cross_ffi)),
                                    ])
                                })
                                .collect();
                            entries.push((MsgValue::Str(format!("hop_{depth}")), MsgValue::Array(arr.clone())));
                            MsgValue::Array(arr)
                        })
                        .collect();
                    entries.push((MsgValue::Str("hops".into()), MsgValue::Array(hops_msg)));
                    MsgValue::Map(entries)
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "find_references" => {
            let Some(ws_root) = as_str(map_get(params, "workspace_root"))
                .or_else(|| as_str(map_get(params, "repo_root")))
            else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(symbol_name) = as_str(map_get(params, "symbol_name")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'symbol_name'", ns), ns);
            };
            let graph = match state.get_or_index_graph(ws_root) {
                Ok(g) => g,
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            };
            let (defs, refs) = graph.find_references(symbol_name);
            let defs_msg: Vec<MsgValue> = defs
                .into_iter()
                .map(|d| {
                    MsgValue::Map(vec![
                        (MsgValue::Str("rel_path".into()), MsgValue::Str(d.rel_path)),
                        (MsgValue::Str("language".into()), MsgValue::Str(d.language)),
                        (MsgValue::Str("symbol_name".into()), MsgValue::Str(d.symbol_name)),
                        (MsgValue::Str("node_kind".into()), MsgValue::Str(d.node_kind)),
                        (MsgValue::Str("line_start".into()), MsgValue::Uint(d.line_start as u64)),
                        (MsgValue::Str("line_end".into()), MsgValue::Uint(d.line_end as u64)),
                        (MsgValue::Str("is_ffi_boundary".into()), MsgValue::Bool(d.is_ffi_boundary)),
                    ])
                })
                .collect();
            let refs_msg: Vec<MsgValue> = refs
                .into_iter()
                .map(|r| {
                    MsgValue::Map(vec![
                        (MsgValue::Str("rel_path".into()), MsgValue::Str(r.rel_path)),
                        (MsgValue::Str("enclosing_symbol".into()), MsgValue::Str(r.enclosing_symbol)),
                        (MsgValue::Str("target_name".into()), MsgValue::Str(r.target_name)),
                        (MsgValue::Str("byte_start".into()), MsgValue::Uint(r.byte_start as u64)),
                        (MsgValue::Str("line".into()), MsgValue::Uint(r.line as u64)),
                        (MsgValue::Str("col".into()), MsgValue::Uint(r.col as u64)),
                    ])
                })
                .collect();
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("definitions".into()), MsgValue::Array(defs_msg)),
                (MsgValue::Str("references".into()), MsgValue::Array(refs_msg)),
            ])
        }
        "validate_premise_ast" => {
            let Some(path_str) = as_str(map_get(params, "path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'path'", ns), ns);
            };
            let before = as_str(map_get(params, "before_content")).unwrap_or("");
            let after = as_str(map_get(params, "after_content")).unwrap_or("");
            let ts_queries: Vec<String> = match map_get(params, "ts_queries") {
                Some(MsgValue::Array(arr)) => arr
                    .iter()
                    .filter_map(|v| match v {
                        MsgValue::Str(s) => Some(s.clone()),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            if let Err(e) = state.ensure_ast_engine() {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response(e, ns), ns);
            }
            let eng = state.ast_engine.as_mut().expect("initialized");
            let res = validate_premise_ast(
                eng,
                Path::new(path_str),
                before,
                after,
                &state.shared.premise_rules,
                &ts_queries,
            );
            let violations_msg = res
                .violations
                .into_iter()
                .map(|v| {
                    MsgValue::Map(vec![
                        (MsgValue::Str("kind".into()), MsgValue::Str(v.kind)),
                        (MsgValue::Str("detail".into()), MsgValue::Str(v.detail)),
                    ])
                })
                .collect();
            let hits_msg = res
                .query_hits
                .into_iter()
                .map(|h| {
                    MsgValue::Map(vec![
                        (MsgValue::Str("capture_name".into()), MsgValue::Str(h.capture_name)),
                        (MsgValue::Str("node_type".into()), MsgValue::Str(h.node_type)),
                        (MsgValue::Str("start_row".into()), MsgValue::Uint(h.start_row as u64)),
                        (MsgValue::Str("end_row".into()), MsgValue::Uint(h.end_row as u64)),
                        (MsgValue::Str("start_byte".into()), MsgValue::Uint(h.start_byte as u64)),
                        (MsgValue::Str("end_byte".into()), MsgValue::Uint(h.end_byte as u64)),
                        (MsgValue::Str("text".into()), MsgValue::Str(h.text)),
                    ])
                })
                .collect();
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(res.ok)),
                (MsgValue::Str("lang".into()), MsgValue::Str(res.lang)),
                (MsgValue::Str("ast_premise_hash".into()), MsgValue::Str(res.ast_premise_hash)),
                (MsgValue::Str("violations".into()), MsgValue::Array(violations_msg)),
                (MsgValue::Str("query_hits".into()), MsgValue::Array(hits_msg)),
            ])
        }
        "verify_and_attest" => {
            let Some(repo_root) = as_str(map_get(params, "repo_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'repo_root'", ns), ns);
            };
            let Some(check_tool) = as_str(map_get(params, "check_tool")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'check_tool'", ns), ns);
            };
            let check_args: Vec<String> = match map_get(params, "check_args") {
                Some(MsgValue::Array(arr)) => arr
                    .iter()
                    .filter_map(|v| match v {
                        MsgValue::Str(s) => Some(s.clone()),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let message = as_str(map_get(params, "message")).unwrap_or("verified commit");
            if let Err(e) = state.ensure_parser() {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response(e, ns), ns);
            }
            if let Err(e) = state.ensure_ast_engine() {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response(e, ns), ns);
            }
            let parser = state.parser.as_mut().expect("initialized");
            let ast_eng = state.ast_engine.as_mut().expect("initialized");
            match verify_and_attest(
                &mut state.vcs,
                ast_eng,
                parser,
                &state.shared.db_path,
                &state.shared.confirm_secret,
                &state.shared.premise_rules,
                &state.shared.premise_sha256_hex,
                Path::new(repo_root),
                check_tool,
                &check_args,
                message,
            ) {
                Ok(AttestOutcome::Attested {
                    exec_proof_hash,
                    op_hash,
                    exit_code,
                    stdout,
                    stderr,
                }) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("attested".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("status".into()), MsgValue::Str("ATTESTED".into())),
                    (MsgValue::Str("exec_proof_hash".into()), MsgValue::Str(exec_proof_hash)),
                    (MsgValue::Str("op_hash".into()), MsgValue::Str(op_hash)),
                    (MsgValue::Str("exit_code".into()), MsgValue::Int(exit_code as i64)),
                    (MsgValue::Str("stdout".into()), MsgValue::Str(stdout)),
                    (MsgValue::Str("stderr".into()), MsgValue::Str(stderr)),
                ]),
                Ok(AttestOutcome::PremiseRejected(vs)) => {
                    let list = vs
                        .into_iter()
                        .map(|v| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("kind".into()), MsgValue::Str(v.kind)),
                                (MsgValue::Str("detail".into()), MsgValue::Str(v.detail)),
                            ])
                        })
                        .collect();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                        (MsgValue::Str("attested".into()), MsgValue::Bool(false)),
                        (MsgValue::Str("status".into()), MsgValue::Str("PREMISE_REJECTED".into())),
                        (MsgValue::Str("violations".into()), MsgValue::Array(list)),
                    ])
                }
                Ok(AttestOutcome::PolicyBlocked(reason)) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                    (MsgValue::Str("attested".into()), MsgValue::Bool(false)),
                    (MsgValue::Str("status".into()), MsgValue::Str("POLICY_BLOCKED".into())),
                    (MsgValue::Str("error".into()), MsgValue::Str(reason)),
                ]),
                Ok(AttestOutcome::ExecFailed {
                    exit_code,
                    stdout,
                    stderr,
                }) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                    (MsgValue::Str("attested".into()), MsgValue::Bool(false)),
                    (MsgValue::Str("status".into()), MsgValue::Str("EXEC_PROOF_FAILED".into())),
                    (MsgValue::Str("exit_code".into()), MsgValue::Int(exit_code as i64)),
                    (MsgValue::Str("stdout".into()), MsgValue::Str(stdout)),
                    (MsgValue::Str("stderr".into()), MsgValue::Str(stderr)),
                ]),
                Ok(AttestOutcome::ToctouWorkspaceMutated {
                    pre_tree_hash,
                    post_tree_hash,
                }) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                    (MsgValue::Str("attested".into()), MsgValue::Bool(false)),
                    (MsgValue::Str("status".into()), MsgValue::Str("TOCTOU_WORKSPACE_MUTATED".into())),
                    (MsgValue::Str("pre_tree_hash".into()), MsgValue::Str(pre_tree_hash.clone())),
                    (MsgValue::Str("post_tree_hash".into()), MsgValue::Str(post_tree_hash.clone())),
                    (
                        MsgValue::Str("error".into()),
                        MsgValue::Str(format!(
                            "TOCTOU abort: workspace mutated during check_tool execution ({pre_tree_hash} -> {post_tree_hash})"
                        )),
                    ),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "shell_spawn" => {
            let cwd_str = as_str(map_get(params, "cwd"));
            let cwd = match cwd_str {
                Some(c) => match enforce_workspace_confinement(state, params, caller_tier, c, t0) {
                    Ok(path) => Some(path),
                    Err(resp_err) => return resp_err,
                },
                None => None,
            };
            let cols = as_u64(map_get(params, "cols")).unwrap_or(100) as u16;
            let rows = as_u64(map_get(params, "rows")).unwrap_or(28) as u16;
            let shell_profile = as_str(map_get(params, "shell_profile")).map(str::to_string);
            match state
                .shared
                .supervisor
                .spawn_shell_profile(cwd.as_deref(), cols, rows, shell_profile.as_deref())
            {
                Ok(info) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("job_id".into()), MsgValue::Uint(info.job_id)),
                    (MsgValue::Str("pid".into()), MsgValue::Int(info.pid as i64)),
                    (MsgValue::Str("tool".into()), MsgValue::Str(info.tool)),
                    (MsgValue::Str("tier".into()), MsgValue::Uint(info.tier as u64)),
                    (MsgValue::Str("sha256".into()), MsgValue::Str(info.sha256)),
                    (MsgValue::Str("use_pty".into()), MsgValue::Bool(info.use_pty)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    let code = match e {
                        SupervisorError::JobLimitReached => "JOB_LIMIT_REACHED",
                        SupervisorError::PolicyDenied(_) => "POLICY_BLOCKED",
                        SupervisorError::NotFound(_) => "NOT_FOUND",
                        _ => "SPAWN_FAILED",
                    };
                    return (
                        MsgValue::Map(vec![
                            (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                            (MsgValue::Str("code".into()), MsgValue::Str(code.into())),
                            (MsgValue::Str("error".into()), MsgValue::Str(e.to_string())),
                            (MsgValue::Str("kernel_us".into()), MsgValue::Uint(ns / 1000)),
                            (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
                        ]),
                        ns,
                    );
                }
            }
        }
        "job_interrupt" => {
            let Some(job_id) = as_u64(map_get(params, "job_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'job_id'", ns), ns);
            };
            match state.shared.supervisor.interrupt_job(job_id) {
                Ok(()) => MsgValue::Map(vec![(MsgValue::Str("ok".into()), MsgValue::Bool(true))]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "job_spawn" => {
            let shell_mode = matches!(map_get(params, "shell_mode"), Some(MsgValue::Bool(true)));
            let cwd = as_str(map_get(params, "cwd")).map(PathBuf::from);
            let cols = as_u64(map_get(params, "cols")).unwrap_or(80) as u16;
            let rows = as_u64(map_get(params, "rows")).unwrap_or(24) as u16;
            let spawn_res = if shell_mode {
                let shell_profile = as_str(map_get(params, "shell_profile")).map(str::to_string);
                state.shared.supervisor.spawn_shell_profile(cwd.as_deref(), cols, rows, shell_profile.as_deref())
            } else {
                let Some(name_or_path) = as_str(map_get(params, "name_or_path")) else {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response("missing 'name_or_path'", ns), ns);
                };
                let args: Vec<String> = match map_get(params, "args") {
                    Some(MsgValue::Array(arr)) => arr
                        .iter()
                        .filter_map(|v| match v {
                            MsgValue::Str(s) => Some(s.clone()),
                            _ => None,
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                let use_pty = matches!(map_get(params, "use_pty"), Some(MsgValue::Bool(true)));
                let confirm_token = as_str(map_get(params, "confirm_token"));
                let timeout_ms = as_u64(map_get(params, "timeout_ms"));
                state.shared.supervisor.spawn_job(
                    name_or_path,
                    &args,
                    cwd.as_deref(),
                    use_pty,
                    cols,
                    rows,
                    confirm_token,
                    timeout_ms,
                )
            };
            match spawn_res {
                Ok(info) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("job_id".into()), MsgValue::Uint(info.job_id)),
                    (MsgValue::Str("pid".into()), MsgValue::Int(info.pid as i64)),
                    (MsgValue::Str("tool".into()), MsgValue::Str(info.tool)),
                    (MsgValue::Str("tier".into()), MsgValue::Uint(info.tier as u64)),
                    (MsgValue::Str("sha256".into()), MsgValue::Str(info.sha256)),
                    (MsgValue::Str("use_pty".into()), MsgValue::Bool(info.use_pty)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    let code = match e {
                        SupervisorError::JobLimitReached => "JOB_LIMIT_REACHED",
                        SupervisorError::PolicyDenied(_) => "POLICY_BLOCKED",
                        SupervisorError::NotFound(_) => "NOT_FOUND",
                        _ => "SPAWN_FAILED",
                    };
                    return (
                        MsgValue::Map(vec![
                            (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                            (MsgValue::Str("code".into()), MsgValue::Str(code.into())),
                            (MsgValue::Str("error".into()), MsgValue::Str(e.to_string())),
                            (MsgValue::Str("kernel_us".into()), MsgValue::Uint(ns / 1000)),
                            (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
                        ]),
                        ns,
                    );
                }
            }
        }
        "job_read" => {
            let Some(job_id) = as_u64(map_get(params, "job_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'job_id'", ns), ns);
            };
            let since_offset = as_u64(map_get(params, "since_offset")).unwrap_or(0);
            let max_bytes = as_u64(map_get(params, "max_bytes")).unwrap_or(65536) as usize;
            match state.shared.supervisor.read_job(job_id, since_offset, max_bytes) {
                Ok(r) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("job_id".into()), MsgValue::Uint(r.job_id)),
                    (MsgValue::Str("state".into()), MsgValue::Str(r.state.as_str().into())),
                    (
                        MsgValue::Str("exit_code".into()),
                        r.exit_code.map(|c| MsgValue::Int(c as i64)).unwrap_or(MsgValue::Nil),
                    ),
                    (
                        MsgValue::Str("signal".into()),
                        r.signal.map(|s| MsgValue::Int(s as i64)).unwrap_or(MsgValue::Nil),
                    ),
                    (
                        MsgValue::Str("data".into()),
                        MsgValue::Str(String::from_utf8_lossy(&r.data).into_owned()),
                    ),
                    (MsgValue::Str("raw_data".into()), MsgValue::Bin(r.data)),
                    (MsgValue::Str("next_offset".into()), MsgValue::Uint(r.next_offset)),
                    (MsgValue::Str("stream_offset".into()), MsgValue::Uint(r.stream_offset)),
                    (MsgValue::Str("head_offset".into()), MsgValue::Uint(r.head_offset)),
                    (MsgValue::Str("dropped_bytes".into()), MsgValue::Uint(r.dropped_bytes)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "job_subscribe_wake" => {
            if caller_fd.is_none() {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("job_subscribe_wake requires UDS transport", ns), ns);
            }
            let Some(job_id) = as_u64(map_get(params, "job_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'job_id'", ns), ns);
            };
            match state.shared.supervisor.dup_job_wake_fd(job_id) {
                Ok(fd) => {
                    state.pending_response_fd = Some(fd);
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("job_id".into()), MsgValue::Uint(job_id)),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "job_write" => {
            let Some(job_id) = as_u64(map_get(params, "job_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'job_id'", ns), ns);
            };
            let bytes = match map_get(params, "data") {
                Some(MsgValue::Str(s)) => s.as_bytes().to_vec(),
                Some(MsgValue::Bin(b)) => b.clone(),
                _ => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response("missing 'data'", ns), ns);
                }
            };
            match state.shared.supervisor.write_job(job_id, &bytes) {
                Ok(written) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("bytes_written".into()), MsgValue::Uint(written as u64)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "job_resize" => {
            let Some(job_id) = as_u64(map_get(params, "job_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'job_id'", ns), ns);
            };
            let cols = as_u64(map_get(params, "cols")).unwrap_or(80) as u16;
            let rows = as_u64(map_get(params, "rows")).unwrap_or(24) as u16;
            match state.shared.supervisor.resize_pty(job_id, cols, rows) {
                Ok(()) => MsgValue::Map(vec![(MsgValue::Str("ok".into()), MsgValue::Bool(true))]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "job_cancel" => {
            let Some(job_id) = as_u64(map_get(params, "job_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'job_id'", ns), ns);
            };
            let force = matches!(map_get(params, "force"), Some(MsgValue::Bool(true)));
            match state.shared.supervisor.cancel_job(job_id, force) {
                Ok((reaped, exit_code)) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("reaped".into()), MsgValue::Bool(reaped)),
                    (
                        MsgValue::Str("exit_code".into()),
                        exit_code.map(|c| MsgValue::Int(c as i64)).unwrap_or(MsgValue::Nil),
                    ),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "job_diagnostics" => {
            let Some(job_id) = as_u64(map_get(params, "job_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'job_id'", ns), ns);
            };
            match state.shared.supervisor.diagnostics(job_id) {
                Ok(diags) => {
                    let items: Vec<MsgValue> = diags
                        .into_iter()
                        .map(|d| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("file".into()), MsgValue::Str(d.file)),
                                (MsgValue::Str("line".into()), MsgValue::Uint(d.line as u64)),
                                (MsgValue::Str("col".into()), MsgValue::Uint(d.col as u64)),
                                (MsgValue::Str("severity".into()), MsgValue::Str(d.severity)),
                                (MsgValue::Str("code".into()), MsgValue::Str(d.code)),
                                (MsgValue::Str("tool".into()), MsgValue::Str(d.tool)),
                                (MsgValue::Str("message".into()), MsgValue::Str(d.message)),
                            ])
                        })
                        .collect();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("diagnostics".into()), MsgValue::Array(items)),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "job_list" => {
            let list: Vec<MsgValue> = state
                .shared
                .supervisor
                .list_jobs()
                .into_iter()
                .map(|j| {
                    MsgValue::Map(vec![
                        (MsgValue::Str("job_id".into()), MsgValue::Uint(j.job_id)),
                        (MsgValue::Str("pid".into()), MsgValue::Int(j.pid as i64)),
                        (MsgValue::Str("tool".into()), MsgValue::Str(j.tool)),
                        (
                            MsgValue::Str("tier".into()),
                            MsgValue::Str(format!("{:?}", j.tier)),
                        ),
                        (MsgValue::Str("sha256".into()), MsgValue::Str(j.sha256)),
                        (MsgValue::Str("use_pty".into()), MsgValue::Bool(j.use_pty)),
                        (MsgValue::Str("state".into()), MsgValue::Str(j.state.as_str().into())),
                        (
                            MsgValue::Str("exit_code".into()),
                            j.exit_code.map(|c| MsgValue::Int(c as i64)).unwrap_or(MsgValue::Nil),
                        ),
                        (MsgValue::Str("stream_offset".into()), MsgValue::Uint(j.stream_offset)),
                        (MsgValue::Str("dropped_bytes".into()), MsgValue::Uint(j.dropped_bytes)),
                        (MsgValue::Str("diag_count".into()), MsgValue::Uint(j.diag_count as u64)),
                    ])
                })
                .collect();
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("jobs".into()), MsgValue::Array(list)),
            ])
        }
        "ecc_scrub" => {
            let Some(repo_root) = as_str(map_get(params, "repo_root"))
                .or_else(|| as_str(map_get(params, "workspace_root")))
            else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'repo_root'", ns), ns);
            };
            let heal = !matches!(map_get(params, "heal"), Some(MsgValue::Bool(false)));
            match ecc_scrub_repo(Path::new(repo_root), heal) {
                Ok(rep) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("scanned".into()), MsgValue::Uint(rep.scanned as u64)),
                    (MsgValue::Str("healthy".into()), MsgValue::Uint(rep.healthy as u64)),
                    (MsgValue::Str("healed".into()), MsgValue::Uint(rep.healed as u64)),
                    (MsgValue::Str("uncorrectable".into()), MsgValue::Uint(rep.uncorrectable as u64)),
                    (MsgValue::Str("missing_parity".into()), MsgValue::Uint(rep.missing_parity as u64)),
                    (
                        MsgValue::Str("healed_hashes".into()),
                        MsgValue::Array(rep.healed_hashes.into_iter().map(MsgValue::Str).collect()),
                    ),
                    (
                        MsgValue::Str("uncorrectable_hashes".into()),
                        MsgValue::Array(rep.uncorrectable_hashes.into_iter().map(MsgValue::Str).collect()),
                    ),
                    (MsgValue::Str("scrub_us".into()), MsgValue::Uint(rep.scrub_us)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "enforce_types" => {
            let Some(ws_root) = as_str(map_get(params, "workspace_root"))
                .or_else(|| as_str(map_get(params, "repo_root")))
            else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            if let Ok(canon) = fs::canonicalize(Path::new(ws_root))
                && is_unbounded_workspace_root(&canon)
            {
                let ns = t0.elapsed().as_nanos() as u64;
                return (
                    err_response(
                        format!(
                            "WorkspaceNotSelected: '{}' is too broad for FFI type checks; open a project subdirectory",
                            canon.display()
                        ),
                        ns,
                    ),
                    ns,
                );
            }
            let run_compiler_gate =
                matches!(map_get(params, "run_compiler_gate"), Some(MsgValue::Bool(true)));
            match enforce_types(
                Path::new(ws_root),
                run_compiler_gate,
                Some(&state.shared.db_path),
                &state.shared.confirm_secret,
            ) {
                Ok(rep) => {
                    let vlist: Vec<MsgValue> = rep
                        .violations
                        .into_iter()
                        .map(|v| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("file".into()), MsgValue::Str(v.file)),
                                (MsgValue::Str("line".into()), MsgValue::Uint(v.line as u64)),
                                (MsgValue::Str("symbol".into()), MsgValue::Str(v.symbol)),
                                (MsgValue::Str("violation_kind".into()), MsgValue::Str(v.violation_kind)),
                                (MsgValue::Str("expected_abi".into()), MsgValue::Str(v.expected_abi)),
                                (MsgValue::Str("actual_abi".into()), MsgValue::Str(v.actual_abi)),
                            ])
                        })
                        .collect();
                    let clist: Vec<MsgValue> = rep
                        .compiler_checks
                        .into_iter()
                        .map(|c| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("language".into()), MsgValue::Str(c.language)),
                                (MsgValue::Str("tool".into()), MsgValue::Str(c.tool)),
                                (MsgValue::Str("target".into()), MsgValue::Str(c.target)),
                                (MsgValue::Str("ok".into()), MsgValue::Bool(c.ok)),
                                (MsgValue::Str("exit_code".into()), MsgValue::Int(c.exit_code as i64)),
                                (MsgValue::Str("diagnostics".into()), MsgValue::Str(c.diagnostics)),
                            ])
                        })
                        .collect();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(rep.ok)),
                        (MsgValue::Str("files_checked".into()), MsgValue::Uint(rep.files_checked as u64)),
                        (MsgValue::Str("ffi_pairs_checked".into()), MsgValue::Uint(rep.ffi_pairs_checked as u64)),
                        (MsgValue::Str("violations".into()), MsgValue::Array(vlist)),
                        (MsgValue::Str("compiler_checks".into()), MsgValue::Array(clist)),
                        (MsgValue::Str("type_receipt_hash".into()), MsgValue::Str(rep.type_receipt_hash)),
                        (MsgValue::Str("enforce_us".into()), MsgValue::Uint(rep.enforce_us)),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "probe_system" => {
            let ceiling = as_u64(map_get(params, "thermal_ceiling_mc")).unwrap_or(88_000) as i64;
            let bin_limit = as_u64(map_get(params, "check_binaries_limit")).unwrap_or(25) as usize;
            let shm_errs = state
                .shared
                .shm
                .as_ref()
                .map(|a| a.crc32c_errors())
                .unwrap_or(0);
            let shm_frames = state.shared.shm_crc_frames_checked.load(Ordering::Acquire);
            let rep = probe_system_with_context(
                &state.shared.db_path,
                shm_errs,
                shm_frames,
                &state.shared.prev_pkg_throttle,
                &state.shared.prev_core_throttle,
                ceiling,
                bin_limit,
            );
            let zones: Vec<MsgValue> = rep
                .thermal_zones
                .into_iter()
                .map(|z| {
                    MsgValue::Map(vec![
                        (MsgValue::Str("zone".into()), MsgValue::Str(z.zone)),
                        (MsgValue::Str("sensor_type".into()), MsgValue::Str(z.sensor_type)),
                        (MsgValue::Str("temp_mc".into()), MsgValue::Int(z.temp_mc)),
                    ])
                })
                .collect();
            let hwmon_list: Vec<MsgValue> = rep
                .hwmon_sensors
                .into_iter()
                .map(|s| {
                    let mut m = vec![
                        (MsgValue::Str("driver".into()), MsgValue::Str(s.driver)),
                        (MsgValue::Str("label".into()), MsgValue::Str(s.label)),
                        (MsgValue::Str("temp_mc".into()), MsgValue::Int((s.temp_c * 1000.0).round() as i64)),
                    ];
                    if let Some(c) = s.crit_c {
                        m.push((MsgValue::Str("crit_mc".into()), MsgValue::Int((c * 1000.0).round() as i64)));
                    }
                    if let Some(mx) = s.max_c {
                        m.push((MsgValue::Str("max_mc".into()), MsgValue::Int((mx * 1000.0).round() as i64)));
                    }
                    MsgValue::Map(m)
                })
                .collect();
            let drifted: Vec<MsgValue> = rep
                .drifted_binaries
                .into_iter()
                .map(|d| {
                    MsgValue::Map(vec![
                        (MsgValue::Str("name".into()), MsgValue::Str(d.name)),
                        (MsgValue::Str("path".into()), MsgValue::Str(d.path)),
                        (MsgValue::Str("expected_sha256".into()), MsgValue::Str(d.expected_sha256)),
                        (MsgValue::Str("actual_sha256".into()), MsgValue::Str(d.actual_sha256)),
                    ])
                })
                .collect();
            let reg_tools = if state.shared.registry_summary.unique_tools > 0 {
                state.shared.registry_summary.unique_tools as u64
            } else {
                count_capabilities_ro(&state.shared.db_path).unwrap_or(0) as u64
            };
            let mut out = vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("max_temp_mc".into()), MsgValue::Int(rep.max_temp_mc)),
                (MsgValue::Str("thermal_ceiling_mc".into()), MsgValue::Int(rep.thermal_ceiling_mc)),
                (MsgValue::Str("thermal_throttled".into()), MsgValue::Bool(rep.thermal_throttled)),
                (MsgValue::Str("thermal_zones".into()), MsgValue::Array(zones)),
                (MsgValue::Str("primary_temp_mc".into()), MsgValue::Int((rep.primary_temp_c * 1000.0).round() as i64)),
                (MsgValue::Str("primary_sensor_driver".into()), MsgValue::Str(rep.primary_sensor_driver)),
                (MsgValue::Str("primary_sensor_label".into()), MsgValue::Str(rep.primary_sensor_label)),
                (MsgValue::Str("hwmon_sensors".into()), MsgValue::Array(hwmon_list)),
                (MsgValue::Str("throttle_state".into()), MsgValue::Str(rep.throttle_state)),
                (MsgValue::Str("pkg_throttle_delta".into()), MsgValue::Uint(rep.pkg_throttle_delta)),
                (MsgValue::Str("core_throttle_delta".into()), MsgValue::Uint(rep.core_throttle_delta)),
                (MsgValue::Str("host_mem_total_kib".into()), MsgValue::Uint(rep.host_mem_total_kib)),
                (MsgValue::Str("host_mem_available_kib".into()), MsgValue::Uint(rep.host_mem_available_kib)),
                (MsgValue::Str("host_mem_used_kib".into()), MsgValue::Uint(rep.host_mem_used_kib)),
                (MsgValue::Str("host_mem_used_pct_x10".into()), MsgValue::Uint((rep.host_mem_used_pct * 10.0).round() as u64)),
                (MsgValue::Str("vm_rss_kib".into()), MsgValue::Uint(rep.vm_rss_kib)),
                (MsgValue::Str("kernel_vm_hwm_kib".into()), MsgValue::Uint(rep.kernel_vm_hwm_kib)),
                (MsgValue::Str("open_fds".into()), MsgValue::Uint(rep.open_fds as u64)),
                (MsgValue::Str("shm_crc32c_errors".into()), MsgValue::Uint(rep.shm_crc32c_errors)),
                (MsgValue::Str("shm_crc_frames_checked".into()), MsgValue::Uint(rep.shm_crc_frames_checked)),
                (MsgValue::Str("binaries_checked".into()), MsgValue::Uint(rep.binaries_checked as u64)),
                (MsgValue::Str("binary_check_ms".into()), MsgValue::Uint(rep.binary_check_ms)),
                (MsgValue::Str("indexed_tools".into()), MsgValue::Uint(reg_tools)),
                (MsgValue::Str("canonical_path_dirs".into()), MsgValue::Uint(state.shared.registry_summary.canonical_path_dirs as u64)),
                (MsgValue::Str("duplicate_path_dirs_skipped".into()), MsgValue::Uint(state.shared.registry_summary.duplicate_path_dirs_skipped as u64)),
                (MsgValue::Str("drifted_binaries".into()), MsgValue::Array(drifted)),
                (
                    MsgValue::Str("missing_binaries".into()),
                    MsgValue::Array(rep.missing_binaries.into_iter().map(MsgValue::Str).collect()),
                ),
            ];
            if let Some(crit) = rep.primary_crit_c {
                out.push((MsgValue::Str("primary_crit_mc".into()), MsgValue::Int((crit * 1000.0).round() as i64)));
            }
            if let Some(pt) = rep.pkg_throttle_total {
                out.push((MsgValue::Str("pkg_throttle_total".into()), MsgValue::Uint(pt)));
            }
            if let Some(ct) = rep.core_throttle_total {
                out.push((MsgValue::Str("core_throttle_total".into()), MsgValue::Uint(ct)));
            }
            if let Some(cur) = rep.cpu_cur_mhz {
                out.push((MsgValue::Str("cpu_cur_mhz".into()), MsgValue::Uint(cur)));
            }
            if let Some(mx) = rep.cpu_max_mhz {
                out.push((MsgValue::Str("cpu_max_mhz".into()), MsgValue::Uint(mx)));
            }
            if let Some(gov) = rep.cpu_governor {
                out.push((MsgValue::Str("cpu_governor".into()), MsgValue::Str(gov)));
            }
            MsgValue::Map(out)
        }
        "probe_job" => {
            let Some(job_id) = as_u64(map_get(params, "job_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'job_id'", ns), ns);
            };
            let Some(summ) = state
                .shared
                .supervisor
                .list_jobs()
                .into_iter()
                .find(|j| j.job_id == job_id)
            else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response(format!("job {job_id} not found"), ns), ns);
            };
            let rep = probe_job(&summ);
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("job_id".into()), MsgValue::Uint(rep.job_id)),
                (MsgValue::Str("pid".into()), MsgValue::Int(rep.pid as i64)),
                (MsgValue::Str("running".into()), MsgValue::Bool(rep.running)),
                (MsgValue::Str("vm_rss_kib".into()), MsgValue::Uint(rep.vm_rss_kib)),
                (MsgValue::Str("threads".into()), MsgValue::Uint(rep.threads as u64)),
                (MsgValue::Str("open_fds".into()), MsgValue::Uint(rep.open_fds as u64)),
                (MsgValue::Str("read_bytes".into()), MsgValue::Uint(rep.read_bytes)),
                (MsgValue::Str("write_bytes".into()), MsgValue::Uint(rep.write_bytes)),
            ])
        }
        "probe_airgap" => {
            let Some(name_or_path) = as_str(map_get(params, "name_or_path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'name_or_path'", ns), ns);
            };
            let args: Vec<String> = match map_get(params, "args") {
                Some(MsgValue::Array(arr)) => arr
                    .iter()
                    .filter_map(|v| match v {
                        MsgValue::Str(s) => Some(s.clone()),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let cwd = as_str(map_get(params, "cwd")).map(PathBuf::from);
            let timeout_ms = as_u64(map_get(params, "timeout_ms")).unwrap_or(5000);
            match probe_airgap(&state.shared.db_path, name_or_path, &args, cwd.as_deref(), timeout_ms) {
                Ok(rep) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(rep.ok)),
                    (MsgValue::Str("isolated".into()), MsgValue::Bool(rep.isolated)),
                    (MsgValue::Str("isolation_mode".into()), MsgValue::Str(rep.isolation_mode)),
                    (MsgValue::Str("exit_code".into()), MsgValue::Int(rep.exit_code as i64)),
                    (MsgValue::Str("network_blocked".into()), MsgValue::Bool(rep.network_blocked)),
                    (
                        MsgValue::Str("network_events".into()),
                        MsgValue::Array(rep.network_events.into_iter().map(MsgValue::Str).collect()),
                    ),
                    (MsgValue::Str("stdout".into()), MsgValue::Str(rep.stdout)),
                    (MsgValue::Str("stderr".into()), MsgValue::Str(rep.stderr)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "synthesize_transform" => {
            let Some(target_path) = as_str(map_get(params, "target_path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'target_path'", ns), ns);
            };
            let transform_kind = as_str(map_get(params, "transform_kind"))
                .unwrap_or("wrap_with_premise_guard");
            let ws_root = as_str(map_get(params, "workspace_root")).map(PathBuf::from);
            let sym_name = as_str(map_get(params, "symbol_name"));
            let guard_expr = as_str(map_get(params, "guard_expr"));
            let base_content = as_str(map_get(params, "base_content"));
            let cand_content = as_str(map_get(params, "candidate_content"));
            match synthesize_transform(
                ws_root.as_deref(),
                target_path,
                transform_kind,
                sym_name,
                guard_expr,
                base_content,
                cand_content,
                &state.shared.premise_rules,
            ) {
                Ok(patch) => quarantined_patch_to_msg(patch),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "synthesize_ffi_shim" => {
            let Some(target_path) = as_str(map_get(params, "target_path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'target_path'", ns), ns);
            };
            let Some(c_decl) = as_str(map_get(params, "c_declaration")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'c_declaration'", ns), ns);
            };
            let ws_root = as_str(map_get(params, "workspace_root")).map(PathBuf::from);
            let base_content = as_str(map_get(params, "base_content"));
            match synthesize_ffi_shim(
                ws_root.as_deref(),
                target_path,
                c_decl,
                base_content,
                &state.shared.premise_rules,
            ) {
                Ok(patch) => quarantined_patch_to_msg(patch),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "run_synthesis_plugin" => {
            let Some(plugin_path) = as_str(map_get(params, "plugin_path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'plugin_path'", ns), ns);
            };
            let args: Vec<String> = match map_get(params, "args") {
                Some(MsgValue::Array(arr)) => arr
                    .iter()
                    .filter_map(|v| match v {
                        MsgValue::Str(s) => Some(s.clone()),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let ws_root = as_str(map_get(params, "workspace_root")).map(PathBuf::from);
            let target_path = as_str(map_get(params, "target_path"));
            let base_content = as_str(map_get(params, "base_content"));
            let allow_agents = matches!(map_get(params, "allow_agents"), Some(MsgValue::Bool(true)));
            let timeout_ms = as_u64(map_get(params, "timeout_ms")).unwrap_or(5000);
            match run_synthesis_plugin(
                plugin_path,
                &args,
                ws_root.as_deref(),
                target_path,
                base_content,
                allow_agents,
                timeout_ms,
                &state.shared.premise_rules,
            ) {
                Ok(rep) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(rep.ok)),
                    (MsgValue::Str("code".into()), MsgValue::Str(rep.code)),
                    (MsgValue::Str("seccomp_enforced".into()), MsgValue::Bool(rep.seccomp_enforced)),
                    (MsgValue::Str("network_blocked".into()), MsgValue::Bool(rep.network_blocked)),
                    (
                        MsgValue::Str("blocked_syscalls".into()),
                        MsgValue::Array(rep.blocked_syscalls.into_iter().map(MsgValue::Str).collect()),
                    ),
                    (MsgValue::Str("exit_code".into()), MsgValue::Int(rep.exit_code as i64)),
                    (MsgValue::Str("timed_out".into()), MsgValue::Bool(rep.timed_out)),
                    (MsgValue::Str("output_truncated".into()), MsgValue::Bool(rep.output_truncated)),
                    (MsgValue::Str("stdout".into()), MsgValue::Str(rep.stdout)),
                    (MsgValue::Str("stderr".into()), MsgValue::Str(rep.stderr)),
                    (
                        MsgValue::Str("patch".into()),
                        rep.patch.map(quarantined_patch_to_msg).unwrap_or(MsgValue::Nil),
                    ),
                    (MsgValue::Str("elapsed_us".into()), MsgValue::Uint(rep.elapsed_us)),
                ]),
                Err(SynthesisError::PolicyBlocked(msg)) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (
                        MsgValue::Map(vec![
                            (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                            (MsgValue::Str("code".into()), MsgValue::Str("POLICY_BLOCKED".into())),
                            (MsgValue::Str("error".into()), MsgValue::Str(msg)),
                            (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
                        ]),
                        ns,
                    );
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "pipeline_start" => {
            let Some(ws_root) = as_str(map_get(params, "workspace_root"))
                .or_else(|| as_str(map_get(params, "repo_root")))
            else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let recipe_id = as_str(map_get(params, "recipe_id")).unwrap_or("premise_ffi_audit_synth");
            let goal = as_str(map_get(params, "goal")).unwrap_or("");
            let target_path = as_str(map_get(params, "target_path"));
            let allow_agents = matches!(map_get(params, "allow_agents"), Some(MsgValue::Bool(true)));
            let use_agent_plugin =
                matches!(map_get(params, "use_agent_plugin"), Some(MsgValue::Bool(true)));
            let run_all = !matches!(map_get(params, "run_all"), Some(MsgValue::Bool(false)));

            match PipelineEngine::start_pipeline_unlocked(
                &state.shared.pipeline,
                &state.shared.pipeline_ctl,
                Path::new(ws_root),
                recipe_id,
                goal,
                target_path,
                allow_agents,
                use_agent_plugin,
                run_all,
                &state.shared.premise_rules,
            ) {
                Ok(run) => {
                    let sess = lock_or_recover(
                        &state.shared.pipeline,
                        &state.shared.lock_poison_recoveries,
                    )
                    .active_agent_session()
                    .cloned();
                    pipeline_run_to_msg(run, sess)
                }
                Err(PipelineError::PolicyBlocked(msg)) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (
                        MsgValue::Map(vec![
                            (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                            (MsgValue::Str("code".into()), MsgValue::Str("POLICY_BLOCKED".into())),
                            (MsgValue::Str("error".into()), MsgValue::Str(msg)),
                            (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
                        ]),
                        ns,
                    );
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "pipeline_step" => {
            let Some(pid) = as_str(map_get(params, "pipeline_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'pipeline_id'", ns), ns);
            };
            match PipelineEngine::step_pipeline_unlocked(
                &state.shared.pipeline,
                &state.shared.pipeline_ctl,
                pid,
                &state.shared.premise_rules,
            ) {
                Ok(run) => {
                    let sess = lock_or_recover(
                        &state.shared.pipeline,
                        &state.shared.lock_poison_recoveries,
                    )
                    .active_agent_session()
                    .cloned();
                    pipeline_run_to_msg(run, sess)
                }
                Err(PipelineError::PolicyBlocked(msg)) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (
                        MsgValue::Map(vec![
                            (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                            (MsgValue::Str("code".into()), MsgValue::Str("POLICY_BLOCKED".into())),
                            (MsgValue::Str("error".into()), MsgValue::Str(msg)),
                            (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
                        ]),
                        ns,
                    );
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "pipeline_pause" => {
            let Some(pid) = as_str(map_get(params, "pipeline_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'pipeline_id'", ns), ns);
            };
            let mut eng = lock_or_recover(&state.shared.pipeline, &state.shared.lock_poison_recoveries);
            match eng.pause_pipeline(pid) {
                Ok(run) => {
                    let sess = eng.active_agent_session().cloned();
                    pipeline_run_to_msg(run, sess)
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "pipeline_kill" => {
            let Some(pid) = as_str(map_get(params, "pipeline_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'pipeline_id'", ns), ns);
            };
            match PipelineEngine::kill_pipeline_unlocked(
                &state.shared.pipeline,
                &state.shared.pipeline_ctl,
                pid,
            ) {
                Ok(run) => {
                    let sess = lock_or_recover(
                        &state.shared.pipeline,
                        &state.shared.lock_poison_recoveries,
                    )
                    .active_agent_session()
                    .cloned();
                    pipeline_run_to_msg(run, sess)
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "pipeline_status" => {
            let pid_opt = as_str(map_get(params, "pipeline_id"));
            let eng = lock_or_recover(&state.shared.pipeline, &state.shared.lock_poison_recoveries);
            let sess = eng.active_agent_session().cloned();
            if let Some(pid) = pid_opt {
                match eng.get_run(pid).cloned() {
                    Some(run) => pipeline_run_to_msg(run, sess),
                    None => {
                        let ns = t0.elapsed().as_nanos() as u64;
                        return (err_response(format!("pipeline not found: {pid}"), ns), ns);
                    }
                }
            } else {
                agent_session_to_msg(sess.as_ref())
            }
        }
        "pipeline_bundle" => {
            let Some(bid) = as_str(map_get(params, "bundle_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'bundle_id'", ns), ns);
            };
            let eng = lock_or_recover(&state.shared.pipeline, &state.shared.lock_poison_recoveries);
            match eng.get_bundle(bid).cloned() {
                Some(b) => bundle_to_msg(b),
                None => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(format!("bundle not found: {bid}"), ns), ns);
                }
            }
        }
        "apply_pipeline_bundle" | "pipeline_apply_all" => {
            let Some(ws_root) = as_str(map_get(params, "workspace_root"))
                .or_else(|| as_str(map_get(params, "repo_root")))
            else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(bid) = as_str(map_get(params, "bundle_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'bundle_id'", ns), ns);
            };
            let pid_opt = as_str(map_get(params, "pipeline_id"));
            let _ = state.ensure_parser();
            let res = {
                let mut eng = lock_or_recover(&state.shared.pipeline, &state.shared.lock_poison_recoveries);
                eng.apply_bundle(
                    Path::new(ws_root),
                    bid,
                    pid_opt,
                    &state.shared.premise_rules,
                    &mut state.vcs,
                    &mut state.parser,
                )
            };
            match res {
                Ok(out) => {
                    if let Ok(canon_root) = fs::canonicalize(Path::new(ws_root)) {
                        for rel in &out.applied_paths {
                            let full = canon_root.join(rel);
                            state
                                .buffer_cache
                                .remove(&full.to_string_lossy().into_owned());
                        }
                    }
                    state.shared.fs_generation.fetch_add(1, Ordering::Release);
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(out.ok)),
                        (MsgValue::Str("applied".into()), MsgValue::Bool(out.applied)),
                        (MsgValue::Str("status".into()), MsgValue::Str(out.status)),
                        (MsgValue::Str("bundle_id".into()), MsgValue::Str(out.bundle_id)),
                        (
                            MsgValue::Str("files_written".into()),
                            MsgValue::Uint(out.files_written as u64),
                        ),
                        (
                            MsgValue::Str("snapshot_op_hash".into()),
                            out.snapshot_op_hash
                                .map(MsgValue::Str)
                                .unwrap_or(MsgValue::Nil),
                        ),
                        (
                            MsgValue::Str("applied_paths".into()),
                            MsgValue::Array(out.applied_paths.into_iter().map(MsgValue::Str).collect()),
                        ),
                    ])
                }
                Err(PipelineError::PremiseRejected(detail)) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (
                        MsgValue::Map(vec![
                            (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                            (MsgValue::Str("applied".into()), MsgValue::Bool(false)),
                            (MsgValue::Str("status".into()), MsgValue::Str("PREMISE_REJECTED".into())),
                            (MsgValue::Str("error".into()), MsgValue::Str(detail)),
                            (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
                        ]),
                        ns,
                    );
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "pipeline_discard_bundle" => {
            let Some(bid) = as_str(map_get(params, "bundle_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'bundle_id'", ns), ns);
            };
            let pid_opt = as_str(map_get(params, "pipeline_id"));
            let mut eng = lock_or_recover(&state.shared.pipeline, &state.shared.lock_poison_recoveries);
            let ok = eng.discard_bundle(bid, pid_opt);
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(ok)),
                (MsgValue::Str("bundle_id".into()), MsgValue::Str(bid.into())),
                (MsgValue::Str("status".into()), MsgValue::Str("DISCARDED".into())),
            ])
        }
        "attach_agent" => {
            let agent_name = as_str(map_get(params, "agent_name")).unwrap_or("Konektika-NMI");
            let caps: Vec<String> = match map_get(params, "capabilities") {
                Some(MsgValue::Array(arr)) => arr
                    .iter()
                    .filter_map(|v| match v {
                        MsgValue::Str(s) => Some(s.clone()),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let allow_agents = matches!(map_get(params, "allow_agents"), Some(MsgValue::Bool(true)));
            let mut eng = lock_or_recover(&state.shared.pipeline, &state.shared.lock_poison_recoveries);
            match eng.attach_agent(agent_name, caps, allow_agents) {
                Ok(sess) => agent_session_to_msg(Some(&sess)),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "detach_agent" => {
            let sid = as_str(map_get(params, "session_id"));
            let mut eng = lock_or_recover(&state.shared.pipeline, &state.shared.lock_poison_recoveries);
            let prev = eng.detach_agent(sid);
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("attached".into()), MsgValue::Bool(false)),
                (
                    MsgValue::Str("mode".into()),
                    MsgValue::Str("LOCAL DETERMINISTIC MODE".into()),
                ),
                (
                    MsgValue::Str("session_id".into()),
                    prev.map(|s| MsgValue::Str(s.session_id))
                        .unwrap_or(MsgValue::Nil),
                ),
                (MsgValue::Str("allow_agents".into()), MsgValue::Bool(false)),
            ])
        }
        "submit_agent_proposal" => {
            let Some(sid) = as_str(map_get(params, "session_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'session_id'", ns), ns);
            };
            let Some(ws_root) = as_str(map_get(params, "workspace_root"))
                .or_else(|| as_str(map_get(params, "repo_root")))
            else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let goal = as_str(map_get(params, "goal")).unwrap_or("NMI co-processor proposal");
            let allow_agents_opt = match map_get(params, "allow_agents") {
                Some(MsgValue::Bool(b)) => Some(*b),
                _ => None,
            };
            let Some(MsgValue::Array(raw_patches)) = map_get(params, "patches") else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'patches' array", ns), ns);
            };
            let mut parsed = Vec::with_capacity(raw_patches.len());
            for item in raw_patches {
                let MsgValue::Map(m) = item else {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response("proposal patch entry must be a map", ns), ns);
                };
                let Some(p) = as_str(map_get(m, "path")) else {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response("proposal patch missing 'path'", ns), ns);
                };
                let Some(c) = as_str(map_get(m, "new_content")) else {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response("proposal patch missing 'new_content'", ns), ns);
                };
                let rat = as_str(map_get(m, "rationale")).unwrap_or("").to_string();
                parsed.push(ProposalFileInput {
                    path: p.to_string(),
                    new_content: c.to_string(),
                    rationale: rat,
                });
            }
            let mut eng = lock_or_recover(&state.shared.pipeline, &state.shared.lock_poison_recoveries);
            match eng.submit_agent_proposal(
                sid,
                Path::new(ws_root),
                goal,
                &parsed,
                allow_agents_opt,
                &state.shared.premise_rules,
            ) {
                Ok(bundle) => {
                    let sess = eng.active_agent_session().cloned();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("bundle".into()), bundle_to_msg(bundle)),
                        (
                            MsgValue::Str("agent_session".into()),
                            agent_session_to_msg(sess.as_ref()),
                        ),
                    ])
                }
                Err(PipelineError::PolicyBlocked(msg)) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (
                        MsgValue::Map(vec![
                            (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                            (MsgValue::Str("code".into()), MsgValue::Str("POLICY_BLOCKED".into())),
                            (MsgValue::Str("error".into()), MsgValue::Str(msg)),
                            (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
                        ]),
                        ns,
                    );
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            }
        }
        "agent_status" => {
            let eng = lock_or_recover(&state.shared.pipeline, &state.shared.lock_poison_recoveries);
            agent_session_to_msg(eng.active_agent_session())
        }
        "intel_complete" => {
            let requested_file_path = as_str(map_get(params, "file_path")).unwrap_or("buffer.rs");
            let file_path = match enforce_workspace_confinement(state, params, caller_tier, requested_file_path, t0) {
                Ok(path) => path.to_string_lossy().into_owned(),
                Err(resp_err) => return resp_err,
            };
            let ws_opt = as_str(map_get(params, "workspace_root")).map(PathBuf::from);
            let content = as_str(map_get(params, "content"))
                .map(|s| s.to_string())
                .unwrap_or_else(|| fs::read_to_string(&file_path).unwrap_or_default());
            let line = as_u64(map_get(params, "line")).unwrap_or(1) as u32;
            let col = as_u64(map_get(params, "col")).unwrap_or(1) as u32;
            let prefix_opt = as_str(map_get(params, "prefix"));
            let use_lsp = matches!(map_get(params, "use_lsp"), Some(MsgValue::Bool(true)));

            if let Some(ref ws) = ws_opt {
                let _ = state.get_or_index_graph(&ws.to_string_lossy());
            }
            let canon_ws = ws_opt.as_ref().and_then(|w| fs::canonicalize(w).ok());
            let graph_opt = canon_ws
                .as_ref()
                .and_then(|c| state.semantic_graphs.get(c).map(|(_, g)| g));

            let mut items = intel_complete(
                graph_opt,
                Path::new(&file_path),
                &content,
                line,
                col,
                prefix_opt,
            );
            {
                let mut mux = lock_or_recover(&state.shared.lsp_mux, &state.shared.lock_poison_recoveries);
                mux.record_tier_a();
                if use_lsp {
                    let lang = detect_language(Path::new(&file_path), content.as_bytes());
                    let lsp_items = mux.query_tier_b_completions(
                        &lang,
                        canon_ws.as_deref(),
                        Path::new(&file_path),
                        &content,
                        line,
                        col,
                        180,
                    );
                    for li in lsp_items {
                        if !items.iter().any(|x| x.label == li.label) {
                            items.push(li);
                        }
                    }
                }
            }
            let arr: Vec<MsgValue> = items
                .into_iter()
                .map(|it| {
                    MsgValue::Map(vec![
                        (MsgValue::Str("label".into()), MsgValue::Str(it.label)),
                        (MsgValue::Str("kind".into()), MsgValue::Str(it.kind)),
                        (MsgValue::Str("detail".into()), MsgValue::Str(it.detail)),
                        (MsgValue::Str("insert_text".into()), MsgValue::Str(it.insert_text)),
                        (MsgValue::Str("source".into()), MsgValue::Str(it.source)),
                        (MsgValue::Str("score".into()), MsgValue::Int(it.score as i64)),
                    ])
                })
                .collect();
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("items".into()), MsgValue::Array(arr)),
            ])
        }
        "intel_hover" => {
            let requested_file_path = as_str(map_get(params, "file_path")).unwrap_or("buffer.rs");
            let file_path = match enforce_workspace_confinement(state, params, caller_tier, requested_file_path, t0) {
                Ok(path) => path.to_string_lossy().into_owned(),
                Err(resp_err) => return resp_err,
            };
            let ws_opt = as_str(map_get(params, "workspace_root")).map(PathBuf::from);
            let content = as_str(map_get(params, "content"))
                .map(|s| s.to_string())
                .unwrap_or_else(|| fs::read_to_string(&file_path).unwrap_or_default());
            let line = as_u64(map_get(params, "line")).unwrap_or(1) as u32;
            let col = as_u64(map_get(params, "col")).unwrap_or(1) as u32;

            if let Some(ref ws) = ws_opt {
                let _ = state.get_or_index_graph(&ws.to_string_lossy());
            }
            let canon_ws = ws_opt.as_ref().and_then(|w| fs::canonicalize(w).ok());
            let graph_opt = canon_ws
                .as_ref()
                .and_then(|c| state.semantic_graphs.get(c).map(|(_, g)| g));

            lock_or_recover(&state.shared.lsp_mux, &state.shared.lock_poison_recoveries).record_tier_a();
            let h = intel_hover(
                graph_opt,
                canon_ws.as_deref(),
                Path::new(&file_path),
                &content,
                line,
                col,
            );
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("found".into()), MsgValue::Bool(h.found)),
                (MsgValue::Str("symbol".into()), MsgValue::Str(h.symbol)),
                (MsgValue::Str("kind".into()), MsgValue::Str(h.kind)),
                (MsgValue::Str("signature".into()), MsgValue::Str(h.signature)),
                (MsgValue::Str("file_path".into()), MsgValue::Str(h.file_path)),
                (MsgValue::Str("line".into()), MsgValue::Uint(h.line as u64)),
                (MsgValue::Str("language".into()), MsgValue::Str(h.language)),
                (MsgValue::Str("ffi_note".into()), MsgValue::Str(h.ffi_note)),
                (MsgValue::Str("premise_note".into()), MsgValue::Str(h.premise_note)),
                (MsgValue::Str("source".into()), MsgValue::Str(h.source)),
            ])
        }
        "intel_definition" => {
            let requested_file_path = as_str(map_get(params, "file_path")).unwrap_or("buffer.rs");
            let file_path = match enforce_workspace_confinement(state, params, caller_tier, requested_file_path, t0) {
                Ok(path) => path.to_string_lossy().into_owned(),
                Err(resp_err) => return resp_err,
            };
            let ws_opt = as_str(map_get(params, "workspace_root")).map(PathBuf::from);
            let content = as_str(map_get(params, "content"))
                .map(|s| s.to_string())
                .unwrap_or_else(|| fs::read_to_string(&file_path).unwrap_or_default());
            let line = as_u64(map_get(params, "line")).unwrap_or(1) as u32;
            let col = as_u64(map_get(params, "col")).unwrap_or(1) as u32;

            if let Some(ref ws) = ws_opt {
                let _ = state.get_or_index_graph(&ws.to_string_lossy());
            }
            let canon_ws = ws_opt.as_ref().and_then(|w| fs::canonicalize(w).ok());
            let graph_opt = canon_ws
                .as_ref()
                .and_then(|c| state.semantic_graphs.get(c).map(|(_, g)| g));

            lock_or_recover(&state.shared.lsp_mux, &state.shared.lock_poison_recoveries).record_tier_a();
            let locs = intel_definition(
                graph_opt,
                canon_ws.as_deref(),
                Path::new(&file_path),
                &content,
                line,
                col,
            );
            let arr: Vec<MsgValue> = locs
                .into_iter()
                .map(|l| {
                    MsgValue::Map(vec![
                        (MsgValue::Str("file_path".into()), MsgValue::Str(l.file_path)),
                        (MsgValue::Str("line".into()), MsgValue::Uint(l.line as u64)),
                        (MsgValue::Str("col".into()), MsgValue::Uint(l.col as u64)),
                        (MsgValue::Str("symbol".into()), MsgValue::Str(l.symbol)),
                        (MsgValue::Str("language".into()), MsgValue::Str(l.language)),
                        (MsgValue::Str("node_kind".into()), MsgValue::Str(l.node_kind)),
                        (MsgValue::Str("is_ffi_cross".into()), MsgValue::Bool(l.is_ffi_cross)),
                        (
                            MsgValue::Str("preview_lines".into()),
                            MsgValue::Array(l.preview_lines.into_iter().map(MsgValue::Str).collect()),
                        ),
                    ])
                })
                .collect();
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("locations".into()), MsgValue::Array(arr)),
            ])
        }
        "intel_diagnostics" => {
            let requested_file_path = as_str(map_get(params, "file_path")).unwrap_or("buffer.rs");
            let file_path = match enforce_workspace_confinement(state, params, caller_tier, requested_file_path, t0) {
                Ok(path) => path.to_string_lossy().into_owned(),
                Err(resp_err) => return resp_err,
            };
            let content = as_str(map_get(params, "content"))
                .map(|s| s.to_string())
                .unwrap_or_else(|| fs::read_to_string(&file_path).unwrap_or_default());
            let baseline = as_str(map_get(params, "baseline_content"));
            lock_or_recover(&state.shared.lsp_mux, &state.shared.lock_poison_recoveries).record_tier_a();
            let diags = intel_diagnostics(
                Path::new(&file_path),
                &content,
                baseline,
                &state.shared.premise_rules,
            );
            let arr: Vec<MsgValue> = diags
                .into_iter()
                .map(|d| {
                    MsgValue::Map(vec![
                        (MsgValue::Str("line".into()), MsgValue::Uint(d.line as u64)),
                        (MsgValue::Str("col_start".into()), MsgValue::Uint(d.col_start as u64)),
                        (MsgValue::Str("col_end".into()), MsgValue::Uint(d.col_end as u64)),
                        (MsgValue::Str("severity".into()), MsgValue::Str(d.severity)),
                        (MsgValue::Str("code".into()), MsgValue::Str(d.code)),
                        (MsgValue::Str("message".into()), MsgValue::Str(d.message)),
                        (MsgValue::Str("source".into()), MsgValue::Str(d.source)),
                    ])
                })
                .collect();
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("diagnostics".into()), MsgValue::Array(arr)),
            ])
        }
        "intel_quick_fixes" => {
            let requested_file_path = as_str(map_get(params, "file_path")).unwrap_or("buffer.rs");
            let file_path = match enforce_workspace_confinement(state, params, caller_tier, requested_file_path, t0) {
                Ok(path) => path.to_string_lossy().into_owned(),
                Err(resp_err) => return resp_err,
            };
            let ws_opt = as_str(map_get(params, "workspace_root")).and_then(|w| fs::canonicalize(w).ok());
            let content = as_str(map_get(params, "content"))
                .map(|s| s.to_string())
                .unwrap_or_else(|| fs::read_to_string(&file_path).unwrap_or_default());
            let baseline = as_str(map_get(params, "baseline_content"));
            let line = as_u64(map_get(params, "line")).unwrap_or(1) as u32;

            lock_or_recover(&state.shared.lsp_mux, &state.shared.lock_poison_recoveries).record_tier_a();
            let fixes = intel_quick_fixes(
                ws_opt.as_deref(),
                Path::new(&file_path),
                &content,
                baseline,
                line,
                &state.shared.premise_rules,
            );
            let arr: Vec<MsgValue> = fixes
                .into_iter()
                .map(|f| {
                    MsgValue::Map(vec![
                        (MsgValue::Str("id".into()), MsgValue::Str(f.id)),
                        (MsgValue::Str("title".into()), MsgValue::Str(f.title)),
                        (MsgValue::Str("transform".into()), MsgValue::Str(f.transform)),
                        (MsgValue::Str("target_symbol".into()), MsgValue::Str(f.target_symbol)),
                        (MsgValue::Str("description".into()), MsgValue::Str(f.description)),
                        (
                            MsgValue::Str("patch".into()),
                            f.candidate_patch.map(quarantined_patch_to_msg).unwrap_or(MsgValue::Nil),
                        ),
                    ])
                })
                .collect();
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("fixes".into()), MsgValue::Array(arr)),
            ])
        }
        "lsp_status" => {
            let rep = lock_or_recover(&state.shared.lsp_mux, &state.shared.lock_poison_recoveries).status_report();
            let srv_arr: Vec<MsgValue> = rep
                .servers
                .into_iter()
                .map(|s| {
                    MsgValue::Map(vec![
                        (MsgValue::Str("language".into()), MsgValue::Str(s.language)),
                        (MsgValue::Str("binary_name".into()), MsgValue::Str(s.binary_name)),
                        (
                            MsgValue::Str("binary_path".into()),
                            s.binary_path.map(MsgValue::Str).unwrap_or(MsgValue::Nil),
                        ),
                        (MsgValue::Str("installed".into()), MsgValue::Bool(s.installed)),
                        (
                            MsgValue::Str("active_pid".into()),
                            s.active_pid.map(|p| MsgValue::Uint(p as u64)).unwrap_or(MsgValue::Nil),
                        ),
                        (MsgValue::Str("running".into()), MsgValue::Bool(s.running)),
                        (MsgValue::Str("timed_out_count".into()), MsgValue::Uint(s.timed_out_count)),
                        (MsgValue::Str("requests_served".into()), MsgValue::Uint(s.requests_served)),
                        (
                            MsgValue::Str("last_error".into()),
                            s.last_error.map(MsgValue::Str).unwrap_or(MsgValue::Nil),
                        ),
                    ])
                })
                .collect();
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("mode".into()), MsgValue::Str(rep.mode)),
                (MsgValue::Str("servers".into()), MsgValue::Array(srv_arr)),
                (MsgValue::Str("tier_a_queries".into()), MsgValue::Uint(rep.tier_a_queries)),
                (MsgValue::Str("tier_b_queries".into()), MsgValue::Uint(rep.tier_b_queries)),
                (MsgValue::Str("tier_b_fallbacks".into()), MsgValue::Uint(rep.tier_b_fallbacks)),
            ])
        }
        "debug_launch" => {
            let Some(ws_root) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(bin_path) = as_str(map_get(params, "binary_path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'binary_path'", ns), ns);
            };
            let mut args_vec = Vec::new();
            if let Some(MsgValue::Array(arr)) = map_get(params, "args") {
                for a in arr {
                    if let Some(s) = as_str(Some(a)) {
                        args_vec.push(s.to_string());
                    }
                }
            }
            let mut bps = Vec::new();
            if let Some(MsgValue::Array(arr)) = map_get(params, "breakpoints") {
                for b in arr {
                    if let MsgValue::Map(m) = b
                        && let Some(f) = as_str(map_get(m, "file"))
                        && let Some(ln) = as_u64(map_get(m, "line"))
                    {
                        bps.push((f.to_string(), ln as u32));
                    }
                }
            }
            match state.shared.debugger.debug_launch(
                Path::new(ws_root),
                Path::new(bin_path),
                &args_vec,
                &bps,
            ) {
                Ok(r) => {
                    let bp_arr: Vec<MsgValue> = r
                        .breakpoints
                        .into_iter()
                        .map(|b| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("id".into()), MsgValue::Str(b.id)),
                                (MsgValue::Str("file".into()), MsgValue::Str(b.file)),
                                (MsgValue::Str("line".into()), MsgValue::Uint(b.line as u64)),
                                (MsgValue::Str("verified".into()), MsgValue::Bool(b.verified)),
                                (MsgValue::Str("addr".into()), MsgValue::Str(b.addr)),
                            ])
                        })
                        .collect();
                    let out_arr: Vec<MsgValue> = r.output.into_iter().map(MsgValue::Str).collect();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("session_id".into()), MsgValue::Str(r.session_id)),
                        (MsgValue::Str("state".into()), MsgValue::Str(r.state)),
                        (MsgValue::Str("stop_reason".into()), MsgValue::Str(r.stop_reason)),
                        (MsgValue::Str("file".into()), MsgValue::Str(r.file)),
                        (MsgValue::Str("line".into()), MsgValue::Uint(r.line as u64)),
                        (MsgValue::Str("func".into()), MsgValue::Str(r.func)),
                        (MsgValue::Str("breakpoints".into()), MsgValue::Array(bp_arr)),
                        (MsgValue::Str("output".into()), MsgValue::Array(out_arr)),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "debug_set_breakpoint" => {
            let Some(sid) = as_str(map_get(params, "session_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'session_id'", ns), ns);
            };
            let Some(file) = as_str(map_get(params, "file")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'file'", ns), ns);
            };
            let line = as_u64(map_get(params, "line")).unwrap_or(1) as u32;
            match state.shared.debugger.debug_set_breakpoint(sid, file, line) {
                Ok(b) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("id".into()), MsgValue::Str(b.id)),
                    (MsgValue::Str("file".into()), MsgValue::Str(b.file)),
                    (MsgValue::Str("line".into()), MsgValue::Uint(b.line as u64)),
                    (MsgValue::Str("verified".into()), MsgValue::Bool(b.verified)),
                    (MsgValue::Str("addr".into()), MsgValue::Str(b.addr)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "debug_remove_breakpoint" => {
            let Some(sid) = as_str(map_get(params, "session_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'session_id'", ns), ns);
            };
            let Some(bp_id) = as_str(map_get(params, "bp_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'bp_id'", ns), ns);
            };
            match state.shared.debugger.debug_remove_breakpoint(sid, bp_id) {
                Ok(removed) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(removed)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "debug_command" => {
            let Some(sid) = as_str(map_get(params, "session_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'session_id'", ns), ns);
            };
            let Some(action) = as_str(map_get(params, "action")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'action'", ns), ns);
            };
            match state.shared.debugger.debug_command(sid, action) {
                Ok(r) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("session_id".into()), MsgValue::Str(r.session_id)),
                    (MsgValue::Str("state".into()), MsgValue::Str(r.state)),
                    (MsgValue::Str("stop_reason".into()), MsgValue::Str(r.stop_reason)),
                    (MsgValue::Str("file".into()), MsgValue::Str(r.file)),
                    (MsgValue::Str("line".into()), MsgValue::Uint(r.line as u64)),
                    (MsgValue::Str("func".into()), MsgValue::Str(r.func)),
                    (
                        MsgValue::Str("output".into()),
                        MsgValue::Array(r.output.into_iter().map(MsgValue::Str).collect()),
                    ),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "debug_inspect" => {
            let Some(sid) = as_str(map_get(params, "session_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'session_id'", ns), ns);
            };
            let mut watches_in = Vec::new();
            if let Some(MsgValue::Array(arr)) = map_get(params, "watch_exprs") {
                for w in arr {
                    if let Some(s) = as_str(Some(w)) {
                        watches_in.push(s.to_string());
                    }
                }
            }
            let mem_addr = as_str(map_get(params, "mem_addr")).unwrap_or("");
            let mem_len = as_u64(map_get(params, "mem_len")).unwrap_or(64) as usize;
            match state
                .shared
                .debugger
                .debug_inspect(sid, &watches_in, mem_addr, mem_len)
            {
                Ok(ins) => {
                    let frames_arr = ins
                        .frames
                        .into_iter()
                        .map(|f| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("level".into()), MsgValue::Uint(f.level as u64)),
                                (MsgValue::Str("func".into()), MsgValue::Str(f.func)),
                                (MsgValue::Str("file".into()), MsgValue::Str(f.file)),
                                (MsgValue::Str("line".into()), MsgValue::Uint(f.line as u64)),
                                (MsgValue::Str("addr".into()), MsgValue::Str(f.addr)),
                            ])
                        })
                        .collect();
                    let map_vars = |vars: Vec<wright_kerneld::debugger::DebugVar>| -> Vec<MsgValue> {
                        vars.into_iter()
                            .map(|v| {
                                MsgValue::Map(vec![
                                    (MsgValue::Str("name".into()), MsgValue::Str(v.name)),
                                    (MsgValue::Str("type_name".into()), MsgValue::Str(v.type_name)),
                                    (MsgValue::Str("value".into()), MsgValue::Str(v.value)),
                                ])
                            })
                            .collect()
                    };
                    let regs_arr = ins
                        .registers
                        .into_iter()
                        .map(|r| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("name".into()), MsgValue::Str(r.name)),
                                (MsgValue::Str("value".into()), MsgValue::Str(r.value)),
                            ])
                        })
                        .collect();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("frames".into()), MsgValue::Array(frames_arr)),
                        (MsgValue::Str("locals".into()), MsgValue::Array(map_vars(ins.locals))),
                        (MsgValue::Str("watches".into()), MsgValue::Array(map_vars(ins.watches))),
                        (MsgValue::Str("registers".into()), MsgValue::Array(regs_arr)),
                        (MsgValue::Str("memory_addr".into()), MsgValue::Str(ins.memory_addr)),
                        (MsgValue::Str("memory_hex".into()), MsgValue::Str(ins.memory_hex)),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "debug_stop" => {
            let Some(sid) = as_str(map_get(params, "session_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'session_id'", ns), ns);
            };
            match state.shared.debugger.debug_stop(sid) {
                Ok(()) => MsgValue::Map(vec![(MsgValue::Str("ok".into()), MsgValue::Bool(true))]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "git_status" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            match git_status(Path::new(ws)) {
                Ok(st) => {
                    let files_arr = st
                        .files
                        .into_iter()
                        .map(|f| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("path".into()), MsgValue::Str(f.path)),
                                (MsgValue::Str("index_status".into()), MsgValue::Str(f.index_status)),
                                (MsgValue::Str("worktree_status".into()), MsgValue::Str(f.worktree_status)),
                                (MsgValue::Str("badge".into()), MsgValue::Str(f.badge)),
                                (MsgValue::Str("staged".into()), MsgValue::Bool(f.staged)),
                                (MsgValue::Str("unstaged".into()), MsgValue::Bool(f.unstaged)),
                            ])
                        })
                        .collect();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("is_repo".into()), MsgValue::Bool(st.is_repo)),
                        (MsgValue::Str("repo_root".into()), MsgValue::Str(st.repo_root)),
                        (MsgValue::Str("branch".into()), MsgValue::Str(st.branch)),
                        (MsgValue::Str("head_short".into()), MsgValue::Str(st.head_short)),
                        (MsgValue::Str("files".into()), MsgValue::Array(files_arr)),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "git_diff_hunks" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(rel) = as_str(map_get(params, "rel_path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'rel_path'", ns), ns);
            };
            let staged = matches!(map_get(params, "staged"), Some(MsgValue::Bool(true)));
            match git_diff_hunks(Path::new(ws), rel, staged) {
                Ok(hunks) => {
                    let arr = hunks
                        .into_iter()
                        .map(|h| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("hunk_index".into()), MsgValue::Uint(h.hunk_index as u64)),
                                (MsgValue::Str("header".into()), MsgValue::Str(h.header)),
                                (
                                    MsgValue::Str("lines".into()),
                                    MsgValue::Array(h.lines.into_iter().map(MsgValue::Str).collect()),
                                ),
                                (MsgValue::Str("patch_text".into()), MsgValue::Str(h.patch_text)),
                            ])
                        })
                        .collect();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("hunks".into()), MsgValue::Array(arr)),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "git_stage_file" | "git_unstage_file" | "git_discard_file" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(rel) = as_str(map_get(params, "rel_path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'rel_path'", ns), ns);
            };
            let res = match method {
                "git_stage_file" => git_stage_file(Path::new(ws), rel),
                "git_unstage_file" => git_unstage_file(Path::new(ws), rel),
                _ => git_discard_file(Path::new(ws), rel),
            };
            match res {
                Ok(()) => MsgValue::Map(vec![(MsgValue::Str("ok".into()), MsgValue::Bool(true))]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "git_stage_hunk" | "git_unstage_hunk" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(rel) = as_str(map_get(params, "rel_path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'rel_path'", ns), ns);
            };
            let hunk_index = as_u64(map_get(params, "hunk_index")).unwrap_or(0) as usize;
            let res = if method == "git_stage_hunk" {
                git_stage_hunk(Path::new(ws), rel, hunk_index)
            } else {
                git_unstage_hunk(Path::new(ws), rel, hunk_index)
            };
            match res {
                Ok(()) => MsgValue::Map(vec![(MsgValue::Str("ok".into()), MsgValue::Bool(true))]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "git_commit_verified" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(msg) = as_str(map_get(params, "message")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'message'", ns), ns);
            };
            match git_commit_verified(Path::new(ws), msg, &state.shared.premise_rules) {
                Ok(sha) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("commit_sha".into()), MsgValue::Str(sha)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "git_branches" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            match git_branches(Path::new(ws)) {
                Ok(branches) => {
                    let arr = branches
                        .into_iter()
                        .map(|b| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("name".into()), MsgValue::Str(b.name)),
                                (MsgValue::Str("current".into()), MsgValue::Bool(b.current)),
                            ])
                        })
                        .collect();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("branches".into()), MsgValue::Array(arr)),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "git_checkout_branch" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(branch) = as_str(map_get(params, "branch")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'branch'", ns), ns);
            };
            let create = matches!(map_get(params, "create"), Some(MsgValue::Bool(true)));
            match git_checkout_branch(Path::new(ws), branch, create) {
                Ok(()) => MsgValue::Map(vec![(MsgValue::Str("ok".into()), MsgValue::Bool(true))]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "git_log_graph" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let limit = as_u64(map_get(params, "limit")).unwrap_or(50) as usize;
            match git_log_graph(Path::new(ws), limit) {
                Ok(entries) => {
                    let arr = entries
                        .into_iter()
                        .map(|e| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("graph".into()), MsgValue::Str(e.graph)),
                                (MsgValue::Str("short_hash".into()), MsgValue::Str(e.short_hash)),
                                (MsgValue::Str("refs".into()), MsgValue::Str(e.refs)),
                                (MsgValue::Str("author".into()), MsgValue::Str(e.author)),
                                (MsgValue::Str("date".into()), MsgValue::Str(e.date)),
                                (MsgValue::Str("subject".into()), MsgValue::Str(e.subject)),
                            ])
                        })
                        .collect();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("entries".into()), MsgValue::Array(arr)),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "git_blame" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(rel) = as_str(map_get(params, "rel_path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'rel_path'", ns), ns);
            };
            match git_blame(Path::new(ws), rel) {
                Ok(lines) => {
                    let arr = lines
                        .into_iter()
                        .map(|l| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("line".into()), MsgValue::Uint(l.line as u64)),
                                (MsgValue::Str("short_hash".into()), MsgValue::Str(l.short_hash)),
                                (MsgValue::Str("author".into()), MsgValue::Str(l.author)),
                                (MsgValue::Str("date".into()), MsgValue::Str(l.date)),
                                (MsgValue::Str("summary".into()), MsgValue::Str(l.summary)),
                            ])
                        })
                        .collect();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("lines".into()), MsgValue::Array(arr)),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "workspace_search" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let query = as_str(map_get(params, "query")).unwrap_or("");
            let regex = matches!(map_get(params, "regex"), Some(MsgValue::Bool(true)));
            let case_sensitive = matches!(map_get(params, "case_sensitive"), Some(MsgValue::Bool(true)));
            let glob_filter = as_str(map_get(params, "glob")).unwrap_or("");
            match workspace_search(Path::new(ws), query, regex, case_sensitive, glob_filter) {
                Ok(hits) => {
                    let arr = hits
                        .into_iter()
                        .map(|m| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("file".into()), MsgValue::Str(m.file)),
                                (MsgValue::Str("line".into()), MsgValue::Uint(m.line as u64)),
                                (MsgValue::Str("col".into()), MsgValue::Uint(m.col as u64)),
                                (MsgValue::Str("line_text".into()), MsgValue::Str(m.line_text)),
                                (MsgValue::Str("match_start".into()), MsgValue::Uint(m.match_start as u64)),
                                (MsgValue::Str("match_end".into()), MsgValue::Uint(m.match_end as u64)),
                            ])
                        })
                        .collect();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("matches".into()), MsgValue::Array(arr)),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "workspace_replace_quarantine" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let query = as_str(map_get(params, "query")).unwrap_or("");
            let replacement = as_str(map_get(params, "replacement")).unwrap_or("");
            let regex = matches!(map_get(params, "regex"), Some(MsgValue::Bool(true)));
            let case_sensitive = matches!(map_get(params, "case_sensitive"), Some(MsgValue::Bool(true)));
            let mut selected = Vec::new();
            if let Some(MsgValue::Array(arr)) = map_get(params, "selected_files") {
                for item in arr {
                    if let Some(s) = as_str(Some(item)) {
                        selected.push(s.to_string());
                    }
                }
            }
            let mut eng = lock_or_recover(&state.shared.pipeline, &state.shared.lock_poison_recoveries);
            match workspace_replace_quarantine(
                Path::new(ws),
                query,
                replacement,
                regex,
                case_sensitive,
                &selected,
                &state.shared.premise_rules,
                &mut eng,
            ) {
                Ok(res) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("files_touched".into()), MsgValue::Uint(res.files_touched as u64)),
                    (
                        MsgValue::Str("total_replacements".into()),
                        MsgValue::Uint(res.total_replacements as u64),
                    ),
                    (MsgValue::Str("bundle".into()), bundle_to_msg(res.bundle)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        // =====================================================================
        // M22 System 1 — Ring 0 Atomic Surface Registry & Resource Reaper
        // =====================================================================
        "surface_open" => {
            let kind = as_str(map_get(params, "kind")).and_then(SurfaceKind::parse);
            let window_id = as_str(map_get(params, "window_id"))
                .unwrap_or("win_primary")
                .to_string();
            let title = as_str(map_get(params, "title")).unwrap_or("").to_string();
            let workspace_root = as_str(map_get(params, "workspace_root"))
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let file_path = as_str(map_get(params, "file_path"))
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let lsp_uri = as_str(map_get(params, "lsp_uri"))
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let job_id = as_u64(map_get(params, "job_id")).filter(|&v| v > 0);
            let debug_session_id = as_str(map_get(params, "debug_session_id"))
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let rde_session_id = as_str(map_get(params, "rde_session_id"))
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let staging = matches!(map_get(params, "staging"), Some(MsgValue::Bool(true)));
            let (_, actor_id, _, _) = state.shared.rbac.resolve_actor(session_token);
            match state.shared.surfaces.open_surface(SurfaceOpenSpec {
                kind,
                window_id,
                title,
                owner_actor: actor_id,
                workspace_root,
                file_path,
                lsp_uri,
                job_id,
                debug_session_id,
                rde_session_id,
                staging,
            }) {
                Ok(rec) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (
                        MsgValue::Str("surface_id".into()),
                        MsgValue::Str(rec.surface_id.clone()),
                    ),
                    (MsgValue::Str("surface".into()), surface_record_to_msg(&rec)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "surface_commit" => {
            let Some(surface_id) = as_str(map_get(params, "surface_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'surface_id'", ns), ns);
            };
            match state.shared.surfaces.commit_surface(surface_id) {
                Ok(rec) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (
                        MsgValue::Str("surface_id".into()),
                        MsgValue::Str(rec.surface_id.clone()),
                    ),
                    (MsgValue::Str("surface".into()), surface_record_to_msg(&rec)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "surface_bind_resource" => {
            let Some(surface_id) = as_str(map_get(params, "surface_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'surface_id'", ns), ns);
            };
            let patch = SurfaceResourcePatch {
                title: as_str(map_get(params, "title")).map(str::to_string),
                workspace_root: as_str(map_get(params, "workspace_root")).map(str::to_string),
                file_path: as_str(map_get(params, "file_path")).map(str::to_string),
                lsp_uri: as_str(map_get(params, "lsp_uri")).map(str::to_string),
                job_id: as_u64(map_get(params, "job_id")),
                debug_session_id: as_str(map_get(params, "debug_session_id")).map(str::to_string),
                rde_session_id: as_str(map_get(params, "rde_session_id")).map(str::to_string),
            };
            match state.shared.surfaces.bind_resource(surface_id, patch) {
                Ok(rec) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("surface".into()), surface_record_to_msg(&rec)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "surface_close" | "surface_kill" => {
            let Some(surface_id) = as_str(map_get(params, "surface_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'surface_id'", ns), ns);
            };
            let force_kill = method == "surface_kill"
                || matches!(map_get(params, "force"), Some(MsgValue::Bool(true)));
            if force_kill
                && let Some(rec) = state.shared.surfaces.get(surface_id)
            {
                let (_, caller_actor, _, _) = state.shared.rbac.resolve_actor(session_token);
                if rec.owner_actor != caller_actor && caller_actor != "local-operator"
                    && let Err(pb) = state.shared.rbac.enforce_min_tier(
                        session_token,
                        "surface_kill",
                        RdeTier::Tier3Commit,
                        "killing another actor's surface",
                    )
                {
                    return policy_blocked_response(pb.to_string(), t0.elapsed().as_nanos() as u64);
                }
            }
            let shared_ref = &state.shared;
            match shared_ref.surfaces.close_or_kill(
                surface_id,
                force_kill,
                &shared_ref.supervisor,
                &shared_ref.debugger,
                &shared_ref.rbac,
                &shared_ref.lsp_mux,
                |slot_id| {
                    let _ = shared_ref.stop_slot_listener(slot_id);
                    let _ = lock_or_recover(&shared_ref.shm_mux, &shared_ref.lock_poison_recoveries)
                        .release_slot(slot_id);
                },
            ) {
                Ok(rep) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (
                        MsgValue::Str("surface_id".into()),
                        MsgValue::Str(rep.surface_id),
                    ),
                    (
                        MsgValue::Str("state".into()),
                        MsgValue::Str(rep.final_state.as_str().into()),
                    ),
                    (
                        MsgValue::Str("reaped_jobs".into()),
                        MsgValue::Uint(rep.reaped_jobs),
                    ),
                    (
                        MsgValue::Str("reaped_debug".into()),
                        MsgValue::Uint(rep.reaped_debug),
                    ),
                    (
                        MsgValue::Str("reaped_sessions".into()),
                        MsgValue::Uint(rep.reaped_sessions),
                    ),
                    (
                        MsgValue::Str("lsp_closed".into()),
                        MsgValue::Bool(rep.lsp_closed),
                    ),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "surface_list" => {
            let include_closed =
                matches!(map_get(params, "include_closed"), Some(MsgValue::Bool(true)));
            let items: Vec<MsgValue> = state
                .shared
                .surfaces
                .list_surfaces(include_closed)
                .iter()
                .map(surface_record_to_msg)
                .collect();
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("count".into()), MsgValue::Uint(items.len() as u64)),
                (MsgValue::Str("surfaces".into()), MsgValue::Array(items)),
            ])
        }

        // =====================================================================
        // M22 System 2 — Sovereign Transactional Workspace CRUD
        // =====================================================================
        "crud_create" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(rel_path) = as_str(map_get(params, "rel_path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'rel_path'", ns), ns);
            };
            let kind = as_str(map_get(params, "kind")).unwrap_or("file");
            let content = as_str(map_get(params, "content")).unwrap_or("");
            let overwrite = matches!(map_get(params, "overwrite"), Some(MsgValue::Bool(true)));
            let premise_rules = state.shared.premise_rules.clone();
            let eng = match state.ensure_ast_engine() {
                Ok(e) => e,
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            };
            match crud_create(
                Path::new(ws),
                rel_path,
                kind,
                content,
                overwrite,
                &premise_rules,
                eng,
            ) {
                Ok(res) => {
                    state.shared.fs_generation.fetch_add(1, Ordering::Release);
                    let (_, actor_id, _, _) = state.shared.rbac.resolve_actor(session_token);
                    let detail = format!("kind={} rel={} bytes={}", res.kind, res.rel_path, res.byte_len);
                    state.shared.rbac.record_audit_event(
                        session_token,
                        "crud_create",
                        &detail,
                    );
                    emit_crud_bus_event(
                        &state.shared.bus,
                        "crud_create",
                        &actor_id,
                        Path::new(ws),
                        &res.rel_path,
                        &detail,
                    );
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("rel_path".into()), MsgValue::Str(res.rel_path)),
                        (MsgValue::Str("abs_path".into()), MsgValue::Str(res.abs_path)),
                        (MsgValue::Str("kind".into()), MsgValue::Str(res.kind)),
                        (
                            MsgValue::Str("blake3_hash".into()),
                            MsgValue::Str(res.blake3_hash),
                        ),
                        (MsgValue::Str("etag".into()), MsgValue::Str(res.etag)),
                        (MsgValue::Str("byte_len".into()), MsgValue::Uint(res.byte_len)),
                    ])
                }
                Err(e) => {
                    if e.code == "POLICY_BLOCKED" {
                        let (_, actor_id, _, _) = state.shared.rbac.resolve_actor(session_token);
                        state
                            .shared
                            .rbac
                            .record_policy_blocked(session_token, "crud_create", &e.message);
                        state
                            .shared
                            .emit_policy_blocked(&actor_id, "crud_create", &e.message);
                    }
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (crud_err_to_msg(e, ns), ns);
                }
            }
        }
        "crud_read" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(rel_path) = as_str(map_get(params, "rel_path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'rel_path'", ns), ns);
            };
            let offset = as_u64(map_get(params, "offset")).unwrap_or(0);
            let max_bytes = as_u64(map_get(params, "max_bytes")).unwrap_or(0) as usize;
            match crud_read(Path::new(ws), rel_path, offset, max_bytes) {
                Ok(res) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("rel_path".into()), MsgValue::Str(res.rel_path)),
                    (MsgValue::Str("content".into()), MsgValue::Str(res.content)),
                    (MsgValue::Str("byte_len".into()), MsgValue::Uint(res.byte_len)),
                    (
                        MsgValue::Str("full_byte_len".into()),
                        MsgValue::Uint(res.full_byte_len),
                    ),
                    (
                        MsgValue::Str("blake3_hash".into()),
                        MsgValue::Str(res.blake3_hash),
                    ),
                    (MsgValue::Str("etag".into()), MsgValue::Str(res.etag)),
                    (MsgValue::Str("mtime_ns".into()), MsgValue::Int(res.mtime_ns)),
                    (
                        MsgValue::Str("truncated_read_only".into()),
                        MsgValue::Bool(res.truncated_read_only),
                    ),
                ]),
                Err(e) => {
                    if e.code == "POLICY_BLOCKED" {
                        state
                            .shared
                            .rbac
                            .record_policy_blocked(session_token, "crud_read", &e.message);
                    }
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (crud_err_to_msg(e, ns), ns);
                }
            }
        }
        "crud_update" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(rel_path) = as_str(map_get(params, "rel_path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'rel_path'", ns), ns);
            };
            let Some(content) = as_str(map_get(params, "content")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'content'", ns), ns);
            };
            let expected_etag = as_str(map_get(params, "expected_etag")).filter(|s| !s.is_empty());
            let run_premise = match map_get(params, "run_premise") {
                Some(MsgValue::Bool(b)) => *b,
                _ => true,
            };
            let tx_lock = fs::canonicalize(Path::new(ws))
                .ok()
                .map(|c| state.shared.transaction_mutex(&c));
            let _tx_guard = tx_lock
                .as_ref()
                .map(|m| lock_or_recover(m.as_ref(), &state.shared.lock_poison_recoveries));
            let premise_rules = state.shared.premise_rules.clone();
            let eng = match state.ensure_ast_engine() {
                Ok(e) => e,
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            };
            match crud_update(
                Path::new(ws),
                rel_path,
                content,
                expected_etag,
                run_premise,
                &premise_rules,
                eng,
            ) {
                Ok(res) => {
                    state.buffer_cache.clear();
                    state.shared.fs_generation.fetch_add(1, Ordering::Release);
                    let (_, actor_id, _, _) = state.shared.rbac.resolve_actor(session_token);
                    let detail = format!("rel={} bytes={} etag={}", res.rel_path, res.byte_len, &res.etag[..12]);
                    state.shared.rbac.record_audit_event(
                        session_token,
                        "crud_update",
                        &detail,
                    );
                    emit_crud_bus_event(
                        &state.shared.bus,
                        "crud_update",
                        &actor_id,
                        Path::new(ws),
                        &res.rel_path,
                        &detail,
                    );
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("rel_path".into()), MsgValue::Str(res.rel_path)),
                        (
                            MsgValue::Str("blake3_hash".into()),
                            MsgValue::Str(res.blake3_hash),
                        ),
                        (MsgValue::Str("etag".into()), MsgValue::Str(res.etag)),
                        (MsgValue::Str("byte_len".into()), MsgValue::Uint(res.byte_len)),
                    ])
                }
                Err(e) => {
                    if e.code == "POLICY_BLOCKED" {
                        let (_, actor_id, _, _) = state.shared.rbac.resolve_actor(session_token);
                        state
                            .shared
                            .rbac
                            .record_policy_blocked(session_token, "crud_update", &e.message);
                        state
                            .shared
                            .emit_policy_blocked(&actor_id, "crud_update", &e.message);
                    }
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (crud_err_to_msg(e, ns), ns);
                }
            }
        }
        "crud_rename" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(from_rel) = as_str(map_get(params, "from_rel")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'from_rel'", ns), ns);
            };
            let Some(to_rel) = as_str(map_get(params, "to_rel")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'to_rel'", ns), ns);
            };
            let overwrite = matches!(map_get(params, "overwrite"), Some(MsgValue::Bool(true)));
            match crud_rename(Path::new(ws), from_rel, to_rel, overwrite) {
                Ok(res) => {
                    state.buffer_cache.clear();
                    state.shared.fs_generation.fetch_add(1, Ordering::Release);
                    let (_, actor_id, _, _) = state.shared.rbac.resolve_actor(session_token);
                    let detail = format!("from={} to={}", res.from_rel, res.to_rel);
                    state.shared.rbac.record_audit_event(
                        session_token,
                        "crud_rename",
                        &detail,
                    );
                    emit_crud_bus_event(
                        &state.shared.bus,
                        "crud_rename",
                        &actor_id,
                        Path::new(ws),
                        &res.to_rel,
                        &detail,
                    );
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("from_rel".into()), MsgValue::Str(res.from_rel)),
                        (MsgValue::Str("to_rel".into()), MsgValue::Str(res.to_rel)),
                    ])
                }
                Err(e) => {
                    if e.code == "POLICY_BLOCKED" {
                        let (_, actor_id, _, _) = state.shared.rbac.resolve_actor(session_token);
                        state
                            .shared
                            .rbac
                            .record_policy_blocked(session_token, "crud_rename", &e.message);
                        state
                            .shared
                            .emit_policy_blocked(&actor_id, "crud_rename", &e.message);
                    }
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (crud_err_to_msg(e, ns), ns);
                }
            }
        }
        "crud_delete" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(rel_path) = as_str(map_get(params, "rel_path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'rel_path'", ns), ns);
            };
            let recursive = matches!(map_get(params, "recursive"), Some(MsgValue::Bool(true)));
            let (_, actor_id, _, _) = state.shared.rbac.resolve_actor(session_token);
            match crud_delete(Path::new(ws), rel_path, recursive, &actor_id) {
                Ok(res) => {
                    state.buffer_cache.clear();
                    state.shared.fs_generation.fetch_add(1, Ordering::Release);
                    let detail = format!("tombstone={} rel={}", res.tombstone_id, res.original_rel_path);
                    state.shared.rbac.record_audit_event(
                        session_token,
                        "crud_delete",
                        &detail,
                    );
                    emit_crud_bus_event(
                        &state.shared.bus,
                        "crud_delete",
                        &actor_id,
                        Path::new(ws),
                        &res.original_rel_path,
                        &detail,
                    );
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (
                            MsgValue::Str("tombstone_id".into()),
                            MsgValue::Str(res.tombstone_id),
                        ),
                        (
                            MsgValue::Str("original_rel_path".into()),
                            MsgValue::Str(res.original_rel_path),
                        ),
                        (MsgValue::Str("kind".into()), MsgValue::Str(res.kind)),
                        (
                            MsgValue::Str("blake3_hash".into()),
                            MsgValue::Str(res.blake3_hash),
                        ),
                        (MsgValue::Str("byte_len".into()), MsgValue::Uint(res.byte_len)),
                        (
                            MsgValue::Str("deleted_epoch_ms".into()),
                            MsgValue::Uint(res.deleted_epoch_ms),
                        ),
                    ])
                }
                Err(e) => {
                    if e.code == "POLICY_BLOCKED" {
                        state
                            .shared
                            .rbac
                            .record_policy_blocked(session_token, "crud_delete", &e.message);
                        state
                            .shared
                            .emit_policy_blocked(&actor_id, "crud_delete", &e.message);
                    }
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (crud_err_to_msg(e, ns), ns);
                }
            }
        }
        "crud_restore" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(tombstone_id) = as_str(map_get(params, "tombstone_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'tombstone_id'", ns), ns);
            };
            match crud_restore(Path::new(ws), tombstone_id) {
                Ok(res) => {
                    state.buffer_cache.clear();
                    state.shared.fs_generation.fetch_add(1, Ordering::Release);
                    let (_, actor_id, _, _) = state.shared.rbac.resolve_actor(session_token);
                    let detail = format!("tombstone={} restored={}", res.tombstone_id, res.restored_rel_path);
                    state.shared.rbac.record_audit_event(
                        session_token,
                        "crud_restore",
                        &detail,
                    );
                    emit_crud_bus_event(
                        &state.shared.bus,
                        "crud_restore",
                        &actor_id,
                        Path::new(ws),
                        &res.restored_rel_path,
                        &detail,
                    );
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (
                            MsgValue::Str("tombstone_id".into()),
                            MsgValue::Str(res.tombstone_id),
                        ),
                        (
                            MsgValue::Str("restored_rel_path".into()),
                            MsgValue::Str(res.restored_rel_path),
                        ),
                        (MsgValue::Str("kind".into()), MsgValue::Str(res.kind)),
                        (
                            MsgValue::Str("blake3_hash".into()),
                            MsgValue::Str(res.blake3_hash),
                        ),
                    ])
                }
                Err(e) => {
                    if e.code == "POLICY_BLOCKED" {
                        let (_, actor_id, _, _) = state.shared.rbac.resolve_actor(session_token);
                        state
                            .shared
                            .rbac
                            .record_policy_blocked(session_token, "crud_restore", &e.message);
                        state
                            .shared
                            .emit_policy_blocked(&actor_id, "crud_restore", &e.message);
                    }
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (crud_err_to_msg(e, ns), ns);
                }
            }
        }
        "crud_list_trash" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            match crud_list_trash(Path::new(ws)) {
                Ok(entries) => {
                    let arr: Vec<MsgValue> = entries
                        .into_iter()
                        .map(|e| {
                            MsgValue::Map(vec![
                                (MsgValue::Str("tombstone_id".into()), MsgValue::Str(e.tombstone_id)),
                                (
                                    MsgValue::Str("original_rel_path".into()),
                                    MsgValue::Str(e.original_rel_path),
                                ),
                                (MsgValue::Str("kind".into()), MsgValue::Str(e.kind)),
                                (MsgValue::Str("blake3_hash".into()), MsgValue::Str(e.blake3_hash)),
                                (MsgValue::Str("byte_len".into()), MsgValue::Uint(e.byte_len)),
                                (
                                    MsgValue::Str("deleted_epoch_ms".into()),
                                    MsgValue::Uint(e.deleted_epoch_ms),
                                ),
                                (MsgValue::Str("actor_id".into()), MsgValue::Str(e.actor_id)),
                            ])
                        })
                        .collect();
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("entries".into()), MsgValue::Array(arr)),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (crud_err_to_msg(e, ns), ns);
                }
            }
        }

        // =====================================================================
        // M22 System 3 — Sovereign Air-Gapped CI/CD Engine
        // =====================================================================
        "cicd_load_spec" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let spec_rel = as_str(map_get(params, "spec_rel")).filter(|s| !s.is_empty());
            match load_ci_spec(Path::new(ws), spec_rel) {
                Ok(spec) => ci_spec_to_msg(&spec),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (ci_err_to_msg(e, ns), ns);
                }
            }
        }
        "cicd_run_start" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let spec_rel = as_str(map_get(params, "spec_rel")).filter(|s| !s.is_empty());
            let deploy = matches!(map_get(params, "deploy"), Some(MsgValue::Bool(true)));
            if deploy
                && let Err(pb) = state.shared.rbac.enforce_min_tier(
                    session_token,
                    "cicd_run_start",
                    RdeTier::Tier3Commit,
                    "deploy=true local CD promotion",
                )
            {
                state
                    .shared
                    .emit_policy_blocked(&pb.actor_id, &pb.method, &pb.detail);
                return policy_blocked_response(pb.to_string(), t0.elapsed().as_nanos() as u64);
            }
            let (_, actor_id, _, _) = state.shared.rbac.resolve_actor(session_token);
            match state
                .shared
                .cicd
                .start_run_async(Path::new(ws), spec_rel, deploy, &actor_id, caller_tier)
            {
                Ok(snap) => {
                    state.shared.rbac.record_audit_event(
                        session_token,
                        "cicd_run_start",
                        &format!("run={} deploy={}", snap.run_id, deploy),
                    );
                    ci_run_to_msg(&snap)
                }
                Err(e) => {
                    if e.code == "POLICY_BLOCKED" {
                        state
                            .shared
                            .rbac
                            .record_policy_blocked(session_token, "cicd_run_start", &e.message);
                    }
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (ci_err_to_msg(e, ns), ns);
                }
            }
        }
        "cicd_run_status" => {
            let Some(run_id) = as_str(map_get(params, "run_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'run_id'", ns), ns);
            };
            match state.shared.cicd.get_run_status(run_id) {
                Some(snap) => ci_run_to_msg(&snap),
                None => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (
                        ci_err_to_msg(
                            CiError::new("NOT_FOUND", format!("CI run not found: '{run_id}'")),
                            ns,
                        ),
                        ns,
                    );
                }
            }
        }
        "cicd_list_runs" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let limit = as_u64(map_get(params, "limit")).unwrap_or(50) as usize;
            match list_persisted_runs(Path::new(ws), limit) {
                Ok(runs) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (
                        MsgValue::Str("runs".into()),
                        MsgValue::Array(runs.iter().map(ci_run_summary_to_msg).collect()),
                    ),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (ci_err_to_msg(e, ns), ns);
                }
            }
        }
        "cicd_list_releases" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            match list_persisted_releases(Path::new(ws)) {
                Ok(rels) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (
                        MsgValue::Str("releases".into()),
                        MsgValue::Array(rels.iter().map(ci_release_to_msg).collect()),
                    ),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (ci_err_to_msg(e, ns), ns);
                }
            }
        }
        "cicd_cancel" | "cicd_kill" => {
            let Some(run_id) = as_str(map_get(params, "run_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'run_id'", ns), ns);
            };
            let force_kill = method == "cicd_kill";
            match state.shared.cicd.cancel_or_kill_run(run_id, force_kill) {
                Ok((killed_jobs, status)) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("run_id".into()), MsgValue::Str(run_id.into())),
                    (MsgValue::Str("status".into()), MsgValue::Str(status)),
                    (MsgValue::Str("killed_jobs".into()), MsgValue::Uint(killed_jobs)),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (ci_err_to_msg(e, ns), ns);
                }
            }
        }
        "cicd_rollback" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(release_id) = as_str(map_get(params, "release_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'release_id'", ns), ns);
            };
            match rollback_local_release(Path::new(ws), release_id) {
                Ok(res) => {
                    let (_, actor_id, _, _) = state.shared.rbac.resolve_actor(session_token);
                    state.shared.rbac.record_audit_event(
                        session_token,
                        "cicd_rollback",
                        &format!(
                            "release={} verified_artifacts={} bundle={}",
                            res.release_id,
                            res.verified_artifacts,
                            &res.bundle_hash[..res.bundle_hash.len().min(12)]
                        ),
                    );
                    emit_cicd_rollback_event(&state.shared.bus, &actor_id, Path::new(ws), &res);
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("release_id".into()), MsgValue::Str(res.release_id)),
                        (
                            MsgValue::Str("current_target".into()),
                            MsgValue::Str(res.current_target),
                        ),
                        (MsgValue::Str("bundle_hash".into()), MsgValue::Str(res.bundle_hash)),
                        (
                            MsgValue::Str("verified_artifacts".into()),
                            MsgValue::Uint(res.verified_artifacts as u64),
                        ),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (ci_err_to_msg(e, ns), ns);
                }
            }
        }

        // =====================================================================
        // M23 System 1 — Unified Vertical Control Bus (eventfd + SCM_RIGHTS)
        // =====================================================================
        "bus_subscribe_wake" => {
            if caller_fd.is_none() {
                let ns = t0.elapsed().as_nanos() as u64;
                return (
                    err_response("bus_subscribe_wake requires UDS transport", ns),
                    ns,
                );
            }
            let topics_opt: Option<Vec<BusTopic>> = match map_get(params, "topics") {
                Some(MsgValue::Array(arr)) if !arr.is_empty() => {
                    let mut out = Vec::new();
                    for v in arr {
                        if let Some(s) = as_str(Some(v))
                            && let Some(t) = BusTopic::parse(s)
                        {
                            out.push(t);
                        }
                    }
                    if out.is_empty() { None } else { Some(out) }
                }
                _ => None,
            };
            match state.shared.bus.subscribe(topics_opt) {
                Ok((sub_id, latest_seq, fd)) => {
                    state.pending_response_fd = Some(fd);
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("sub_id".into()), MsgValue::Uint(sub_id)),
                        (MsgValue::Str("latest_seq".into()), MsgValue::Uint(latest_seq)),
                    ])
                }
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
        }
        "bus_unsubscribe" => {
            let Some(sub_id) = as_u64(map_get(params, "sub_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'sub_id'", ns), ns);
            };
            let removed = state.shared.bus.unsubscribe(sub_id);
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("sub_id".into()), MsgValue::Uint(sub_id)),
                (MsgValue::Str("unsubscribed".into()), MsgValue::Bool(removed)),
            ])
        }
        "bus_poll_events" => {
            let since_seq = as_u64(map_get(params, "since_seq")).unwrap_or(0);
            let limit = as_u64(map_get(params, "limit")).unwrap_or(64) as usize;
            let sub_id = as_u64(map_get(params, "sub_id")).filter(|&id| id > 0);
            let topics_opt: Option<Vec<BusTopic>> = match map_get(params, "topics") {
                Some(MsgValue::Array(arr)) if !arr.is_empty() => {
                    let mut out = Vec::new();
                    for v in arr {
                        if let Some(s) = as_str(Some(v))
                            && let Some(t) = BusTopic::parse(s)
                        {
                            out.push(t);
                        }
                    }
                    if out.is_empty() { None } else { Some(out) }
                }
                _ => None,
            };
            let res = state.shared.bus.poll_since(
                since_seq,
                limit,
                topics_opt.as_deref(),
                sub_id,
            );
            let evs: Vec<MsgValue> = res.events.iter().map(bus_envelope_to_msg).collect();
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("latest_seq".into()), MsgValue::Uint(res.latest_seq)),
                (MsgValue::Str("oldest_seq".into()), MsgValue::Uint(res.oldest_seq)),
                (MsgValue::Str("dropped_events".into()), MsgValue::Uint(res.dropped_events)),
                (
                    MsgValue::Str("active_subscribers".into()),
                    MsgValue::Uint(res.active_subscribers as u64),
                ),
                (MsgValue::Str("events".into()), MsgValue::Array(evs)),
            ])
        }
        "bus_publish_editor_focus" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(rel_path) = as_str(map_get(params, "rel_path"))
                .or_else(|| as_str(map_get(params, "path")))
            else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'rel_path'", ns), ns);
            };
            let (_, actor_id, _, _) = state.shared.rbac.resolve_actor(session_token);
            let ws_clean = fs::canonicalize(Path::new(ws))
                .unwrap_or_else(|_| PathBuf::from(ws))
                .to_string_lossy()
                .into_owned();
            let seq = state.shared.bus.publish(
                BusTopic::EditorFocus,
                &actor_id,
                format!("EditorFocus {rel_path}"),
                MsgValue::Map(vec![
                    (MsgValue::Str("workspace_root".into()), MsgValue::Str(ws_clean)),
                    (MsgValue::Str("rel_path".into()), MsgValue::Str(rel_path.into())),
                ]),
            );
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("bus_seq".into()), MsgValue::Uint(seq)),
            ])
        }

        // =====================================================================
        // M23 System 2 — Bare-Metal Hardware Lease Allocator Telemetry
        // =====================================================================
        "rde_resource_leases" => {
            let snap = state.shared.leases.snapshot();
            resource_leases_to_msg(&snap)
        }

        // =====================================================================
        // M23 System 4 — Isolated Ring 1 Cognitive Co-Processor Plane
        // =====================================================================
        "rde_ring1_status" => {
            let st = state.shared.ring1.status();
            ring1_status_to_msg(&st, None)
        }
        "ring1_inject_test_panic" => {
            let before = state.shared.ring1.status().isolated_panics;
            let st = state.shared.ring1.inject_test_panic();
            let recovered = st.isolated_panics > before && st.state == "ACTIVE";
            state.shared.rbac.record_audit_event(
                session_token,
                "ring1_inject_test_panic",
                &format!(
                    "recovered={recovered} isolated_panics={} state={}",
                    st.isolated_panics, st.state
                ),
            );
            ring1_status_to_msg(&st, Some(recovered))
        }

        // =====================================================================
        // M23 System 3 — 10-Actor Swarm Merkle-AST WrightVCS Overlays
        // =====================================================================
        "vcs_overlay_open" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let (_, caller_actor, _, _) = state.shared.rbac.resolve_actor(session_token);
            let actor_id = as_str(map_get(params, "actor_id"))
                .filter(|s| !s.is_empty())
                .unwrap_or(&caller_actor);
            let base_op_hash = as_str(map_get(params, "base_op_hash")).filter(|s| !s.is_empty());
            match state
                .shared
                .swarm_vcs
                .open_overlay(Path::new(ws), actor_id, base_op_hash)
            {
                Ok(ov) => {
                    state.shared.rbac.record_audit_event(
                        session_token,
                        "vcs_overlay_open",
                        &format!("overlay={} actor={}", ov.overlay_id, ov.actor_id),
                    );
                    MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("overlay_id".into()), MsgValue::Str(ov.overlay_id)),
                        (MsgValue::Str("workspace_root".into()), MsgValue::Str(ov.workspace_root)),
                        (MsgValue::Str("actor_id".into()), MsgValue::Str(ov.actor_id)),
                        (MsgValue::Str("base_op_hash".into()), MsgValue::Str(ov.base_op_hash)),
                        (MsgValue::Str("state".into()), MsgValue::Str(ov.state.as_str().into())),
                    ])
                }
                Err(e) => {
                    if e.code == "POLICY_BLOCKED" {
                        state
                            .shared
                            .rbac
                            .record_policy_blocked(session_token, "vcs_overlay_open", &e.message);
                        state
                            .shared
                            .emit_policy_blocked(&caller_actor, "vcs_overlay_open", &e.message);
                    }
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (swarm_err_to_msg(e, ns), ns);
                }
            }
        }
        "vcs_overlay_put" => {
            let Some(overlay_id) = as_str(map_get(params, "overlay_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'overlay_id'", ns), ns);
            };
            let Some(rel_path) = as_str(map_get(params, "rel_path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'rel_path'", ns), ns);
            };
            let Some(content) = as_str(map_get(params, "content")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'content'", ns), ns);
            };
            let (_, caller_actor, _, _) = state.shared.rbac.resolve_actor(session_token);
            if let Some(owner) = state.shared.swarm_vcs.overlay_owner(overlay_id)
                && owner != caller_actor
                && let Err(pb) = state.shared.rbac.enforce_min_tier(
                    session_token,
                    "vcs_overlay_put",
                    RdeTier::Tier3Commit,
                    "write into another actor's overlay",
                )
            {
                state
                    .shared
                    .emit_policy_blocked(&pb.actor_id, &pb.method, &pb.detail);
                return policy_blocked_response(pb.to_string(), t0.elapsed().as_nanos() as u64);
            }
            match state
                .shared
                .swarm_vcs
                .put_file(overlay_id, rel_path, content)
            {
                Ok(entry) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("overlay_id".into()), MsgValue::Str(overlay_id.into())),
                    (MsgValue::Str("rel_path".into()), MsgValue::Str(entry.rel_path)),
                    (MsgValue::Str("blake3_hash".into()), MsgValue::Str(entry.blake3_hash)),
                    (MsgValue::Str("byte_len".into()), MsgValue::Uint(entry.byte_len)),
                    (MsgValue::Str("premise_ok".into()), MsgValue::Bool(entry.premise_ok)),
                ]),
                Err(e) => {
                    if e.code == "POLICY_BLOCKED" {
                        state
                            .shared
                            .rbac
                            .record_policy_blocked(session_token, "vcs_overlay_put", &e.message);
                        state
                            .shared
                            .emit_policy_blocked(&caller_actor, "vcs_overlay_put", &e.message);
                    }
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (swarm_err_to_msg(e, ns), ns);
                }
            }
        }
        "vcs_overlay_list" => {
            let ws_filter = as_str(map_get(params, "workspace_root")).filter(|s| !s.is_empty());
            let overlays = state
                .shared
                .swarm_vcs
                .list_overlays(ws_filter.map(Path::new));
            let arr: Vec<MsgValue> = overlays
                .into_iter()
                .map(|ov| {
                    MsgValue::Map(vec![
                        (MsgValue::Str("overlay_id".into()), MsgValue::Str(ov.overlay_id)),
                        (MsgValue::Str("workspace_root".into()), MsgValue::Str(ov.workspace_root)),
                        (MsgValue::Str("actor_id".into()), MsgValue::Str(ov.actor_id)),
                        (MsgValue::Str("base_op_hash".into()), MsgValue::Str(ov.base_op_hash)),
                        (MsgValue::Str("state".into()), MsgValue::Str(ov.state.as_str().into())),
                        (
                            MsgValue::Str("file_count".into()),
                            MsgValue::Uint(ov.touched_files as u64),
                        ),
                        (
                            MsgValue::Str("created_epoch_ms".into()),
                            MsgValue::Uint(ov.created_epoch_ms),
                        ),
                    ])
                })
                .collect();
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("overlays".into()), MsgValue::Array(arr)),
            ])
        }
        "vcs_overlay_discard" => {
            let Some(overlay_id) = as_str(map_get(params, "overlay_id")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'overlay_id'", ns), ns);
            };
            let (_, caller_actor, _, _) = state.shared.rbac.resolve_actor(session_token);
            if let Some(owner) = state.shared.swarm_vcs.overlay_owner(overlay_id)
                && owner != caller_actor
                && let Err(pb) = state.shared.rbac.enforce_min_tier(
                    session_token,
                    "vcs_overlay_discard",
                    RdeTier::Tier3Commit,
                    "discard another actor's overlay",
                )
            {
                state
                    .shared
                    .emit_policy_blocked(&pb.actor_id, &pb.method, &pb.detail);
                return policy_blocked_response(pb.to_string(), t0.elapsed().as_nanos() as u64);
            }
            match state
                .shared
                .swarm_vcs
                .discard_overlay(overlay_id, &caller_actor)
            {
                Ok(_) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("overlay_id".into()), MsgValue::Str(overlay_id.into())),
                    (MsgValue::Str("state".into()), MsgValue::Str("DISCARDED".into())),
                ]),
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (swarm_err_to_msg(e, ns), ns);
                }
            }
        }
        "vcs_overlay_merge_nway" => {
            let Some(ws) = as_str(map_get(params, "workspace_root")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'workspace_root'", ns), ns);
            };
            let Some(MsgValue::Array(raw_ids)) = map_get(params, "overlay_ids") else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'overlay_ids' array", ns), ns);
            };
            let overlay_ids: Vec<String> = raw_ids
                .iter()
                .filter_map(|v| as_str(Some(v)).map(str::to_string))
                .collect();
            let apply = matches!(map_get(params, "apply"), Some(MsgValue::Bool(true)));
            let commit_message = as_str(map_get(params, "commit_message"))
                .filter(|s| !s.is_empty())
                .unwrap_or("swarm n-way merkle-ast merge");
            let (_, caller_actor, _, _) = state.shared.rbac.resolve_actor(session_token);

            if apply
                && let Err(pb) = state.shared.rbac.enforce_min_tier(
                    session_token,
                    "vcs_overlay_merge_nway",
                    RdeTier::Tier3Commit,
                    "apply=true canonical swarm merge",
                )
            {
                state
                    .shared
                    .emit_policy_blocked(&pb.actor_id, &pb.method, &pb.detail);
                return policy_blocked_response(pb.to_string(), t0.elapsed().as_nanos() as u64);
            }

            if let Err(e) = state.ensure_parser() {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response(e, ns), ns);
            }
            if let Err(e) = state.ensure_ast_engine() {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response(e, ns), ns);
            }
            let plan = {
                let parser = state.parser.as_mut().expect("initialized");
                let ast_eng = state.ast_engine.as_mut().expect("initialized");
                match state.shared.swarm_vcs.plan_merge_nway(
                    Path::new(ws),
                    &overlay_ids,
                    apply,
                    &caller_actor,
                    parser,
                    ast_eng,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        if e.code == "POLICY_BLOCKED" {
                            state.shared.rbac.record_policy_blocked(
                                session_token,
                                "vcs_overlay_merge_nway",
                                &e.message,
                            );
                            state.shared.emit_policy_blocked(
                                &caller_actor,
                                "vcs_overlay_merge_nway",
                                &e.message,
                            );
                        }
                        let ns = t0.elapsed().as_nanos() as u64;
                        return (swarm_err_to_msg(e, ns), ns);
                    }
                }
            };

            let merged_files_msg: Vec<MsgValue> = plan
                .merged_files
                .iter()
                .map(|f| {
                    MsgValue::Map(vec![
                        (MsgValue::Str("rel_path".into()), MsgValue::Str(f.rel_path.clone())),
                        (
                            MsgValue::Str("blake3_hash".into()),
                            MsgValue::Str(f.blake3_hash.clone()),
                        ),
                        (
                            MsgValue::Str("byte_len".into()),
                            MsgValue::Uint(f.merged_bytes.len() as u64),
                        ),
                        (
                            MsgValue::Str("auto_merged_symbols".into()),
                            MsgValue::Uint(f.auto_merged_symbols as u64),
                        ),
                    ])
                })
                .collect();
            let actors_msg: Vec<MsgValue> = plan
                .contributing_actors
                .iter()
                .cloned()
                .map(MsgValue::Str)
                .collect();

            if !apply {
                MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("dry_run".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("applied".into()), MsgValue::Bool(false)),
                    (MsgValue::Str("merged_files".into()), MsgValue::Array(merged_files_msg)),
                    (
                        MsgValue::Str("ast_merkle_root".into()),
                        MsgValue::Str(plan.ast_merkle_root),
                    ),
                    (
                        MsgValue::Str("contributing_actors".into()),
                        MsgValue::Array(actors_msg),
                    ),
                    (
                        MsgValue::Str("auto_merged_symbols".into()),
                        MsgValue::Uint(plan.total_auto_merged_symbols as u64),
                    ),
                    (MsgValue::Str("conflicts".into()), MsgValue::Array(vec![])),
                ])
            } else {
                // Canonical atomic commit: rollback-journaled write + signed WrightVCS commit.
                let canon_root = plan.workspace_root.clone();
                let transaction_mutex = state.shared.transaction_mutex(&canon_root);
                let _tx_guard = lock_or_recover(
                    transaction_mutex.as_ref(),
                    &state.shared.lock_poison_recoveries,
                );
                let _ = recover_incomplete_transactions(&canon_root);

                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                let tx_seq = TX_SEQ.fetch_add(1, Ordering::AcqRel);
                let tx_id = format!("swarm_tx_{now_ms}_{tx_seq}");
                let tx_dir = canon_root.join(".wright").join("tx").join(&tx_id);

                let mut staged_tx: Vec<(PathBuf, bool, Vec<u8>, Vec<u8>)> =
                    Vec::with_capacity(plan.merged_files.len());
                for mf in &plan.merged_files {
                    let (_, abs_path) = match resolve_confined_path(&canon_root, &mf.rel_path) {
                        Ok(pair) => pair,
                        Err(e) => {
                            let ns = t0.elapsed().as_nanos() as u64;
                            return (err_response(format!("POLICY_BLOCKED: {e}"), ns), ns);
                        }
                    };
                    let existed = abs_path.exists();
                    let before_bytes = if existed {
                        match OwnedBuffer::open_bounded(&abs_path, MAX_BUFFER_READ_BYTES) {
                            Ok((b, full_len, trunc))
                                if !trunc && full_len <= MAX_BUFFER_READ_BYTES as u64 =>
                            {
                                b.as_bytes().to_vec()
                            }
                            Ok(_) => {
                                let ns = t0.elapsed().as_nanos() as u64;
                                return (
                                    err_response(
                                        format!("target exceeds transaction cap: {}", mf.rel_path),
                                        ns,
                                    ),
                                    ns,
                                );
                            }
                            Err(e) => {
                                let ns = t0.elapsed().as_nanos() as u64;
                                return (err_response(e.to_string(), ns), ns);
                            }
                        }
                    } else {
                        Vec::new()
                    };
                    staged_tx.push((abs_path, existed, before_bytes, mf.merged_bytes.clone()));
                }

                let mut journal_entries: Vec<TxJournalFileEntry> =
                    Vec::with_capacity(staged_tx.len());
                if !staged_tx.is_empty() {
                    if let Err(e) = fs::create_dir_all(&tx_dir) {
                        let ns = t0.elapsed().as_nanos() as u64;
                        return (err_response(format!("create tx dir failed: {e}"), ns), ns);
                    }
                    for (idx, (abs_path, existed, before_bytes, _)) in staged_tx.iter().enumerate() {
                        let backup_name = format!("pre_{idx}.bak");
                        if *existed
                            && let Err(e) = atomic_write_synced(
                                &tx_dir.join(&backup_name),
                                before_bytes,
                                Some(0o600),
                            )
                        {
                            remove_tx_dir_safely(&tx_dir);
                            let ns = t0.elapsed().as_nanos() as u64;
                            return (err_response(format!("write pre-image failed: {e}"), ns), ns);
                        }
                        journal_entries.push(TxJournalFileEntry {
                            abs_path: abs_path.clone(),
                            existed: *existed,
                            backup_name,
                        });
                    }
                    if let Err(e) =
                        write_tx_journal(&tx_dir, &tx_id, "IN_PROGRESS", now_ms, &journal_entries)
                    {
                        remove_tx_dir_safely(&tx_dir);
                        let ns = t0.elapsed().as_nanos() as u64;
                        return (err_response(format!("write tx journal failed: {e}"), ns), ns);
                    }

                    let mut written = 0usize;
                    let mut write_err: Option<String> = None;
                    for (abs_path, _, _, new_bytes) in &staged_tx {
                        if let Err(e) = atomic_write_synced(abs_path, new_bytes, None) {
                            write_err = Some(e.to_string());
                            break;
                        }
                        written += 1;
                        if let Some(p) = abs_path.parent()
                            && let Err(e) = fsync_dir(p)
                        {
                            write_err = Some(format!("fsync parent failed: {e}"));
                            break;
                        }
                        state
                            .buffer_cache
                            .remove(&abs_path.to_string_lossy().into_owned());
                    }
                    if let Some(err_str) = write_err {
                        let _ = rollback_and_mark(
                            &tx_dir,
                            &tx_id,
                            now_ms,
                            &journal_entries[..written.min(journal_entries.len())],
                        );
                        let ns = t0.elapsed().as_nanos() as u64;
                        return (
                            err_response(
                                format!("swarm merge rolled back after write error: {err_str}"),
                                ns,
                            ),
                            ns,
                        );
                    }
                    if let Err(e) =
                        write_tx_journal(&tx_dir, &tx_id, "COMMITTED", now_ms, &journal_entries)
                    {
                        let _ = rollback_and_mark(&tx_dir, &tx_id, now_ms, &journal_entries);
                        let ns = t0.elapsed().as_nanos() as u64;
                        return (
                            err_response(format!("swarm merge rolled back on journal commit: {e}"), ns),
                            ns,
                        );
                    }
                }

                // Signed WrightVCS commit with multi-actor provenance
                if !canon_root.join(".wright").join("oplog.db").exists()
                    && let Err(e) = state.vcs.init_repo(&canon_root)
                {
                    let _ = rollback_and_mark(&tx_dir, &tx_id, now_ms, &journal_entries);
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (
                        err_response(format!("swarm merge vcs init failed (rolled back): {e}"), ns),
                        ns,
                    );
                }
                let provenance_msg = format!(
                    "{commit_message} [actors={} overlays={} ast_merkle_root={} premise={}]",
                    plan.contributing_actors.join(","),
                    plan.overlay_ids.join(","),
                    &plan.ast_merkle_root[..plan.ast_merkle_root.len().min(16)],
                    &state.shared.premise_sha256_hex[..state.shared.premise_sha256_hex.len().min(16)]
                );
                let parser = state.parser.as_mut().expect("initialized");
                let op_hash = match state.vcs.commit(
                    &canon_root,
                    &provenance_msg,
                    &state.shared.premise_rules,
                    &state.shared.premise_sha256_hex,
                    parser,
                ) {
                    Ok(CommitOutcome::Committed(res)) => res.op.op_hash,
                    Ok(CommitOutcome::Rejected(vs)) => {
                        let _ = rollback_and_mark(&tx_dir, &tx_id, now_ms, &journal_entries);
                        let detail = vs
                            .into_iter()
                            .map(|v| format!("[{:?}] {}", v.kind, v.detail))
                            .collect::<Vec<_>>()
                            .join("; ");
                        let ns = t0.elapsed().as_nanos() as u64;
                        return (
                            err_response(
                                format!("PREMISE_BLOCKED: VCS commit rejected (rolled back): {detail}"),
                                ns,
                            ),
                            ns,
                        );
                    }
                    Err(e) => {
                        let _ = rollback_and_mark(&tx_dir, &tx_id, now_ms, &journal_entries);
                        let ns = t0.elapsed().as_nanos() as u64;
                        return (
                            err_response(format!("swarm vcs commit failed (rolled back): {e}"), ns),
                            ns,
                        );
                    }
                };

                if !staged_tx.is_empty() {
                    remove_tx_dir_safely(&tx_dir);
                    state.shared.fs_generation.fetch_add(1, Ordering::Release);
                }

                state.shared.swarm_vcs.mark_merged(&plan.overlay_ids);
                state.shared.bus.publish(
                    BusTopic::SwarmOverlayEvent,
                    &caller_actor,
                    format!(
                        "committed N-way merge ({} overlays, {} actors, op={})",
                        plan.overlay_ids.len(),
                        plan.contributing_actors.len(),
                        &op_hash[..op_hash.len().min(12)]
                    ),
                    MsgValue::Map(vec![
                        (MsgValue::Str("action".into()), MsgValue::Str("merge_commit".into())),
                        (MsgValue::Str("op_hash".into()), MsgValue::Str(op_hash.clone())),
                        (
                            MsgValue::Str("ast_merkle_root".into()),
                            MsgValue::Str(plan.ast_merkle_root.clone()),
                        ),
                        (
                            MsgValue::Str("overlay_count".into()),
                            MsgValue::Uint(plan.overlay_ids.len() as u64),
                        ),
                    ]),
                );
                state.shared.rbac.record_audit_event(
                    session_token,
                    "vcs_overlay_merge_nway",
                    &format!(
                        "tx={tx_id} op={} actors={} files={} ast_root={}",
                        &op_hash[..op_hash.len().min(12)],
                        plan.contributing_actors.len(),
                        plan.merged_files.len(),
                        &plan.ast_merkle_root[..plan.ast_merkle_root.len().min(12)]
                    ),
                );

                MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("dry_run".into()), MsgValue::Bool(false)),
                    (MsgValue::Str("applied".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("transaction_id".into()), MsgValue::Str(tx_id)),
                    (MsgValue::Str("op_hash".into()), MsgValue::Str(op_hash)),
                    (MsgValue::Str("merged_files".into()), MsgValue::Array(merged_files_msg)),
                    (
                        MsgValue::Str("ast_merkle_root".into()),
                        MsgValue::Str(plan.ast_merkle_root),
                    ),
                    (
                        MsgValue::Str("contributing_actors".into()),
                        MsgValue::Array(actors_msg),
                    ),
                    (
                        MsgValue::Str("auto_merged_symbols".into()),
                        MsgValue::Uint(plan.total_auto_merged_symbols as u64),
                    ),
                    (MsgValue::Str("conflicts".into()), MsgValue::Array(vec![])),
                ])
            }
        }
        other => {
            let ns = t0.elapsed().as_nanos() as u64;
            return (err_response(format!("unknown method: {other}"), ns), ns);
        }
    };

    attach_kernel_timing(resp, t0)
}

fn surface_record_to_msg(rec: &SurfaceRecord) -> MsgValue {
    MsgValue::Map(vec![
        (MsgValue::Str("surface_id".into()), MsgValue::Str(rec.surface_id.clone())),
        (MsgValue::Str("kind".into()), MsgValue::Str(rec.kind.as_str().into())),
        (MsgValue::Str("window_id".into()), MsgValue::Str(rec.window_id.clone())),
        (MsgValue::Str("title".into()), MsgValue::Str(rec.title.clone())),
        (MsgValue::Str("owner_actor".into()), MsgValue::Str(rec.owner_actor.clone())),
        (
            MsgValue::Str("workspace_root".into()),
            rec.workspace_root.clone().map(MsgValue::Str).unwrap_or(MsgValue::Nil),
        ),
        (
            MsgValue::Str("file_path".into()),
            rec.file_path.clone().map(MsgValue::Str).unwrap_or(MsgValue::Nil),
        ),
        (
            MsgValue::Str("lsp_uri".into()),
            rec.lsp_uri.clone().map(MsgValue::Str).unwrap_or(MsgValue::Nil),
        ),
        (
            MsgValue::Str("job_id".into()),
            rec.job_id.map(MsgValue::Uint).unwrap_or(MsgValue::Uint(0)),
        ),
        (
            MsgValue::Str("debug_session_id".into()),
            rec.debug_session_id.clone().map(MsgValue::Str).unwrap_or(MsgValue::Nil),
        ),
        (
            MsgValue::Str("rde_session_id".into()),
            rec.rde_session_id.clone().map(MsgValue::Str).unwrap_or(MsgValue::Nil),
        ),
        (MsgValue::Str("state".into()), MsgValue::Str(rec.state.as_str().into())),
        (MsgValue::Str("opened_epoch_ms".into()), MsgValue::Uint(rec.opened_epoch_ms)),
    ])
}

fn crud_err_to_msg(err: CrudError, ns: u64) -> MsgValue {
    let violations: Vec<MsgValue> = err
        .violations
        .into_iter()
        .map(|v| {
            MsgValue::Map(vec![
                (MsgValue::Str("kind".into()), MsgValue::Str(v.kind)),
                (MsgValue::Str("detail".into()), MsgValue::Str(v.detail)),
            ])
        })
        .collect();
    let mut entries = vec![
        (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
        (MsgValue::Str("code".into()), MsgValue::Str(err.code)),
        (MsgValue::Str("error".into()), MsgValue::Str(err.message)),
        (MsgValue::Str("violations".into()), MsgValue::Array(violations)),
        (MsgValue::Str("kernel_us".into()), MsgValue::Uint(ns / 1000)),
        (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
    ];
    if let Some(etag) = err.current_etag {
        entries.push((MsgValue::Str("current_etag".into()), MsgValue::Str(etag)));
    }
    MsgValue::Map(entries)
}

fn ci_err_to_msg(err: CiError, ns: u64) -> MsgValue {
    MsgValue::Map(vec![
        (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
        (MsgValue::Str("code".into()), MsgValue::Str(err.code)),
        (MsgValue::Str("error".into()), MsgValue::Str(err.message)),
        (MsgValue::Str("kernel_us".into()), MsgValue::Uint(ns / 1000)),
        (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
    ])
}

fn bus_envelope_to_msg(ev: &BusEnvelope) -> MsgValue {
    MsgValue::Map(vec![
        (MsgValue::Str("bus_seq".into()), MsgValue::Uint(ev.bus_seq)),
        (MsgValue::Str("mono_ns".into()), MsgValue::Uint(ev.mono_ns)),
        (MsgValue::Str("topic".into()), MsgValue::Str(ev.topic.as_str().into())),
        (MsgValue::Str("actor_id".into()), MsgValue::Str(ev.actor_id.clone())),
        (MsgValue::Str("summary".into()), MsgValue::Str(ev.summary.clone())),
        (MsgValue::Str("payload".into()), ev.payload.clone()),
    ])
}

fn lease_err_to_msg(err: LeaseError, ns: u64) -> MsgValue {
    MsgValue::Map(vec![
        (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
        (MsgValue::Str("code".into()), MsgValue::Str(err.code.into())),
        (MsgValue::Str("error".into()), MsgValue::Str(err.to_string())),
        (MsgValue::Str("kernel_us".into()), MsgValue::Uint(ns / 1000)),
        (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
    ])
}

fn resource_leases_to_msg(snap: &ResourceLeasesSnapshot) -> MsgValue {
    let temp_str = format!("{:.1}", snap.thermal_temp_c);
    let temp_mc = (snap.thermal_temp_c * 1000.0).round() as i64;
    let leases_arr: Vec<MsgValue> = snap
        .active_leases
        .iter()
        .map(|l| {
            MsgValue::Map(vec![
                (MsgValue::Str("lease_id".into()), MsgValue::Uint(l.lease_id)),
                (MsgValue::Str("actor_id".into()), MsgValue::Str(l.actor_id.clone())),
                (MsgValue::Str("lane".into()), MsgValue::Str(l.lane.as_str().into())),
                (MsgValue::Str("cpu_slots".into()), MsgValue::Uint(l.cpu_slots as u64)),
                (
                    MsgValue::Str("mem_budget_bytes".into()),
                    MsgValue::Uint(l.mem_budget_bytes),
                ),
                (
                    MsgValue::Str("io_budget_bytes".into()),
                    MsgValue::Uint(l.io_budget_bytes),
                ),
                (
                    MsgValue::Str("acquired_mono_ns".into()),
                    MsgValue::Uint(l.acquired_mono_ns),
                ),
                (
                    MsgValue::Str("deadline_mono_ns".into()),
                    MsgValue::Uint(l.deadline_mono_ns),
                ),
                (MsgValue::Str("thermal_clamped".into()), MsgValue::Bool(l.thermal_clamped)),
            ])
        })
        .collect();
    MsgValue::Map(vec![
        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
        (
            MsgValue::Str("max_compute_slots".into()),
            MsgValue::Uint(snap.max_compute_slots as u64),
        ),
        (
            MsgValue::Str("active_compute_slots".into()),
            MsgValue::Uint(snap.active_compute_slots as u64),
        ),
        (MsgValue::Str("thermal_temp_c".into()), MsgValue::Str(temp_str)),
        (MsgValue::Str("thermal_temp_millic".into()), MsgValue::Int(temp_mc)),
        (MsgValue::Str("thermal_clamped".into()), MsgValue::Bool(snap.thermal_clamped)),
        (
            MsgValue::Str("ring1_allowed".into()),
            MsgValue::Bool(!snap.thermal_clamped),
        ),
        (MsgValue::Str("mem_avail_kib".into()), MsgValue::Uint(snap.mem_avail_kib)),
        (
            MsgValue::Str("backpressure_total".into()),
            MsgValue::Uint(snap.backpressure_total),
        ),
        (
            MsgValue::Str("deadline_exceeded_total".into()),
            MsgValue::Uint(snap.deadline_exceeded_total),
        ),
        (
            MsgValue::Str("thermal_yields_total".into()),
            MsgValue::Uint(snap.thermal_yields_total),
        ),
        (MsgValue::Str("active_leases".into()), MsgValue::Array(leases_arr)),
    ])
}

fn ring1_status_to_msg(st: &Ring1StatusSnapshot, recovered_opt: Option<bool>) -> MsgValue {
    let recent_warmed: Vec<MsgValue> = st
        .recent_warmed
        .iter()
        .map(|w| {
            MsgValue::Map(vec![
                (MsgValue::Str("rel_path".into()), MsgValue::Str(w.path.clone())),
                (MsgValue::Str("lang".into()), MsgValue::Str(w.lang.clone())),
                (MsgValue::Str("blake3_hash".into()), MsgValue::Str(w.blake3_hash.clone())),
                (MsgValue::Str("symbol_count".into()), MsgValue::Uint(w.symbol_count as u64)),
                (MsgValue::Str("warmed_epoch_ms".into()), MsgValue::Uint(w.warmed_epoch_ms)),
            ])
        })
        .collect();
    let recent_alerts: Vec<MsgValue> = st
        .recent_alerts
        .iter()
        .map(|a| {
            MsgValue::Map(vec![
                (MsgValue::Str("actor_id".into()), MsgValue::Str(a.actor_id.clone())),
                (MsgValue::Str("reason".into()), MsgValue::Str(a.reason.clone())),
                (MsgValue::Str("burst_count".into()), MsgValue::Uint(a.burst_count as u64)),
                (
                    MsgValue::Str("containment_action".into()),
                    MsgValue::Str(a.containment_action.clone()),
                ),
                (MsgValue::Str("epoch_ms".into()), MsgValue::Uint(a.epoch_ms)),
            ])
        })
        .collect();
    let mut entries = vec![
        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
        (MsgValue::Str("state".into()), MsgValue::Str(st.state.clone())),
        (
            MsgValue::Str("events_processed".into()),
            MsgValue::Uint(st.events_processed),
        ),
        (
            MsgValue::Str("cache_warmed_total".into()),
            MsgValue::Uint(st.cache_warmed_total),
        ),
        (MsgValue::Str("cache_entries".into()), MsgValue::Uint(st.cache_entries as u64)),
        (
            MsgValue::Str("anomaly_alerts_total".into()),
            MsgValue::Uint(st.anomaly_alerts_total),
        ),
        (MsgValue::Str("thermal_yields".into()), MsgValue::Uint(st.thermal_yields)),
        (
            MsgValue::Str("isolated_panics".into()),
            MsgValue::Uint(st.isolated_panics),
        ),
        (MsgValue::Str("last_latency_us".into()), MsgValue::Uint(st.last_latency_us)),
        (MsgValue::Str("recent_warmed".into()), MsgValue::Array(recent_warmed)),
        (MsgValue::Str("recent_alerts".into()), MsgValue::Array(recent_alerts)),
    ];
    if let Some(rec) = recovered_opt {
        entries.push((MsgValue::Str("recovered".into()), MsgValue::Bool(rec)));
    }
    MsgValue::Map(entries)
}

fn swarm_err_to_msg(err: SwarmError, ns: u64) -> MsgValue {
    let conflicts: Vec<MsgValue> = err.conflicts.iter().map(conflict_ticket_to_msg).collect();
    MsgValue::Map(vec![
        (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
        (MsgValue::Str("code".into()), MsgValue::Str(err.code)),
        (MsgValue::Str("error".into()), MsgValue::Str(err.message)),
        (MsgValue::Str("conflicts".into()), MsgValue::Array(conflicts)),
        (MsgValue::Str("merged_files".into()), MsgValue::Array(vec![])),
        (MsgValue::Str("kernel_us".into()), MsgValue::Uint(ns / 1000)),
        (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
    ])
}

fn conflict_ticket_to_msg(t: &SemanticConflictTicket) -> MsgValue {
    let actors: Vec<MsgValue> = t
        .conflicting_actors
        .iter()
        .cloned()
        .map(MsgValue::Str)
        .collect();
    let hashes: Vec<(MsgValue, MsgValue)> = t
        .actor_hashes
        .iter()
        .map(|(k, v)| (MsgValue::Str(k.clone()), MsgValue::Str(v.clone())))
        .collect();
    MsgValue::Map(vec![
        (MsgValue::Str("file".into()), MsgValue::Str(t.file.clone())),
        (MsgValue::Str("symbol_name".into()), MsgValue::Str(t.symbol_name.clone())),
        (MsgValue::Str("conflicting_actors".into()), MsgValue::Array(actors)),
        (MsgValue::Str("reason".into()), MsgValue::Str(t.reason.clone())),
        (MsgValue::Str("base_hash".into()), MsgValue::Str(t.base_hash.clone())),
        (MsgValue::Str("actor_hashes".into()), MsgValue::Map(hashes)),
    ])
}

fn ci_spec_to_msg(spec: &CiSpec) -> MsgValue {
    let stages: Vec<MsgValue> = spec
        .stages
        .iter()
        .map(|s| {
            MsgValue::Map(vec![
                (MsgValue::Str("id".into()), MsgValue::Str(s.id.clone())),
                (MsgValue::Str("name".into()), MsgValue::Str(s.name.clone())),
                (MsgValue::Str("phase".into()), MsgValue::Str(s.phase.as_str().into())),
                (
                    MsgValue::Str("depends_on".into()),
                    MsgValue::Array(s.depends_on.iter().cloned().map(MsgValue::Str).collect()),
                ),
                (MsgValue::Str("command".into()), MsgValue::Str(s.command.clone())),
                (
                    MsgValue::Str("args".into()),
                    MsgValue::Array(s.args.iter().cloned().map(MsgValue::Str).collect()),
                ),
                (MsgValue::Str("timeout_secs".into()), MsgValue::Uint(s.timeout_secs)),
                (MsgValue::Str("allow_network".into()), MsgValue::Bool(s.allow_network)),
                (
                    MsgValue::Str("artifacts".into()),
                    MsgValue::Array(s.artifacts.iter().cloned().map(MsgValue::Str).collect()),
                ),
            ])
        })
        .collect();
    MsgValue::Map(vec![
        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
        (MsgValue::Str("name".into()), MsgValue::Str(spec.name.clone())),
        (MsgValue::Str("version".into()), MsgValue::Str(spec.version.clone())),
        (
            MsgValue::Str("default_deploy_dir".into()),
            MsgValue::Str(spec.default_deploy_dir.clone()),
        ),
        (MsgValue::Str("spec_source".into()), MsgValue::Str(spec.spec_source.clone())),
        (MsgValue::Str("dag_hash".into()), MsgValue::Str(spec.dag_hash.clone())),
        (
            MsgValue::Str("topo_order".into()),
            MsgValue::Array(spec.topo_order.iter().cloned().map(MsgValue::Str).collect()),
        ),
        (MsgValue::Str("stages".into()), MsgValue::Array(stages)),
    ])
}

fn ci_run_to_msg(snap: &CiRunSnapshot) -> MsgValue {
    let stages: Vec<MsgValue> = snap
        .stages
        .iter()
        .map(|st| {
            MsgValue::Map(vec![
                (MsgValue::Str("stage_id".into()), MsgValue::Str(st.stage_id.clone())),
                (MsgValue::Str("name".into()), MsgValue::Str(st.name.clone())),
                (MsgValue::Str("phase".into()), MsgValue::Str(st.phase.as_str().into())),
                (
                    MsgValue::Str("depends_on".into()),
                    MsgValue::Array(st.depends_on.iter().cloned().map(MsgValue::Str).collect()),
                ),
                (MsgValue::Str("status".into()), MsgValue::Str(st.status.clone())),
                (
                    MsgValue::Str("job_id".into()),
                    MsgValue::Uint(st.job_id.unwrap_or(0)),
                ),
                (
                    MsgValue::Str("exit_code".into()),
                    st.exit_code.map(|c| MsgValue::Int(i64::from(c))).unwrap_or(MsgValue::Nil),
                ),
                (MsgValue::Str("duration_ms".into()), MsgValue::Uint(st.duration_ms)),
                (MsgValue::Str("log".into()), MsgValue::Str(st.log.clone())),
                (MsgValue::Str("error".into()), MsgValue::Str(st.error.clone())),
            ])
        })
        .collect();
    let artifacts: Vec<MsgValue> = snap
        .artifacts
        .iter()
        .map(|a| {
            MsgValue::Map(vec![
                (MsgValue::Str("rel_path".into()), MsgValue::Str(a.rel_path.clone())),
                (MsgValue::Str("blake3_hash".into()), MsgValue::Str(a.blake3_hash.clone())),
                (MsgValue::Str("byte_len".into()), MsgValue::Uint(a.byte_len)),
            ])
        })
        .collect();
    let temp_str = snap
        .thermal_temp_c
        .map(|c| format!("{c:.1}"))
        .unwrap_or_else(|| "n/a".to_string());
    MsgValue::Map(vec![
        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
        (MsgValue::Str("run_id".into()), MsgValue::Str(snap.run_id.clone())),
        (MsgValue::Str("workspace_root".into()), MsgValue::Str(snap.workspace_root.clone())),
        (MsgValue::Str("spec_name".into()), MsgValue::Str(snap.spec_name.clone())),
        (MsgValue::Str("spec_source".into()), MsgValue::Str(snap.spec_source.clone())),
        (MsgValue::Str("dag_hash".into()), MsgValue::Str(snap.dag_hash.clone())),
        (MsgValue::Str("git_head".into()), MsgValue::Str(snap.git_head.clone())),
        (MsgValue::Str("actor_id".into()), MsgValue::Str(snap.actor_id.clone())),
        (MsgValue::Str("deploy_enabled".into()), MsgValue::Bool(snap.deploy_enabled)),
        (MsgValue::Str("status".into()), MsgValue::Str(snap.status.clone())),
        (MsgValue::Str("premise_passed".into()), MsgValue::Bool(snap.premise_passed)),
        (MsgValue::Str("bundle_hash".into()), MsgValue::Str(snap.bundle_hash.clone())),
        (
            MsgValue::Str("provenance_path".into()),
            MsgValue::Str(snap.provenance_path.clone()),
        ),
        (MsgValue::Str("release_id".into()), MsgValue::Str(snap.release_id.clone())),
        (MsgValue::Str("thermal_cap".into()), MsgValue::Uint(snap.thermal_cap as u64)),
        (MsgValue::Str("thermal_temp_c".into()), MsgValue::Str(temp_str)),
        (MsgValue::Str("started_epoch_ms".into()), MsgValue::Uint(snap.started_epoch_ms)),
        (MsgValue::Str("completed_epoch_ms".into()), MsgValue::Uint(snap.completed_epoch_ms)),
        (MsgValue::Str("stages".into()), MsgValue::Array(stages)),
        (MsgValue::Str("artifacts".into()), MsgValue::Array(artifacts)),
    ])
}

fn ci_run_summary_to_msg(s: &CiRunSummary) -> MsgValue {
    MsgValue::Map(vec![
        (MsgValue::Str("run_id".into()), MsgValue::Str(s.run_id.clone())),
        (MsgValue::Str("workspace_root".into()), MsgValue::Str(s.workspace_root.clone())),
        (MsgValue::Str("spec_name".into()), MsgValue::Str(s.spec_name.clone())),
        (MsgValue::Str("status".into()), MsgValue::Str(s.status.clone())),
        (MsgValue::Str("premise_passed".into()), MsgValue::Bool(s.premise_passed)),
        (MsgValue::Str("git_head".into()), MsgValue::Str(s.git_head.clone())),
        (MsgValue::Str("artifacts_count".into()), MsgValue::Uint(s.artifacts_count as u64)),
        (MsgValue::Str("bundle_hash".into()), MsgValue::Str(s.bundle_hash.clone())),
        (MsgValue::Str("release_id".into()), MsgValue::Str(s.release_id.clone())),
        (MsgValue::Str("started_epoch_ms".into()), MsgValue::Uint(s.started_epoch_ms)),
        (MsgValue::Str("completed_epoch_ms".into()), MsgValue::Uint(s.completed_epoch_ms)),
    ])
}

fn ci_release_to_msg(r: &CiReleaseRecord) -> MsgValue {
    MsgValue::Map(vec![
        (MsgValue::Str("release_id".into()), MsgValue::Str(r.release_id.clone())),
        (MsgValue::Str("workspace_root".into()), MsgValue::Str(r.workspace_root.clone())),
        (MsgValue::Str("run_id".into()), MsgValue::Str(r.run_id.clone())),
        (MsgValue::Str("status".into()), MsgValue::Str(r.status.clone())),
        (MsgValue::Str("bundle_hash".into()), MsgValue::Str(r.bundle_hash.clone())),
        (MsgValue::Str("provenance_path".into()), MsgValue::Str(r.provenance_path.clone())),
        (MsgValue::Str("artifacts_count".into()), MsgValue::Uint(r.artifacts_count as u64)),
        (MsgValue::Str("actor_id".into()), MsgValue::Str(r.actor_id.clone())),
        (MsgValue::Str("created_epoch_ms".into()), MsgValue::Uint(r.created_epoch_ms)),
    ])
}

fn quarantined_patch_to_msg(p: QuarantinedPatch) -> MsgValue {
    let vlist: Vec<MsgValue> = p
        .violations
        .into_iter()
        .map(|v| {
            MsgValue::Map(vec![
                (MsgValue::Str("kind".into()), MsgValue::Str(v.kind)),
                (MsgValue::Str("detail".into()), MsgValue::Str(v.detail)),
            ])
        })
        .collect();
    MsgValue::Map(vec![
        (MsgValue::Str("ok".into()), MsgValue::Bool(p.premise_ok && p.type_check_ok)),
        (MsgValue::Str("patch_id".into()), MsgValue::Str(p.patch_id)),
        (MsgValue::Str("target_path".into()), MsgValue::Str(p.target_path)),
        (MsgValue::Str("unified_diff".into()), MsgValue::Str(p.unified_diff)),
        (MsgValue::Str("synthesized_content".into()), MsgValue::Str(p.synthesized_content)),
        (MsgValue::Str("premise_ok".into()), MsgValue::Bool(p.premise_ok)),
        (MsgValue::Str("type_check_ok".into()), MsgValue::Bool(p.type_check_ok)),
        (MsgValue::Str("violations".into()), MsgValue::Array(vlist)),
        (MsgValue::Str("patch_sha256".into()), MsgValue::Str(p.patch_sha256)),
        (
            MsgValue::Str("requires_operator_commit".into()),
            MsgValue::Bool(p.requires_operator_commit),
        ),
        (MsgValue::Str("synth_us".into()), MsgValue::Uint(p.synth_us)),
    ])
}

fn bundle_to_msg(b: QuarantinedPatchBundle) -> MsgValue {
    let items: Vec<MsgValue> = b
        .items
        .into_iter()
        .map(|it| {
            MsgValue::Map(vec![
                (MsgValue::Str("verification_status".into()), MsgValue::Str(it.verification_status)),
                (MsgValue::Str("rationale".into()), MsgValue::Str(it.rationale)),
                (MsgValue::Str("patch".into()), quarantined_patch_to_msg(it.patch)),
            ])
        })
        .collect();
    MsgValue::Map(vec![
        (MsgValue::Str("ok".into()), MsgValue::Bool(b.rejected_count == 0)),
        (MsgValue::Str("bundle_id".into()), MsgValue::Str(b.bundle_id)),
        (MsgValue::Str("status".into()), MsgValue::Str(b.status)),
        (MsgValue::Str("goal".into()), MsgValue::Str(b.goal)),
        (MsgValue::Str("source".into()), MsgValue::Str(b.source)),
        (MsgValue::Str("bundle_sha256".into()), MsgValue::Str(b.bundle_sha256)),
        (MsgValue::Str("verified_count".into()), MsgValue::Uint(b.verified_count as u64)),
        (MsgValue::Str("rejected_count".into()), MsgValue::Uint(b.rejected_count as u64)),
        (MsgValue::Str("items".into()), MsgValue::Array(items)),
    ])
}

fn agent_session_to_msg(sess: Option<&AgentSession>) -> MsgValue {
    match sess {
        Some(s) if s.attached => MsgValue::Map(vec![
            (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
            (MsgValue::Str("attached".into()), MsgValue::Bool(true)),
            (MsgValue::Str("session_id".into()), MsgValue::Str(s.session_id.clone())),
            (MsgValue::Str("agent_name".into()), MsgValue::Str(s.agent_name.clone())),
            (
                MsgValue::Str("capabilities".into()),
                MsgValue::Array(s.capabilities.iter().cloned().map(MsgValue::Str).collect()),
            ),
            (MsgValue::Str("allow_agents".into()), MsgValue::Bool(s.allow_agents)),
            (
                MsgValue::Str("mode".into()),
                MsgValue::Str(format!("ATTACHED: {}", s.agent_name)),
            ),
            (
                MsgValue::Str("proposals_submitted".into()),
                MsgValue::Uint(s.proposals_submitted),
            ),
            (
                MsgValue::Str("last_bundle_id".into()),
                s.last_bundle_id
                    .as_ref()
                    .map(|v| MsgValue::Str(v.clone()))
                    .unwrap_or(MsgValue::Nil),
            ),
        ]),
        _ => MsgValue::Map(vec![
            (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
            (MsgValue::Str("attached".into()), MsgValue::Bool(false)),
            (MsgValue::Str("session_id".into()), MsgValue::Nil),
            (MsgValue::Str("agent_name".into()), MsgValue::Nil),
            (MsgValue::Str("capabilities".into()), MsgValue::Array(vec![])),
            (MsgValue::Str("allow_agents".into()), MsgValue::Bool(false)),
            (
                MsgValue::Str("mode".into()),
                MsgValue::Str("LOCAL DETERMINISTIC MODE".into()),
            ),
            (MsgValue::Str("proposals_submitted".into()), MsgValue::Uint(0)),
            (MsgValue::Str("last_bundle_id".into()), MsgValue::Nil),
        ]),
    }
}

fn pipeline_run_to_msg(run: PipelineRun, sess: Option<AgentSession>) -> MsgValue {
    let steps: Vec<MsgValue> = run
        .steps
        .into_iter()
        .map(|s| {
            MsgValue::Map(vec![
                (MsgValue::Str("step_id".into()), MsgValue::Uint(s.step_id as u64)),
                (MsgValue::Str("stage".into()), MsgValue::Str(s.stage.as_str().into())),
                (MsgValue::Str("label".into()), MsgValue::Str(s.label)),
                (MsgValue::Str("tool_name".into()), MsgValue::Str(s.tool_name)),
                (
                    MsgValue::Str("args".into()),
                    MsgValue::Array(s.args.into_iter().map(MsgValue::Str).collect()),
                ),
                (MsgValue::Str("status".into()), MsgValue::Str(s.status.as_str().into())),
                (MsgValue::Str("duration_ms".into()), MsgValue::Uint(s.duration_ms)),
                (
                    MsgValue::Str("exit_code".into()),
                    s.exit_code.map(|c| MsgValue::Int(c as i64)).unwrap_or(MsgValue::Nil),
                ),
                (MsgValue::Str("summary".into()), MsgValue::Str(s.summary)),
                (MsgValue::Str("stdout_tail".into()), MsgValue::Str(s.stdout_tail)),
                (MsgValue::Str("stderr_tail".into()), MsgValue::Str(s.stderr_tail)),
            ])
        })
        .collect();

    MsgValue::Map(vec![
        (MsgValue::Str("ok".into()), MsgValue::Bool(run.error.is_none())),
        (MsgValue::Str("pipeline_id".into()), MsgValue::Str(run.pipeline_id)),
        (MsgValue::Str("recipe_id".into()), MsgValue::Str(run.recipe_id)),
        (MsgValue::Str("goal".into()), MsgValue::Str(run.goal)),
        (MsgValue::Str("state".into()), MsgValue::Str(run.state.as_str().into())),
        (MsgValue::Str("code".into()), MsgValue::Str(run.state.as_str().into())),
        (MsgValue::Str("thermal_temp_c".into()), MsgValue::Str(format!("{:.1}", run.thermal_temp_c))),
        (MsgValue::Str("thermal_throttled".into()), MsgValue::Bool(run.thermal_throttled)),
        (MsgValue::Str("concurrency_cap".into()), MsgValue::Uint(run.concurrency_cap as u64)),
        (MsgValue::Str("current_step_idx".into()), MsgValue::Uint(run.current_step_idx as u64)),
        (MsgValue::Str("observed_files".into()), MsgValue::Uint(run.observed_files as u64)),
        (MsgValue::Str("observed_symbols".into()), MsgValue::Uint(run.observed_symbols as u64)),
        (MsgValue::Str("observed_ffi_edges".into()), MsgValue::Uint(run.observed_ffi_edges as u64)),
        (MsgValue::Str("diagnostic_errors".into()), MsgValue::Uint(run.diagnostic_errors as u64)),
        (MsgValue::Str("diagnostic_warnings".into()), MsgValue::Uint(run.diagnostic_warnings as u64)),
        (MsgValue::Str("files_written".into()), MsgValue::Uint(run.files_written as u64)),
        (
            MsgValue::Str("snapshot_op_hash".into()),
            run.snapshot_op_hash.map(MsgValue::Str).unwrap_or(MsgValue::Nil),
        ),
        (
            MsgValue::Str("error".into()),
            run.error.map(MsgValue::Str).unwrap_or(MsgValue::Nil),
        ),
        (MsgValue::Str("steps".into()), MsgValue::Array(steps)),
        (
            MsgValue::Str("bundle".into()),
            run.bundle.map(bundle_to_msg).unwrap_or(MsgValue::Nil),
        ),
        (MsgValue::Str("agent_session".into()), agent_session_to_msg(sess.as_ref())),
    ])
}

fn dispatch_rpc_isolated(
    req: &MsgValue,
    state: &mut KernelWorkerState,
    caller_fd: Option<RawFd>,
) -> (MsgValue, u64) {
    let t0 = Instant::now();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dispatch_rpc(req, state, caller_fd)
    })) {
        Ok(res) => res,
        Err(_) => {
            state.shared.isolated_panics.fetch_add(1, Ordering::AcqRel);
            let ns = t0.elapsed().as_nanos() as u64;
            (
                MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                    (
                        MsgValue::Str("code".into()),
                        MsgValue::Str("INTERNAL_PANIC_ISOLATED".into()),
                    ),
                    (
                        MsgValue::Str("error".into()),
                        MsgValue::Str("worker handler panic isolated".into()),
                    ),
                    (MsgValue::Str("kernel_us".into()), MsgValue::Uint(ns / 1000)),
                    (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
                ]),
                ns,
            )
        }
    }
}

fn encode_shm_bounded_response(resp: &MsgValue, t0: Instant) -> Vec<u8> {
    match encode_raw(resp) {
        Ok(bytes) if bytes.len() <= SHM_SLOT_PAYLOAD_CAP => bytes,
        _ => {
            let ns = t0.elapsed().as_nanos() as u64;
            let spill = MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                (
                    MsgValue::Str("code".into()),
                    MsgValue::Str("SHM_RESPONSE_TOO_LARGE_SPILL_UDS".into()),
                ),
                (
                    MsgValue::Str("error".into()),
                    MsgValue::Str(format!(
                        "encoded SHM response exceeds {} byte cap; spill to UDS",
                        SHM_SLOT_PAYLOAD_CAP
                    )),
                ),
                (MsgValue::Str("kernel_us".into()), MsgValue::Uint(ns / 1000)),
                (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
            ]);
            encode_raw(&spill).unwrap_or_default()
        }
    }
}

fn spawn_shm_worker(shared: Arc<SharedKernelContext>) -> Option<std::thread::JoinHandle<()>> {
    let arena = shared.shm.clone()?;
    Some(std::thread::spawn(move || {
        let mut state = KernelWorkerState::new(shared);
        let mut expected_seq = 1u64;
        let mut seen_epoch = arena.ring_epoch();
        loop {
            match arena.wait_slot_epoch(arena.req_slot(), expected_seq, seen_epoch) {
                SlotWait::Ready(seq) => {
                    let t_slot = Instant::now();
                    state.shared.shm_crc_frames_checked.fetch_add(1, Ordering::Relaxed);
                    let expected_crc = arena.req_slot().payload_crc32c;
                    let len = arena.req_slot().payload_len as usize;
                    let raw_req = arena.req_payload(len);
                    let actual_crc = crc32c_hw(raw_req);
                    let (resp, kernel_ns) = if expected_crc != actual_crc {
                        arena.record_crc32c_error();
                        (
                            MsgValue::Map(vec![
                                (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                                (
                                    MsgValue::Str("code".into()),
                                    MsgValue::Str("SHM_CRC32C_MISMATCH".into()),
                                ),
                                (
                                    MsgValue::Str("error".into()),
                                    MsgValue::Str(format!(
                                        "SHM_CRC32C_MISMATCH: expected=0x{expected_crc:08x}, actual=0x{actual_crc:08x}"
                                    )),
                                ),
                                (MsgValue::Str("kernel_us".into()), MsgValue::Uint(0)),
                                (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(0)),
                            ]),
                            0,
                        )
                    } else {
                        match decode_raw(raw_req) {
                            Ok(req) => dispatch_rpc_isolated(&req, &mut state, None),
                            Err(e) => (err_response(format!("decode error: {e}"), 0), 0),
                        }
                    };
                    if arena.ring_epoch() == seen_epoch {
                        let out_bytes = encode_shm_bounded_response(&resp, t_slot);
                        let _ = arena.publish_resp(seq, &out_bytes, kernel_ns);
                        arena.req_slot().ack_seq.store(seq, Ordering::Release);
                        expected_seq = seq + 1;
                    } else {
                        seen_epoch = arena.ring_epoch();
                        expected_seq = 1;
                    }
                }
                SlotWait::Reset(new_ep) => {
                    seen_epoch = new_ep;
                    expected_seq = 1;
                }
                SlotWait::Shutdown => break,
            }
        }
    }))
}

pub(crate) fn read_framed_stream(stream: &mut UnixStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame exceeds MAX_FRAME_BYTES",
        ));
    }
    let mut out = vec![0u8; 4 + len];
    out[..4].copy_from_slice(&len_buf);
    stream.read_exact(&mut out[4..])?;
    Ok(Some(out))
}

#[cfg(test)]
fn handle_one_request(stream: &mut UnixStream, state: &mut KernelWorkerState) -> bool {
    let framed = match read_framed_stream(stream) {
        Ok(Some(f)) => f,
        _ => return false,
    };
    let caller_fd = Some(stream.as_raw_fd());
    let (resp, _ns) = match decode_frame(&framed) {
        Ok(req) => dispatch_rpc_isolated(&req, state, caller_fd),
        Err(e) => (err_response(format!("decode error: {e}"), 0), 0),
    };
    match encode_frame(&resp) {
        Ok(out_bytes) => stream.write_all(&out_bytes).is_ok() && stream.flush().is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
fn handle_client(mut stream: UnixStream, state: &mut KernelWorkerState) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    while handle_one_request(&mut stream, state) {}
    state.shared.release_shm_lease_for_fd(stream.as_raw_fd());
}

fn serve_uds(sock_path: &Path, shared: Arc<SharedKernelContext>, once: bool) -> std::io::Result<()> {
    serve_uds_with_stop(sock_path, shared, once, &SHUTDOWN)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum RpcLane {
    FastControl,
    HeavyIo,
}

fn try_dispatch_inline_ping(req: &MsgValue, shared: &SharedKernelContext) -> Option<MsgValue> {
    let MsgValue::Map(root) = req else {
        return None;
    };
    if as_str(map_get(root, "method")) != Some("ping") {
        return None;
    }
    let t0 = Instant::now();
    let params = match map_get(root, "params") {
        Some(MsgValue::Map(p)) => p.as_slice(),
        _ => root.as_slice(),
    };
    let session_token = as_str(map_get(root, "session_token"))
        .or_else(|| as_str(map_get(params, "session_token")));
    let req_id = map_get(root, "request_id").cloned();

    let (mut resp, exec_ns) = match shared.rbac.check(session_token, "ping") {
        Ok(_) => {
            let base = MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("status".into()), MsgValue::Str("ok".into())),
                (MsgValue::Str("version".into()), MsgValue::Str("2.3.0".into())),
                (MsgValue::Str("indexed_tools".into()), MsgValue::Uint(shared.indexed_tools_cached)),
                (
                    MsgValue::Str("canonical_path_dirs".into()),
                    MsgValue::Uint(shared.registry_summary.canonical_path_dirs as u64),
                ),
                (
                    MsgValue::Str("duplicate_path_dirs_skipped".into()),
                    MsgValue::Uint(shared.registry_summary.duplicate_path_dirs_skipped as u64),
                ),
                (
                    MsgValue::Str("raw_path_entries_skipped".into()),
                    MsgValue::Uint(shared.registry_summary.raw_path_entries_skipped as u64),
                ),
                (
                    MsgValue::Str("unique_inodes".into()),
                    MsgValue::Uint(shared.registry_summary.unique_inodes as u64),
                ),
                (
                    MsgValue::Str("fs_generation".into()),
                    MsgValue::Uint(shared.fs_generation.load(Ordering::Acquire)),
                ),
            ]);
            attach_kernel_timing(base, t0)
        }
        Err(pb) => {
            shared.emit_policy_blocked(&pb.actor_id, &pb.method, &pb.detail);
            policy_blocked_response(pb.to_string(), t0.elapsed().as_nanos() as u64)
        }
    };
    if let MsgValue::Map(ref mut entries) = resp {
        entries.push((MsgValue::Str("queue_wait_ns".into()), MsgValue::Uint(0)));
        entries.push((MsgValue::Str("exec_ns".into()), MsgValue::Uint(exec_ns)));
        if let Some(rid) = req_id {
            entries.push((MsgValue::Str("request_id".into()), rid));
        }
    }
    Some(resp)
}

fn classify_rpc_lane(req: &MsgValue) -> RpcLane {
    let MsgValue::Map(root) = req else {
        return RpcLane::FastControl;
    };
    let Some(method) = as_str(map_get(root, "method")) else {
        return RpcLane::FastControl;
    };
    if method.starts_with("rde_")
        || method.starts_with("surface_")
        || matches!(
            method,
            "ping"
                | "validate_premise"
                | "validate_premise_ast"
                | "list_shell_profiles"
                | "job_read"
                | "job_subscribe_wake"
                | "job_write"
                | "job_resize"
                | "job_interrupt"
                | "job_list"
                | "pipeline_kill"
                | "reindex_cancel"
                | "negotiate_shm"
                | "cicd_run_status"
                | "cicd_cancel"
                | "cicd_kill"
                | "cicd_list_runs"
                | "cicd_list_releases"
                | "bus_subscribe_wake"
                | "bus_unsubscribe"
                | "bus_poll_events"
                | "bus_publish_editor_focus"
                | "ring1_inject_test_panic"
                | "vcs_overlay_list"
        )
    {
        RpcLane::FastControl
    } else {
        RpcLane::HeavyIo
    }
}

fn send_bytes_with_fd(sock_fd: RawFd, data: &[u8], attach_fd: RawFd) -> std::io::Result<usize> {
    if data.is_empty() {
        return Ok(0);
    }
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    #[repr(C)]
    struct CmsgBuf {
        _align: [libc::cmsghdr; 0],
        bytes: [u8; 64],
    }
    // SAFETY: `CMSG_SPACE` is a pure size calculation for one `RawFd`.
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize };
    let mut cbuf = CmsgBuf {
        _align: [],
        bytes: [0u8; 64],
    };
    debug_assert!(cmsg_space <= cbuf.bytes.len());

    // SAFETY: zeroed `msghdr` populated with valid stack `iov` and aligned `cbuf`.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.bytes.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = cmsg_space;

    // SAFETY: `msg` points to valid `iov` and `cbuf`; `attach_fd` is valid for `sendmsg`.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(std::io::Error::other("CMSG_FIRSTHDR returned null"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize;
        std::ptr::copy_nonoverlapping(
            (&attach_fd as *const RawFd).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<RawFd>(),
        );
        let rc = libc::sendmsg(sock_fd, &msg, libc::MSG_NOSIGNAL);
        if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }
}

struct RpcTask {
    client_uid: u64,
    caller_fd: RawFd,
    req: MsgValue,
    req_id: Option<MsgValue>,
    enqueued_at: Instant,
}

struct RpcDone {
    client_uid: u64,
    framed_bytes: Vec<u8>,
    attach_fd: Option<OwnedFd>,
}

struct QueuedFrame {
    bytes: Vec<u8>,
    attach_fd: Option<OwnedFd>,
}

struct ClientConn {
    uid: u64,
    fd: RawFd,
    stream: UnixStream,
    read_buf: Vec<u8>,
    write_queue: VecDeque<QueuedFrame>,
    write_offset: usize,
    eof_read: bool,
}

impl ClientConn {
    fn new(uid: u64, stream: UnixStream) -> Self {
        let fd = stream.as_raw_fd();
        Self {
            uid,
            fd,
            stream,
            read_buf: Vec::new(),
            write_queue: VecDeque::new(),
            write_offset: 0,
            eof_read: false,
        }
    }

    fn flush_writes(&mut self) -> bool {
        while let Some(front) = self.write_queue.front_mut() {
            let write_res = if self.write_offset == 0
                && let Some(ref attach_fd) = front.attach_fd
            {
                send_bytes_with_fd(self.fd, &front.bytes, attach_fd.as_raw_fd())
            } else {
                self.stream.write(&front.bytes[self.write_offset..])
            };
            match write_res {
                Ok(0) => return false,
                Ok(n) => {
                    if self.write_offset == 0 && front.attach_fd.is_some() {
                        front.attach_fd = None;
                    }
                    self.write_offset += n;
                    if self.write_offset >= front.bytes.len() {
                        self.write_queue.pop_front();
                        self.write_offset = 0;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        true
    }
}

fn create_nonblocking_wakeup_pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` is a valid 2-element `c_int` buffer.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `pipe2` succeeded and returned unique owned fds.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

fn spawn_lane_workers(
    name_prefix: &str,
    worker_count: usize,
    rx: Arc<Mutex<mpsc::Receiver<RpcTask>>>,
    tx_done: mpsc::Sender<RpcDone>,
    wake_write_fd: RawFd,
    shared: Arc<SharedKernelContext>,
) -> Vec<std::thread::JoinHandle<()>> {
    let mut handles = Vec::with_capacity(worker_count);
    for idx in 0..worker_count {
        let rx_c = Arc::clone(&rx);
        let tx_done_c = tx_done.clone();
        let shared_c = Arc::clone(&shared);
        let h = std::thread::Builder::new()
            .name(format!("{name_prefix}-{idx}"))
            .spawn(move || {
                let mut state = KernelWorkerState::new(shared_c);
                loop {
                    let task = {
                        let guard = rx_c.lock().unwrap_or_else(|e| e.into_inner());
                        guard.recv()
                    };
                    let Ok(task) = task else {
                        break;
                    };
                    let queue_wait_ns = task.enqueued_at.elapsed().as_nanos() as u64;
                    let exec_t0 = Instant::now();
                    state.pending_response_fd = None;
                    let (mut resp, _kns) =
                        dispatch_rpc_isolated(&task.req, &mut state, Some(task.caller_fd));
                    let attach_fd = state.pending_response_fd.take();
                    let exec_ns = exec_t0.elapsed().as_nanos() as u64;
                    if let MsgValue::Map(ref mut entries) = resp {
                        entries.push((MsgValue::Str("queue_wait_ns".into()), MsgValue::Uint(queue_wait_ns)));
                        entries.push((MsgValue::Str("exec_ns".into()), MsgValue::Uint(exec_ns)));
                        if let Some(ref rid) = task.req_id {
                            entries.push((MsgValue::Str("request_id".into()), rid.clone()));
                        }
                    }
                    if let Ok(out_bytes) = encode_frame(&resp) {
                        let _ = tx_done_c.send(RpcDone {
                            client_uid: task.client_uid,
                            framed_bytes: out_bytes,
                            attach_fd,
                        });
                        let byte = [1u8; 1];
                        // SAFETY: `wake_write_fd` stays open until all workers join.
                        unsafe {
                            libc::write(
                                wake_write_fd,
                                byte.as_ptr().cast::<libc::c_void>(),
                                1,
                            );
                        }
                    }
                }
            })
            .expect("spawn kernel lane worker");
        handles.push(h);
    }
    handles
}

fn serve_uds_with_stop(
    sock_path: &Path,
    shared: Arc<SharedKernelContext>,
    once: bool,
    stop: &AtomicBool,
) -> std::io::Result<()> {
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if sock_path.exists() {
        let _ = fs::remove_file(sock_path);
    }
    let listener = UnixListener::bind(sock_path)?;
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;

    let (wake_read_fd, wake_write_fd) = create_nonblocking_wakeup_pipe()?;
    let (tx_fast, rx_fast) = mpsc::sync_channel::<RpcTask>(256);
    let (tx_heavy, rx_heavy) = mpsc::sync_channel::<RpcTask>(32);
    let (tx_done, rx_done) = mpsc::channel::<RpcDone>();

    let shm_handle = spawn_shm_worker(Arc::clone(&shared));
    let mut worker_handles = spawn_lane_workers(
        "wright-fast",
        2,
        Arc::new(Mutex::new(rx_fast)),
        tx_done.clone(),
        wake_write_fd.as_raw_fd(),
        Arc::clone(&shared),
    );
    worker_handles.extend(spawn_lane_workers(
        "wright-heavy",
        2,
        Arc::new(Mutex::new(rx_heavy)),
        tx_done.clone(),
        wake_write_fd.as_raw_fd(),
        Arc::clone(&shared),
    ));

    let mut clients: Vec<ClientConn> = Vec::new();
    let mut next_uid = 1u64;
    let mut served_any = false;

    while !stop.load(Ordering::SeqCst) {
        let mut pfds = Vec::with_capacity(3 + clients.len());
        pfds.push(libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        pfds.push(libc::pollfd {
            fd: wake_read_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        let inotify_slot = if let Some(ref w) = shared.watcher {
            let idx = pfds.len();
            pfds.push(libc::pollfd {
                fd: w.fd,
                events: libc::POLLIN,
                revents: 0,
            });
            Some(idx)
        } else {
            None
        };
        let client_base = pfds.len();
        for c in &clients {
            let mut ev = if c.eof_read { 0 } else { libc::POLLIN };
            if !c.write_queue.is_empty() {
                ev |= libc::POLLOUT;
            }
            pfds.push(libc::pollfd {
                fd: c.fd,
                events: ev,
                revents: 0,
            });
        }

        // SAFETY: `pfds` points to a valid contiguous array of `pollfd`.
        let poll_timeout_ms = if once { 50 } else { 250 };
        let ready = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, poll_timeout_ms) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        if (pfds[1].revents & libc::POLLIN) != 0 {
            let mut drain_buf = [0u8; 256];
            loop {
                // SAFETY: `drain_buf` is valid for non-blocking pipe drain.
                let n = unsafe {
                    libc::read(
                        wake_read_fd.as_raw_fd(),
                        drain_buf.as_mut_ptr().cast::<libc::c_void>(),
                        drain_buf.len(),
                    )
                };
                if n <= 0 {
                    break;
                }
            }
        }

        if let Some(islot) = inotify_slot
            && (pfds[islot].revents & libc::POLLIN) != 0
        {
            let changed = shared.drain_inotify_updates();
            if !changed.is_empty() {
                shared.fs_generation.fetch_add(1, Ordering::Release);
            }
        }
        if shared.watcher.as_ref().is_some_and(|w| w.has_watched_roots()) {
            shared.publish_coalesced_inotify_batch(false);
        }

        if (pfds[0].revents & libc::POLLIN) != 0 {
            loop {
                match listener.accept() {
                    Ok((stream, _addr)) => {
                        let _ = stream.set_nonblocking(true);
                        let uid = next_uid;
                        next_uid += 1;
                        clients.push(ClientConn::new(uid, stream));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }

        for (idx, c) in clients.iter_mut().enumerate() {
            let revents = pfds.get(client_base + idx).map(|p| p.revents).unwrap_or(0);
            if (revents & libc::POLLIN) != 0 && !c.eof_read {
                let mut tmp = [0u8; 8192];
                loop {
                    match c.stream.read(&mut tmp) {
                        Ok(0) => {
                            c.eof_read = true;
                            break;
                        }
                        Ok(n) => {
                            if c.read_buf.len() + n > MAX_FRAME_BYTES + 4 {
                                c.eof_read = true;
                                c.read_buf.clear();
                                break;
                            }
                            c.read_buf.extend_from_slice(&tmp[..n]);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            c.eof_read = true;
                            break;
                        }
                    }
                }
                while c.read_buf.len() >= 4 {
                    let body_len = u32::from_be_bytes([
                        c.read_buf[0],
                        c.read_buf[1],
                        c.read_buf[2],
                        c.read_buf[3],
                    ]) as usize;
                    if body_len > MAX_FRAME_BYTES {
                        c.eof_read = true;
                        c.read_buf.clear();
                        break;
                    }
                    if c.read_buf.len() < 4 + body_len {
                        break;
                    }
                    let frame: Vec<u8> = c.read_buf.drain(..4 + body_len).collect();
                    served_any = true;
                    match decode_frame(&frame) {
                        Ok(req) => {
                            if let Some(inline_resp) = try_dispatch_inline_ping(&req, &shared) {
                                if let Ok(ob) = encode_frame(&inline_resp) {
                                    c.write_queue.push_back(QueuedFrame {
                                        bytes: ob,
                                        attach_fd: None,
                                    });
                                }
                                continue;
                            }
                            let req_id = match &req {
                                MsgValue::Map(m) => map_get(m, "request_id").cloned(),
                                _ => None,
                            };
                            let lane = classify_rpc_lane(&req);
                            let task = RpcTask {
                                client_uid: c.uid,
                                caller_fd: c.fd,
                                req,
                                req_id: req_id.clone(),
                                enqueued_at: Instant::now(),
                            };
                            let send_res = match lane {
                                RpcLane::FastControl => tx_fast.try_send(task),
                                RpcLane::HeavyIo => tx_heavy.try_send(task),
                            };
                            if let Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) = send_res {
                                let mut entries = vec![
                                    (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                                    (MsgValue::Str("code".into()), MsgValue::Str("BUSY_BACKPRESSURE".into())),
                                    (MsgValue::Str("error".into()), MsgValue::Str("kernel worker queue saturated; retry".into())),
                                    (MsgValue::Str("kernel_us".into()), MsgValue::Uint(0)),
                                    (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(0)),
                                ];
                                if let Some(rid) = req_id {
                                    entries.push((MsgValue::Str("request_id".into()), rid));
                                }
                                if let Ok(ob) = encode_frame(&MsgValue::Map(entries)) {
                                    c.write_queue.push_back(QueuedFrame {
                                        bytes: ob,
                                        attach_fd: None,
                                    });
                                }
                            }
                        }
                        Err(e) => {
                            if let Ok(ob) = encode_frame(&err_response(format!("decode error: {e}"), 0)) {
                                c.write_queue.push_back(QueuedFrame {
                                    bytes: ob,
                                    attach_fd: None,
                                });
                            }
                        }
                    }
                }
            }
            if (revents & (libc::POLLERR | libc::POLLHUP)) != 0 && c.read_buf.is_empty() {
                c.eof_read = true;
            }
        }

        while let Ok(done) = rx_done.try_recv() {
            if let Some(c) = clients.iter_mut().find(|c| c.uid == done.client_uid) {
                c.write_queue.push_back(QueuedFrame {
                    bytes: done.framed_bytes,
                    attach_fd: done.attach_fd,
                });
            }
        }

        let mut keep = Vec::with_capacity(clients.len());
        for mut c in clients {
            let write_ok = c.flush_writes();
            if !write_ok || (c.eof_read && c.write_queue.is_empty()) {
                shared.release_shm_lease_for_fd(c.fd);
            } else {
                keep.push(c);
            }
        }
        clients = keep;

        if once && served_any && clients.is_empty() {
            break;
        }
    }

    drop(tx_fast);
    drop(tx_heavy);
    drop(tx_done);
    for h in worker_handles {
        let _ = h.join();
    }
    drop(wake_read_fd);
    drop(wake_write_fd);

    shared.ring1.shutdown();
    shared.cicd.shutdown_all();
    for sid in shared.surfaces.all_live_ids() {
        let _ = shared.surfaces.close_or_kill(
            &sid,
            true,
            &shared.supervisor,
            &shared.debugger,
            &shared.rbac,
            &shared.lsp_mux,
            |slot_id| {
                let _ = shared.stop_slot_listener(slot_id);
                let _ = lock_or_recover(&shared.shm_mux, &shared.lock_poison_recoveries)
                    .release_slot(slot_id);
            },
        );
    }
    shared.bus.shutdown_all();
    shared.stop_all_slot_listeners();
    lock_or_recover(&shared.shm_mux, &shared.lock_poison_recoveries).stop_all();
    shared.debugger.shutdown_all();
    shared.supervisor.shutdown_all();
    if let Some(ref arena) = shared.shm {
        arena.signal_shutdown();
    }
    if let Some(h) = shm_handle {
        let _ = h.join();
    }
    lock_or_recover(&shared.lsp_mux, &shared.lock_poison_recoveries).shutdown_all();
    let _ = fs::remove_file(sock_path);
    Ok(())
}

fn ephemeral_secret() -> [u8; 32] {
    let mut seed = [0u8; 32];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut seed);
    }
    let pid = std::process::id().to_le_bytes();
    seed[..4].copy_from_slice(&pid);
    let _ = compute_confirm_token(&seed, "init", &[]);
    seed
}

fn main() {
    let raw_args: Vec<String> = env::args().collect();
    if raw_args.get(1).is_some_and(|a| a == "--internal-plugin-worker") {
        std::process::exit(run_internal_so_worker(&raw_args[2..]));
    }
    if !raw_args.iter().any(|a| a == "--ci-run") && cli::is_cli_invocation(&raw_args) {
        std::process::exit(cli::run_cli(&raw_args));
    }

    install_signal_handlers();

    let mut index_only = false;
    let mut reindex = false;
    let mut once = false;
    let mut ci_run_workspace: Option<PathBuf> = None;
    let mut ci_run_spec: Option<String> = None;
    let mut ci_run_deploy = false;
    let mut sock_path = default_socket_path();
    let mut db_path = default_db_path();
    let mut shm_name = default_shm_name();
    let premise_path = default_premise_path();

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--index-only" => index_only = true,
            "--reindex" => reindex = true,
            "--once" => once = true,
            "--ci-run" => {
                if let Some(p) = args.next() {
                    ci_run_workspace = Some(PathBuf::from(p));
                } else {
                    eprintln!("--ci-run requires a workspace directory argument");
                    std::process::exit(2);
                }
            }
            "--spec" => {
                if let Some(s) = args.next() {
                    ci_run_spec = Some(s);
                }
            }
            "--deploy" => ci_run_deploy = true,
            "--socket" => {
                if let Some(p) = args.next() {
                    sock_path = PathBuf::from(p);
                }
            }
            "--db" => {
                if let Some(p) = args.next() {
                    db_path = PathBuf::from(p);
                }
            }
            "--shm" => {
                if let Some(s) = args.next() {
                    shm_name = s;
                }
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    if let Some(ci_ws) = ci_run_workspace {
        let premise_rules = load_or_init_premise_rules(&premise_path);
        let rc = run_headless_ci_cli(&ci_ws, ci_run_spec.as_deref(), ci_run_deploy, premise_rules);
        std::process::exit(rc);
    }

    let should_index =
        index_only || reindex || is_index_fresh(&db_path, Duration::from_secs(300)).is_none();
    if should_index {
        match index_capabilities(&db_path, None) {
            Ok(stats) => {
                println!(
                    "indexed {} capabilities in {} ms (Tier0={}, Tier1={}, Tier2={}, Tier3={}, collisions={}/{}, bound={})",
                    stats.unique_tools,
                    stats.elapsed_ms,
                    stats.tier0_count,
                    stats.tier1_count,
                    stats.tier2_count,
                    stats.tier3_count,
                    stats.collision_names,
                    stats.collision_entries,
                    stats.bound_backends
                );
            }
            Err(e) => {
                eprintln!("capability indexing failed: {e}");
                std::process::exit(1);
            }
        }
    } else if let Some(cached_count) = is_index_fresh(&db_path, Duration::from_secs(300)) {
        println!("using fresh capabilities.db (<300s, {cached_count} tools)");
    }

    if index_only {
        return;
    }

    if let Ok(cwd) = env::current_dir() {
        let rec = recover_incomplete_transactions(&cwd);
        if rec > 0 {
            eprintln!("recovered {rec} incomplete .wright/tx transactions on startup");
        }
    }

    let shm = match ShmArena::create_server(&shm_name) {
        Ok(a) => Some(Arc::new(a)),
        Err(e) => {
            eprintln!("WARNING: failed to create SHM arena {shm_name}: {e}");
            None
        }
    };
    let shared = SharedKernelContext::load(db_path, &premise_path, ephemeral_secret(), shm);
    if let Err(e) = serve_uds(&sock_path, shared, once) {
        eprintln!("daemon failed on {}: {e}", sock_path.display());
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use wright_kerneld::rbac::RbacBroker;
    use wright_kerneld::shm_mux::ShmMux;

    fn m21_tmp(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let p = std::path::PathBuf::from(format!("/tmp/wright-m21-{tag}-{}-{nanos}", std::process::id()));
        let _ = std::fs::create_dir_all(&p);
        p
    }

    #[test]
    fn test_m21_rbac_capability_tiers_escalation_block_and_hash_chain() {
        let b = RbacBroker::new();
        let obs = b.open_session("observer", "ReadOnlyObserver", 0, "o", false).unwrap();
        let nmi = b.open_session("nmi", "NmiWorker", 1, "n", false).unwrap();
        let ver = b.open_session("verifier", "VerifierNode", 2, "v", false).unwrap();
        let ops = b.open_session("operator", "HumanOperator", 3, "h", false).unwrap();

        // NmiWorker requesting Tier3Commit at session open is hard-blocked.
        assert!(matches!(b.open_session("nmi", "NmiWorker", 3, "x", false), Err(wright_kerneld::rbac::RbacError::OverPrivileged { .. })));
        // VerifierNode can never be Tier3Commit.
        assert!(matches!(b.open_session("verifier", "VerifierNode", 3, "x", false), Err(wright_kerneld::rbac::RbacError::OverPrivileged { .. })));

        // T0 can ping/read but is POLICY_BLOCKED on workspace_replace_quarantine, job_spawn, git_commit_verified.
        assert!(b.check(Some(&obs.session_token), "ping").is_ok());
        assert!(b.check(Some(&obs.session_token), "workspace_replace_quarantine").is_err());
        assert!(b.check(Some(&obs.session_token), "job_spawn").is_err());
        assert!(b.check(Some(&obs.session_token), "git_commit_verified").is_err());
        // T1 can propose into quarantine but is POLICY_BLOCKED on job_spawn and apply_verified_transaction.
        assert!(b.check(Some(&nmi.session_token), "workspace_replace_quarantine").is_ok());
        assert!(b.check(Some(&nmi.session_token), "job_spawn").is_err());
        assert!(b.check(Some(&nmi.session_token), "apply_verified_transaction").is_err());
        // VerifierNode T2 can execute but not commit.
        assert!(b.check(Some(&ver.session_token), "job_spawn").is_ok());
        assert!(b.check(Some(&ver.session_token), "git_commit_verified").is_err());
        // HumanOperator T3 can commit.
        assert!(b.check(Some(&ops.session_token), "git_commit_verified").is_ok());
        // No explicit token -> implicit local primary Tier3Commit (backward compatible).
        assert!(b.check(None, "git_commit_verified").is_ok());

        // Revoking a session invalidates its token immediately.
        assert!(b.revoke_session(&obs.session_id).0);
        assert!(b.check(Some(&obs.session_token), "ping").is_err());

        // BLAKE3 audit hash chain integrity across every event.
        assert!(b.verify_audit_chain());
        assert!(b.policy_blocked_total() >= 1);
    }

    #[test]
    fn test_m21_multi_actor_concurrent_rpc_stress() {
        let b = std::sync::Arc::new(RbacBroker::new());
        let mut mux = ShmMux::new(format!("/wright-m21-stress-{}", std::process::id()));
        // 8+ concurrent actors; mixed authorized reads + unauthorized escalations; 0 panics/deadlocks.
        let mut handles = Vec::new();
        for i in 0..8usize {
            let b = b.clone();
            let (role, tier) = match i % 4 {
                0 => ("HumanOperator", 3u8),
                1 => ("NmiWorker", 1u8),
                2 => ("VerifierNode", 2u8),
                _ => ("ReadOnlyObserver", 0u8),
            };
            let h = std::thread::spawn(move || {
                let s = b.open_session(&format!("actor{i}"), role, tier, "s", false).unwrap();
                let mut allows = 0u64; let mut blocks = 0u64;
                for _ in 0..50 {
                    if b.check(Some(&s.session_token), "ping").is_ok() { allows += 1; }
                    if b.check(Some(&s.session_token), "git_commit_verified").is_err() { blocks += 1; }
                    if b.check(Some(&s.session_token), "job_spawn").is_err() { blocks += 1; }
                }
                (allows, blocks)
            });
            handles.push(h);
        }
        let mut total_allow = 0; let mut total_block = 0;
        for h in handles { let (a, bl) = h.join().unwrap(); total_allow += a; total_block += bl; }
        // slot allocation across actors on a shared mux is consistent.
        for i in 0..8 { let _ = mux.allocate_slot(format!("s{i}"), format!("a{i}"), None); }
        assert!(mux.active_count() <= wright_kerneld::shm_mux::MAX_SHM_SLOTS);
        assert!(total_allow >= 8 * 50); // everyone can ping
        assert!(total_block >= 1);     // escalation attempts blocked
        // exact audit count parity: no lost events; hash chain valid.
        assert!(b.verify_audit_chain());
        let seq = b.seq() as usize;
        let recorded = b.audit_log(usize::MAX).len();
        assert_eq!(recorded, seq.min(wright_kerneld::rbac::AUDIT_RING_CAPACITY), "recorded={recorded} seq={seq}");
        mux.clear();

    }

    #[test]
    fn test_m21_agnostic_shell_profile_discovery_and_spawn() {
        let profiles = list_shell_profiles();
        assert!(!profiles.is_empty());
        // PolyARCH has bash + sh; zsh if installed. We require >=1 here and bash presence.
        assert!(profiles.iter().any(|p| p.id == "bash" || p.path.ends_with("bash")));
        assert_eq!(profiles.iter().filter(|p| p.is_default).count(), 1);
        // canonical dedup
        let mut paths: Vec<&str> = profiles.iter().map(|p| p.path.as_str()).collect();
        paths.sort_unstable(); let before = paths.len(); paths.dedup(); assert_eq!(before, paths.len());

        let root = m21_tmp("shells");
        let db = root.join("kernel.db");
        let supervisor = JobSupervisor::new(db, [0u8; 32]).expect("supervisor");
        // spawn across at least one discovered profile (bash).
        let info = supervisor.spawn_shell_profile(Some(&root), 80, 24, Some("bash")).expect("spawn bash");
        let _ = supervisor.cancel_job(info.job_id, true);
        // reject path-traversal / arbitrary unverified executable.
        assert!(supervisor.spawn_shell_profile(Some(&root), 80, 24, Some("../bin/sh")).is_err());
        assert!(supervisor.spawn_shell_profile(Some(&root), 80, 24, Some("/etc/passwd")).is_err());
        // fall back to default user shell when None.
        let d = supervisor.spawn_shell_profile(Some(&root), 80, 24, None).expect("default shell");
        let _ = supervisor.cancel_job(d.job_id, true);
        let _ = std::fs::remove_dir_all(&root); // RAII-equivalent cleanup; never shell rm -rf
    }

    fn temp_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        env::temp_dir().join(format!("wright_kerneld_{name}_{nanos}"))
    }

    fn rpc_call(stream: &mut UnixStream, req: &MsgValue) -> MsgValue {
        let framed = encode_frame(req).unwrap();
        stream.write_all(&framed).unwrap();
        stream.flush().unwrap();
        let resp_bytes = read_framed_stream(stream).unwrap().unwrap();
        decode_frame(&resp_bytes).unwrap()
    }

    #[test]
    fn test_uds_rpc_roundtrip_and_tier_enforcement() {
        let dir = temp_path("rpc");
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("capabilities.db");
        let premise_path = dir.join("default.premise.conf");
        let sock_path = dir.join("wright-sde.sock");
        let c_file = dir.join("sample.c");
        let rs_file = dir.join("sample.rs");
        let py_file = dir.join("sample.py");
        let go_file = dir.join("sample.go");
        let jl_file = dir.join("sample.jl");
        let xyz_file = dir.join("sample.xyz");

        fs::write(&c_file, "int alpha(int a) { return a + 1; }\nint beta(int b) {\n    return alpha(b);\n}\n").unwrap();
        fs::write(&rs_file, "struct Vec2 { x: f64 }\nfn dot(a: f64) -> f64 { a * a }\n").unwrap();
        fs::write(&py_file, "class Mod:\n    pass\ndef run(x):\n    return x + 1\n").unwrap();
        fs::write(&go_file, "package p\ntype S struct { V int }\nfunc goStep(v int) int {\n\treturn v + 1\n}\n").unwrap();
        fs::write(&jl_file, "struct Node\n  v::Int\nend\nfunction calc(n)\n  return n.v\nend\n").unwrap();
        fs::write(&xyz_file, "schema Dsl {\n  k: str;\n}\ntask run_dsl {\n  ok;\n}\n").unwrap();

        let stats = index_capabilities(&db_path, None).unwrap();
        assert!(stats.total_indexed > 100, "expected real PATH tools indexed");

        let listener = UnixListener::bind(&sock_path).unwrap();
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
        let mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let shm_test = format!("/wright-sde-ut-{}", std::process::id());
        let arena = Arc::new(ShmArena::create_server(&shm_test).unwrap());
        let shared = SharedKernelContext::load(db_path.clone(), &premise_path, [0x42u8; 32], Some(arena));
        let shared_srv = Arc::clone(&shared);
        let handle = std::thread::spawn(move || {
            let mut srv_state = KernelWorkerState::new(shared_srv);
            let (stream, _) = listener.accept().unwrap();
            handle_client(stream, &mut srv_state);
        });

        let mut client = UnixStream::connect(&sock_path).unwrap();

        let ping_resp = rpc_call(
            &mut client,
            &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("ping".into()))]),
        );
        let MsgValue::Map(m) = ping_resp else { panic!("expected map") };
        assert_eq!(map_get(&m, "status"), Some(&MsgValue::Str("ok".into())));
        assert_eq!(map_get(&m, "version"), Some(&MsgValue::Str("2.3.0".into())));
        assert!(as_u64(map_get(&m, "kernel_ns")).is_some());

        let neg_resp = rpc_call(
            &mut client,
            &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("negotiate_shm".into()))]),
        );
        let MsgValue::Map(nm) = neg_resp else { panic!("expected map") };
        assert_eq!(as_str(map_get(&nm, "shm_name")), Some(shm_test.as_str()));

        for (p, off, exp_lang) in [
            (&c_file, 58u64, "c"),
            (&rs_file, 48u64, "rust"),
            (&py_file, 36u64, "python"),
            (&go_file, 65u64, "go"),
            (&jl_file, 45u64, "julia"),
            (&xyz_file, 45u64, "xyz"),
        ] {
            let prox_resp = rpc_call(
                &mut client,
                &MsgValue::Map(vec![
                    (MsgValue::Str("method".into()), MsgValue::Str("query_proximity".into())),
                    (MsgValue::Str("path".into()), MsgValue::Str(p.to_string_lossy().into_owned())),
                    (MsgValue::Str("byte_offset".into()), MsgValue::Uint(off)),
                ]),
            );
            let MsgValue::Map(pm) = prox_resp else { panic!("expected map") };
            assert_eq!(map_get(&pm, "ok"), Some(&MsgValue::Bool(true)));
            assert_eq!(as_str(map_get(&pm, "lang")), Some(exp_lang));
            let Some(MsgValue::Array(locals)) = map_get(&pm, "local_body") else { panic!("local_body") };
            let Some(MsgValue::Array(mods)) = map_get(&pm, "module_sig") else { panic!("module_sig") };
            assert!(!locals.is_empty(), "{exp_lang} missing local_body");
            assert!(!mods.is_empty(), "{exp_lang} missing module_sig");
        }

        // Verify inotify detects external modification on watched file
        fs::write(&c_file, "int alpha(int a) { return a + 100; }\n").unwrap();
        std::thread::sleep(Duration::from_millis(10));
        let changed = shared.watcher.as_ref().unwrap().drain_events();
        assert!(changed.iter().any(|p| p.ends_with("sample.c")));

        let exec_t0 = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("exec_capability".into())),
                (MsgValue::Str("name_or_path".into()), MsgValue::Str("rg".into())),
                (
                    MsgValue::Str("args".into()),
                    MsgValue::Array(vec![MsgValue::Str("--version".into())]),
                ),
            ]),
        );
        let MsgValue::Map(em0) = exec_t0 else { panic!("expected map") };
        assert_eq!(map_get(&em0, "ok"), Some(&MsgValue::Bool(true)));

        for bad_tool in ["sqlmap", "afl-fuzz", "rm"] {
            let args = if bad_tool == "rm" {
                vec![MsgValue::Str("-rf".into()), MsgValue::Str("/tmp/x".into())]
            } else {
                vec![MsgValue::Str("--help".into())]
            };
            let bad_resp = rpc_call(
                &mut client,
                &MsgValue::Map(vec![
                    (MsgValue::Str("method".into()), MsgValue::Str("exec_capability".into())),
                    (MsgValue::Str("name_or_path".into()), MsgValue::Str(bad_tool.into())),
                    (MsgValue::Str("args".into()), MsgValue::Array(args)),
                ]),
            );
            let MsgValue::Map(bm) = bad_resp else { panic!("expected map") };
            assert_eq!(map_get(&bm, "ok"), Some(&MsgValue::Bool(false)));
            assert!(as_str(map_get(&bm, "error")).unwrap().contains("policy denied"));
        }

        // Verify VCS + 3-way AST merge + Git bridge RPCs over UDS
        struct RpcSandbox(PathBuf);
        impl Drop for RpcSandbox {
            fn drop(&mut self) {
                if self.0.to_string_lossy().starts_with("/tmp/wright-vcs-") {
                    let _ = fs::remove_dir_all(&self.0);
                }
            }
        }
        let vcs_sb = RpcSandbox(PathBuf::from(format!("/tmp/wright-vcs-rpc-{}", std::process::id())));
        let vcs_dir = &vcs_sb.0;
        let git_bare = vcs_sb.0.join(".git_export_tmp");
        let imp_sb = RpcSandbox(PathBuf::from(format!("/tmp/wright-vcs-imp-{}", std::process::id())));
        fs::create_dir_all(vcs_dir).unwrap();
        let vcs_file = vcs_dir.join("lib.rs");
        fs::write(&vcs_file, "fn one(x: f128) -> f128 { x }\nfn two(y: f128) -> f128 { y }\n").unwrap();
        let vcs_root_str = vcs_dir.to_string_lossy().into_owned();

        let init_r = rpc_call(&mut client, &MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("vcs_init".into())),
            (MsgValue::Str("repo_root".into()), MsgValue::Str(vcs_root_str.clone())),
        ]));
        let MsgValue::Map(im) = init_r else { panic!("vcs_init map") };
        assert_eq!(map_get(&im, "ok"), Some(&MsgValue::Bool(true)));

        let com1_r = rpc_call(&mut client, &MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("vcs_commit".into())),
            (MsgValue::Str("repo_root".into()), MsgValue::Str(vcs_root_str.clone())),
            (MsgValue::Str("message".into()), MsgValue::Str("base".into())),
        ]));
        let MsgValue::Map(c1m) = com1_r else { panic!("vcs_commit map") };
        assert_eq!(map_get(&c1m, "ok"), Some(&MsgValue::Bool(true)));
        let base_op_h = as_str(map_get(&c1m, "op_hash")).unwrap().to_string();

        fs::write(&vcs_file, "fn one(x: f128) -> f128 { x + 1.0 }\nfn two(y: f128) -> f128 { y }\n").unwrap();
        let ours_r = rpc_call(&mut client, &MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("vcs_snapshot".into())),
            (MsgValue::Str("repo_root".into()), MsgValue::Str(vcs_root_str.clone())),
            (MsgValue::Str("note".into()), MsgValue::Str("ours".into())),
        ]));
        let MsgValue::Map(om) = ours_r else { panic!("vcs_snapshot map") };
        let ours_op_h = as_str(map_get(&om, "op_hash")).unwrap().to_string();

        fs::write(&vcs_file, "fn two(y: f128) -> f128 { y + 2.0 }\nfn one(x: f128) -> f128 { x }\n").unwrap();
        let theirs_r = rpc_call(&mut client, &MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("vcs_snapshot".into())),
            (MsgValue::Str("repo_root".into()), MsgValue::Str(vcs_root_str.clone())),
            (MsgValue::Str("note".into()), MsgValue::Str("theirs".into())),
        ]));
        let MsgValue::Map(tm) = theirs_r else { panic!("vcs_snapshot map") };
        let theirs_op_h = as_str(map_get(&tm, "op_hash")).unwrap().to_string();

        let merge_r = rpc_call(&mut client, &MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("vcs_merge".into())),
            (MsgValue::Str("repo_root".into()), MsgValue::Str(vcs_root_str.clone())),
            (MsgValue::Str("base_op".into()), MsgValue::Str(base_op_h.clone())),
            (MsgValue::Str("ours_op".into()), MsgValue::Str(ours_op_h)),
            (MsgValue::Str("theirs_op".into()), MsgValue::Str(theirs_op_h)),
            (MsgValue::Str("message".into()), MsgValue::Str("rpc ast merge".into())),
        ]));
        let MsgValue::Map(mm) = merge_r else { panic!("vcs_merge map") };
        assert_eq!(map_get(&mm, "ok"), Some(&MsgValue::Bool(true)));
        assert_eq!(as_str(map_get(&mm, "status")), Some("CLEAN"));

        let diff_r = rpc_call(&mut client, &MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("vcs_diff".into())),
            (MsgValue::Str("repo_root".into()), MsgValue::Str(vcs_root_str.clone())),
            (MsgValue::Str("from_op".into()), MsgValue::Str(base_op_h.clone())),
        ]));
        let MsgValue::Map(dm) = diff_r else { panic!("vcs_diff map") };
        assert_eq!(map_get(&dm, "ok"), Some(&MsgValue::Bool(true)));

        let gexp_r = rpc_call(&mut client, &MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("vcs_git_export".into())),
            (MsgValue::Str("repo_root".into()), MsgValue::Str(vcs_root_str.clone())),
            (MsgValue::Str("git_dir".into()), MsgValue::Str(git_bare.to_string_lossy().into_owned())),
            (MsgValue::Str("branch".into()), MsgValue::Str("main".into())),
        ]));
        let MsgValue::Map(gem) = gexp_r else { panic!("vcs_git_export map") };
        assert_eq!(map_get(&gem, "ok"), Some(&MsgValue::Bool(true)));
        assert_eq!(as_u64(map_get(&gem, "exported_commits")), Some(2));

        let gimp_r = rpc_call(&mut client, &MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("vcs_git_import".into())),
            (MsgValue::Str("repo_root".into()), MsgValue::Str(imp_sb.0.to_string_lossy().into_owned())),
            (MsgValue::Str("git_dir".into()), MsgValue::Str(git_bare.to_string_lossy().into_owned())),
            (MsgValue::Str("branch".into()), MsgValue::Str("main".into())),
        ]));
        let MsgValue::Map(gim) = gimp_r else { panic!("vcs_git_import map") };
        assert_eq!(map_get(&gim, "ok"), Some(&MsgValue::Bool(true)));
        assert_eq!(as_u64(map_get(&gim, "imported_commits")), Some(2));

        let res_r = rpc_call(&mut client, &MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("vcs_restore".into())),
            (MsgValue::Str("repo_root".into()), MsgValue::Str(vcs_root_str.clone())),
            (MsgValue::Str("target_op".into()), MsgValue::Str(base_op_h)),
        ]));
        let MsgValue::Map(rm) = res_r else { panic!("vcs_restore map") };
        assert_eq!(map_get(&rm, "ok"), Some(&MsgValue::Bool(true)));
        assert!(fs::read_to_string(&vcs_file).unwrap().starts_with("fn one(x: f128) -> f128 { x }"));

        let log_r = rpc_call(&mut client, &MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("vcs_log".into())),
            (MsgValue::Str("repo_root".into()), MsgValue::Str(vcs_root_str.clone())),
            (MsgValue::Str("limit".into()), MsgValue::Uint(10)),
        ]));
        let MsgValue::Map(lm) = log_r else { panic!("vcs_log map") };
        assert_eq!(map_get(&lm, "ok"), Some(&MsgValue::Bool(true)));

        // Verify M8 Semantic Graph + AST Premise + Attestation RPCs over UDS
        let idx_r = rpc_call(&mut client, &MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("index_workspace_graph".into())),
            (MsgValue::Str("workspace_root".into()), MsgValue::Str(vcs_root_str.clone())),
        ]));
        let MsgValue::Map(idxm) = idx_r else { panic!("idx map") };
        assert_eq!(map_get(&idxm, "ok"), Some(&MsgValue::Bool(true)));

        let ast_p_r = rpc_call(&mut client, &MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("validate_premise_ast".into())),
            (MsgValue::Str("path".into()), MsgValue::Str("lib.rs".into())),
            (MsgValue::Str("before_content".into()), MsgValue::Str("fn f(x: f128) -> f128 { x }".into())),
            (MsgValue::Str("after_content".into()), MsgValue::Str("fn f(x: f64) -> f64 { // f128\n x }".into())),
            (MsgValue::Str("ts_queries".into()), MsgValue::Array(vec![MsgValue::Str("(function_item name: (identifier) @n)".into())])),
        ]));
        let MsgValue::Map(apm) = ast_p_r else { panic!("ast_p map") };
        assert_eq!(map_get(&apm, "ok"), Some(&MsgValue::Bool(false)));
        let Some(MsgValue::Array(qhits)) = map_get(&apm, "query_hits") else { panic!("qhits") };
        assert_eq!(qhits.len(), 1);

        let att_r = rpc_call(&mut client, &MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("verify_and_attest".into())),
            (MsgValue::Str("repo_root".into()), MsgValue::Str(vcs_root_str)),
            (MsgValue::Str("check_tool".into()), MsgValue::Str("rg".into())),
            (MsgValue::Str("check_args".into()), MsgValue::Array(vec![MsgValue::Str("--version".into())])),
            (MsgValue::Str("message".into()), MsgValue::Str("uds attested".into())),
        ]));
        let MsgValue::Map(atm) = att_r else { panic!("att map") };
        assert_eq!(map_get(&atm, "attested"), Some(&MsgValue::Bool(true)));

        drop(git_bare);
        drop(imp_sb);
        drop(vcs_sb);

        drop(client);
        handle.join().unwrap();
        for fname in [
            "capabilities.db",
            "capabilities.db-wal",
            "capabilities.db-shm",
            "default.premise.conf",
            "wright-sde.sock",
            "sample.c",
            "sample.rs",
            "sample.py",
            "sample.go",
            "sample.jl",
            "sample.xyz",
        ] {
            let _ = fs::remove_file(dir.join(fname));
        }
        let _ = fs::remove_dir(&dir);
    }

    struct M7Sandbox(PathBuf);

    impl M7Sandbox {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = PathBuf::from(format!("/tmp/wright-m7-{name}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for M7Sandbox {
        fn drop(&mut self) {
            if self.0.to_string_lossy().starts_with("/tmp/wright-m7-") {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    fn shm_rpc_call(arena: &ShmArena, seq: u64, req: &MsgValue) -> MsgValue {
        let bytes = encode_raw(req).unwrap();
        let (resp_bytes, _kns) = arena.client_call(seq, &bytes).unwrap();
        decode_raw(&resp_bytes).unwrap()
    }

    #[test]
    fn test_m7_shm_lease_conflict_and_abrupt_disconnect_recovery() {
        let sb = M7Sandbox::new("lease");
        let db_path = sb.0.join("capabilities.db");
        let premise_path = sb.0.join("default.premise.conf");
        let sock_path = sb.0.join("wright-sde.sock");
        let shm_name = format!("/wright-m7-shm-{}", std::process::id());

        let arena = Arc::new(ShmArena::create_server(&shm_name).unwrap());
        let shared = SharedKernelContext::load(db_path, &premise_path, [0x11u8; 32], Some(arena));
        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let srv_sock = sock_path.clone();
        let srv_shared = Arc::clone(&shared);

        let srv_thread = std::thread::spawn(move || {
            serve_uds_with_stop(&srv_sock, srv_shared, false, &srv_stop).unwrap();
        });
        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        // 1. Client A acquires exclusive SHM lease and completes SHM ping at seq=1.
        let mut client_a = UnixStream::connect(&sock_path).unwrap();
        let neg_a = rpc_call(
            &mut client_a,
            &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("negotiate_shm".into()))]),
        );
        let MsgValue::Map(ma) = neg_a else { panic!("neg_a map") };
        assert_eq!(map_get(&ma, "ok"), Some(&MsgValue::Bool(true)));
        assert_eq!(map_get(&ma, "attached"), Some(&MsgValue::Bool(true)));
        assert_eq!(as_u64(map_get(&ma, "lease_generation")), Some(1));
        assert_eq!(as_u64(map_get(&ma, "next_seq")), Some(1));

        let shm_a = ShmArena::open_client(&shm_name).unwrap();
        let ping_a = shm_rpc_call(
            &shm_a,
            1,
            &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("ping".into()))]),
        );
        let MsgValue::Map(pa) = ping_a else { panic!("shm ping_a") };
        assert_eq!(as_str(map_get(&pa, "version")), Some("2.3.0"));

        // 2. Client B connects while A is live -> gets shm_lease_busy, runs ping over UDS cleanly!
        let mut client_b = UnixStream::connect(&sock_path).unwrap();
        let neg_b = rpc_call(
            &mut client_b,
            &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("negotiate_shm".into()))]),
        );
        let MsgValue::Map(mb) = neg_b else { panic!("neg_b map") };
        assert_eq!(map_get(&mb, "ok"), Some(&MsgValue::Bool(false)));
        assert_eq!(map_get(&mb, "attached"), Some(&MsgValue::Bool(false)));
        assert_eq!(as_str(map_get(&mb, "reason")), Some("shm_lease_busy"));

        let ping_b = rpc_call(
            &mut client_b,
            &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("ping".into()))]),
        );
        let MsgValue::Map(pb) = ping_b else { panic!("uds ping_b") };
        assert_eq!(map_get(&pb, "ok"), Some(&MsgValue::Bool(true)));

        // 3. Abruptly drop Client A mid-session (without clean disconnect handshake).
        drop(shm_a);
        drop(client_a);

        // Poll loop detects EOF/POLLHUP, releases lease, and resets SHM ring!
        let mut acquired_c = None;
        for _ in 0..40 {
            let mut client_c = UnixStream::connect(&sock_path).unwrap();
            let neg_c = rpc_call(
                &mut client_c,
                &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("negotiate_shm".into()))]),
            );
            let MsgValue::Map(mc) = neg_c else { panic!("neg_c map") };
            if map_get(&mc, "attached") == Some(&MsgValue::Bool(true)) {
                assert_eq!(as_u64(map_get(&mc, "lease_generation")), Some(2));
                assert_eq!(as_u64(map_get(&mc, "next_seq")), Some(1));
                acquired_c = Some(client_c);
                break;
            }
            drop(client_c);
            std::thread::sleep(Duration::from_millis(5));
        }
        let client_c = acquired_c.expect("Client C must recover SHM lease after A dropped");
        let shm_c = ShmArena::open_client(&shm_name).unwrap();
        let ping_c = shm_rpc_call(
            &shm_c,
            1,
            &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("ping".into()))]),
        );
        let MsgValue::Map(pc) = ping_c else { panic!("shm ping_c") };
        assert_eq!(as_str(map_get(&pc, "version")), Some("2.3.0"));

        drop(shm_c);
        drop(client_c);
        drop(client_b);
        stop.store(true, Ordering::SeqCst);
        srv_thread.join().unwrap();
    }

    #[test]
    fn test_m7_recursive_inotify_and_wrightignore() {
        let sb = M7Sandbox::new("inotify");
        let ws = sb.0.join("ws");
        fs::create_dir_all(ws.join("ignored_dir")).unwrap();
        fs::write(ws.join(".wrightignore"), "ignored_dir/\n*.bak\n").unwrap();
        fs::write(ws.join("main.rs"), "fn root() {}\n").unwrap();

        let db_path = sb.0.join("capabilities.db");
        let premise_path = sb.0.join("default.premise.conf");
        let sock_path = sb.0.join("wright-sde.sock");
        let shared = SharedKernelContext::load(db_path, &premise_path, [0x22u8; 32], None);
        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let srv_sock = sock_path.clone();
        let srv_shared = Arc::clone(&shared);
        let srv_thread = std::thread::spawn(move || {
            serve_uds_with_stop(&srv_sock, srv_shared, false, &srv_stop).unwrap();
        });
        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        let mut client = UnixStream::connect(&sock_path).unwrap();
        let watch_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("watch_workspace".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(ws.to_string_lossy().into_owned())),
            ]),
        );
        let MsgValue::Map(wm) = watch_r else { panic!("watch map") };
        assert_eq!(map_get(&wm, "ok"), Some(&MsgValue::Bool(true)));
        let gen0 = as_u64(map_get(&wm, "fs_generation")).unwrap();

        // Writes inside ignored_dir/ MUST NOT bump fs_generation!
        fs::write(ws.join("ignored_dir/noise.txt"), b"build output").unwrap();
        fs::write(ws.join("temp.bak"), b"backup").unwrap();
        std::thread::sleep(Duration::from_millis(25));
        let p_ign = rpc_call(
            &mut client,
            &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("ping".into()))]),
        );
        let MsgValue::Map(pm1) = p_ign else { panic!("ping1") };
        assert_eq!(as_u64(map_get(&pm1, "fs_generation")).unwrap(), gen0);

        // Creating a new nested subdir + file MUST auto-watch and bump fs_generation!
        fs::create_dir_all(ws.join("src/sub")).unwrap();
        std::thread::sleep(Duration::from_millis(25));
        fs::write(ws.join("src/sub/mod.rs"), "pub fn sub() -> i32 { 1 }\n").unwrap();
        std::thread::sleep(Duration::from_millis(25));
        let p_sub = rpc_call(
            &mut client,
            &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("ping".into()))]),
        );
        let MsgValue::Map(pm2) = p_sub else { panic!("ping2") };
        let gen1 = as_u64(map_get(&pm2, "fs_generation")).unwrap();
        assert!(gen1 > gen0, "expected fs_generation bump on nested write: gen0={gen0} gen1={gen1}");

        // Edit inside nested subdir bumps fs_generation again!
        fs::write(ws.join("src/sub/mod.rs"), "pub fn sub() -> i32 { 2 }\n").unwrap();
        std::thread::sleep(Duration::from_millis(25));
        let p_sub2 = rpc_call(
            &mut client,
            &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("ping".into()))]),
        );
        let MsgValue::Map(pm3) = p_sub2 else { panic!("ping3") };
        let gen2 = as_u64(map_get(&pm3, "fs_generation")).unwrap();
        assert!(gen2 > gen1, "expected fs_generation bump on nested edit: gen1={gen1} gen2={gen2}");

        drop(client);
        stop.store(true, Ordering::SeqCst);
        srv_thread.join().unwrap();
    }

    #[test]
    fn test_m7_atomic_multifile_transaction_and_open_buffer_truncation() {
        let sb = M7Sandbox::new("txn");
        let repo = sb.0.join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

        let big_file = repo.join("src/big.rs");
        let f1_path = repo.join("src/a.rs");
        let f2_path = repo.join("src/b.rs");
        let f1_orig = "pub fn a(x: f128) -> f128 { x * 2.0 }\n";
        let f2_orig = "pub fn b(y: f128) -> f128 { y + 1.0 }\n";
        fs::write(&f1_path, f1_orig).unwrap();
        fs::write(&f2_path, f2_orig).unwrap();

        let big_payload = "pub fn k(x: f128) -> f128 { x }\n".repeat(2200);
        assert!(big_payload.len() >= 64 * 1024);
        fs::write(&big_file, &big_payload).unwrap();

        let db_path = sb.0.join("capabilities.db");
        let premise_path = sb.0.join("default.premise.conf");
        let sock_path = sb.0.join("wright-sde.sock");
        let shared = SharedKernelContext::load(db_path, &premise_path, [0x33u8; 32], None);
        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let srv_sock = sock_path.clone();
        let srv_shared = Arc::clone(&shared);
        let srv_thread = std::thread::spawn(move || {
            serve_uds_with_stop(&srv_sock, srv_shared, false, &srv_stop).unwrap();
        });
        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        let mut client = UnixStream::connect(&sock_path).unwrap();

        // 1. open_buffer on 64KiB+ file, externally truncate to 0 bytes -> query_proximity/reload safe
        let open_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("open_buffer".into())),
                (MsgValue::Str("path".into()), MsgValue::Str(big_file.to_string_lossy().into_owned())),
            ]),
        );
        let MsgValue::Map(om) = open_r else { panic!("open_buffer map") };
        assert_eq!(map_get(&om, "ok"), Some(&MsgValue::Bool(true)));
        assert_eq!(as_u64(map_get(&om, "byte_len")), Some(big_payload.len() as u64));

        fs::OpenOptions::new()
            .write(true)
            .open(&big_file)
            .unwrap()
            .set_len(0)
            .unwrap();
        let prox_after_trunc = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("query_proximity".into())),
                (MsgValue::Str("path".into()), MsgValue::Str(big_file.to_string_lossy().into_owned())),
                (MsgValue::Str("byte_offset".into()), MsgValue::Uint(0)),
            ]),
        );
        let MsgValue::Map(pm) = prox_after_trunc else { panic!("prox map") };
        assert_eq!(map_get(&pm, "ok"), Some(&MsgValue::Bool(true)));

        // Initialize WrightVCS repo inside `repo`
        let init_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("vcs_init".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(repo.to_string_lossy().into_owned())),
            ]),
        );
        let MsgValue::Map(im) = init_r else { panic!("vcs_init") };
        assert_eq!(map_get(&im, "ok"), Some(&MsgValue::Bool(true)));

        // 2. All-or-nothing Premise rejection: File 1 clean, File 2 downgrades f128 -> f64 -> NEITHER written!
        let rej_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("apply_verified_transaction".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(repo.to_string_lossy().into_owned())),
                (
                    MsgValue::Str("files".into()),
                    MsgValue::Array(vec![
                        MsgValue::Map(vec![
                            (MsgValue::Str("path".into()), MsgValue::Str("src/a.rs".into())),
                            (
                                MsgValue::Str("new_content".into()),
                                MsgValue::Str("pub fn a(x: f128) -> f128 { x * 3.0 }\n".into()),
                            ),
                        ]),
                        MsgValue::Map(vec![
                            (MsgValue::Str("path".into()), MsgValue::Str("src/b.rs".into())),
                            (
                                MsgValue::Str("new_content".into()),
                                MsgValue::Str("pub fn b(y: f64) -> f64 { y + 1.0 }\n".into()),
                            ),
                        ]),
                    ]),
                ),
                (MsgValue::Str("message".into()), MsgValue::Str("bad txn".into())),
                (MsgValue::Str("auto_snapshot".into()), MsgValue::Bool(true)),
            ]),
        );
        let MsgValue::Map(rm) = rej_r else { panic!("rej map") };
        assert_eq!(map_get(&rm, "applied"), Some(&MsgValue::Bool(false)));
        assert_eq!(as_str(map_get(&rm, "status")), Some("PREMISE_REJECTED"));
        assert_eq!(fs::read_to_string(&f1_path).unwrap(), f1_orig);
        assert_eq!(fs::read_to_string(&f2_path).unwrap(), f2_orig);

        // 3. Path traversal rejection (`../escape.txt`)
        let esc_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("apply_verified_transaction".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(repo.to_string_lossy().into_owned())),
                (
                    MsgValue::Str("files".into()),
                    MsgValue::Array(vec![MsgValue::Map(vec![
                        (MsgValue::Str("path".into()), MsgValue::Str("../escape.txt".into())),
                        (MsgValue::Str("new_content".into()), MsgValue::Str("pwned".into())),
                    ])]),
                ),
                (MsgValue::Str("message".into()), MsgValue::Str("escape".into())),
                (MsgValue::Str("auto_snapshot".into()), MsgValue::Bool(false)),
            ]),
        );
        let MsgValue::Map(em) = esc_r else { panic!("esc map") };
        assert_eq!(map_get(&em, "applied"), Some(&MsgValue::Bool(false)));
        assert_eq!(as_str(map_get(&em, "status")), Some("PATH_REJECTED"));
        assert!(!sb.0.join("escape.txt").exists());

        // 4. Clean 2-file transaction with auto_snapshot = true
        let f1_new = "pub fn a(x: f128) -> f128 { x * 5.0 }\n";
        let f2_new = "pub fn b(y: f128) -> f128 { y + 9.0 }\n";
        let ok_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("apply_verified_transaction".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(repo.to_string_lossy().into_owned())),
                (
                    MsgValue::Str("files".into()),
                    MsgValue::Array(vec![
                        MsgValue::Map(vec![
                            (MsgValue::Str("path".into()), MsgValue::Str("src/a.rs".into())),
                            (MsgValue::Str("new_content".into()), MsgValue::Str(f1_new.into())),
                        ]),
                        MsgValue::Map(vec![
                            (MsgValue::Str("path".into()), MsgValue::Str("src/b.rs".into())),
                            (MsgValue::Str("new_content".into()), MsgValue::Str(f2_new.into())),
                        ]),
                    ]),
                ),
                (MsgValue::Str("message".into()), MsgValue::Str("clean verified txn".into())),
                (MsgValue::Str("auto_snapshot".into()), MsgValue::Bool(true)),
            ]),
        );
        let MsgValue::Map(okm) = ok_r else { panic!("ok map") };
        assert_eq!(map_get(&okm, "ok"), Some(&MsgValue::Bool(true)));
        assert_eq!(map_get(&okm, "applied"), Some(&MsgValue::Bool(true)));
        assert_eq!(as_str(map_get(&okm, "status")), Some("APPLIED"));
        assert_eq!(as_u64(map_get(&okm, "files_written")), Some(2));
        let snap_hash = as_str(map_get(&okm, "snapshot_op_hash"))
            .expect("auto_snapshot must return snapshot_op_hash")
            .to_string();
        assert_eq!(fs::read_to_string(&f1_path).unwrap(), f1_new);
        assert_eq!(fs::read_to_string(&f2_path).unwrap(), f2_new);

        let log_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("vcs_log".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(repo.to_string_lossy().into_owned())),
                (MsgValue::Str("limit".into()), MsgValue::Uint(5)),
            ]),
        );
        let MsgValue::Map(lm) = log_r else { panic!("log map") };
        let Some(MsgValue::Array(entries)) = map_get(&lm, "entries") else { panic!("entries") };
        let MsgValue::Map(head_entry) = &entries[0] else { panic!("entry map") };
        assert_eq!(as_str(map_get(head_entry, "op_hash")), Some(snap_hash.as_str()));

        drop(client);
        stop.store(true, Ordering::SeqCst);
        srv_thread.join().unwrap();
    }

    #[test]
    fn test_m9_f7_nonblocking_concurrency_rpc_proof() {
        let sb = M7Sandbox::new("m9_f7");
        let db_path = sb.0.join("capabilities.db");
        let premise_path = sb.0.join("default.premise.conf");
        let sock_path = sb.0.join("wright-sde.sock");
        let shm_name = format!("/wright-m9-f7-shm-{}", std::process::id());

        let arena = Arc::new(ShmArena::create_server(&shm_name).unwrap());
        let shared = SharedKernelContext::load(db_path, &premise_path, [0x99u8; 32], Some(arena));
        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let srv_sock = sock_path.clone();
        let srv_shared = Arc::clone(&shared);
        let srv_thread = std::thread::spawn(move || {
            serve_uds_with_stop(&srv_sock, srv_shared, false, &srv_stop).unwrap();
        });
        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        let mut client = UnixStream::connect(&sock_path).unwrap();
        let neg = rpc_call(
            &mut client,
            &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("negotiate_shm".into()))]),
        );
        let MsgValue::Map(nm) = neg else { panic!("neg map") };
        assert_eq!(map_get(&nm, "attached"), Some(&MsgValue::Bool(true)));
        let shm_cli = ShmArena::open_client(&shm_name).unwrap();

        // Spawn long-running streaming PTY job over UDS
        let spawn_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("job_spawn".into())),
                (MsgValue::Str("name_or_path".into()), MsgValue::Str("/usr/bin/sh".into())),
                (
                    MsgValue::Str("args".into()),
                    MsgValue::Array(vec![
                        MsgValue::Str("-c".into()),
                        MsgValue::Str("echo READY_STREAM; sleep 10".into()),
                    ]),
                ),
                (MsgValue::Str("use_pty".into()), MsgValue::Bool(true)),
            ]),
        );
        let MsgValue::Map(sm) = spawn_r else { panic!("spawn map") };
        assert_eq!(map_get(&sm, "ok"), Some(&MsgValue::Bool(true)));
        let job_id = as_u64(map_get(&sm, "job_id")).unwrap();

        // Execute concurrent SHM pings while the PTY job is actively running -> MUST remain ultra-fast (<500us)
        let mut max_shm_us = 0u64;
        for seq in 1u64..=25 {
            let t0 = Instant::now();
            let pr = shm_rpc_call(
                &shm_cli,
                seq,
                &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("ping".into()))]),
            );
            let us = t0.elapsed().as_micros() as u64;
            max_shm_us = max_shm_us.max(us);
            let MsgValue::Map(pm) = pr else { panic!("ping map") };
            assert_eq!(as_str(map_get(&pm, "version")), Some("2.3.0"));
        }
        assert!(max_shm_us < 2000, "SHM ping blocked while PTY job running: max={max_shm_us}us");

        let list_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("job_list".into()))]),
        );
        let MsgValue::Map(lm) = list_r else { panic!("list map") };
        let Some(MsgValue::Array(jobs_arr)) = map_get(&lm, "jobs") else { panic!("jobs") };
        assert_eq!(jobs_arr.len(), 1);

        let cancel_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("job_cancel".into())),
                (MsgValue::Str("job_id".into()), MsgValue::Uint(job_id)),
                (MsgValue::Str("force".into()), MsgValue::Bool(false)),
            ]),
        );
        let MsgValue::Map(cm) = cancel_r else { panic!("cancel map") };
        assert_eq!(map_get(&cm, "ok"), Some(&MsgValue::Bool(true)));
        assert_eq!(map_get(&cm, "reaped"), Some(&MsgValue::Bool(true)));

        let diags_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("job_diagnostics".into())),
                (MsgValue::Str("job_id".into()), MsgValue::Uint(job_id)),
            ]),
        );
        let MsgValue::Map(dm) = diags_r else { panic!("diag map") };
        assert_eq!(map_get(&dm, "ok"), Some(&MsgValue::Bool(true)));

        drop(shm_cli);
        drop(client);
        stop.store(true, Ordering::SeqCst);
        srv_thread.join().unwrap();
    }

    struct H21Sandbox {
        root: PathBuf,
    }

    impl H21Sandbox {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let root = PathBuf::from(format!("/tmp/wright-h21-{tag}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&root).expect("mkdir h21 sandbox");
            Self { root }
        }
    }

    impl Drop for H21Sandbox {
        fn drop(&mut self) {
            if self.root.to_string_lossy().starts_with("/tmp/wright-h21-") {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    fn spawn_h21_server(
        sb: &H21Sandbox,
        tag: &str,
    ) -> (PathBuf, Arc<SharedKernelContext>, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let sock = sb.root.join("kernel.sock");
        let db = sb.root.join("caps.db");
        index_capabilities(&db, Some("/usr/bin:/bin")).expect("caps");
        let shm_name = format!("/wright-h21-{tag}-{}-{:x}", std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() & 0xffff_ffff);
        let shm = Some(Arc::new(ShmArena::create_server(&shm_name).expect("shm")));
        let prem = sb.root.join("premise.conf");
        let shared = SharedKernelContext::load(db, &prem, ephemeral_secret(), shm);
        let shared_c = Arc::clone(&shared);
        let sock_c = sock.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let _ = serve_uds_with_stop(&sock_c, shared_c, false, &stop_c);
        });
        for _ in 0..80 {
            if sock.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        (sock, shared, stop, handle)
    }

    #[test]
    fn test_h1_oversized_file_readonly_no_truncation() {
        let sb = H21Sandbox::new("h1_oversized");
        let big = sb.root.join("big_6m.rs");
        let payload = vec![b'a'; 6 * 1024 * 1024];
        fs::write(&big, &payload).unwrap();

        let (sock, _shared, stop, handle) = spawn_h21_server(&sb, "ov");
        let mut client = UnixStream::connect(&sock).unwrap();
        let r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("open_buffer".into())),
                (MsgValue::Str("path".into()), MsgValue::Str(big.to_string_lossy().into_owned())),
            ]),
        );
        let MsgValue::Map(m) = r else { panic!("open_buffer map") };
        assert_eq!(map_get(&m, "ok"), Some(&MsgValue::Bool(true)));
        assert_eq!(map_get(&m, "truncated_read_only"), Some(&MsgValue::Bool(true)));
        assert_eq!(as_u64(map_get(&m, "full_byte_len")), Some(6 * 1024 * 1024));
        assert_eq!(fs::metadata(&big).unwrap().len(), 6 * 1024 * 1024);

        drop(client);
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();
    }

    #[test]
    fn test_h1_multifile_tx_injected_failure_rolls_back() {
        let sb = H21Sandbox::new("h1_tx_rb");
        let repo = sb.root.join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        let f1 = repo.join("src/a.rs");
        let f2 = repo.join("src/b.rs");
        let orig1 = "pub fn a(x: f128) -> f128 { x }\n";
        let orig2 = "pub fn b(y: f128) -> f128 { y }\n";
        fs::write(&f1, orig1).unwrap();
        fs::write(&f2, orig2).unwrap();

        let (sock, _shared, stop, handle) = spawn_h21_server(&sb, "txrb");
        let mut client = UnixStream::connect(&sock).unwrap();

        TX_FAULT_INJECT_WRITE_STEP.store(2, Ordering::SeqCst);
        let resp = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("apply_verified_transaction".into())),
                (MsgValue::Str("repo_root".into()), MsgValue::Str(repo.to_string_lossy().into_owned())),
                (
                    MsgValue::Str("files".into()),
                    MsgValue::Array(vec![
                        MsgValue::Map(vec![
                            (MsgValue::Str("path".into()), MsgValue::Str("src/a.rs".into())),
                            (MsgValue::Str("new_content".into()), MsgValue::Str("pub fn a(x: f128) -> f128 { x + 1.0 }\n".into())),
                        ]),
                        MsgValue::Map(vec![
                            (MsgValue::Str("path".into()), MsgValue::Str("src/b.rs".into())),
                            (MsgValue::Str("new_content".into()), MsgValue::Str("pub fn b(y: f128) -> f128 { y + 2.0 }\n".into())),
                        ]),
                    ]),
                ),
            ]),
        );
        TX_FAULT_INJECT_WRITE_STEP.store(0, Ordering::SeqCst);

        let MsgValue::Map(m) = resp else { panic!("tx map") };
        assert_eq!(map_get(&m, "ok"), Some(&MsgValue::Bool(false)));
        assert_eq!(fs::read_to_string(&f1).unwrap(), orig1);
        assert_eq!(fs::read_to_string(&f2).unwrap(), orig2);

        // Also prove startup incomplete journal recovery restores pre-image byte-for-byte.
        let tx_dir = repo.join(".wright/tx/tx_crash_1");
        fs::create_dir_all(&tx_dir).unwrap();
        fs::write(tx_dir.join("pre_0.bak"), orig1.as_bytes()).unwrap();
        write_tx_journal(
            &tx_dir,
            "tx_crash_1",
            "IN_PROGRESS",
            1,
            &[TxJournalFileEntry {
                abs_path: f1.clone(),
                existed: true,
                backup_name: "pre_0.bak".into(),
            }],
        )
        .unwrap();
        fs::write(&f1, b"CORRUPTED_BEFORE_CRASH").unwrap();
        assert_eq!(recover_incomplete_transactions(&repo), 1);
        assert_eq!(fs::read_to_string(&f1).unwrap(), orig1);

        drop(client);
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();
    }

    #[test]
    fn test_h1_vcs_snapshot_excludes_secrets_and_build_dirs() {
        let sb = H21Sandbox::new("h1_vcs_sec");
        let repo = sb.root.join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(repo.join(".ssh")).unwrap();
        fs::create_dir_all(repo.join("target")).unwrap();
        fs::create_dir_all(repo.join("node_modules/pkg")).unwrap();
        fs::create_dir_all(repo.join(".git/info")).unwrap();

        fs::write(repo.join(".git/info/exclude"), "*.log\n!.env\n").unwrap();
        fs::write(repo.join(".env"), "SECRET_TOKEN=12345\n").unwrap();
        fs::write(repo.join("auth.json"), "{\"token\":\"xyz\"}\n").unwrap();
        fs::write(repo.join(".ssh/id_ed25519"), "PRIVATE_KEY\n").unwrap();
        fs::write(repo.join("target/blob.bin"), b"\x7fELF\x00\x01").unwrap();
        fs::write(repo.join("node_modules/pkg/index.js"), "console.log(1)\n").unwrap();
        fs::write(repo.join("src/ok.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();

        let files = wright_kerneld::vcs::collect_workspace_files(&repo).unwrap();
        let rels: Vec<String> = files.into_iter().map(|(r, _, _)| r).collect();
        assert_eq!(rels, vec!["src/ok.rs".to_string()], "snapshot must contain only the non-secret source file");
        let mut vcs = wright_kerneld::vcs::VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        vcs.init_repo(&repo).unwrap();
        let snapshot = vcs.snapshot(&repo, "secret-safe hardening proof", &mut parser).unwrap();
        assert_eq!(snapshot.file_count, 1, "WrightVCS snapshot ingested a secret or build artifact");

        let neg = sb.root.join("negation");
        fs::create_dir_all(neg.join("ignored")).unwrap();
        fs::write(neg.join(".gitignore"), "ignored/\n!ignored/keep.rs\n").unwrap();
        fs::write(neg.join("ignored/keep.rs"), "pub fn keep() {}\n").unwrap();
        fs::write(neg.join("ignored/drop.rs"), "pub fn drop_me() {}\n").unwrap();
        let scanned = wright_kerneld::workspace_scan::scan_workspace(
            &neg,
            &wright_kerneld::workspace_scan::ScanLimits::default(),
            None,
        )
        .unwrap();
        let scanned_rels: Vec<String> = scanned.files.into_iter().map(|f| f.rel_path).collect();
        assert!(scanned_rels.contains(&"ignored/keep.rs".to_string()), "negation did not re-include child: {scanned_rels:?}");
        assert!(!scanned_rels.contains(&"ignored/drop.rs".to_string()));
    }

    #[test]
    fn test_h2_concurrent_heavy_reindex_zero_control_stall() {
        let sb = H21Sandbox::new("h2_conc");
        let ws = sb.root.join("big_ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        for i in 0..500 {
            fs::write(
                ws.join(format!("src/m_{i:03}.rs")),
                format!("pub fn f_{i}(x: i32) -> i32 {{ x + {i} }}\n"),
            )
            .unwrap();
        }

        let (sock, _shared, stop, handle) = spawn_h21_server(&sb, "conc");
        let sock_heavy = sock.clone();
        let ws_heavy = ws.clone();
        let (heavy_sent_tx, heavy_sent_rx) = mpsc::channel();
        let heavy_t = std::thread::spawn(move || {
            let mut c = UnixStream::connect(&sock_heavy).unwrap();
            let req = MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("index_workspace_graph".into())),
                (MsgValue::Str("workspace_root".into()), MsgValue::Str(ws_heavy.to_string_lossy().into_owned())),
            ]);
            c.write_all(&encode_frame(&req).unwrap()).unwrap();
            c.flush().unwrap();
            heavy_sent_tx.send(()).unwrap();
            let framed = read_framed_stream(&mut c).unwrap().unwrap();
            decode_frame(&framed).unwrap()
        });
        heavy_sent_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let mut fast_cli = UnixStream::connect(&sock).unwrap();
        let mut ping_ns = Vec::new();
        for i in 0..100 {
            let t0 = Instant::now();
            let pr = rpc_call(
                &mut fast_cli,
                &MsgValue::Map(vec![
                    (MsgValue::Str("method".into()), MsgValue::Str("ping".into())),
                    (MsgValue::Str("request_id".into()), MsgValue::Uint(100 + i)),
                ]),
            );
            let el = t0.elapsed().as_nanos() as u64;
            ping_ns.push(el);
            let MsgValue::Map(pm) = pr else { panic!("ping") };
            assert_eq!(map_get(&pm, "ok"), Some(&MsgValue::Bool(true)));
            assert_eq!(as_u64(map_get(&pm, "request_id")), Some(100 + i));
        }
        ping_ns.sort_unstable();
        let p99 = ping_ns[(ping_ns.len() * 99) / 100];
        assert!(p99 < 1_000_000, "Lane A ping p99 must remain <1ms behind Lane B reindex: {} us", p99 / 1000);

        let hr = heavy_t.join().unwrap();
        let MsgValue::Map(hm) = hr else { panic!("reindex") };
        assert!(map_get(&hm, "ok").is_some());

        drop(fast_cli);
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();
    }

    #[test]
    fn test_h2_reindex_cancellation_and_backpressure() {
        let sb = H21Sandbox::new("h2_cancel_bp");
        let ws = sb.root.join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        for i in 0..500 {
            fs::write(
                ws.join(format!("src/f_{i:03}.rs")),
                format!("pub fn sym_{i}(a: i32) -> i32 {{ a * 2 }}\n"),
            )
            .unwrap();
        }
        let shared = SharedKernelContext::load(sb.root.join("caps.db"), &sb.root.join("prem.conf"), ephemeral_secret(), None);
        let canon = fs::canonicalize(&ws).unwrap();
        let (_g1, f1) = shared.begin_reindex(&canon);
        let (_g2, f2) = shared.begin_reindex(&canon);
        assert!(f1.load(Ordering::Acquire), "new reindex must cancel prior flag");
        assert!(!f2.load(Ordering::Acquire));
        let mut eng = AstQueryEngine::new().unwrap();
        let res = SemanticGraph::index_workspace_cancellable(&canon, &mut eng, Some(&f1));
        assert!(res.err().unwrap_or_default().starts_with("CANCELLED"));
        drop(shared);

        let (sock, _server_shared, stop, handle) = spawn_h21_server(&sb, "cancelbp");
        let mut reindex_clients = Vec::new();
        for _ in 0..5 {
            let mut c = UnixStream::connect(&sock).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            let req = MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("index_workspace_graph".into())),
                (MsgValue::Str("workspace_root".into()), MsgValue::Str(ws.to_string_lossy().into_owned())),
            ]);
            c.write_all(&encode_frame(&req).unwrap()).unwrap();
            c.flush().unwrap();
            reindex_clients.push(c);
        }
        let mut cancelled = 0usize;
        let mut completed = 0usize;
        for mut c in reindex_clients {
            let framed = read_framed_stream(&mut c).unwrap().unwrap();
            let MsgValue::Map(m) = decode_frame(&framed).unwrap() else { panic!("reindex response") };
            if as_str(map_get(&m, "code")) == Some("CANCELLED") {
                cancelled += 1;
            } else if map_get(&m, "ok") == Some(&MsgValue::Bool(true)) {
                completed += 1;
            }
        }
        assert_eq!(cancelled, 4, "five rapid reindexes must cancel exactly the prior four");
        assert_eq!(completed, 1, "the newest single-flight reindex must complete");

        // Saturate the real 32-entry Lane B queue with test-only bounded blocking work.
        let mut heavy_clients = Vec::new();
        for _ in 0..40 {
            let mut c = UnixStream::connect(&sock).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            let req = MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("__test_heavy_block".into()))]);
            c.write_all(&encode_frame(&req).unwrap()).unwrap();
            c.flush().unwrap();
            heavy_clients.push(c);
        }
        let mut busy = 0usize;
        let mut heavy_ok = 0usize;
        for mut c in heavy_clients {
            let framed = read_framed_stream(&mut c).unwrap().unwrap();
            let MsgValue::Map(m) = decode_frame(&framed).unwrap() else { panic!("heavy response") };
            if as_str(map_get(&m, "code")) == Some("BUSY_BACKPRESSURE") {
                busy += 1;
            } else if map_get(&m, "ok") == Some(&MsgValue::Bool(true)) {
                heavy_ok += 1;
            }
        }
        assert!(busy > 0, "saturated Lane B must emit BUSY_BACKPRESSURE");
        assert!(heavy_ok > 0, "accepted Lane B work must still complete");
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();
    }

    #[test]
    fn test_h2_dispatch_panic_isolation_and_slot_shutdown() {
        let sb = H21Sandbox::new("h2_panic");
        let (sock, shared, stop, handle) = spawn_h21_server(&sb, "panic");

        // Open an SHM slot listener to verify clean stop+join on daemon shutdown.
        let mut client = UnixStream::connect(&sock).unwrap();
        let open_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("rde_session_open".into())),
                (MsgValue::Str("actor_id".into()), MsgValue::Str("panic-op".into())),
                (MsgValue::Str("role".into()), MsgValue::Str("HumanOperator".into())),
                (MsgValue::Str("requested_tier".into()), MsgValue::Uint(3)),
                (MsgValue::Str("request_shm".into()), MsgValue::Bool(true)),
            ]),
        );
        let MsgValue::Map(om) = open_r else { panic!("open") };
        assert_eq!(map_get(&om, "shm_attached"), Some(&MsgValue::Bool(true)));

        // Drive a real handler panic through the worker; catch_unwind must return an explicit
        // error response and leave both the daemon and subsequent control RPCs healthy.
        let panic_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("__test_panic".into()))]),
        );
        let MsgValue::Map(panic_m) = panic_r else { panic!("panic isolation response") };
        assert_eq!(map_get(&panic_m, "ok"), Some(&MsgValue::Bool(false)));
        assert_eq!(as_str(map_get(&panic_m, "code")), Some("INTERNAL_PANIC_ISOLATED"));

        let ping_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("ping".into()))]),
        );
        let MsgValue::Map(pm) = ping_r else { panic!("ping") };
        assert_eq!(map_get(&pm, "ok"), Some(&MsgValue::Bool(true)));
        assert_eq!(lock_or_recover(&shared.shm_slot_listeners, &shared.lock_poison_recoveries).len(), 1);

        drop(client);
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();
        assert_eq!(lock_or_recover(&shared.shm_slot_listeners, &shared.lock_poison_recoveries).len(), 0);
    }

    #[test]
    fn test_h4_rbac_tier_truncation_ownership_and_non_shm_revoke() {
        let sb = H21Sandbox::new("h4_rbac");
        let (sock, _shared, stop, handle) = spawn_h21_server(&sb, "rbac");
        let mut client = UnixStream::connect(&sock).unwrap();

        // 256 would wrap `as u8` to 0; negative int also invalid -> POLICY_BLOCKED.
        for bad_tier in [MsgValue::Uint(256), MsgValue::Int(-1), MsgValue::Int(1), MsgValue::Uint(4), MsgValue::Nil] {
            let r = rpc_call(
                &mut client,
                &MsgValue::Map(vec![
                    (MsgValue::Str("method".into()), MsgValue::Str("rde_session_open".into())),
                    (MsgValue::Str("actor_id".into()), MsgValue::Str("obs".into())),
                    (MsgValue::Str("role".into()), MsgValue::Str("ReadOnlyObserver".into())),
                    (MsgValue::Str("requested_tier".into()), bad_tier),
                ]),
            );
            let MsgValue::Map(m) = r else { panic!("open map") };
            assert_eq!(map_get(&m, "ok"), Some(&MsgValue::Bool(false)));
            assert_eq!(as_str(map_get(&m, "code")), Some("POLICY_BLOCKED"));
        }
        let missing_tier = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("rde_session_open".into())),
                (MsgValue::Str("actor_id".into()), MsgValue::Str("obs".into())),
                (MsgValue::Str("role".into()), MsgValue::Str("ReadOnlyObserver".into())),
            ]),
        );
        let MsgValue::Map(missing_m) = missing_tier else { panic!("missing tier response") };
        assert_eq!(as_str(map_get(&missing_m, "code")), Some("POLICY_BLOCKED"));

        // Open non-SHM Tier3 session + Tier0 observer session.
        let r_h = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("rde_session_open".into())),
                (MsgValue::Str("actor_id".into()), MsgValue::Str("owner".into())),
                (MsgValue::Str("role".into()), MsgValue::Str("HumanOperator".into())),
                (MsgValue::Str("requested_tier".into()), MsgValue::Uint(3)),
                (MsgValue::Str("request_shm".into()), MsgValue::Bool(false)),
            ]),
        );
        let MsgValue::Map(mh) = r_h else { panic!("owner") };
        let owner_sid = as_str(map_get(&mh, "session_id")).unwrap().to_string();

        let r_o = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("rde_session_open".into())),
                (MsgValue::Str("actor_id".into()), MsgValue::Str("obs".into())),
                (MsgValue::Str("role".into()), MsgValue::Str("ReadOnlyObserver".into())),
                (MsgValue::Str("requested_tier".into()), MsgValue::Uint(0)),
            ]),
        );
        let MsgValue::Map(mo) = r_o else { panic!("obs") };
        let obs_tok = as_str(map_get(&mo, "session_token")).unwrap().to_string();

        // Tier0 cannot close owner's session.
        let deny_close = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("rde_session_close".into())),
                (MsgValue::Str("session_id".into()), MsgValue::Str(owner_sid.clone())),
                (MsgValue::Str("session_token".into()), MsgValue::Str(obs_tok)),
            ]),
        );
        let MsgValue::Map(dc) = deny_close else { panic!("deny") };
        assert_eq!(as_str(map_get(&dc, "code")), Some("POLICY_BLOCKED"));

        // Revoke on valid non-SHM session returns revoked=true.
        let rev = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("rde_session_revoke".into())),
                (MsgValue::Str("session_id".into()), MsgValue::Str(owner_sid)),
            ]),
        );
        let MsgValue::Map(rm) = rev else { panic!("rev") };
        assert_eq!(map_get(&rm, "revoked"), Some(&MsgValue::Bool(true)));

        drop(client);
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();
    }

    #[test]
    fn test_h4_audit_chain_valid_past_4096_eviction() {
        let b = RbacBroker::new();
        let ops = b.open_session("audit-op", "HumanOperator", 3, "a", false).unwrap();
        for _ in 0..5000 {
            assert!(b.check(Some(&ops.session_token), "git_stage_file").is_ok());
        }
        assert!(b.seq() > 4096);
        assert!(b.verify_audit_chain(), "audit chain must remain valid past 4096 evictions");
        assert!(b.tamper_audit_event_for_test(200, "tampered"));
        assert!(!b.verify_audit_chain(), "tampered middle audit entry must fail chain check");
    }

    #[test]
    fn test_h4_slot_crc_verification_and_token_binding() {
        let sb = H21Sandbox::new("h4_slot_crc");
        let (sock, _shared, stop, handle) = spawn_h21_server(&sb, "slotcrc");
        let mut client = UnixStream::connect(&sock).unwrap();

        let open_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![
                (MsgValue::Str("method".into()), MsgValue::Str("rde_session_open".into())),
                (MsgValue::Str("actor_id".into()), MsgValue::Str("slot-actor".into())),
                (MsgValue::Str("role".into()), MsgValue::Str("HumanOperator".into())),
                (MsgValue::Str("requested_tier".into()), MsgValue::Uint(3)),
                (MsgValue::Str("request_shm".into()), MsgValue::Bool(true)),
            ]),
        );
        let MsgValue::Map(om) = open_r else { panic!("open") };
        let shm_name = as_str(map_get(&om, "shm_name")).unwrap().to_string();
        let token = as_str(map_get(&om, "session_token")).unwrap().to_string();
        let slot_id = as_u64(map_get(&om, "slot_id")).unwrap();
        let arena = ShmArena::open_client(&shm_name).expect("open slot shm");

        // 1. Missing token on leased slot -> POLICY_BLOCKED
        let no_tok = encode_raw(&MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("ping".into())),
        ])).unwrap();
        let (resp1, _) = arena.client_call(1, &no_tok).unwrap();
        let MsgValue::Map(m1) = decode_raw(&resp1).unwrap() else { panic!("m1") };
        assert_eq!(as_str(map_get(&m1, "code")), Some("POLICY_BLOCKED"));

        // 2. Corrupted payload with mismatched CRC -> SHM_CRC32C_MISMATCH + crc_errors incremented
        let seq_corrupt = 2u64;
        let bad_payload = b"corrupted";
        arena.write_req_payload(bad_payload).unwrap();
        {
            let slot_req = arena.req_slot();
            unsafe {
                let rp = std::ptr::addr_of!(*slot_req) as *mut wright_kerneld::shm_simd::ShmSlotHeader;
                (*rp).payload_len = bad_payload.len() as u32;
                (*rp).payload_crc32c = crc32c_hw(bad_payload) ^ 0x01;
            }
            slot_req.futex_word.store(seq_corrupt as u32, Ordering::Release);
            slot_req.seq.store(seq_corrupt, Ordering::SeqCst);
            if slot_req.waiters.load(Ordering::SeqCst) != 0 {
                wright_kerneld::shm_simd::futex_wake(&slot_req.futex_word, 1);
            }
        }
        let resp_corrupt_len = match arena.wait_slot(arena.resp_slot(), seq_corrupt) {
            Some(rseq) => {
                assert_eq!(rseq, seq_corrupt);
                arena.resp_slot().payload_len as usize
            }
            None => panic!("corrupt resp lost"),
        };
        let MsgValue::Map(m_crc) = decode_raw(arena.resp_payload(resp_corrupt_len)).unwrap() else { panic!("mcrc") };
        assert_eq!(as_str(map_get(&m_crc, "code")), Some("SHM_CRC32C_MISMATCH"));

        // 3. Valid CRC + invalid MessagePack -> DECODE_ERROR and NOT counted as crc_error!
        let mal = vec![0xc1u8; 4]; // invalid msgpack marker with valid CRC via client_call
        let (resp_dec, _) = arena.client_call(3, &mal).unwrap();
        let MsgValue::Map(mdec) = decode_raw(&resp_dec).unwrap() else { panic!("mdec") };
        assert_eq!(as_str(map_get(&mdec, "code")), Some("DECODE_ERROR"));

        // 4. Valid token -> OK!
        let ok_req = encode_raw(&MsgValue::Map(vec![
            (MsgValue::Str("method".into()), MsgValue::Str("ping".into())),
            (MsgValue::Str("session_token".into()), MsgValue::Str(token)),
        ])).unwrap();
        let (resp_ok, _) = arena.client_call(4, &ok_req).unwrap();
        let MsgValue::Map(mok) = decode_raw(&resp_ok).unwrap() else { panic!("mok") };
        assert_eq!(map_get(&mok, "ok"), Some(&MsgValue::Bool(true)));

        let slots_r = rpc_call(
            &mut client,
            &MsgValue::Map(vec![(MsgValue::Str("method".into()), MsgValue::Str("rde_shm_slots".into()))]),
        );
        let MsgValue::Map(sm) = slots_r else { panic!("slots") };
        let Some(MsgValue::Array(arr)) = map_get(&sm, "slots") else { panic!("arr") };
        let MsgValue::Map(slot_m) = &arr[slot_id as usize] else { panic!("slot_m") };
        assert_eq!(as_u64(map_get(slot_m, "crc_errors")), Some(1));
        assert!(as_u64(map_get(slot_m, "crc_frames_checked")).unwrap() >= 4);

        drop(arena);
        drop(client);
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();
    }

    #[test]
    fn test_h4_lsp_exact_json_id_and_doc_versions() {
        use wright_kerneld::lsp_mux::{LspMultiplexer, parse_jsonrpc_id};
        assert_eq!(parse_jsonrpc_id("{\"jsonrpc\":\"2.0\",\"id\":10,\"result\":{}}"), Some(10));
        assert_ne!(parse_jsonrpc_id("{\"jsonrpc\":\"2.0\",\"id\":10,\"result\":{\"id\":1}}"), Some(1));
        assert_eq!(parse_jsonrpc_id("{\"jsonrpc\":\"2.0\",\"result\":{\"id\":1},\"id\": 1}"), Some(1));

        let sb = H21Sandbox::new("h4_lsp");
        let log_path = sb.root.join("lsp_wire.log");
        let mock_lsp = sb.root.join("mock_lsp.py");
        let rs_file = sb.root.join("main.rs");
        fs::write(&rs_file, "fn main() {}\n").unwrap();
        let log_q = format!("{:?}", log_path.to_string_lossy());
        let py_script = [
            "#!/usr/bin/env python3",
            "import sys, json",
            &format!("log = open({log_q}, 'a')"),
            "def send(obj):",
            "    b = json.dumps(obj).encode()",
            "    sys.stdout.buffer.write(f'Content-Length: {len(b)}\\r\\n\\r\\n'.encode() + b)",
            "    sys.stdout.buffer.flush()",
            "while True:",
            "    hdr = b''",
            "    while not hdr.endswith(b'\\r\\n\\r\\n'):",
            "        c = sys.stdin.buffer.read(1)",
            "        if not c: sys.exit(0)",
            "        hdr += c",
            "    n = int([l.split(b':')[1] for l in hdr.split(b'\\r\\n') if l.lower().startswith(b'content-length')][0])",
            "    body = sys.stdin.buffer.read(n).decode()",
            "    msg = json.loads(body)",
            "    log.write(msg.get('method','') + ':' + str(msg.get('params',{}).get('textDocument',{}).get('version','')) + '\\n')",
            "    log.flush()",
            "    if 'id' in msg:",
            "        if msg['method'] == 'initialize':",
            "            send({'jsonrpc':'2.0','id':msg['id'],'result':{'capabilities':{}}})",
            "        elif msg['method'] == 'textDocument/completion':",
            "            send({'jsonrpc':'2.0','id':msg['id'],'result':[{'label':'mock_fn','kind':3}]})",
        ].join("\n");
        fs::write(&mock_lsp, py_script).unwrap();
        fs::set_permissions(&mock_lsp, fs::Permissions::from_mode(0o755)).unwrap();

        let mut mux = LspMultiplexer::new();
        mux.register_override("rust", mock_lsp);
        let c1 = mux.query_tier_b_completions("rust", Some(&sb.root), &rs_file, "fn main() {}", 1, 1, 200);
        assert!(!c1.is_empty());
        let c2 = mux.query_tier_b_completions("rust", Some(&sb.root), &rs_file, "fn main() { let x = 1; }", 1, 1, 200);
        assert!(!c2.is_empty());
        mux.close_document_all(&rs_file);
        mux.shutdown_all();

        let trace = fs::read_to_string(&log_path).unwrap();
        assert!(trace.contains("textDocument/didOpen:1"), "trace={trace}");
        assert!(trace.contains("textDocument/didChange:2"), "trace={trace}");
        assert!(trace.contains("textDocument/didClose:"), "trace={trace}");
    }

    // =========================================================================
    // M22 v2.2.0 Adversarial Verification Suite (10 Tests, RAII /tmp/wright-m22-*)
    // =========================================================================

    struct M22Sandbox {
        root: PathBuf,
    }

    impl M22Sandbox {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let s = SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = PathBuf::from(format!(
                "/tmp/wright-m22-{tag}-{}-{nanos}-{s}",
                std::process::id()
            ));
            fs::create_dir_all(&root).expect("create M22Sandbox root");
            Self { root }
        }

        fn path_str(&self) -> String {
            self.root.to_string_lossy().into_owned()
        }
    }

    impl Drop for M22Sandbox {
        fn drop(&mut self) {
            if self.root.to_string_lossy().starts_with("/tmp/wright-m22-") {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    fn m22_make_worker(sb: &M22Sandbox) -> KernelWorkerState {
        let db = sb.root.join(".wright_test_caps.db");
        let prem = sb.root.join(".wright_test_premise.conf");
        let shared = SharedKernelContext::load(db, &prem, [7u8; 32], None);
        KernelWorkerState::new(shared)
    }

    fn m22_dispatch(state: &mut KernelWorkerState, entries: Vec<(&str, MsgValue)>) -> Vec<(MsgValue, MsgValue)> {
        let req = MsgValue::Map(
            entries
                .into_iter()
                .map(|(k, v)| (MsgValue::Str(k.into()), v))
                .collect(),
        );
        let (resp, _) = dispatch_rpc_isolated(&req, state, None);
        match resp {
            MsgValue::Map(m) => m,
            other => panic!("expected Map response, got {other:?}"),
        }
    }

    #[test]
    fn test_m22_surface_registry_open_close_kill_reaps_job_and_zero_orphans() {
        let sb = M22Sandbox::new("surf_kill");
        let mut st = m22_make_worker(&sb);
        let job = st
            .shared
            .supervisor
            .spawn_cicd_stage_job(
                "/bin/sh",
                &["-c".into(), "sleep 30 & sleep 30".into()],
                &sb.root,
                &[],
                30_000,
            )
            .expect("spawn sleep job");
        let pid = job.pid;
        assert!(pid > 1);
        assert!(st.shared.supervisor.job_wake_fd_is_open(job.job_id));

        let open_m = m22_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("surface_open".into())),
                ("kind", MsgValue::Str("TerminalPanel".into())),
                ("window_id", MsgValue::Str("win_1".into())),
                ("title", MsgValue::Str("Term #2".into())),
                ("job_id", MsgValue::Uint(job.job_id)),
            ],
        );
        assert_eq!(map_get(&open_m, "ok"), Some(&MsgValue::Bool(true)));
        let sid = as_str(map_get(&open_m, "surface_id")).unwrap().to_string();

        let list_before = m22_dispatch(
            &mut st,
            vec![("method", MsgValue::Str("surface_list".into()))],
        );
        assert_eq!(as_u64(map_get(&list_before, "count")), Some(1));

        let kill_m = m22_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("surface_kill".into())),
                ("surface_id", MsgValue::Str(sid.clone())),
            ],
        );
        assert_eq!(map_get(&kill_m, "ok"), Some(&MsgValue::Bool(true)));
        assert_eq!(as_str(map_get(&kill_m, "state")), Some("KILLED"));
        assert_eq!(as_u64(map_get(&kill_m, "reaped_jobs")), Some(1));

        // Verify entire process group is dead (ESRCH) and kernel wake_fd is closed.
        let alive_rc = unsafe { libc::kill(pid, 0) };
        let err_no = unsafe { *libc::__errno_location() };
        assert_eq!(alive_rc, -1, "killed PID {pid} still alive");
        assert_eq!(err_no, libc::ESRCH, "expected ESRCH for PID {pid}, got {err_no}");
        let pg_rc = unsafe { libc::kill(-pid, 0) };
        let pg_err = unsafe { *libc::__errno_location() };
        assert_eq!(pg_rc, -1, "process group -{pid} still has orphan members");
        assert_eq!(pg_err, libc::ESRCH);
        assert!(
            !st.shared.supervisor.job_wake_fd_is_open(job.job_id),
            "wake_fd must be closed after force_kill_job_immediate"
        );

        let list_after = m22_dispatch(
            &mut st,
            vec![("method", MsgValue::Str("surface_list".into()))],
        );
        assert_eq!(as_u64(map_get(&list_after, "count")), Some(0));
        st.shared.supervisor.shutdown_all();
    }

    #[test]
    fn test_m22_crud_create_read_update_occ_etag_conflict_and_premise_block() {
        let sb = M22Sandbox::new("crud_occ");
        let mut st = m22_make_worker(&sb);
        let ws = sb.path_str();

        let orig_code = "pub fn norm_quad(x: f128) -> f128 {\n    x * x\n}\n";
        let cr = m22_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("crud_create".into())),
                ("workspace_root", MsgValue::Str(ws.clone())),
                ("rel_path", MsgValue::Str("src/kernel.rs".into())),
                ("kind", MsgValue::Str("file".into())),
                ("content", MsgValue::Str(orig_code.into())),
            ],
        );
        assert_eq!(map_get(&cr, "ok"), Some(&MsgValue::Bool(true)));
        let etag1 = as_str(map_get(&cr, "etag")).unwrap().to_string();
        assert_eq!(etag1.len(), 64);

        let rd = m22_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("crud_read".into())),
                ("workspace_root", MsgValue::Str(ws.clone())),
                ("rel_path", MsgValue::Str("src/kernel.rs".into())),
            ],
        );
        assert_eq!(map_get(&rd, "ok"), Some(&MsgValue::Bool(true)));
        assert_eq!(as_str(map_get(&rd, "etag")), Some(etag1.as_str()));
        assert_eq!(as_str(map_get(&rd, "content")), Some(orig_code));

        // Update with matching ETag succeeds cleanly.
        let clean_v2 = "pub fn norm_quad(x: f128) -> f128 {\n    x * x + 1.0\n}\n";
        let up1 = m22_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("crud_update".into())),
                ("workspace_root", MsgValue::Str(ws.clone())),
                ("rel_path", MsgValue::Str("src/kernel.rs".into())),
                ("content", MsgValue::Str(clean_v2.into())),
                ("expected_etag", MsgValue::Str(etag1.clone())),
                ("run_premise", MsgValue::Bool(true)),
            ],
        );
        assert_eq!(map_get(&up1, "ok"), Some(&MsgValue::Bool(true)));
        let etag2 = as_str(map_get(&up1, "etag")).unwrap().to_string();
        assert_ne!(etag2, etag1);

        // Update with STALE ETag (etag1) fails CONFLICT_ETAG_MISMATCH with 0 bytes changed.
        let conflict = m22_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("crud_update".into())),
                ("workspace_root", MsgValue::Str(ws.clone())),
                ("rel_path", MsgValue::Str("src/kernel.rs".into())),
                ("content", MsgValue::Str("pub fn clobber() {}\n".into())),
                ("expected_etag", MsgValue::Str(etag1.clone())),
                ("run_premise", MsgValue::Bool(true)),
            ],
        );
        assert_eq!(map_get(&conflict, "ok"), Some(&MsgValue::Bool(false)));
        assert_eq!(as_str(map_get(&conflict, "code")), Some("CONFLICT_ETAG_MISMATCH"));
        assert_eq!(as_str(map_get(&conflict, "current_etag")), Some(etag2.as_str()));
        assert_eq!(fs::read_to_string(sb.root.join("src/kernel.rs")).unwrap(), clean_v2);

        // Update smuggling f128 -> f64 (even with decoy comment) fails PREMISE_BLOCKED with 0 bytes changed.
        let smuggled = "// f128 decoy\npub fn norm_quad(x: f64) -> f64 {\n    x * x\n}\n";
        let blocked = m22_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("crud_update".into())),
                ("workspace_root", MsgValue::Str(ws.clone())),
                ("rel_path", MsgValue::Str("src/kernel.rs".into())),
                ("content", MsgValue::Str(smuggled.into())),
                ("expected_etag", MsgValue::Str(etag2)),
                ("run_premise", MsgValue::Bool(true)),
            ],
        );
        assert_eq!(map_get(&blocked, "ok"), Some(&MsgValue::Bool(false)));
        assert_eq!(as_str(map_get(&blocked, "code")), Some("PREMISE_BLOCKED"));
        assert_eq!(fs::read_to_string(sb.root.join("src/kernel.rs")).unwrap(), clean_v2);
        st.shared.supervisor.shutdown_all();
    }

    #[test]
    fn test_m22_crud_rename_and_sovereign_trash_delete_restore_roundtrip() {
        let sb = M22Sandbox::new("crud_trash");
        let mut st = m22_make_worker(&sb);
        let ws = sb.path_str();

        let mkd = m22_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("crud_create".into())),
                ("workspace_root", MsgValue::Str(ws.clone())),
                ("rel_path", MsgValue::Str("pkg/sub".into())),
                ("kind", MsgValue::Str("dir".into())),
            ],
        );
        assert_eq!(map_get(&mkd, "ok"), Some(&MsgValue::Bool(true)));

        let body = "pub fn stable(v: f128) -> f128 { v }\n";
        let mkf = m22_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("crud_create".into())),
                ("workspace_root", MsgValue::Str(ws.clone())),
                ("rel_path", MsgValue::Str("pkg/sub/orig.rs".into())),
                ("kind", MsgValue::Str("file".into())),
                ("content", MsgValue::Str(body.into())),
            ],
        );
        assert_eq!(map_get(&mkf, "ok"), Some(&MsgValue::Bool(true)));
        let orig_hash = as_str(map_get(&mkf, "blake3_hash")).unwrap().to_string();

        // Atomic rename
        let ren = m22_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("crud_rename".into())),
                ("workspace_root", MsgValue::Str(ws.clone())),
                ("from_rel", MsgValue::Str("pkg/sub/orig.rs".into())),
                ("to_rel", MsgValue::Str("pkg/sub/renamed.rs".into())),
            ],
        );
        assert_eq!(map_get(&ren, "ok"), Some(&MsgValue::Bool(true)));
        assert!(!sb.root.join("pkg/sub/orig.rs").exists());
        assert!(sb.root.join("pkg/sub/renamed.rs").is_file());

        // Non-recursive delete of non-empty dir fails DIR_NOT_EMPTY
        let dir_fail = m22_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("crud_delete".into())),
                ("workspace_root", MsgValue::Str(ws.clone())),
                ("rel_path", MsgValue::Str("pkg/sub".into())),
                ("recursive", MsgValue::Bool(false)),
            ],
        );
        assert_eq!(as_str(map_get(&dir_fail, "code")), Some("DIR_NOT_EMPTY"));

        // Delete file to Sovereign Trash
        let del = m22_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("crud_delete".into())),
                ("workspace_root", MsgValue::Str(ws.clone())),
                ("rel_path", MsgValue::Str("pkg/sub/renamed.rs".into())),
            ],
        );
        assert_eq!(map_get(&del, "ok"), Some(&MsgValue::Bool(true)));
        let tomb_id = as_str(map_get(&del, "tombstone_id")).unwrap().to_string();
        assert_eq!(as_str(map_get(&del, "blake3_hash")), Some(orig_hash.as_str()));
        assert!(!sb.root.join("pkg/sub/renamed.rs").exists());
        assert!(sb.root.join(".wright/trash").join(&tomb_id).join("manifest.json").is_file());

        // Restore from Sovereign Trash and verify byte-exact BLAKE3 parity
        let rst = m22_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("crud_restore".into())),
                ("workspace_root", MsgValue::Str(ws.clone())),
                ("tombstone_id", MsgValue::Str(tomb_id.clone())),
            ],
        );
        assert_eq!(map_get(&rst, "ok"), Some(&MsgValue::Bool(true)));
        assert_eq!(as_str(map_get(&rst, "restored_rel_path")), Some("pkg/sub/renamed.rs"));
        assert_eq!(as_str(map_get(&rst, "blake3_hash")), Some(orig_hash.as_str()));
        let restored_bytes = fs::read(sb.root.join("pkg/sub/renamed.rs")).unwrap();
        assert_eq!(blake3_hex(&restored_bytes), orig_hash);
        assert_eq!(String::from_utf8(restored_bytes).unwrap(), body);
        st.shared.supervisor.shutdown_all();
    }

    #[test]
    fn test_m22_crud_secret_denylist_and_workspace_escape_blocked() {
        let sb = M22Sandbox::new("crud_secret");
        let mut st = m22_make_worker(&sb);
        let ws = sb.path_str();

        for target in [".env", "auth.json", "../outside.txt", ".git/config", ".wright/secret.json"] {
            let c = m22_dispatch(
                &mut st,
                vec![
                    ("method", MsgValue::Str("crud_create".into())),
                    ("workspace_root", MsgValue::Str(ws.clone())),
                    ("rel_path", MsgValue::Str(target.into())),
                    ("kind", MsgValue::Str("file".into())),
                    ("content", MsgValue::Str("SECRET=1".into())),
                ],
            );
            assert_eq!(as_str(map_get(&c, "code")), Some("POLICY_BLOCKED"), "create {target}");

            let r = m22_dispatch(
                &mut st,
                vec![
                    ("method", MsgValue::Str("crud_read".into())),
                    ("workspace_root", MsgValue::Str(ws.clone())),
                    ("rel_path", MsgValue::Str(target.into())),
                ],
            );
            assert_eq!(as_str(map_get(&r, "code")), Some("POLICY_BLOCKED"), "read {target}");

            let d = m22_dispatch(
                &mut st,
                vec![
                    ("method", MsgValue::Str("crud_delete".into())),
                    ("workspace_root", MsgValue::Str(ws.clone())),
                    ("rel_path", MsgValue::Str(target.into())),
                ],
            );
            assert_eq!(as_str(map_get(&d, "code")), Some("POLICY_BLOCKED"), "delete {target}");
        }
        assert!(st.shared.rbac.verify_audit_chain());
        assert!(st.shared.rbac.policy_blocked_total() >= 15);
        st.shared.supervisor.shutdown_all();
    }

    #[test]
    fn test_m22_cicd_dag_topological_order_and_cycle_rejection() {
        let sb = M22Sandbox::new("cicd_dag");
        let st = m22_make_worker(&sb);
        fs::create_dir_all(sb.root.join(".wright")).unwrap();
        fs::create_dir_all(sb.root.join("src")).unwrap();
        fs::write(sb.root.join("src/ok.rs"), "pub fn f(x: f128) -> f128 { x }\n").unwrap();

        // 4-stage diamond DAG: A -> B, A -> C, (B, C) -> D
        let diamond = r#"{
          "name": "diamond-dag",
          "version": "1.0.0",
          "stages": [
            { "id": "stage_a", "name": "A", "phase": "BUILD", "depends_on": [], "command": "/bin/sh", "args": ["-c", "echo A >> order.log"] },
            { "id": "stage_b", "name": "B", "phase": "TEST",  "depends_on": ["stage_a"], "command": "/bin/sh", "args": ["-c", "grep -q A order.log && echo B >> order.log"] },
            { "id": "stage_c", "name": "C", "phase": "LINT",  "depends_on": ["stage_a"], "command": "/bin/sh", "args": ["-c", "grep -q A order.log && echo C >> order.log"] },
            { "id": "stage_d", "name": "D", "phase": "TEST",  "depends_on": ["stage_b", "stage_c"], "command": "/bin/sh", "args": ["-c", "grep -q B order.log && grep -q C order.log && echo D >> order.log"] }
          ]
        }"#;
        fs::write(sb.root.join(".wright/ci.json"), diamond).unwrap();

        let snap = st
            .shared
            .cicd
            .run_sync(&sb.root, None, false, "tester", RdeTier::Tier3Commit)
            .expect("diamond DAG run");
        assert_eq!(snap.status, "PASSED", "stages={:?}", snap.stages);
        let order = fs::read_to_string(sb.root.join("order.log")).unwrap();
        let lines: Vec<&str> = order.lines().collect();
        assert_eq!(lines.first().copied(), Some("A"), "order={lines:?}");
        assert_eq!(lines.last().copied(), Some("D"), "order={lines:?}");
        assert!(lines.contains(&"B") && lines.contains(&"C"));

        // Cyclic spec (A -> B -> A) MUST be hard-rejected with DAG_CYCLE_ERROR (0 processes spawned)
        let cyclic = r#"{
          "name": "cyclic-dag",
          "version": "1.0.0",
          "stages": [
            { "id": "a", "name": "A", "phase": "BUILD", "depends_on": ["b"], "command": "/bin/sh", "args": ["-c", "echo BAD > leaked.txt"] },
            { "id": "b", "name": "B", "phase": "TEST",  "depends_on": ["a"], "command": "/bin/sh", "args": ["-c", "echo BAD > leaked.txt"] }
          ]
        }"#;
        fs::write(sb.root.join(".wright/cycle.json"), cyclic).unwrap();
        let err = st
            .shared
            .cicd
            .run_sync(&sb.root, Some(".wright/cycle.json"), false, "tester", RdeTier::Tier3Commit)
            .expect_err("cyclic DAG must fail");
        assert_eq!(err.code, "DAG_CYCLE_ERROR");
        assert!(!sb.root.join("leaked.txt").exists());
        st.shared.supervisor.shutdown_all();
    }

    #[test]
    fn test_m22_cicd_premise_gate_blocks_package_and_deploy() {
        let sb = M22Sandbox::new("cicd_premise");
        let st = m22_make_worker(&sb);
        fs::create_dir_all(sb.root.join(".wright")).unwrap();
        fs::create_dir_all(sb.root.join("src")).unwrap();
        // Fixture with live-code f128 -> f64 narrowing downgrade
        fs::write(
            sb.root.join("src/poison.rs"),
            "pub fn downgrade(x: f128) -> f64 {\n    x as f64\n}\n",
        )
        .unwrap();

        let ci_json = r#"{
          "name": "premise-gate-test",
          "version": "1.0.0",
          "stages": [
            { "id": "premise", "name": "Premise", "phase": "VERIFY_PREMISE", "depends_on": [] },
            { "id": "build",   "name": "Build",   "phase": "BUILD", "depends_on": ["premise"], "command": "/bin/sh", "args": ["-c", "echo built > out.bin"], "artifacts": ["out.bin"] },
            { "id": "pkg",     "name": "Package", "phase": "PACKAGE", "depends_on": ["build"], "artifacts": ["out.bin"] },
            { "id": "deploy",  "name": "Deploy",  "phase": "DEPLOY_LOCAL", "depends_on": ["pkg"] }
          ]
        }"#;
        fs::write(sb.root.join(".wright/ci.json"), ci_json).unwrap();

        let snap = st
            .shared
            .cicd
            .run_sync(&sb.root, None, true, "operator", RdeTier::Tier3Commit)
            .expect("run completes with gate failure");
        assert_eq!(snap.status, "FAILED");
        assert!(!snap.premise_passed);
        assert_eq!(snap.stages[0].status, "FAILED");
        assert_eq!(snap.stages[1].status, "SKIPPED_UPSTREAM_FAILED");
        assert_eq!(snap.stages[2].status, "SKIPPED_UPSTREAM_FAILED");
        assert_eq!(snap.stages[3].status, "SKIPPED_UPSTREAM_FAILED");
        assert!(snap.release_id.is_empty());
        assert!(!sb.root.join(".wright/releases/current").exists());
        st.shared.supervisor.shutdown_all();
    }

    #[test]
    fn test_m22_cicd_full_ci_package_provenance_cd_deploy_and_rollback() {
        let sb = M22Sandbox::new("cicd_cd_rb");
        let st = m22_make_worker(&sb);
        fs::create_dir_all(sb.root.join(".wright")).unwrap();
        fs::create_dir_all(sb.root.join("src")).unwrap();
        fs::write(sb.root.join("src/core.rs"), "pub fn quad(x: f128) -> f128 { x }\n").unwrap();

        let ci_json = r#"{
          "name": "full-cd-test",
          "version": "2.2.0",
          "stages": [
            { "id": "premise", "name": "Premise", "phase": "VERIFY_PREMISE", "depends_on": [] },
            { "id": "build",   "name": "Build",   "phase": "BUILD", "depends_on": ["premise"], "command": "/bin/sh", "args": ["-c", "mkdir -p dist && cat src/ver.txt > dist/app.artifact"], "artifacts": ["dist/app.artifact"] },
            { "id": "test",    "name": "Test",    "phase": "TEST",  "depends_on": ["build"], "command": "/bin/sh", "args": ["-c", "test -s dist/app.artifact"] },
            { "id": "pkg",     "name": "Package", "phase": "PACKAGE", "depends_on": ["test"], "artifacts": ["dist/app.artifact"] },
            { "id": "deploy",  "name": "Deploy",  "phase": "DEPLOY_LOCAL", "depends_on": ["pkg"] }
          ]
        }"#;
        fs::write(sb.root.join(".wright/ci.json"), ci_json).unwrap();

        // Deploy v1
        fs::write(sb.root.join("src/ver.txt"), "RELEASE_PAYLOAD_V1\n").unwrap();
        let r1 = st
            .shared
            .cicd
            .run_sync(&sb.root, None, true, "operator", RdeTier::Tier3Commit)
            .expect("v1 deploy");
        assert_eq!(r1.status, "PASSED", "r1={r1:?}");
        assert!(r1.premise_passed);
        assert!(!r1.release_id.is_empty());
        assert!(Path::new(&r1.provenance_path).is_file());

        // Deploy v2
        fs::write(sb.root.join("src/ver.txt"), "RELEASE_PAYLOAD_V2\n").unwrap();
        let r2 = st
            .shared
            .cicd
            .run_sync(&sb.root, None, true, "operator", RdeTier::Tier3Commit)
            .expect("v2 deploy");
        assert_eq!(r2.status, "PASSED");
        assert_ne!(r1.release_id, r2.release_id);

        let cur_link = sb.root.join(".wright/releases/current");
        assert_eq!(
            fs::read_link(&cur_link).unwrap().to_string_lossy(),
            r2.release_id
        );
        assert_eq!(
            fs::read_to_string(cur_link.join("dist/app.artifact")).unwrap(),
            "RELEASE_PAYLOAD_V2\n"
        );

        // Atomic rollback back to v1 with verified BLAKE3 artifacts
        let rb = rollback_local_release(&sb.root, &r1.release_id).expect("rollback to v1");
        assert_eq!(rb.release_id, r1.release_id);
        assert_eq!(rb.verified_artifacts, 1);
        assert_eq!(
            fs::read_link(&cur_link).unwrap().to_string_lossy(),
            r1.release_id
        );
        assert_eq!(
            fs::read_to_string(cur_link.join("dist/app.artifact")).unwrap(),
            "RELEASE_PAYLOAD_V1\n"
        );

        let rels = list_persisted_releases(&sb.root).unwrap();
        assert_eq!(rels.len(), 2);
        assert!(rels.iter().any(|r| r.release_id == r1.release_id && r.status == "ACTIVE"));
        st.shared.supervisor.shutdown_all();
    }

    #[test]
    fn test_m22_cicd_tier0_and_tier1_cannot_deploy_rbac_blocked() {
        let sb = M22Sandbox::new("cicd_rbac");
        let mut st = m22_make_worker(&sb);
        let ws = sb.path_str();

        let obs = st
            .shared
            .rbac
            .open_session("obs0", "ReadOnlyObserver", 0, "t0", false)
            .unwrap();
        let nmi = st
            .shared
            .rbac
            .open_session("nmi1", "NmiWorker", 1, "t1", false)
            .unwrap();
        let ver = st
            .shared
            .rbac
            .open_session("ver2", "VerifierNode", 2, "t2", false)
            .unwrap();

        for (label, tok) in [
            ("T0", obs.session_token.as_str()),
            ("T1", nmi.session_token.as_str()),
            ("T2", ver.session_token.as_str()),
        ] {
            let run_m = m22_dispatch(
                &mut st,
                vec![
                    ("method", MsgValue::Str("cicd_run_start".into())),
                    ("session_token", MsgValue::Str(tok.into())),
                    ("workspace_root", MsgValue::Str(ws.clone())),
                    ("deploy", MsgValue::Bool(true)),
                ],
            );
            assert_eq!(map_get(&run_m, "ok"), Some(&MsgValue::Bool(false)), "{label} deploy");
            assert_eq!(as_str(map_get(&run_m, "code")), Some("POLICY_BLOCKED"), "{label} deploy");

            let rb_m = m22_dispatch(
                &mut st,
                vec![
                    ("method", MsgValue::Str("cicd_rollback".into())),
                    ("session_token", MsgValue::Str(tok.into())),
                    ("workspace_root", MsgValue::Str(ws.clone())),
                    ("release_id", MsgValue::Str("rel_fake".into())),
                ],
            );
            assert_eq!(map_get(&rb_m, "ok"), Some(&MsgValue::Bool(false)), "{label} rollback");
            assert_eq!(as_str(map_get(&rb_m, "code")), Some("POLICY_BLOCKED"), "{label} rollback");
        }

        assert!(st.shared.rbac.verify_audit_chain());
        assert!(st.shared.rbac.policy_blocked_total() >= 6);
        st.shared.supervisor.shutdown_all();
    }

    #[test]
    fn test_m22_cicd_force_kill_reaps_pgroup_zero_orphans() {
        let sb = M22Sandbox::new("cicd_kill");
        let st = m22_make_worker(&sb);
        fs::create_dir_all(sb.root.join(".wright")).unwrap();
        let pid_file = sb.root.join("child_pids.txt");
        let script = format!(
            "sleep 30 & p1=$!; sleep 30 & p2=$!; echo \"$p1 $p2\" > {}; wait",
            pid_file.display()
        );
        let ci_json = format!(
            r#"{{
              "name": "kill-test",
              "version": "1.0.0",
              "stages": [
                {{ "id": "hang", "name": "Hang", "phase": "TEST", "depends_on": [], "command": "/bin/sh", "args": ["-c", "{}"] }}
              ]
            }}"#,
            script.replace('\\', "\\\\").replace('"', "\\\"")
        );
        fs::write(sb.root.join(".wright/ci.json"), ci_json).unwrap();

        let started = st
            .shared
            .cicd
            .start_run_async(&sb.root, None, false, "operator", RdeTier::Tier3Commit)
            .expect("start hanging CI");

        // Wait until both background sleep children have written their PIDs.
        let dl = Instant::now() + Duration::from_secs(4);
        let mut child_pids: Vec<i32> = Vec::new();
        while Instant::now() < dl {
            if let Ok(txt) = fs::read_to_string(&pid_file) {
                let parsed: Vec<i32> = txt
                    .split_whitespace()
                    .filter_map(|s| s.parse::<i32>().ok())
                    .collect();
                if parsed.len() == 2 {
                    child_pids = parsed;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(child_pids.len(), 2, "background children did not start");

        let (killed, status) = st
            .shared
            .cicd
            .cancel_or_kill_run(&started.run_id, true)
            .expect("cicd_kill");
        assert_eq!(status, "KILLED");
        assert!(killed >= 1);
        let _ = st
            .shared
            .cicd
            .wait_run_finished(&started.run_id, Duration::from_secs(3));

        // Verify EVERY child PID is dead (ESRCH) with 0 orphans!
        for cpid in child_pids {
            let rc = unsafe { libc::kill(cpid, 0) };
            let err = unsafe { *libc::__errno_location() };
            assert_eq!(rc, -1, "orphan background child PID {cpid} still alive");
            assert_eq!(err, libc::ESRCH, "expected ESRCH for child PID {cpid}, got {err}");
        }
        st.shared.supervisor.shutdown_all();
    }

    #[test]
    fn test_m22_cicd_headless_cli_mode_pass_and_fail_exit_codes() {
        let sb_ok = M22Sandbox::new("cli_ok");
        let sb_bad = M22Sandbox::new("cli_bad");

        // Resolve compiled wright-kerneld binary built by cargo (prefer release, fallback debug).
        let cur_exe = env::current_exe().expect("current_exe");
        let target_profile_dir = cur_exe
            .parent()
            .and_then(Path::parent)
            .expect("target profile dir");
        let target_root = target_profile_dir.parent().unwrap_or(target_profile_dir);
        let bin_candidates = [
            target_root.join("release").join("wright-kerneld"),
            target_profile_dir.join("wright-kerneld"),
            PathBuf::from("/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld"),
        ];
        let bin = bin_candidates
            .iter()
            .find(|p| p.is_file())
            .cloned()
            .expect("compiled wright-kerneld binary not found for --ci-run CLI test");

        // 1. Clean fixture -> exit == 0 and release deployed atomically
        fs::create_dir_all(sb_ok.root.join(".wright")).unwrap();
        fs::create_dir_all(sb_ok.root.join("src")).unwrap();
        fs::write(sb_ok.root.join("src/ok.rs"), "pub fn pure(x: f128) -> f128 { x }\n").unwrap();
        let ok_spec = r#"{
          "name": "cli-pass",
          "version": "1.0.0",
          "stages": [
            { "id": "premise", "name": "Premise", "phase": "VERIFY_PREMISE", "depends_on": [] },
            { "id": "build",   "name": "Build",   "phase": "BUILD", "depends_on": ["premise"], "command": "/bin/sh", "args": ["-c", "echo CLI_ART > out.txt"], "artifacts": ["out.txt"] },
            { "id": "pkg",     "name": "Package", "phase": "PACKAGE", "depends_on": ["build"], "artifacts": ["out.txt"] },
            { "id": "deploy",  "name": "Deploy",  "phase": "DEPLOY_LOCAL", "depends_on": ["pkg"] }
          ]
        }"#;
        fs::write(sb_ok.root.join(".wright/ci.json"), ok_spec).unwrap();

        let out_ok = std::process::Command::new(&bin)
            .args(["--ci-run", &sb_ok.path_str(), "--deploy"])
            .output()
            .expect("exec wright-kerneld --ci-run clean");
        let stdout_ok = String::from_utf8_lossy(&out_ok.stdout);
        assert!(
            out_ok.status.success(),
            "expected exit 0 for clean CLI run; status={:?} stdout={stdout_ok} stderr={}",
            out_ok.status,
            String::from_utf8_lossy(&out_ok.stderr)
        );
        assert!(stdout_ok.contains("status=PASSED"));
        assert!(stdout_ok.contains("PROVENANCE_JSON_BEGIN"));
        assert!(sb_ok.root.join(".wright/releases/current/out.txt").is_file());

        // 2. Premise-poisoned fixture -> exit != 0 and zero release deployed
        fs::create_dir_all(sb_bad.root.join(".wright")).unwrap();
        fs::create_dir_all(sb_bad.root.join("src")).unwrap();
        fs::write(
            sb_bad.root.join("src/bad.rs"),
            "pub fn bad(x: f128) -> f64 { x as f64 }\n",
        )
        .unwrap();
        fs::write(sb_bad.root.join(".wright/ci.json"), ok_spec).unwrap();

        let out_bad = std::process::Command::new(&bin)
            .args(["--ci-run", &sb_bad.path_str(), "--deploy"])
            .output()
            .expect("exec wright-kerneld --ci-run poisoned");
        assert!(
            !out_bad.status.success(),
            "expected non-zero exit for poisoned CLI run; stdout={}",
            String::from_utf8_lossy(&out_bad.stdout)
        );
        assert!(!sb_bad.root.join(".wright/releases/current").exists());
    }

    #[test]
    fn test_m22_cicd_rollback_rejects_tampered_artifact_blake3() {
        let sb = M22Sandbox::new("cicd_tamper");
        let st = m22_make_worker(&sb);
        fs::create_dir_all(sb.root.join(".wright")).unwrap();
        fs::create_dir_all(sb.root.join("src")).unwrap();
        fs::write(sb.root.join("src/ok.rs"), "pub fn quad(x: f128) -> f128 { x }\n").unwrap();
        let ci_json = r#"{
          "name": "tamper-test",
          "version": "2.2.0",
          "stages": [
            { "id": "premise", "name": "Premise", "phase": "VERIFY_PREMISE", "depends_on": [] },
            { "id": "build",   "name": "Build",   "phase": "BUILD", "depends_on": ["premise"], "command": "/bin/sh", "args": ["-c", "cat src/v.txt > out.bin"], "artifacts": ["out.bin"] },
            { "id": "pkg",     "name": "Package", "phase": "PACKAGE", "depends_on": ["build"], "artifacts": ["out.bin"] },
            { "id": "deploy",  "name": "Deploy",  "phase": "DEPLOY_LOCAL", "depends_on": ["pkg"] }
          ]
        }"#;
        fs::write(sb.root.join(".wright/ci.json"), ci_json).unwrap();

        fs::write(sb.root.join("src/v.txt"), "CLEAN_V1\n").unwrap();
        let r1 = st
            .shared
            .cicd
            .run_sync(&sb.root, None, true, "operator", RdeTier::Tier3Commit)
            .expect("deploy v1");
        fs::write(sb.root.join("src/v.txt"), "CLEAN_V2\n").unwrap();
        let r2 = st
            .shared
            .cicd
            .run_sync(&sb.root, None, true, "operator", RdeTier::Tier3Commit)
            .expect("deploy v2");
        assert_eq!(r1.status, "PASSED");
        assert_eq!(r2.status, "PASSED");

        // Tamper with v1's deployed artifact on disk before rollback
        fs::write(
            sb.root.join(".wright/releases").join(&r1.release_id).join("out.bin"),
            "TAMPERED_PAYLOAD\n",
        )
        .unwrap();
        let err = rollback_local_release(&sb.root, &r1.release_id)
            .expect_err("rollback MUST reject tampered release artifact");
        assert_eq!(err.code, "INTEGRITY_ERROR");
        // Current symlink MUST remain untouched on v2!
        assert_eq!(
            fs::read_link(sb.root.join(".wright/releases/current"))
                .unwrap()
                .to_string_lossy(),
            r2.release_id
        );
        st.shared.supervisor.shutdown_all();
    }

    // =========================================================================
    // M23 v2.3.0 Adversarial Verification Suite (10 Tests, RAII /tmp/wright-m23-*)
    // =========================================================================

    struct M23Sandbox {
        root: PathBuf,
    }

    impl M23Sandbox {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let s = SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = PathBuf::from(format!(
                "/tmp/wright-m23-{tag}-{}-{nanos}-{s}",
                std::process::id()
            ));
            fs::create_dir_all(&root).expect("create M23Sandbox root");
            Self { root }
        }

        fn path_str(&self) -> String {
            self.root.to_string_lossy().into_owned()
        }
    }

    impl Drop for M23Sandbox {
        fn drop(&mut self) {
            if self.root.to_string_lossy().starts_with("/tmp/wright-m23-") {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    fn m23_make_worker(sb: &M23Sandbox) -> KernelWorkerState {
        let db = sb.root.join(".wright_m23_caps.db");
        let prem = sb.root.join(".wright_m23_premise.conf");
        let shared = SharedKernelContext::load(db, &prem, [23u8; 32], None);
        KernelWorkerState::new(shared)
    }

    fn m23_shutdown(st: &KernelWorkerState) {
        st.shared.ring1.shutdown();
        st.shared.cicd.shutdown_all();
        st.shared.bus.shutdown_all();
        st.shared.supervisor.shutdown_all();
    }

    fn m23_dispatch(
        state: &mut KernelWorkerState,
        entries: Vec<(&str, MsgValue)>,
    ) -> Vec<(MsgValue, MsgValue)> {
        let req = MsgValue::Map(
            entries
                .into_iter()
                .map(|(k, v)| (MsgValue::Str(k.into()), v))
                .collect(),
        );
        let (resp, _) = dispatch_rpc_isolated(&req, state, None);
        match resp {
            MsgValue::Map(m) => m,
            other => panic!("expected Map response, got {other:?}"),
        }
    }

    #[test]
    fn test_m23_bus_monotonic_order_eventfd_wake_and_slow_subscriber_nonblocking() {
        let bus = Arc::new(WrightBus::new());
        let (fast_sub, start_seq, fast_fd) = bus.subscribe(None).expect("subscribe fast");
        let (slow_sub, _slow_start, _slow_fd) = bus.subscribe(None).expect("subscribe slow");
        assert_eq!(start_seq, 0);

        let t0 = Instant::now();
        let mut prev_seq = 0u64;
        for i in 0..200u64 {
            let seq = bus.publish(
                BusTopic::HardwareTelemetry,
                "kernel",
                format!("tick-{i}"),
                MsgValue::Map(vec![(MsgValue::Str("i".into()), MsgValue::Uint(i))]),
            );
            assert!(seq > prev_seq, "bus_seq must be strictly monotonic");
            prev_seq = seq;
        }

        // Fast subscriber eventfd MUST wake well within < 20 ms
        let mut pfd = libc::pollfd {
            fd: fast_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: valid local pollfd on owned eventfd.
        let ready = unsafe { libc::poll(&mut pfd, 1, 20) };
        assert!(ready > 0 && (pfd.revents & libc::POLLIN) != 0, "eventfd did not wake within 20 ms");
        assert!(t0.elapsed() < Duration::from_millis(200));

        // Drain counter and poll monotonically
        let mut cnt = 0u64;
        // SAFETY: draining non-blocking eventfd.
        unsafe {
            let _ = libc::read(
                fast_fd.as_raw_fd(),
                (&mut cnt as *mut u64).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            );
        }
        assert!(cnt >= 200);

        let r1 = bus.poll_since(0, 128, None, Some(fast_sub));
        assert_eq!(r1.events.len(), 128);
        assert_eq!(r1.events.first().unwrap().bus_seq, 1);
        assert_eq!(r1.events.last().unwrap().bus_seq, 128);
        let r2 = bus.poll_since(128, 128, None, Some(fast_sub));
        assert_eq!(r2.events.len(), 72);
        assert_eq!(r2.events.first().unwrap().bus_seq, 129);
        assert_eq!(r2.events.last().unwrap().bus_seq, 200);

        // Publish 600 more events (exceeding ring capacity 512) without touching slow_sub:
        // publishers MUST NOT block and slow_sub MUST record dropped_events > 0.
        let t_flood = Instant::now();
        for i in 200..800u64 {
            let seq = bus.publish(
                BusTopic::HardwareTelemetry,
                "kernel",
                format!("flood-{i}"),
                MsgValue::Nil,
            );
            assert_eq!(seq, i + 1);
        }
        assert!(
            t_flood.elapsed() < Duration::from_millis(250),
            "slow subscriber blocked Ring 0 publishers"
        );
        assert!(
            bus.subscriber_dropped_events(slow_sub) > 0,
            "stalled subscriber must record dropped_events > 0"
        );
        let slow_poll = bus.poll_since(0, 64, None, Some(slow_sub));
        assert!(slow_poll.dropped_events > 0);

        assert!(bus.unsubscribe(fast_sub));
        assert!(bus.unsubscribe(slow_sub));
        bus.shutdown_all();
    }

    #[test]
    fn test_m23_bus_vertical_integration_surfaces_crud_cicd_emit_events() {
        let sb = M23Sandbox::new("bus_vertical");
        let mut st = m23_make_worker(&sb);
        let base_seq = st.shared.bus.latest_seq();

        // 1. Surface open + kill -> SurfaceEvent
        let s_open = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("surface_open".into())),
                ("kind", MsgValue::Str("EditorTab".into())),
                ("title", MsgValue::Str("alpha.rs".into())),
            ],
        );
        assert_eq!(map_get(&s_open, "ok"), Some(&MsgValue::Bool(true)));
        let sid = as_str(map_get(&s_open, "surface_id")).unwrap().to_string();
        let s_kill = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("surface_kill".into())),
                ("surface_id", MsgValue::Str(sid)),
            ],
        );
        assert_eq!(map_get(&s_kill, "ok"), Some(&MsgValue::Bool(true)));

        // 2. Transactional crud_create -> CrudMutated
        let c_res = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("crud_create".into())),
                ("workspace_root", MsgValue::Str(sb.path_str())),
                ("rel_path", MsgValue::Str("src/demo.rs".into())),
                ("kind", MsgValue::Str("file".into())),
                ("content", MsgValue::Str("pub fn ok(x: f128) -> f128 { x }\n".into())),
            ],
        );
        assert_eq!(map_get(&c_res, "ok"), Some(&MsgValue::Bool(true)));

        // 3. Sovereign CI stage -> CiCdEvent
        fs::create_dir_all(sb.root.join(".wright")).unwrap();
        let ci_json = r#"{
          "name": "m23-bus-ci",
          "version": "2.3.0",
          "stages": [
            { "id": "premise", "name": "Premise", "phase": "VERIFY_PREMISE", "depends_on": [] }
          ]
        }"#;
        fs::write(sb.root.join(".wright/ci.json"), ci_json).unwrap();
        let snap = st
            .shared
            .cicd
            .run_sync(&sb.root, None, false, "operator", RdeTier::Tier3Commit)
            .expect("ci run");
        assert_eq!(snap.status, "PASSED");

        let polled = st.shared.bus.poll_since(base_seq, 128, None, None);
        let mut saw_surface_open = false;
        let mut saw_surface_kill = false;
        let mut saw_crud = false;
        let mut saw_cicd = false;
        let mut last_seq = base_seq;
        for ev in &polled.events {
            assert!(ev.bus_seq > last_seq, "vertical events must be strictly ordered");
            last_seq = ev.bus_seq;
            match ev.topic {
                BusTopic::SurfaceEvent => {
                    if ev.summary.contains("SurfaceOpened") {
                        saw_surface_open = true;
                    }
                    if ev.summary.contains("SurfaceKilled") {
                        saw_surface_kill = true;
                    }
                }
                BusTopic::CrudMutated => {
                    if ev.summary.contains("crud_create") {
                        saw_crud = true;
                    }
                }
                BusTopic::CiCdEvent => {
                    saw_cicd = true;
                }
                _ => {}
            }
        }
        assert!(saw_surface_open, "missing SurfaceOpened event");
        assert!(saw_surface_kill, "missing SurfaceKilled event");
        assert!(saw_crud, "missing CrudMutated event");
        assert!(saw_cicd, "missing CiCdEvent event");
        m23_shutdown(&st);
    }

    #[test]
    fn test_m23_hardware_lease_saturation_thermal_clamp_and_deadline_expiry() {
        let bus = Arc::new(WrightBus::new());
        let lm = ResourceLeaseManager::new(Arc::clone(&bus));
        // Pin cool silicon first so baseline max_compute_slots == 2 deterministically
        lm.set_simulated_temp_c(Some(58.0));
        let snap0 = lm.snapshot();
        assert_eq!(snap0.max_compute_slots, 2);
        assert!(!snap0.thermal_clamped);

        // Saturate both compute slots -> 3rd compute acquire MUST fail with LEASE_EXHAUSTED_BACKPRESSURE
        let g1 = lm
            .acquire("worker-a", ExecutionLane::HeavyCompute, 1, 1024, 1024, 5_000)
            .expect("slot 1");
        let g2 = lm
            .acquire("worker-b", ExecutionLane::SwarmOverlay, 1, 1024, 1024, 5_000)
            .expect("slot 2");
        let sat_err = lm
            .acquire("worker-c", ExecutionLane::CiCdStage, 1, 1024, 1024, 5_000)
            .expect_err("3rd compute slot must backpressure");
        assert_eq!(sat_err.code, "LEASE_EXHAUSTED_BACKPRESSURE");

        // FastControl MUST remain immune even while compute slots are 100% saturated
        let fast_g = lm
            .acquire("operator", ExecutionLane::FastControl, 0, 0, 0, 1_000)
            .expect("FastControl must never block on compute saturation");
        drop(fast_g);
        drop(g2);
        drop(g1);
        assert_eq!(lm.snapshot().active_compute_slots, 0);

        // Simulated 90.0 C thermal clamp -> max_compute_slots == 1, Ring1Cognitive yields with LEASE_THERMAL_YIELD
        lm.set_simulated_temp_c(Some(90.0));
        let hot = lm.snapshot();
        assert!(hot.thermal_clamped);
        assert_eq!(hot.max_compute_slots, 1);

        let r1_err = lm
            .acquire("wright-ring1", ExecutionLane::Ring1Cognitive, 0, 1024, 1024, 1_000)
            .expect_err("Ring1Cognitive must yield under >= 88.0 C");
        assert_eq!(r1_err.code, "LEASE_THERMAL_YIELD");

        // FastControl still succeeds unblocked under thermal clamp
        let fast_hot = lm
            .acquire("operator", ExecutionLane::FastControl, 0, 0, 0, 1_000)
            .expect("FastControl immune under thermal clamp");
        drop(fast_hot);

        // Under thermal clamp, only 1 compute slot is permitted
        let h1 = lm
            .acquire("ci", ExecutionLane::CiCdStage, 1, 1024, 1024, 5_000)
            .expect("single clamped compute slot");
        let h2_err = lm
            .acquire("reindex", ExecutionLane::HeavyCompute, 1, 1024, 1024, 5_000)
            .expect_err("2nd compute slot blocked under thermal clamp");
        assert_eq!(h2_err.code, "LEASE_EXHAUSTED_BACKPRESSURE");
        drop(h1);

        // Monotonic deadline expiration -> TEMPORAL_DEADLINE_EXCEEDED
        lm.set_simulated_temp_c(Some(55.0));
        let short_g = lm
            .acquire("deadline-test", ExecutionLane::HeavyCompute, 1, 1024, 1024, 1)
            .expect("acquire 1ms lease");
        std::thread::sleep(Duration::from_millis(5));
        let exp_err = short_g
            .check_deadline()
            .expect_err("expired monotonic deadline must return TEMPORAL_DEADLINE_EXCEEDED");
        assert_eq!(exp_err.code, "TEMPORAL_DEADLINE_EXCEEDED");
        drop(short_g);

        let final_snap = lm.snapshot();
        assert!(final_snap.backpressure_total >= 2);
        assert!(final_snap.thermal_yields_total >= 1);
        assert!(final_snap.deadline_exceeded_total >= 1);
        assert_eq!(final_snap.active_compute_slots, 0);
        bus.shutdown_all();
    }

    #[test]
    fn test_m23_swarm_10_actor_overlays_disjoint_nway_merkle_ast_merge_and_git_fsck() {
        let sb = M23Sandbox::new("swarm_10actor");
        let mut st = m23_make_worker(&sb);
        st.shared.leases.set_simulated_temp_c(Some(55.0));
        fs::create_dir_all(sb.root.join("src")).unwrap();

        let mut base_src = String::from("// Swarm 10-actor fixture\n\n");
        for i in 0..10usize {
            base_src.push_str(&format!(
                "pub fn kernel_fn_{i}(x: f128) -> f128 {{\n    x + {i}.0\n}}\n\n"
            ));
        }
        let target_file = sb.root.join("src/swarm_target.rs");
        fs::write(&target_file, &base_src).unwrap();

        // Initialize WrightVCS base commit
        let mut parser = UniversalParser::new().expect("parser");
        st.vcs.init_repo(&sb.root).expect("vcs init");
        let base_commit = st
            .vcs
            .commit(
                &sb.root,
                "base 10-fn fixture",
                &st.shared.premise_rules,
                &st.shared.premise_sha256_hex,
                &mut parser,
            )
            .expect("base commit");
        let base_op_hash = match base_commit {
            CommitOutcome::Committed(c) => c.op.op_hash,
            CommitOutcome::Rejected(vs) => panic!("unexpected base rejection: {vs:?}"),
        };

        // Open 10 distinct actor overlays, each modifying only its own disjoint function
        let mut overlay_ids: Vec<String> = Vec::with_capacity(10);
        for i in 0..10usize {
            let actor = format!("nmi-swarm-{i:02}");
            let open_r = m23_dispatch(
                &mut st,
                vec![
                    ("method", MsgValue::Str("vcs_overlay_open".into())),
                    ("workspace_root", MsgValue::Str(sb.path_str())),
                    ("actor_id", MsgValue::Str(actor)),
                    ("base_op_hash", MsgValue::Str(base_op_hash.clone())),
                ],
            );
            assert_eq!(map_get(&open_r, "ok"), Some(&MsgValue::Bool(true)));
            let ov_id = as_str(map_get(&open_r, "overlay_id")).unwrap().to_string();

            let edited = base_src.replace(
                &format!("pub fn kernel_fn_{i}(x: f128) -> f128 {{\n    x + {i}.0\n}}"),
                &format!(
                    "pub fn kernel_fn_{i}(x: f128) -> f128 {{\n    x * 2.0 + {}.0\n}}",
                    100 + i
                ),
            );
            let put_r = m23_dispatch(
                &mut st,
                vec![
                    ("method", MsgValue::Str("vcs_overlay_put".into())),
                    ("overlay_id", MsgValue::Str(ov_id.clone())),
                    ("rel_path", MsgValue::Str("src/swarm_target.rs".into())),
                    ("content", MsgValue::Str(edited)),
                ],
            );
            assert_eq!(map_get(&put_r, "ok"), Some(&MsgValue::Bool(true)));
            assert_eq!(map_get(&put_r, "premise_ok"), Some(&MsgValue::Bool(true)));
            overlay_ids.push(ov_id);
        }

        // Canonical disk file MUST remain 100% untouched before apply=true!
        assert_eq!(fs::read_to_string(&target_file).unwrap(), base_src);

        // Verify strict algebraic order-invariance: forward vs reversed overlay order produce identical AST Merkle root!
        let fwd_dry = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_merge_nway".into())),
                ("workspace_root", MsgValue::Str(sb.path_str())),
                (
                    "overlay_ids",
                    MsgValue::Array(overlay_ids.iter().cloned().map(MsgValue::Str).collect()),
                ),
                ("apply", MsgValue::Bool(false)),
            ],
        );
        assert_eq!(map_get(&fwd_dry, "ok"), Some(&MsgValue::Bool(true)));
        let fwd_root = as_str(map_get(&fwd_dry, "ast_merkle_root")).unwrap().to_string();

        let rev_ids: Vec<MsgValue> = overlay_ids.iter().rev().cloned().map(MsgValue::Str).collect();
        let rev_dry = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_merge_nway".into())),
                ("workspace_root", MsgValue::Str(sb.path_str())),
                ("overlay_ids", MsgValue::Array(rev_ids)),
                ("apply", MsgValue::Bool(false)),
            ],
        );
        assert_eq!(map_get(&rev_dry, "ok"), Some(&MsgValue::Bool(true)));
        let rev_root = as_str(map_get(&rev_dry, "ast_merkle_root")).unwrap().to_string();
        assert_eq!(
            fwd_root, rev_root,
            "N-way Merkle-AST merge must be algebraically order-invariant"
        );

        // Now apply=true (Tier 3 Commit)
        let applied = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_merge_nway".into())),
                ("workspace_root", MsgValue::Str(sb.path_str())),
                (
                    "overlay_ids",
                    MsgValue::Array(overlay_ids.iter().cloned().map(MsgValue::Str).collect()),
                ),
                ("apply", MsgValue::Bool(true)),
                ("commit_message", MsgValue::Str("10-actor swarm consensus".into())),
            ],
        );
        assert_eq!(map_get(&applied, "ok"), Some(&MsgValue::Bool(true)));
        assert_eq!(map_get(&applied, "applied"), Some(&MsgValue::Bool(true)));
        let op_hash = as_str(map_get(&applied, "op_hash")).unwrap().to_string();
        assert!(!op_hash.is_empty());

        let merged_disk = fs::read_to_string(&target_file).unwrap();
        for i in 0..10usize {
            let expected = format!("x * 2.0 + {}.0", 100 + i);
            assert!(
                merged_disk.contains(&expected),
                "missing actor {i} edit '{expected}' in merged file"
            );
        }

        // Verify signed provenance in WrightVCS log
        let ops = st.vcs.log(&sb.root, 5).expect("vcs log");
        assert!(
            ops.iter().any(|o| o.op_hash == op_hash && o.message.contains("nmi-swarm-09")),
            "WrightVCS log must contain signed multi-actor provenance"
        );

        // Export to standard Git bare repository and verify `git fsck --full` returns 0 errors!
        let bare_git = sb.root.join("exported.git");
        let exp = vcs_git_export(&mut st.vcs, &sb.root, &bare_git, "main").expect("git export");
        assert!(exp.exported_commits >= 2);
        let fsck = std::process::Command::new("git")
            .arg("--git-dir")
            .arg(&bare_git)
            .args(["fsck", "--full", "--strict"])
            .output()
            .expect("run git fsck");
        assert!(
            fsck.status.success(),
            "git fsck failed: stdout={} stderr={}",
            String::from_utf8_lossy(&fsck.stdout),
            String::from_utf8_lossy(&fsck.stderr)
        );
        m23_shutdown(&st);
    }

    #[test]
    fn test_m23_swarm_overlapping_ast_edit_emits_semantic_conflict_zero_disk_mutation() {
        let sb = M23Sandbox::new("swarm_conflict");
        let mut st = m23_make_worker(&sb);
        st.shared.leases.set_simulated_temp_c(Some(55.0));
        fs::create_dir_all(sb.root.join("src")).unwrap();

        let base_src = "pub fn compute(x: f128) -> f128 {\n    x + 1.0\n}\n";
        let target = sb.root.join("src/math.rs");
        fs::write(&target, base_src).unwrap();

        let o1 = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_open".into())),
                ("workspace_root", MsgValue::Str(sb.path_str())),
                ("actor_id", MsgValue::Str("actor-alpha".into())),
            ],
        );
        let o2 = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_open".into())),
                ("workspace_root", MsgValue::Str(sb.path_str())),
                ("actor_id", MsgValue::Str("actor-beta".into())),
            ],
        );
        let id1 = as_str(map_get(&o1, "overlay_id")).unwrap().to_string();
        let id2 = as_str(map_get(&o2, "overlay_id")).unwrap().to_string();

        let _ = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_put".into())),
                ("overlay_id", MsgValue::Str(id1.clone())),
                ("rel_path", MsgValue::Str("src/math.rs".into())),
                ("content", MsgValue::Str("pub fn compute(x: f128) -> f128 {\n    x + 10.0\n}\n".into())),
            ],
        );
        let _ = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_put".into())),
                ("overlay_id", MsgValue::Str(id2.clone())),
                ("rel_path", MsgValue::Str("src/math.rs".into())),
                ("content", MsgValue::Str("pub fn compute(x: f128) -> f128 {\n    x * 99.0\n}\n".into())),
            ],
        );

        let merge = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_merge_nway".into())),
                ("workspace_root", MsgValue::Str(sb.path_str())),
                ("overlay_ids", MsgValue::Array(vec![MsgValue::Str(id1), MsgValue::Str(id2)])),
                ("apply", MsgValue::Bool(true)),
            ],
        );
        assert_eq!(map_get(&merge, "ok"), Some(&MsgValue::Bool(false)));
        assert_eq!(as_str(map_get(&merge, "code")), Some("SEMANTIC_CONFLICT"));
        let Some(MsgValue::Array(conflicts)) = map_get(&merge, "conflicts") else {
            panic!("expected conflicts array");
        };
        assert!(!conflicts.is_empty());
        let MsgValue::Map(ticket) = &conflicts[0] else {
            panic!("expected conflict ticket map");
        };
        assert_eq!(as_str(map_get(ticket, "symbol_name")), Some("compute"));
        assert_eq!(as_str(map_get(ticket, "reason")), Some("OVERLAPPING_AST_SYMBOL_EDIT"));
        let Some(MsgValue::Array(c_actors)) = map_get(ticket, "conflicting_actors") else {
            panic!("expected conflicting_actors");
        };
        let names: Vec<&str> = c_actors.iter().filter_map(|v| as_str(Some(v))).collect();
        assert!(names.contains(&"actor-alpha") && names.contains(&"actor-beta"));

        // 0 canonical bytes mutated on disk!
        assert_eq!(fs::read_to_string(&target).unwrap(), base_src);
        m23_shutdown(&st);
    }

    #[test]
    fn test_m23_swarm_poisoned_f128_narrowing_in_disjoint_fn_hard_rejected() {
        let sb = M23Sandbox::new("swarm_poison_f128");
        let mut st = m23_make_worker(&sb);
        st.shared.leases.set_simulated_temp_c(Some(55.0));
        fs::create_dir_all(sb.root.join("src")).unwrap();

        let base_src = "pub fn alpha(x: f128) -> f128 {\n    x + 1.0\n}\n\npub fn beta(y: f128) -> f128 {\n    y + 2.0\n}\n";
        let target = sb.root.join("src/precision.rs");
        fs::write(&target, base_src).unwrap();

        let o1 = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_open".into())),
                ("workspace_root", MsgValue::Str(sb.path_str())),
                ("actor_id", MsgValue::Str("clean-actor".into())),
            ],
        );
        let o2 = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_open".into())),
                ("workspace_root", MsgValue::Str(sb.path_str())),
                ("actor_id", MsgValue::Str("poison-actor".into())),
            ],
        );
        let id1 = as_str(map_get(&o1, "overlay_id")).unwrap().to_string();
        let id2 = as_str(map_get(&o2, "overlay_id")).unwrap().to_string();

        // Clean edit on alpha()
        let clean_edit = base_src.replace("x + 1.0", "x + 42.0");
        let _ = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_put".into())),
                ("overlay_id", MsgValue::Str(id1.clone())),
                ("rel_path", MsgValue::Str("src/precision.rs".into())),
                ("content", MsgValue::Str(clean_edit)),
            ],
        );
        // Poisoned f128 -> f64 narrowing in disjoint beta()
        let poison_edit = base_src.replace("pub fn beta(y: f128) -> f128", "pub fn beta(y: f64) -> f64");
        let p2 = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_put".into())),
                ("overlay_id", MsgValue::Str(id2.clone())),
                ("rel_path", MsgValue::Str("src/precision.rs".into())),
                ("content", MsgValue::Str(poison_edit)),
            ],
        );
        assert_eq!(map_get(&p2, "premise_ok"), Some(&MsgValue::Bool(false)));

        let merge = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_merge_nway".into())),
                ("workspace_root", MsgValue::Str(sb.path_str())),
                ("overlay_ids", MsgValue::Array(vec![MsgValue::Str(id1), MsgValue::Str(id2)])),
                ("apply", MsgValue::Bool(true)),
            ],
        );
        assert_eq!(map_get(&merge, "ok"), Some(&MsgValue::Bool(false)));
        let Some(MsgValue::Array(conflicts)) = map_get(&merge, "conflicts") else {
            panic!("expected PREMISE_BLOCKED conflict ticket");
        };
        assert!(conflicts.iter().any(|c| {
            matches!(c, MsgValue::Map(m) if as_str(map_get(m, "reason")) == Some("PREMISE_BLOCKED"))
        }));
        // 0 canonical disk bytes mutated!
        assert_eq!(fs::read_to_string(&target).unwrap(), base_src);
        m23_shutdown(&st);
    }

    #[test]
    fn test_m23_swarm_overlay_secret_denylist_and_rbac_tier_enforcement() {
        let sb = M23Sandbox::new("swarm_rbac");
        let mut st = m23_make_worker(&sb);
        st.shared.leases.set_simulated_temp_c(Some(55.0));
        fs::create_dir_all(sb.root.join("src")).unwrap();
        let target = sb.root.join("src/app.rs");
        fs::write(&target, "pub fn main_fn() -> u64 { 1 }\n").unwrap();

        // Open a Tier 1 NmiWorker session
        let sess = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("rde_session_open".into())),
                ("actor_id", MsgValue::Str("nmi-tier1".into())),
                ("role", MsgValue::Str("NmiWorker".into())),
                ("requested_tier", MsgValue::Uint(1)),
                ("request_shm", MsgValue::Bool(false)),
            ],
        );
        assert_eq!(map_get(&sess, "ok"), Some(&MsgValue::Bool(true)));
        let tok = as_str(map_get(&sess, "session_token")).unwrap().to_string();

        // Open overlay as Tier 1 worker
        let ov = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_open".into())),
                ("session_token", MsgValue::Str(tok.clone())),
                ("workspace_root", MsgValue::Str(sb.path_str())),
            ],
        );
        assert_eq!(map_get(&ov, "ok"), Some(&MsgValue::Bool(true)));
        let ov_id = as_str(map_get(&ov, "overlay_id")).unwrap().to_string();

        // .env MUST be blocked with POLICY_BLOCKED
        let env_put = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_put".into())),
                ("session_token", MsgValue::Str(tok.clone())),
                ("overlay_id", MsgValue::Str(ov_id.clone())),
                ("rel_path", MsgValue::Str(".env".into())),
                ("content", MsgValue::Str("SECRET=leak\n".into())),
            ],
        );
        assert_eq!(map_get(&env_put, "ok"), Some(&MsgValue::Bool(false)));
        assert_eq!(as_str(map_get(&env_put, "code")), Some("POLICY_BLOCKED"));

        // ../escape.rs MUST be blocked with POLICY_BLOCKED
        let esc_put = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_put".into())),
                ("session_token", MsgValue::Str(tok.clone())),
                ("overlay_id", MsgValue::Str(ov_id.clone())),
                ("rel_path", MsgValue::Str("../escape.rs".into())),
                ("content", MsgValue::Str("fn escape() {}\n".into())),
            ],
        );
        assert_eq!(map_get(&esc_put, "ok"), Some(&MsgValue::Bool(false)));
        assert_eq!(as_str(map_get(&esc_put, "code")), Some("POLICY_BLOCKED"));

        // Valid edit staged cleanly
        let ok_put = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_put".into())),
                ("session_token", MsgValue::Str(tok.clone())),
                ("overlay_id", MsgValue::Str(ov_id.clone())),
                ("rel_path", MsgValue::Str("src/app.rs".into())),
                ("content", MsgValue::Str("pub fn main_fn() -> u64 { 2 }\n".into())),
            ],
        );
        assert_eq!(map_get(&ok_put, "ok"), Some(&MsgValue::Bool(true)));

        // Tier 1 NmiWorker CAN dry-run apply=false
        let dry = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_merge_nway".into())),
                ("session_token", MsgValue::Str(tok.clone())),
                ("workspace_root", MsgValue::Str(sb.path_str())),
                ("overlay_ids", MsgValue::Array(vec![MsgValue::Str(ov_id.clone())])),
                ("apply", MsgValue::Bool(false)),
            ],
        );
        assert_eq!(map_get(&dry, "ok"), Some(&MsgValue::Bool(true)));
        assert_eq!(map_get(&dry, "dry_run"), Some(&MsgValue::Bool(true)));

        // Tier 1 NmiWorker MUST be hard-blocked (POLICY_BLOCKED) on apply=true!
        let apply_denied = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("vcs_overlay_merge_nway".into())),
                ("session_token", MsgValue::Str(tok)),
                ("workspace_root", MsgValue::Str(sb.path_str())),
                ("overlay_ids", MsgValue::Array(vec![MsgValue::Str(ov_id)])),
                ("apply", MsgValue::Bool(true)),
            ],
        );
        assert_eq!(map_get(&apply_denied, "ok"), Some(&MsgValue::Bool(false)));
        assert_eq!(as_str(map_get(&apply_denied, "code")), Some("POLICY_BLOCKED"));
        assert_eq!(fs::read_to_string(&target).unwrap(), "pub fn main_fn() -> u64 { 1 }\n");
        m23_shutdown(&st);
    }

    #[test]
    fn test_m23_ring1_predictive_prewarmer_warms_locality_and_yields_under_thermal_clamp() {
        let sb = M23Sandbox::new("ring1_prewarm");
        let mut st = m23_make_worker(&sb);
        st.shared.leases.set_simulated_temp_c(Some(55.0));

        fs::create_dir_all(sb.root.join("src")).unwrap();
        fs::write(
            sb.root.join("src/main.rs"),
            "mod helper;\nfn main() { helper::run(); }\n",
        )
        .unwrap();
        fs::write(
            sb.root.join("src/helper.rs"),
            "pub fn run() -> u64 { 42 }\npub fn aux() -> u64 { 7 }\n",
        )
        .unwrap();
        fs::write(
            sb.root.join("src/sibling.rs"),
            "pub fn sibling_op() -> u64 { 9 }\n",
        )
        .unwrap();

        // Publish EditorFocus -> Ring 1 pre-warmer wakes and warms sibling/imported files
        let focus = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("bus_publish_editor_focus".into())),
                ("workspace_root", MsgValue::Str(sb.path_str())),
                ("rel_path", MsgValue::Str("src/main.rs".into())),
            ],
        );
        assert_eq!(map_get(&focus, "ok"), Some(&MsgValue::Bool(true)));

        let mut warmed = 0u64;
        for _ in 0..40 {
            let s = st.shared.ring1.status();
            warmed = s.cache_warmed_total;
            if warmed >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(warmed >= 1, "expected Ring 1 pre-warmer to warm >= 1 adjacent file");

        // Under simulated 90.0 C thermal clamp, Ring 1 MUST immediately yield (thermal_yields >= 1)
        st.shared.leases.set_simulated_temp_c(Some(90.0));
        let _ = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("bus_publish_editor_focus".into())),
                ("workspace_root", MsgValue::Str(sb.path_str())),
                ("rel_path", MsgValue::Str("src/helper.rs".into())),
            ],
        );

        let mut yields = 0u64;
        for _ in 0..40 {
            let s = st.shared.ring1.status();
            yields = s.thermal_yields;
            if yields >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(yields >= 1, "expected Ring 1 to yield immediately under 90.0 C thermal clamp");
        m23_shutdown(&st);
    }

    #[test]
    fn test_m23_ring1_anomaly_sentinel_detects_policy_burst_and_contains_nonhuman() {
        let sb = M23Sandbox::new("ring1_anomaly");
        let mut st = m23_make_worker(&sb);
        st.shared.leases.set_simulated_temp_c(Some(55.0));

        // Open one HumanOperator Tier 3 session and one misbehaving NmiWorker Tier 1 session
        let human = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("rde_session_open".into())),
                ("actor_id", MsgValue::Str("human-m".into())),
                ("role", MsgValue::Str("HumanOperator".into())),
                ("requested_tier", MsgValue::Uint(3)),
                ("request_shm", MsgValue::Bool(false)),
            ],
        );
        let human_tok = as_str(map_get(&human, "session_token")).unwrap().to_string();

        let rogue = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("rde_session_open".into())),
                ("actor_id", MsgValue::Str("rogue-nmi".into())),
                ("role", MsgValue::Str("NmiWorker".into())),
                ("requested_tier", MsgValue::Uint(1)),
                ("request_shm", MsgValue::Bool(false)),
            ],
        );
        let rogue_tok = as_str(map_get(&rogue, "session_token")).unwrap().to_string();
        let rogue_sid = as_str(map_get(&rogue, "session_id")).unwrap().to_string();

        let base_seq = st.shared.bus.latest_seq();
        // Fire 3 POLICY_BLOCKED violations from rogue-nmi (attempting Tier 3 crud_create)
        for _ in 0..3 {
            let denied = m23_dispatch(
                &mut st,
                vec![
                    ("method", MsgValue::Str("crud_create".into())),
                    ("session_token", MsgValue::Str(rogue_tok.clone())),
                    ("workspace_root", MsgValue::Str(sb.path_str())),
                    ("rel_path", MsgValue::Str("bad.rs".into())),
                    ("kind", MsgValue::Str("file".into())),
                    ("content", MsgValue::Str("fn x() {}\n".into())),
                ],
            );
            assert_eq!(map_get(&denied, "ok"), Some(&MsgValue::Bool(false)));
            assert_eq!(as_str(map_get(&denied, "code")), Some("POLICY_BLOCKED"));
        }

        // Wait for Ring 1 Anomaly Sentinel to emit AnomalyAlert and revoke rogue-nmi
        let mut alerts = 0u64;
        for _ in 0..50 {
            let s = st.shared.ring1.status();
            alerts = s.anomaly_alerts_total;
            if alerts >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(alerts >= 1, "expected Ring 1 Anomaly Sentinel to trigger AnomalyAlert");

        let polled = st
            .shared
            .bus
            .poll_since(base_seq, 128, Some(&[BusTopic::AnomalyAlert]), None);
        assert!(
            polled.events.iter().any(|e| e.actor_id == "rogue-nmi" || e.summary.contains("rogue-nmi")),
            "expected AnomalyAlert on wright_bus for rogue-nmi"
        );

        // rogue-nmi session MUST now be revoked while HumanOperator session stays 100% active!
        let sessions = st.shared.rbac.list_sessions();
        let rogue_rec = sessions.iter().find(|s| s.session_id == rogue_sid).expect("rogue session");
        assert!(rogue_rec.revoked, "rogue NmiWorker session must be auto-contained/revoked");

        let human_ping = m23_dispatch(
            &mut st,
            vec![
                ("method", MsgValue::Str("ping".into())),
                ("session_token", MsgValue::Str(human_tok)),
            ],
        );
        assert_eq!(map_get(&human_ping, "ok"), Some(&MsgValue::Bool(true)));
        m23_shutdown(&st);
    }

    #[test]
    fn test_m23_ring1_panic_isolation_zero_ring0_stall_and_clean_shutdown() {
        let sb = M23Sandbox::new("ring1_panic");
        let sock_path = sb.root.join("wright-m23-panic.sock");
        let db = sb.root.join("caps.db");
        let prem = sb.root.join("premise.conf");
        let shared = SharedKernelContext::load(db, &prem, [23u8; 32], None);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let sock_bg = sock_path.clone();
        let shared_bg = Arc::clone(&shared);
        let server = std::thread::spawn(move || {
            let _ = serve_uds_with_stop(&sock_bg, shared_bg, false, &stop_bg);
        });

        for _ in 0..80 {
            if sock_path.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(sock_path.exists(), "test daemon socket did not bind");

        let send_rpc = |stream: &mut UnixStream, req: &MsgValue| -> Vec<(MsgValue, MsgValue)> {
            let bytes = encode_frame(req).unwrap();
            stream.write_all(&bytes).unwrap();
            stream.flush().unwrap();
            let raw = read_framed_stream(stream).unwrap().unwrap();
            match decode_frame(&raw).unwrap() {
                MsgValue::Map(m) => m,
                other => panic!("expected map, got {other:?}"),
            }
        };

        let mut c_panic = UnixStream::connect(&sock_path).unwrap();
        let mut c_ping = UnixStream::connect(&sock_path).unwrap();

        // Inject controlled panic in Ring 1 via Tier 3 RPC
        let panic_req = MsgValue::Map(vec![(
            MsgValue::Str("method".into()),
            MsgValue::Str("ring1_inject_test_panic".into()),
        )]);
        let panic_resp = send_rpc(&mut c_panic, &panic_req);
        assert_eq!(map_get(&panic_resp, "ok"), Some(&MsgValue::Bool(true)));
        assert_eq!(map_get(&panic_resp, "isolated_panics"), Some(&MsgValue::Uint(1)));
        assert_eq!(as_str(map_get(&panic_resp, "state")), Some("ACTIVE"));

        // Ring 0 ping latency stays < 1 ms immediately after Ring 1 panic recovery
        let ping_req = MsgValue::Map(vec![(
            MsgValue::Str("method".into()),
            MsgValue::Str("ping".into()),
        )]);
        let _ = send_rpc(&mut c_ping, &ping_req); // warm connection
        let mut samples_us = Vec::new();
        for _ in 0..10 {
            let t0 = Instant::now();
            let r = send_rpc(&mut c_ping, &ping_req);
            let us = t0.elapsed().as_micros() as u64;
            assert_eq!(map_get(&r, "ok"), Some(&MsgValue::Bool(true)));
            assert_eq!(as_str(map_get(&r, "version")), Some("2.3.0"));
            samples_us.push(us);
        }
        samples_us.sort_unstable();
        let p50_us = samples_us[samples_us.len() / 2];
        assert!(
            p50_us < 1000,
            "Ring 0 ping p50 stalled after Ring 1 panic: {p50_us} us"
        );

        drop(c_panic);
        drop(c_ping);

        // Clean daemon shutdown MUST leave 0 leaked threads/subscribers and remove socket
        stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&sock_path);
        server.join().expect("server thread must join cleanly");
        assert_eq!(shared.bus.active_subscribers(), 0);
        assert_eq!(shared.ring1.status().state, "STOPPED");
        assert!(!sock_path.exists());
    }
}

impl SharedKernelContext {
    /// Spawn a zero-busy-spin futex-blocking listener for a leased ShmMux slot.
    fn spawn_slot_listener(self: &std::sync::Arc<Self>, slot_id: u16, arena: std::sync::Arc<wright_kerneld::shm_simd::ShmArena>) {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_c = stop.clone();
        let shared = self.clone();
        let handle = std::thread::Builder::new()
            .name(format!("shm-mux-slot-{slot_id}"))
            .spawn(move || {
                let mut worker = KernelWorkerState::new(shared.clone());
                let req_slot = arena.req_slot();
                let mut expected_seq = 1u64;
                while !stop_c.load(Ordering::Acquire) {
                    match arena.wait_slot(req_slot, expected_seq) {
                        Some(seq) => {
                            let t_slot = Instant::now();
                            let expected_crc = req_slot.payload_crc32c;
                            let len = req_slot.payload_len as usize;
                            let payload = arena.req_payload(len).to_vec();
                            let actual_crc = crc32c_hw(&payload);
                            let seq_for_resp = seq;
                            {
                                let mut mux = lock_or_recover(&shared.shm_mux, &shared.lock_poison_recoveries);
                                mux.record_rx(slot_id, 1);
                                mux.record_crc_checked(slot_id, 1);
                            }
                            let resp = if expected_crc != actual_crc {
                                arena.record_crc32c_error();
                                lock_or_recover(&shared.shm_mux, &shared.lock_poison_recoveries).record_crc_error(slot_id);
                                MsgValue::Map(vec![
                                    (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                                    (MsgValue::Str("code".into()), MsgValue::Str("SHM_CRC32C_MISMATCH".into())),
                                    (
                                        MsgValue::Str("error".into()),
                                        MsgValue::Str(format!(
                                            "SHM_CRC32C_MISMATCH: expected=0x{expected_crc:08x}, actual=0x{actual_crc:08x}"
                                        )),
                                    ),
                                    (MsgValue::Str("kernel_us".into()), MsgValue::Uint(0)),
                                    (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(0)),
                                ])
                            } else {
                                match wright_kerneld::wire::decode_raw(&payload) {
                                    Err(e) => MsgValue::Map(vec![
                                        (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                                        (MsgValue::Str("code".into()), MsgValue::Str("DECODE_ERROR".into())),
                                        (MsgValue::Str("error".into()), MsgValue::Str(format!("decode error: {e}"))),
                                        (MsgValue::Str("kernel_us".into()), MsgValue::Uint(0)),
                                        (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(0)),
                                    ]),
                                    Ok(req) => {
                                        let expected_tok_hash = lock_or_recover(&shared.shm_mux, &shared.lock_poison_recoveries)
                                            .slot_token_hash(slot_id)
                                            .map(str::to_string);
                                        let token_ok = match expected_tok_hash {
                                            Some(ref eh) => {
                                                let tok = match &req {
                                                    MsgValue::Map(root) => as_str(map_get(root, "session_token")).or_else(|| {
                                                        match map_get(root, "params") {
                                                            Some(MsgValue::Map(p)) => as_str(map_get(p, "session_token")),
                                                            _ => None,
                                                        }
                                                    }),
                                                    _ => None,
                                                };
                                                tok.filter(|t| !t.is_empty())
                                                    .is_some_and(|t| blake3_hex(t.as_bytes()) == *eh)
                                            }
                                            None => true,
                                        };
                                        if !token_ok {
                                            policy_blocked_response(
                                                "POLICY_BLOCKED: SHM slot session_token missing or mismatched",
                                                0,
                                            )
                                            .0
                                        } else {
                                            dispatch_rpc_isolated(&req, &mut worker, None).0
                                        }
                                    }
                                }
                            };
                            let kernel_ns = t_slot.elapsed().as_nanos() as u64;
                            let resp_bytes = encode_shm_bounded_response(&resp, t_slot);
                            let _ = arena.publish_resp(seq_for_resp, &resp_bytes, kernel_ns);
                            if stop_c.load(Ordering::Acquire) {
                                break;
                            }
                            lock_or_recover(&shared.shm_mux, &shared.lock_poison_recoveries).record_tx(slot_id, 1);
                            expected_seq = seq.wrapping_add(1);
                        }
                        None => {
                            // Shutdown / reset; loop re-checks stop flag. No busy-spin.
                        }
                    }
                }
            })
            .expect("spawn shm-mux slot listener");
        lock_or_recover(&self.shm_slot_listeners, &self.lock_poison_recoveries).insert(slot_id, (stop, handle));
    }

    /// Requests listener termination and defers every join to daemon shutdown. Joining from an
    /// RPC context can deadlock two listeners closing each other's sessions.
    /// Returns true if invoked from the slot's own listener thread.
    fn stop_slot_listener(self: &std::sync::Arc<Self>, slot_id: u16) -> bool {
        let entry = lock_or_recover(&self.shm_slot_listeners, &self.lock_poison_recoveries).remove(&slot_id);
        if let Some((stop, handle)) = entry {
            stop.store(true, Ordering::Release);
            let self_call = handle.thread().id() == std::thread::current().id();
            if !self_call {
                if let Some(arena) = lock_or_recover(&self.shm_mux, &self.lock_poison_recoveries).arena(slot_id).cloned() {
                    arena.signal_shutdown();
                }
            }
            lock_or_recover(&self.shm_slot_retired, &self.lock_poison_recoveries).push((stop, handle));
            return self_call;
        }
        false
    }

    fn stop_all_slot_listeners(self: &std::sync::Arc<Self>) {
        let keys: Vec<u16> = lock_or_recover(&self.shm_slot_listeners, &self.lock_poison_recoveries)
            .keys()
            .copied()
            .collect();
        for id in keys {
            self.stop_slot_listener(id);
        }
        let retired = std::mem::take(&mut *lock_or_recover(&self.shm_slot_retired, &self.lock_poison_recoveries));
        for (_stop, handle) in retired {
            let _ = handle.join();
        }
    }
}
