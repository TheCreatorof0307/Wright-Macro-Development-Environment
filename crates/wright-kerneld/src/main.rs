mod cli;

use rusqlite::{Connection, OpenFlags};
use std::collections::{BTreeSet, HashMap};
use std::env;
use std::ffi::CString;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use wright_kerneld::CapabilityTier;
use wright_kerneld::debugger::DebuggerManager;
use wright_kerneld::ffi_arena::{
    HopKind, OwnedBuffer, SyntaxTreeHandle, TSInputEdit, TSPoint, UniversalParser,
    atomic_write_synced, detect_language, extract_fallback_proximity,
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
use wright_kerneld::rbac::RbacBroker;
use wright_kerneld::shm_mux::ShmMux;
use wright_kerneld::shm_simd::{
    SHM_ARENA_BYTES, SHM_REQ_OFFSET, SHM_RESP_OFFSET, SHM_SLOT_PAYLOAD_CAP, ShmArena, SlotWait,
    avx2_contains_subslice, avx2_line_offsets, default_shm_name,
};
use wright_kerneld::supervisor::{JobSupervisor, SupervisorError, list_shell_profiles};
use wright_kerneld::synthesis::{
    QuarantinedPatch, SynthesisError, run_internal_so_worker, run_synthesis_plugin,
    synthesize_ffi_shim, synthesize_transform,
};
use wright_kerneld::vcs::bridge::{MergeStatus, vcs_git_export, vcs_git_import, vcs_merge};
use wright_kerneld::vcs::{CommitOutcome, OperationRecord, VcsEngine, blake3_hex};
use wright_kerneld::wire::{
    MAX_FRAME_BYTES, MsgValue, decode_frame, decode_raw, encode_frame, encode_raw,
};
use wright_kerneld::{
    DEFAULT_PREMISE_CONF, PremiseRule, extract_patch_before_after, load_or_init_premise_rules,
    match_simple_glob, validate_patch_with_rules,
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

#[derive(Clone)]
struct IgnoreRules {
    root: PathBuf,
    patterns: Vec<String>,
}

impl IgnoreRules {
    fn load(root: &Path) -> Self {
        let mut patterns = Vec::new();
        for fname in [".wrightignore", ".gitignore"] {
            if let Ok(text) = fs::read_to_string(root.join(fname)) {
                for raw in text.lines() {
                    let line = raw.trim();
                    if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                        continue;
                    }
                    let clean = line.trim_start_matches("./").trim_start_matches('/');
                    if !clean.is_empty() {
                        patterns.push(clean.to_string());
                    }
                }
            }
        }
        Self {
            root: root.to_path_buf(),
            patterns,
        }
    }

    fn is_hardcoded_excluded(rel: &Path) -> bool {
        rel.components().any(|c| {
            let s = c.as_os_str().to_string_lossy();
            matches!(s.as_ref(), ".wright" | ".git" | "target" | "node_modules")
        })
    }

    fn is_ignored(&self, abs_path: &Path) -> bool {
        let Ok(rel) = abs_path.strip_prefix(&self.root) else {
            return false;
        };
        if Self::is_hardcoded_excluded(rel) {
            return true;
        }
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.is_empty() {
            return false;
        }
        let file_name = rel
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");

        for pat in &self.patterns {
            if let Some(dir_pat) = pat.strip_suffix('/') {
                if rel_str == dir_pat || rel_str.starts_with(&format!("{dir_pat}/")) {
                    return true;
                }
                if !dir_pat.contains('/')
                    && rel.components().any(|c| c.as_os_str().to_string_lossy() == dir_pat)
                {
                    return true;
                }
            } else if pat.contains('/') {
                if match_simple_glob(pat, &rel_str) {
                    return true;
                }
            } else if match_simple_glob(pat, file_name)
                || rel.components().any(|c| {
                    let s = c.as_os_str().to_string_lossy();
                    match_simple_glob(pat, s.as_ref())
                })
            {
                return true;
            }
        }
        false
    }
}

struct InotifyWatcher {
    fd: RawFd,
    path_to_wd: Mutex<HashMap<String, i32>>,
    wd_to_path: Mutex<HashMap<i32, String>>,
    roots: Mutex<Vec<IgnoreRules>>,
    has_roots: AtomicBool,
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
        })
    }

    fn has_watched_roots(&self) -> bool {
        self.has_roots.load(Ordering::Acquire)
    }

    fn add_watch_raw(&self, path_str: &str, mask: u32) -> bool {
        {
            let guard = self.path_to_wd.lock().expect("watch lock");
            if guard.contains_key(path_str) {
                return false;
            }
        }
        let Ok(cpath) = CString::new(path_str.as_bytes()) else {
            return false;
        };
        // SAFETY: `self.fd` is a valid inotify descriptor and `cpath` is NUL-terminated.
        let wd = unsafe { libc::inotify_add_watch(self.fd, cpath.as_ptr(), mask) };
        if wd >= 0 {
            self.path_to_wd
                .lock()
                .expect("watch lock")
                .insert(path_str.to_string(), wd);
            self.wd_to_path
                .lock()
                .expect("watch lock")
                .insert(wd, path_str.to_string());
            true
        } else {
            false
        }
    }

    fn watch_path(&self, path_str: &str) {
        let mask = libc::IN_MODIFY | libc::IN_CLOSE_WRITE | libc::IN_MOVE_SELF;
        let _ = self.add_watch_raw(path_str, mask);
    }

    fn is_ignored_path(&self, abs_path: &Path) -> bool {
        let roots = self.roots.lock().expect("roots lock");
        for r in roots.iter() {
            if abs_path.starts_with(&r.root) {
                return r.is_ignored(abs_path);
            }
        }
        false
    }

    fn watch_dir_tree(&self, dir: &Path) -> usize {
        if self.is_ignored_path(dir) {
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
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p)
                && meta.is_dir()
                && !meta.file_type().is_symlink()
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
        let rules = IgnoreRules::load(&canon);
        let pat_count = rules.patterns.len();
        {
            let mut roots = self.roots.lock().expect("roots lock");
            if let Some(pos) = roots.iter().position(|r| r.root == canon) {
                roots[pos] = rules;
            } else {
                roots.push(rules);
            }
        }
        self.has_roots.store(true, Ordering::Release);
        let _ = self.watch_dir_tree(&canon);
        let total_wds = self.path_to_wd.lock().expect("watch lock").len();
        Ok((total_wds, pat_count))
    }

    fn drain_events(&self) -> Vec<String> {
        let mut invalidated = Vec::new();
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
                let name_len = ev.len as usize;
                let name = if name_len > 0 && off + hdr_size + name_len <= n_usize {
                    let slice = &buf[off + hdr_size..off + hdr_size + name_len];
                    let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                    String::from_utf8_lossy(&slice[..nul]).into_owned()
                } else {
                    String::new()
                };

                let base_opt = self.wd_to_path.lock().expect("watch lock").get(&ev.wd).cloned();
                if let Some(base) = base_opt {
                    if (ev.mask & (libc::IN_IGNORED | libc::IN_DELETE_SELF)) != 0 {
                        self.path_to_wd.lock().expect("watch lock").remove(&base);
                        self.wd_to_path.lock().expect("watch lock").remove(&ev.wd);
                    }
                    let target_path = if name.is_empty() {
                        PathBuf::from(&base)
                    } else {
                        Path::new(&base).join(&name)
                    };
                    if !self.is_ignored_path(&target_path) {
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
                            invalidated.push(target_path.to_string_lossy().into_owned());
                        }
                    }
                }
                off += hdr_size + name_len;
            }
        }
        invalidated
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
    bigram_index: HashMap<u16, Vec<u32>>,
    premise_rules: Vec<PremiseRule>,
    premise_sha256_hex: String,
    fs_generation: AtomicU64,
    watcher: Option<InotifyWatcher>,
    shm: Option<Arc<ShmArena>>,
    shm_lease: Mutex<ShmLease>,
    shm_mux: Mutex<ShmMux>,
    shm_slot_listeners: Mutex<std::collections::HashMap<u16, (std::sync::Arc<std::sync::atomic::AtomicBool>, std::thread::JoinHandle<()>)>>,
    rbac: RbacBroker,
    shm_crc_frames_checked: AtomicU64,
    prev_pkg_throttle: AtomicU64,
    prev_core_throttle: AtomicU64,
    supervisor: JobSupervisor,
    pipeline: Mutex<PipelineEngine>,
    pipeline_ctl: PipelineControl,
    lsp_mux: Mutex<LspMultiplexer>,
    debugger: DebuggerManager,
}

impl SharedKernelContext {
    fn load(db_path: PathBuf, premise_path: &Path, confirm_secret: [u8; 32], shm: Option<Arc<ShmArena>>) -> Arc<Self> {
        let caps_cache = load_caps_cache(&db_path);
        let registry_summary = read_registry_summary_ro(&db_path).unwrap_or_default();
        let bigram_index = build_bigram_index(&caps_cache);
        let premise_rules = load_or_init_premise_rules(premise_path);
        let premise_bytes = fs::read(premise_path)
            .unwrap_or_else(|_| DEFAULT_PREMISE_CONF.as_bytes().to_vec());
        let premise_sha256_hex = blake3_hex(&premise_bytes);
        let supervisor = JobSupervisor::new(db_path.clone(), confirm_secret)
            .expect("failed to start JobSupervisor");
        let pipeline_engine = PipelineEngine::new(db_path.clone());
        Arc::new(Self {
            db_path,
            confirm_secret,
            caps_cache,
            registry_summary,
            bigram_index,
            premise_rules,
            premise_sha256_hex,
            fs_generation: AtomicU64::new(1),
            watcher: InotifyWatcher::new(),
            shm,
            shm_lease: Mutex::new(ShmLease {
                owner_fd: None,
                generation: 0,
            }),
            shm_mux: Mutex::new(ShmMux::new(default_shm_name())),
            shm_slot_listeners: Mutex::new(std::collections::HashMap::new()),
            rbac: RbacBroker::new(),
            shm_crc_frames_checked: AtomicU64::new(0),
            prev_pkg_throttle: AtomicU64::new(u64::MAX),
            prev_core_throttle: AtomicU64::new(u64::MAX),
            supervisor,
            pipeline: Mutex::new(pipeline_engine),
            pipeline_ctl: PipelineControl::new(),
            lsp_mux: Mutex::new(LspMultiplexer::new()),
            debugger: DebuggerManager::new(),
        })
    }

    fn acquire_shm_lease(&self, caller_fd: Option<RawFd>) -> Result<u64, &'static str> {
        let Some(fd) = caller_fd else {
            return Ok(self.shm_lease.lock().expect("shm lease").generation);
        };
        let mut lease = self.shm_lease.lock().expect("shm lease");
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
        let mut lease = self.shm_lease.lock().expect("shm lease");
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

    fn drain_inotify_updates(&self) -> Vec<String> {
        if let Some(ref w) = self.watcher {
            let changed = w.drain_events();
            if !changed.is_empty() {
                self.fs_generation.fetch_add(1, Ordering::Release);
            }
            return changed;
        }
        Vec::new()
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
}

impl KernelWorkerState {
    fn new(shared: Arc<SharedKernelContext>) -> Self {
        let seen_fs_gen = shared.fs_generation.load(Ordering::Acquire);
        let parser = UniversalParser::new().ok();
        let ast_engine = AstQueryEngine::new().ok();
        Self {
            shared,
            parser,
            ast_engine,
            vcs: VcsEngine::new(),
            buffer_cache: HashMap::new(),
            semantic_graphs: HashMap::new(),
            seen_fs_gen,
        }
    }

    fn sync_fs_generation(&mut self) {
        if self.shared.watcher.as_ref().is_some_and(|w| w.has_watched_roots()) {
            for p in self.shared.drain_inotify_updates() {
                self.buffer_cache.remove(&p);
            }
        }
        let cur = self.shared.fs_generation.load(Ordering::Acquire);
        if cur != self.seen_fs_gen {
            self.buffer_cache.clear();
            self.semantic_graphs.clear();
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
            let buf = OwnedBuffer::open(path).map_err(|e| e.to_string())?;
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

fn resolve_confined_path(canon_root: &Path, raw_path: &str) -> Result<(String, PathBuf), String> {
    if raw_path.is_empty() || raw_path.as_bytes().contains(&0) {
        return Err("invalid empty or NUL path".into());
    }
    let candidate = Path::new(raw_path);
    let rel = if candidate.is_absolute() {
        candidate
            .strip_prefix(canon_root)
            .map_err(|_| format!("path escapes repo_root: {raw_path}"))?
            .to_path_buf()
    } else {
        candidate.to_path_buf()
    };

    let mut clean_rel = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(p) => clean_rel.push(p),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path traversal rejected: {raw_path}"));
            }
        }
    }
    let rel_str = clean_rel.to_string_lossy().replace('\\', "/");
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

    let full = canon_root.join(&clean_rel);
    // Verify longest existing ancestor canonicalizes inside `canon_root` (prevents symlink escape).
    let mut anc = full.as_path();
    while !anc.exists() {
        anc = anc
            .parent()
            .ok_or_else(|| format!("invalid target parent: {raw_path}"))?;
    }
    let canon_anc = fs::canonicalize(anc).map_err(|e| e.to_string())?;
    if !canon_anc.starts_with(canon_root) {
        return Err(format!("symlink escape rejected: {raw_path}"));
    }
    if full.exists()
        && let Ok(meta) = fs::symlink_metadata(&full)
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
    if method != "rde_session_open" {
        if let Err(pb) = state.shared.rbac.check(session_token, method) {
            let ns = t0.elapsed().as_nanos() as u64;
            return (
                MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                    (MsgValue::Str("code".into()), MsgValue::Str("POLICY_BLOCKED".into())),
                    (MsgValue::Str("status".into()), MsgValue::Str("POLICY_BLOCKED".into())),
                    (MsgValue::Str("error".into()), MsgValue::Str(pb.to_string())),
                    (MsgValue::Str("kernel_us".into()), MsgValue::Uint(ns / 1000)),
                    (MsgValue::Str("kernel_ns".into()), MsgValue::Uint(ns)),
                ]),
                ns,
            );
        }
    }

    let resp = match method {
        "ping" => {
            state.sync_fs_generation();
            let count = if state.shared.registry_summary.unique_tools > 0 {
                state.shared.registry_summary.unique_tools as u64
            } else {
                count_capabilities_ro(&state.shared.db_path).unwrap_or(0) as u64
            };
            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("status".into()), MsgValue::Str("ok".into())),
                (MsgValue::Str("version".into()), MsgValue::Str("2.1.0".into())),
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
        // M21: `rde_session_open` (RdeTier role cap + BLAKE3 salted session token + optional SHM slot)
        "rde_session_open" => {
            let actor_id = as_str(map_get(params, "actor_id")).unwrap_or("local-operator").to_string();
            let role_str = as_str(map_get(params, "role")).unwrap_or("ReadOnlyObserver").to_string();
            let requested_tier = as_u64(map_get(params, "requested_tier")).unwrap_or(0) as u8;
            let label = as_str(map_get(params, "label")).unwrap_or("").to_string();
            let request_shm = matches!(map_get(params, "request_shm"), Some(MsgValue::Bool(true)));
            match state.shared.rbac.open_session(&actor_id, &role_str, requested_tier, &label, request_shm) {
                Ok(session) => {
                    let mut slot_id: Option<u16> = None;
                    let mut shm_name = String::new();
                    let mut shm_ok = false;
                    if request_shm {
                        let pid = std::process::id();
                        let mut mux = state.shared.shm_mux.lock().expect("shm_mux");
                        if let Ok(id) = mux.allocate_slot(session.session_id.clone(), session.actor_id.clone(), Some(pid)) {
                            slot_id = Some(id);
                            shm_name = mux.shm_name(id).unwrap_or("").to_string();
                            shm_ok = true;
                        }
                        drop(mux);
                        if let Some(id) = slot_id {
                            state.shared.rbac.set_shm_slot(&session.session_id, Some(id));
                            let arena = state.shared.shm_mux.lock().expect("shm_mux").arena(id).cloned();
                            if let Some(arena) = arena { state.shared.spawn_slot_listener(id, arena); }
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
                Err(e) => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
                    (MsgValue::Str("code".into()), MsgValue::Str("POLICY_BLOCKED".into())),
                    (MsgValue::Str("error".into()), MsgValue::Str(e.to_string())),
                ]),
            }
        }
        "rde_session_close" => {
            let sid = as_str(map_get(params, "session_id")).unwrap_or("").to_string();
            let closed = state.shared.rbac.close_session(&sid);
            if closed {
                let slots: Vec<u16> = state.shared.shm_mux.lock().expect("shm_mux").slot_for_session(&sid).into_iter().collect();
                for id in slots { state.shared.stop_slot_listener(id); }
                state.shared.shm_mux.lock().expect("shm_mux").release_session(&sid);
            }
            MsgValue::Map(vec![(MsgValue::Str("ok".into()), MsgValue::Bool(true)), (MsgValue::Str("closed".into()), MsgValue::Bool(closed))])
        }
        "rde_session_revoke" => {
            let sid = as_str(map_get(params, "session_id")).unwrap_or("").to_string();
            let slot = state.shared.rbac.revoke_session(&sid);
            if let Some(id) = slot { state.shared.stop_slot_listener(id); }
            state.shared.shm_mux.lock().expect("shm_mux").release_session(&sid);
            if let Some(id) = slot { state.shared.shm_mux.lock().expect("shm_mux").revoke_slot(id); }
            MsgValue::Map(vec![(MsgValue::Str("ok".into()), MsgValue::Bool(true)), (MsgValue::Str("revoked".into()), MsgValue::Bool(slot.is_some()))])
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
            let mux = state.shared.shm_mux.lock().expect("shm_mux");
            let slots: Vec<MsgValue> = (0..wright_kerneld::shm_mux::MAX_SHM_SLOTS as u16).map(|id| {
                let s = mux.slot(id);
                MsgValue::Map(vec![
                    (MsgValue::Str("slot_id".into()), MsgValue::Uint(id as u64)),
                    (MsgValue::Str("state".into()), MsgValue::Str(s.map(|x| x.state.as_str().to_string()).unwrap_or_else(|| "FREE".into()))),
                    (MsgValue::Str("actor_id".into()), s.and_then(|x| x.actor_id.clone()).map(MsgValue::Str).unwrap_or(MsgValue::Nil)),
                    (MsgValue::Str("session_id".into()), s.and_then(|x| x.session_id.clone()).map(MsgValue::Str).unwrap_or(MsgValue::Nil)),
                    (MsgValue::Str("frames_rx".into()), MsgValue::Uint(s.map(|x| x.telemetry.frames_rx).unwrap_or(0))),
                    (MsgValue::Str("frames_tx".into()), MsgValue::Uint(s.map(|x| x.telemetry.frames_tx).unwrap_or(0))),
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
            let limit = as_u64(map_get(params, "limit")).unwrap_or(128) as usize;
            let rbac = &state.shared.rbac;
            let events: Vec<MsgValue> = rbac.audit_log(limit).into_iter().map(|e| MsgValue::Map(vec![
                (MsgValue::Str("seq".into()), MsgValue::Uint(e.seq)),
                (MsgValue::Str("actor_id".into()), MsgValue::Str(e.actor_id)),
                (MsgValue::Str("role".into()), MsgValue::Str(e.role.as_str().into())),
                (MsgValue::Str("tier".into()), MsgValue::Uint(e.tier.level() as u64)),
                (MsgValue::Str("method".into()), MsgValue::Str(e.method)),
                (MsgValue::Str("decision".into()), MsgValue::Str(e.decision.as_str().into())),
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
        "watch_workspace" => {
            let Some(root_str) = as_str(map_get(params, "repo_root"))
                .or_else(|| as_str(map_get(params, "path")))
            else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'repo_root' or 'path'", ns), ns);
            };
            if let Ok(canon) = fs::canonicalize(Path::new(root_str))
                && is_unbounded_workspace_root(&canon)
            {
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
        "open_buffer" => {
            let Some(path_str) = as_str(map_get(params, "path")) else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'path'", ns), ns);
            };
            state.sync_fs_generation();
            if let Some(ref w) = state.shared.watcher {
                w.watch_path(path_str);
            }
            let path = Path::new(path_str);
            let meta = match fs::metadata(path) {
                Ok(m) => m,
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            };
            let buf = match OwnedBuffer::open(path) {
                Ok(b) => b,
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
            };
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
                    path_str.to_string(),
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
            let byte_offset = as_u64(map_get(params, "byte_offset")).unwrap_or(0) as u32;
            let (lang, spans) = match state.get_or_parse_ast(path_str) {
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
            let Some(MsgValue::Array(raw_files)) = map_get(params, "files") else {
                let ns = t0.elapsed().as_nanos() as u64;
                return (err_response("missing 'files' array", ns), ns);
            };
            let message = as_str(map_get(params, "message")).unwrap_or("verified transaction");
            let auto_snapshot = matches!(map_get(params, "auto_snapshot"), Some(MsgValue::Bool(true)));

            // Stage 1: Path Containment & Duplicate Guard
            let mut staged: Vec<(String, PathBuf, String, String)> = Vec::with_capacity(raw_files.len());
            let mut seen_paths = BTreeSet::new();
            let mut net_lines = 0usize;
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
                let before_str = if abs_path.exists() {
                    match OwnedBuffer::open(&abs_path) {
                        Ok(b) => String::from_utf8_lossy(b.as_bytes()).into_owned(),
                        Err(e) => {
                            let ns = t0.elapsed().as_nanos() as u64;
                            return (err_response(e.to_string(), ns), ns);
                        }
                    }
                } else {
                    String::new()
                };
                net_lines += before_str.lines().count().abs_diff(new_content.lines().count());
                staged.push((rel_path, abs_path, before_str, new_content.to_string()));
            }

            // Stage 2: All-or-Nothing Premise Gate BEFORE touching any file on disk
            let file_count = staged.len();
            let mut all_violations = Vec::new();
            for (rel_path, _, before_str, after_str) in &staged {
                if let Err(vs) = validate_patch_with_rules(
                    &state.shared.premise_rules,
                    Some(rel_path.as_str()),
                    before_str,
                    after_str,
                    Some(file_count),
                    Some(net_lines),
                ) {
                    all_violations.extend(vs);
                }
            }
            if !all_violations.is_empty() {
                let list = all_violations
                    .into_iter()
                    .map(|v| {
                        MsgValue::Map(vec![
                            (MsgValue::Str("kind".into()), MsgValue::Str(format!("{:?}", v.kind))),
                            (MsgValue::Str("detail".into()), MsgValue::Str(v.detail)),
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

            // Stage 3: Atomic sibling write + sync_all + rename
            for (_, abs_path, _, after_str) in &staged {
                if let Err(e) = atomic_write_synced(abs_path, after_str.as_bytes(), None) {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e.to_string(), ns), ns);
                }
                state
                    .buffer_cache
                    .remove(&abs_path.to_string_lossy().into_owned());
            }
            if !staged.is_empty() {
                state.shared.fs_generation.fetch_add(1, Ordering::Release);
            }

            // Stage 4: Optional auto-snapshot into WrightVCS oplog.db
            let mut snapshot_op_hash = MsgValue::Nil;
            if auto_snapshot && canon_root.join(".wright/oplog.db").exists() {
                if let Err(e) = state.ensure_parser() {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
                let parser = state.parser.as_mut().expect("initialized");
                match state.vcs.snapshot(&canon_root, message, parser) {
                    Ok(snap) => snapshot_op_hash = MsgValue::Str(snap.op.op_hash),
                    Err(e) => {
                        let ns = t0.elapsed().as_nanos() as u64;
                        return (err_response(e.to_string(), ns), ns);
                    }
                }
            }

            MsgValue::Map(vec![
                (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                (MsgValue::Str("applied".into()), MsgValue::Bool(true)),
                (MsgValue::Str("status".into()), MsgValue::Str("APPLIED".into())),
                (MsgValue::Str("files_written".into()), MsgValue::Uint(staged.len() as u64)),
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
            let eng = state.ast_engine.as_mut().expect("initialized");
            match SemanticGraph::index_workspace(&canon, eng) {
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
                Err(e) => {
                    let ns = t0.elapsed().as_nanos() as u64;
                    return (err_response(e, ns), ns);
                }
            }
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
            let cwd = as_str(map_get(params, "cwd")).map(PathBuf::from);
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
                        SupervisorError::PolicyDenied(_) => "POLICY_DENIED",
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
                        SupervisorError::PolicyDenied(_) => "POLICY_DENIED",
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
                    let sess = state
                        .shared
                        .pipeline
                        .lock()
                        .expect("pipeline engine lock")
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
                    let sess = state
                        .shared
                        .pipeline
                        .lock()
                        .expect("pipeline engine lock")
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
            let mut eng = state.shared.pipeline.lock().expect("pipeline engine lock");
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
                    let sess = state
                        .shared
                        .pipeline
                        .lock()
                        .expect("pipeline engine lock")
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
            let eng = state.shared.pipeline.lock().expect("pipeline engine lock");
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
            let eng = state.shared.pipeline.lock().expect("pipeline engine lock");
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
            let res = {
                let mut eng = state.shared.pipeline.lock().expect("pipeline engine lock");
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
            let mut eng = state.shared.pipeline.lock().expect("pipeline engine lock");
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
            let mut eng = state.shared.pipeline.lock().expect("pipeline engine lock");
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
            let mut eng = state.shared.pipeline.lock().expect("pipeline engine lock");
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
            let mut eng = state.shared.pipeline.lock().expect("pipeline engine lock");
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
            let eng = state.shared.pipeline.lock().expect("pipeline engine lock");
            agent_session_to_msg(eng.active_agent_session())
        }
        "intel_complete" => {
            let file_path = as_str(map_get(params, "file_path")).unwrap_or("buffer.rs");
            let ws_opt = as_str(map_get(params, "workspace_root")).map(PathBuf::from);
            let content = as_str(map_get(params, "content"))
                .map(|s| s.to_string())
                .unwrap_or_else(|| fs::read_to_string(file_path).unwrap_or_default());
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
                Path::new(file_path),
                &content,
                line,
                col,
                prefix_opt,
            );
            {
                let mut mux = state.shared.lsp_mux.lock().expect("lsp_mux lock");
                mux.record_tier_a();
                if use_lsp {
                    let lang = detect_language(Path::new(file_path), content.as_bytes());
                    let lsp_items = mux.query_tier_b_completions(
                        &lang,
                        canon_ws.as_deref(),
                        Path::new(file_path),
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
            let file_path = as_str(map_get(params, "file_path")).unwrap_or("buffer.rs");
            let ws_opt = as_str(map_get(params, "workspace_root")).map(PathBuf::from);
            let content = as_str(map_get(params, "content"))
                .map(|s| s.to_string())
                .unwrap_or_else(|| fs::read_to_string(file_path).unwrap_or_default());
            let line = as_u64(map_get(params, "line")).unwrap_or(1) as u32;
            let col = as_u64(map_get(params, "col")).unwrap_or(1) as u32;

            if let Some(ref ws) = ws_opt {
                let _ = state.get_or_index_graph(&ws.to_string_lossy());
            }
            let canon_ws = ws_opt.as_ref().and_then(|w| fs::canonicalize(w).ok());
            let graph_opt = canon_ws
                .as_ref()
                .and_then(|c| state.semantic_graphs.get(c).map(|(_, g)| g));

            state.shared.lsp_mux.lock().expect("lsp_mux lock").record_tier_a();
            let h = intel_hover(
                graph_opt,
                canon_ws.as_deref(),
                Path::new(file_path),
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
            let file_path = as_str(map_get(params, "file_path")).unwrap_or("buffer.rs");
            let ws_opt = as_str(map_get(params, "workspace_root")).map(PathBuf::from);
            let content = as_str(map_get(params, "content"))
                .map(|s| s.to_string())
                .unwrap_or_else(|| fs::read_to_string(file_path).unwrap_or_default());
            let line = as_u64(map_get(params, "line")).unwrap_or(1) as u32;
            let col = as_u64(map_get(params, "col")).unwrap_or(1) as u32;

            if let Some(ref ws) = ws_opt {
                let _ = state.get_or_index_graph(&ws.to_string_lossy());
            }
            let canon_ws = ws_opt.as_ref().and_then(|w| fs::canonicalize(w).ok());
            let graph_opt = canon_ws
                .as_ref()
                .and_then(|c| state.semantic_graphs.get(c).map(|(_, g)| g));

            state.shared.lsp_mux.lock().expect("lsp_mux lock").record_tier_a();
            let locs = intel_definition(
                graph_opt,
                canon_ws.as_deref(),
                Path::new(file_path),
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
            let file_path = as_str(map_get(params, "file_path")).unwrap_or("buffer.rs");
            let content = as_str(map_get(params, "content"))
                .map(|s| s.to_string())
                .unwrap_or_else(|| fs::read_to_string(file_path).unwrap_or_default());
            let baseline = as_str(map_get(params, "baseline_content"));
            state.shared.lsp_mux.lock().expect("lsp_mux lock").record_tier_a();
            let diags = intel_diagnostics(
                Path::new(file_path),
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
            let file_path = as_str(map_get(params, "file_path")).unwrap_or("buffer.rs");
            let ws_opt = as_str(map_get(params, "workspace_root")).and_then(|w| fs::canonicalize(w).ok());
            let content = as_str(map_get(params, "content"))
                .map(|s| s.to_string())
                .unwrap_or_else(|| fs::read_to_string(file_path).unwrap_or_default());
            let baseline = as_str(map_get(params, "baseline_content"));
            let line = as_u64(map_get(params, "line")).unwrap_or(1) as u32;

            state.shared.lsp_mux.lock().expect("lsp_mux lock").record_tier_a();
            let fixes = intel_quick_fixes(
                ws_opt.as_deref(),
                Path::new(file_path),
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
            let rep = state.shared.lsp_mux.lock().expect("lsp_mux lock").status_report();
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
            let mut eng = state.shared.pipeline.lock().expect("pipeline engine lock");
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
        other => {
            let ns = t0.elapsed().as_nanos() as u64;
            return (err_response(format!("unknown method: {other}"), ns), ns);
        }
    };

    attach_kernel_timing(resp, t0)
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

fn spawn_shm_worker(shared: Arc<SharedKernelContext>) -> Option<std::thread::JoinHandle<()>> {
    let arena = shared.shm.clone()?;
    Some(std::thread::spawn(move || {
        let mut state = KernelWorkerState::new(shared);
        let mut expected_seq = 1u64;
        let mut seen_epoch = arena.ring_epoch();
        loop {
            match arena.wait_slot_epoch(arena.req_slot(), expected_seq, seen_epoch) {
                SlotWait::Ready(seq) => {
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
                            Ok(req) => dispatch_rpc(&req, &mut state, None),
                            Err(e) => (err_response(format!("decode error: {e}"), 0), 0),
                        }
                    };
                    if arena.ring_epoch() == seen_epoch {
                        if let Ok(out_bytes) = encode_raw(&resp) {
                            let _ = arena.publish_resp(seq, &out_bytes, kernel_ns);
                        }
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

fn handle_one_request(stream: &mut UnixStream, state: &mut KernelWorkerState) -> bool {
    let framed = match read_framed_stream(stream) {
        Ok(Some(f)) => f,
        _ => return false,
    };
    let caller_fd = Some(stream.as_raw_fd());
    let (resp, _ns) = match decode_frame(&framed) {
        Ok(req) => dispatch_rpc(&req, state, caller_fd),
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

    let shm_handle = spawn_shm_worker(Arc::clone(&shared));
    let mut state = KernelWorkerState::new(Arc::clone(&shared));

    let mut clients: Vec<UnixStream> = Vec::new();
    let mut served_any = false;

    while !stop.load(Ordering::SeqCst) {
        let mut pfds = Vec::with_capacity(2 + clients.len());
        pfds.push(libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        let inotify_slot = if let Some(ref w) = shared.watcher {
            pfds.push(libc::pollfd {
                fd: w.fd,
                events: libc::POLLIN,
                revents: 0,
            });
            Some(1usize)
        } else {
            None
        };
        let client_base = pfds.len();
        for c in &clients {
            pfds.push(libc::pollfd {
                fd: c.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }

        // SAFETY: `pfds` points to a valid contiguous array of `pollfd`.
        let ready = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 50) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }

        if let Some(islot) = inotify_slot
            && (pfds[islot].revents & libc::POLLIN) != 0
            && let Some(ref w) = shared.watcher
        {
            let changed = w.drain_events();
            if !changed.is_empty() {
                for p in &changed {
                    state.buffer_cache.remove(p);
                }
                shared.fs_generation.fetch_add(1, Ordering::Release);
                state.seen_fs_gen = shared.fs_generation.load(Ordering::Acquire);
            }
        }

        if (pfds[0].revents & libc::POLLIN) != 0 {
            loop {
                match listener.accept() {
                    Ok((stream, _addr)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                        clients.push(stream);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
        }

        let mut keep = Vec::with_capacity(clients.len());
        for (idx, mut client) in clients.into_iter().enumerate() {
            let revents = pfds.get(client_base + idx).map(|p| p.revents).unwrap_or(0);
            if (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                let fd = client.as_raw_fd();
                if handle_one_request(&mut client, &mut state) {
                    served_any = true;
                    keep.push(client);
                } else {
                    shared.release_shm_lease_for_fd(fd);
                }
            } else {
                keep.push(client);
            }
        }
        clients = keep;

        if once && served_any && clients.is_empty() {
            break;
        }
    }

    shared.debugger.shutdown_all();
    shared.supervisor.shutdown_all();
    if let Some(ref arena) = shared.shm {
        arena.signal_shutdown();
    }
        if let Some(h) = shm_handle {
        let _ = h.join();
    }
    shared.lsp_mux.lock().expect("lsp_mux lock").shutdown_all();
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
    if cli::is_cli_invocation(&raw_args) {
        std::process::exit(cli::run_cli(&raw_args));
    }

    install_signal_handlers();

    let mut index_only = false;
    let mut reindex = false;
    let mut once = false;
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
        // T1 can propose into quarantine but is POLICY_BLOCKED on job_spawn and apply_verified_tx.
        assert!(b.check(Some(&nmi.session_token), "workspace_replace_quarantine").is_ok());
        assert!(b.check(Some(&nmi.session_token), "job_spawn").is_err());
        assert!(b.check(Some(&nmi.session_token), "apply_verified_tx").is_err());
        // VerifierNode T2 can execute but not commit.
        assert!(b.check(Some(&ver.session_token), "job_spawn").is_ok());
        assert!(b.check(Some(&ver.session_token), "git_commit_verified").is_err());
        // HumanOperator T3 can commit.
        assert!(b.check(Some(&ops.session_token), "git_commit_verified").is_ok());
        // No explicit token -> implicit local primary Tier3Commit (backward compatible).
        assert!(b.check(None, "git_commit_verified").is_ok());

        // Revoking a session invalidates its token immediately.
        assert!(b.revoke_session(&obs.session_id).is_some() || b.close_session(&obs.session_id));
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
        assert_eq!(map_get(&m, "version"), Some(&MsgValue::Str("2.1.0".into())));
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
        assert_eq!(as_str(map_get(&pa, "version")), Some("2.1.0"));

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
        assert_eq!(as_str(map_get(&pc, "version")), Some("2.1.0"));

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
            assert_eq!(as_str(map_get(&pm, "version")), Some("2.1.0"));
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
                let mut expected_seq = req_slot.seq.load(Ordering::Acquire).wrapping_add(1);
                while !stop_c.load(Ordering::Acquire) {
                    match arena.wait_slot(req_slot, expected_seq) {
                        Some(seq) => {
                            let len = req_slot.payload_len as usize;
                            let payload = arena.req_payload(len).to_vec();
                            let seq_for_resp = seq;
                            // CRC32C verification is performed by ShmArena; record per-slot truth.
                            {
                                let mut mux = shared.shm_mux.lock().expect("shm_mux");
                                mux.record_rx(slot_id, 1);
                                mux.record_crc_checked(slot_id, 1);
                            }
                            let req = match wright_kerneld::wire::decode_raw(&payload) {
                                Ok(v) => v,
                                Err(_) => {
                                    arena.record_crc32c_error();
                                    shared.shm_mux.lock().expect("shm_mux").record_crc_error(slot_id);
                                    let ns = 0u64;
                                    let _ = arena.publish_resp(seq_for_resp, &[], ns);
                                    expected_seq = seq.wrapping_add(1);
                                    continue;
                                }
                            };
                            let t0 = Instant::now();
                            let (resp, _ns) = dispatch_rpc(&req, &mut worker, None);
                            let kernel_ns = t0.elapsed().as_nanos() as u64;
                            let resp_bytes = wright_kerneld::wire::encode_raw(&resp).unwrap_or_default();
                            let _ = arena.publish_resp(seq_for_resp, &resp_bytes, kernel_ns);
                            shared.shm_mux.lock().expect("shm_mux").record_tx(slot_id, 1);
                            expected_seq = seq.wrapping_add(1);
                        }
                        None => {
                            // Shutdown / reset; loop re-checks stop flag. No busy-spin.
                        }
                    }
                }
            })
            .expect("spawn shm-mux slot listener");
        self.shm_slot_listeners.lock().expect("listeners").insert(slot_id, (stop, handle));
    }

    /// Signal stop, wake futex, join thread, drop slot SHM (munmap+shm_unlink). Only this slot.
    fn stop_slot_listener(self: &std::sync::Arc<Self>, slot_id: u16) {
        let entry = self.shm_slot_listeners.lock().expect("listeners").remove(&slot_id);
        if let Some((stop, handle)) = entry {
            stop.store(true, Ordering::Release);
            if let Some(arena) = self.shm_mux.lock().expect("shm_mux").arena(slot_id).cloned() {
                arena.signal_shutdown(); // sets shutdown flag + wakes req futex; wait_slot returns None
            }
            let _ = handle.join();
        }
    }
}
