//! User-chosen Effort Profiles.
//!
//! An Effort Profile is a free operator preference describing how much
//! proactive computation the environment performs on the operator's behalf:
//! cache retention, optional watcher activation, eager parser/index warm-up,
//! grammar preloading and optional external LSP spawning. Effort Profiles are
//! not paid tiers and are not permissions: every profile works with the same
//! features and the same correctness gates.
//!
//! Hard safety ceilings never vary by profile. RBAC, premise gates, workspace
//! confinement, audit-chain integrity, the sovereignty kill switch, sandbox
//! checks and incremental-index correctness are identical at every profile.
//! Only optional efficiency and precomputation trade-offs change.
//!
//! The default is `Macro`, which preserves the pre-Effort-Profile behavior
//! (on-demand indexing, on-demand LSP, 8 semantic graphs and 128 parsed
//! buffers per worker, no automatic watcher or eager indexing).

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const PROFILE_FILE_ENV: &str = "WRIGHT_EFFORT_PROFILE_FILE";
pub const PROFILE_FILE_NAME: &str = "effort-profile";
pub const MAX_PROFILE_FILE_BYTES: u64 = 64;

/// Shared invariant reported by `effort_status` and documented to operators.
pub const SAFETY_CEILING: &str = "RBAC, premise gates, workspace confinement, audit-chain integrity, \
the sovereignty kill switch, sandbox checks and incremental-index correctness are identical at every \
Effort Profile";

/// The seven operator-neutrally selected effort levels, lowest to highest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffortProfile {
    Micro,
    Meso,
    Macro,
    Hyper,
    Frontier,
    Extreme,
    Titan,
}

/// Performance/precomputation knobs derived from a profile. This struct is
/// deliberately limited to efficiency fields: no permission, confinement,
/// audit or correctness behavior may be expressed here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffortKnobs {
    /// FastControl lane worker threads spawned by the daemon.
    pub fast_worker_threads: usize,
    /// HeavyIo lane worker threads spawned by the daemon (each owns its own
    /// parser, AST engine and semantic-graph caches).
    pub heavy_worker_threads: usize,
    /// Bounded FastControl queue depth (backpressure/queue space).
    pub fast_queue_depth: usize,
    /// Bounded HeavyIo queue depth (backpressure/queue space).
    pub heavy_queue_depth: usize,
    /// Semantic graphs retained per heavy worker before the cache resets.
    pub semantic_graph_cache_slots: usize,
    /// Parsed buffer entries retained per heavy worker before the cache resets.
    pub buffer_cache_slots: usize,
    /// Whether selecting a workspace also starts the inotify watcher for it.
    pub auto_watch_workspace: bool,
    /// Whether selecting a workspace pre-initializes parser/AST engines.
    pub eager_engine_init: bool,
    /// Whether selecting a workspace synchronously indexes its semantic graph.
    pub eager_graph_index_on_open: bool,
    /// Whether parser setup preloads every verified grammar shared library.
    pub preload_all_grammars: bool,
    /// Total live workload bytes admitted for the kernel domain.
    pub workload_budget_bytes: u64,
    /// Total live workload bytes admitted for the UI domain (`ui:*` owners).
    pub ui_workload_budget_bytes: u64,
    /// Maximum simultaneous workload leases admitted per domain.
    pub workload_max_leases: usize,
}

impl Default for EffortProfile {
    fn default() -> Self {
        Self::Macro
    }
}

impl EffortProfile {
    pub const ALL: [Self; 7] = [
        Self::Micro,
        Self::Meso,
        Self::Macro,
        Self::Hyper,
        Self::Frontier,
        Self::Extreme,
        Self::Titan,
    ];

    /// Case-insensitive parser for RPC parameters and the persisted file.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "micro" => Some(Self::Micro),
            "meso" => Some(Self::Meso),
            "macro" => Some(Self::Macro),
            "hyper" => Some(Self::Hyper),
            "frontier" => Some(Self::Frontier),
            "extreme" => Some(Self::Extreme),
            "titan" => Some(Self::Titan),
            _ => None,
        }
    }

    /// Canonical lowercase identifier used on the wire and on disk.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Micro => "micro",
            Self::Meso => "meso",
            Self::Macro => "macro",
            Self::Hyper => "hyper",
            Self::Frontier => "frontier",
            Self::Extreme => "extreme",
            Self::Titan => "titan",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Micro => "Micro",
            Self::Meso => "Meso",
            Self::Macro => "Macro",
            Self::Hyper => "Hyper",
            Self::Frontier => "Frontier",
            Self::Extreme => "Extreme",
            Self::Titan => "Titan",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Micro => {
                "Leanest resource allocation: one fast and one heavy worker with the smallest \
                 queues and caches, no watcher or precomputation. Tier-B LSP remains available \
                 on explicit request and queues behind the single heavy worker."
            }
            Self::Meso => {
                "Light resource allocation: two fast workers and one heavy worker with modest \
                 queues and caches, no watcher or precomputation. Tier-B LSP requests queue \
                 behind the heavy worker."
            }
            Self::Macro => {
                "Balanced default. Today's behavior: two fast and two heavy workers, on-demand \
                 indexing and explicit Tier-B LSP, 8 semantic graphs and 128 buffers per heavy \
                 worker, no automatic watcher."
            }
            Self::Hyper => {
                "High effort: adds a third heavy worker, larger queues and caches, automatic \
                 workspace watching and eager parser/AST initialization. Tier-B LSP and other \
                 heavy requests can use more worker concurrency."
            }
            Self::Frontier => {
                "Full precomputation: three fast and three heavy workers, larger queues and \
                 caches, synchronous semantic-graph pre-indexing on workspace open and every \
                 verified grammar library preloaded."
            }
            Self::Extreme => {
                "Extreme allocation for sustained heavy projects: three fast and four heavy \
                 workers, deeper queues, 32 graphs and 1024 buffers per heavy worker, with all \
                 precomputation enabled."
            }
            Self::Titan => {
                "Titan is for large workstations and extensive work: four fast and four heavy \
                 workers, the deepest queues, 64 graphs and 2048 buffers per heavy worker, \
                 everything on. Efficiency is not prioritized; hard safety ceilings remain \
                 unchanged."
            }
        }
    }

    /// Monotonic ladder position (Micro=0 .. Titan=6).
    pub fn rank(self) -> u8 {
        match self {
            Self::Micro => 0,
            Self::Meso => 1,
            Self::Macro => 2,
            Self::Hyper => 3,
            Self::Frontier => 4,
            Self::Extreme => 5,
            Self::Titan => 6,
        }
    }

    pub fn from_rank(rank: u8) -> Option<Self> {
        Self::ALL.get(rank as usize).copied()
    }

    /// The performance trade-off table. Macro intentionally equals the
    /// pre-Effort-Profile hardcoded behavior.
    pub fn knobs(self) -> EffortKnobs {
        match self {
            Self::Micro => EffortKnobs {
                fast_worker_threads: 1,
                heavy_worker_threads: 1,
                fast_queue_depth: 32,
                heavy_queue_depth: 8,
                semantic_graph_cache_slots: 1,
                buffer_cache_slots: 32,
                auto_watch_workspace: false,
                eager_engine_init: false,
                eager_graph_index_on_open: false,
                preload_all_grammars: false,
                workload_budget_bytes: 128 * 1024 * 1024,
                ui_workload_budget_bytes: 32 * 1024 * 1024,
                workload_max_leases: 32,
            },
            Self::Meso => EffortKnobs {
                fast_worker_threads: 2,
                heavy_worker_threads: 1,
                fast_queue_depth: 64,
                heavy_queue_depth: 16,
                semantic_graph_cache_slots: 2,
                buffer_cache_slots: 64,
                auto_watch_workspace: false,
                eager_engine_init: false,
                eager_graph_index_on_open: false,
                preload_all_grammars: false,
                workload_budget_bytes: 192 * 1024 * 1024,
                ui_workload_budget_bytes: 48 * 1024 * 1024,
                workload_max_leases: 64,
            },
            Self::Macro => EffortKnobs {
                fast_worker_threads: 2,
                heavy_worker_threads: 2,
                fast_queue_depth: 256,
                heavy_queue_depth: 32,
                semantic_graph_cache_slots: 8,
                buffer_cache_slots: 128,
                auto_watch_workspace: false,
                eager_engine_init: false,
                eager_graph_index_on_open: false,
                preload_all_grammars: false,
                workload_budget_bytes: 256 * 1024 * 1024,
                ui_workload_budget_bytes: 96 * 1024 * 1024,
                workload_max_leases: 128,
            },
            Self::Hyper => EffortKnobs {
                fast_worker_threads: 2,
                heavy_worker_threads: 3,
                fast_queue_depth: 256,
                heavy_queue_depth: 48,
                semantic_graph_cache_slots: 12,
                buffer_cache_slots: 256,
                auto_watch_workspace: true,
                eager_engine_init: true,
                eager_graph_index_on_open: false,
                preload_all_grammars: false,
                workload_budget_bytes: 384 * 1024 * 1024,
                ui_workload_budget_bytes: 128 * 1024 * 1024,
                workload_max_leases: 192,
            },
            Self::Frontier => EffortKnobs {
                fast_worker_threads: 3,
                heavy_worker_threads: 3,
                fast_queue_depth: 512,
                heavy_queue_depth: 64,
                semantic_graph_cache_slots: 16,
                buffer_cache_slots: 512,
                auto_watch_workspace: true,
                eager_engine_init: true,
                eager_graph_index_on_open: true,
                preload_all_grammars: true,
                workload_budget_bytes: 512 * 1024 * 1024,
                ui_workload_budget_bytes: 160 * 1024 * 1024,
                workload_max_leases: 256,
            },
            Self::Extreme => EffortKnobs {
                fast_worker_threads: 3,
                heavy_worker_threads: 4,
                fast_queue_depth: 512,
                heavy_queue_depth: 96,
                semantic_graph_cache_slots: 32,
                buffer_cache_slots: 1024,
                auto_watch_workspace: true,
                eager_engine_init: true,
                eager_graph_index_on_open: true,
                preload_all_grammars: true,
                workload_budget_bytes: 768 * 1024 * 1024,
                ui_workload_budget_bytes: 224 * 1024 * 1024,
                workload_max_leases: 384,
            },
            Self::Titan => EffortKnobs {
                fast_worker_threads: 4,
                heavy_worker_threads: 4,
                fast_queue_depth: 1024,
                heavy_queue_depth: 128,
                semantic_graph_cache_slots: 64,
                buffer_cache_slots: 2048,
                auto_watch_workspace: true,
                eager_engine_init: true,
                eager_graph_index_on_open: true,
                preload_all_grammars: true,
                workload_budget_bytes: 1024 * 1024 * 1024,
                ui_workload_budget_bytes: 288 * 1024 * 1024,
                workload_max_leases: 512,
            },
        }
    }
}

/// XDG config location for the persisted profile:
/// `$WRIGHT_EFFORT_PROFILE_FILE`, else `$XDG_CONFIG_HOME/wright-sde/effort-profile`,
/// else `$HOME/.config/wright-sde/effort-profile`. Returns `None` when no safe
/// absolute base directory exists (the profile then lives in memory only).
pub fn default_profile_file() -> Option<PathBuf> {
    if let Ok(raw) = std::env::var(PROFILE_FILE_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty()
            && Path::new(trimmed).is_absolute()
            && Path::new(trimmed) != Path::new("/")
        {
            return Some(
                PathBuf::from(trimmed)
                    .join("wright-sde")
                    .join(PROFILE_FILE_NAME),
            );
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty()
            && Path::new(trimmed).is_absolute()
            && Path::new(trimmed) != Path::new("/")
        {
            return Some(
                PathBuf::from(trimmed)
                    .join(".config/wright-sde")
                    .join(PROFILE_FILE_NAME),
            );
        }
    }
    None
}

/// Resolve the profile file for a daemon socket. The production socket uses
/// the operator's XDG config; isolated/custom sockets keep a socket-adjacent
/// profile file so tests and sandboxes never touch the operator's preference.
pub fn resolve_profile_file(socket_path: &Path, default_socket: bool) -> Option<PathBuf> {
    if let Ok(raw) = std::env::var(PROFILE_FILE_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if !default_socket {
        let mut os = socket_path.as_os_str().to_os_string();
        os.push(".effort-profile");
        return Some(PathBuf::from(os));
    }
    default_profile_file()
}

/// Defensive loader: missing, symlinked, oversized or unknown files yield
/// `None`, and callers fall back to the default (`Macro`) fail-closed.
pub fn load_profile_file(path: &Path) -> Option<EffortProfile> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() == 0
        || meta.len() > MAX_PROFILE_FILE_BYTES
    {
        return None;
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let mut buf = [0u8; 65];
    let mut total = 0usize;
    loop {
        let n = file.read(&mut buf[total..]).ok()?;
        if n == 0 {
            break;
        }
        total += n;
        if total > MAX_PROFILE_FILE_BYTES as usize {
            return None;
        }
    }
    let text = std::str::from_utf8(&buf[..total]).ok()?;
    EffortProfile::parse(text)
}

static PROFILE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Persist a validated profile with an atomic temp-file + rename, `0600`.
pub fn save_profile_file(path: &Path, profile: EffortProfile) -> Result<(), String> {
    let Some(parent) = path.parent() else {
        return Err(format!(
            "effort profile path '{}' has no parent directory",
            path.display()
        ));
    };
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(format!(
            "effort profile path '{}' has no valid file name",
            path.display()
        ));
    };
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to overwrite symlink at effort profile path '{}'",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "effort profile path '{}' is not a regular file",
                path.display()
            ));
        }
    }
    let created_parent = !parent.exists();
    if created_parent {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "cannot create effort config directory '{}': {e}",
                parent.display()
            )
        })?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    } else if !parent.is_dir() {
        return Err(format!(
            "effort profile parent '{}' is not a directory",
            parent.display()
        ));
    }
    let seq = PROFILE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let write_result = (|| -> Result<(), String> {
        let mut file = options
            .open(&tmp)
            .map_err(|e| format!("cannot create effort profile temp file: {e}"))?;
        file.write_all(profile.as_str().as_bytes())
            .map_err(|e| format!("cannot write effort profile: {e}"))?;
        file.write_all(b"\n")
            .map_err(|e| format!("cannot finish effort profile: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("cannot sync effort profile: {e}"))?;
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot install effort profile file: {err}"));
    }
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_path(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "wright-effort-test-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ))
    }

    #[test]
    fn parse_accepts_every_profile_case_insensitively_and_rejects_unknown() {
        for profile in EffortProfile::ALL {
            assert_eq!(
                EffortProfile::parse(profile.as_str()),
                Some(profile),
                "{}",
                profile.as_str()
            );
            assert_eq!(
                EffortProfile::parse(&profile.label().to_ascii_uppercase()),
                Some(profile)
            );
            assert_eq!(
                EffortProfile::parse(&format!("  {} \n", profile.label())),
                Some(profile)
            );
        }
        assert_eq!(EffortProfile::parse(""), None);
        assert_eq!(EffortProfile::parse("unlimited"), None);
        assert_eq!(EffortProfile::parse("macro2"), None);
        assert_eq!(EffortProfile::default(), EffortProfile::Macro);
    }

    #[test]
    fn ladder_ranks_and_cache_knobs_are_monotonic() {
        let mut prev_rank = 0u8;
        let mut prev_fast = 0usize;
        let mut prev_heavy = 0usize;
        let mut prev_fast_q = 0usize;
        let mut prev_heavy_q = 0usize;
        let mut prev_graphs = 0usize;
        let mut prev_buffers = 0usize;
        for (idx, profile) in EffortProfile::ALL.iter().copied().enumerate() {
            assert_eq!(u32::from(profile.rank()), idx as u32);
            assert_eq!(EffortProfile::from_rank(profile.rank()), Some(profile));
            if idx > 0 {
                assert!(profile.rank() > prev_rank);
            }
            let knobs = profile.knobs();
            assert!(knobs.fast_worker_threads >= prev_fast);
            assert!(knobs.heavy_worker_threads >= prev_heavy);
            assert!(knobs.fast_queue_depth >= prev_fast_q);
            assert!(knobs.heavy_queue_depth >= prev_heavy_q);
            assert!(knobs.semantic_graph_cache_slots >= prev_graphs);
            assert!(knobs.buffer_cache_slots >= prev_buffers);
            prev_rank = profile.rank();
            prev_fast = knobs.fast_worker_threads;
            prev_heavy = knobs.heavy_worker_threads;
            prev_fast_q = knobs.fast_queue_depth;
            prev_heavy_q = knobs.heavy_queue_depth;
            prev_graphs = knobs.semantic_graph_cache_slots;
            prev_buffers = knobs.buffer_cache_slots;
        }
        assert_eq!(EffortProfile::from_rank(7), None);
    }

    #[test]
    fn macro_preserves_the_legacy_hardcoded_behavior() {
        let knobs = EffortProfile::Macro.knobs();
        assert_eq!(knobs.fast_worker_threads, 2);
        assert_eq!(knobs.heavy_worker_threads, 2);
        assert_eq!(knobs.fast_queue_depth, 256);
        assert_eq!(knobs.heavy_queue_depth, 32);
        assert_eq!(knobs.semantic_graph_cache_slots, 8);
        assert_eq!(knobs.buffer_cache_slots, 128);
        assert!(!knobs.auto_watch_workspace);
        assert!(!knobs.eager_engine_init);
        assert!(!knobs.eager_graph_index_on_open);
        assert!(!knobs.preload_all_grammars);
        assert_eq!(EffortProfile::Micro.knobs().fast_worker_threads, 1);
        assert_eq!(EffortProfile::Micro.knobs().heavy_worker_threads, 1);
        assert_eq!(EffortProfile::Meso.knobs().heavy_worker_threads, 1);
        assert!(EffortProfile::Extreme.knobs().eager_graph_index_on_open);
        assert_eq!(
            EffortProfile::Extreme.knobs().semantic_graph_cache_slots,
            32
        );
        assert_eq!(EffortProfile::Extreme.knobs().buffer_cache_slots, 1024);
        assert!(EffortProfile::Titan.knobs().eager_graph_index_on_open);
        assert_eq!(EffortProfile::Titan.knobs().semantic_graph_cache_slots, 64);
        assert_eq!(EffortProfile::Titan.knobs().buffer_cache_slots, 2048);
        assert!(SAFETY_CEILING.contains("RBAC"));
    }

    #[test]
    fn persistence_round_trip_and_fail_closed_reads() {
        let dir = unique_temp_path("persist");
        let path = dir.join("effort-profile");
        save_profile_file(&path, EffortProfile::Frontier).expect("save profile");
        assert_eq!(load_profile_file(&path), Some(EffortProfile::Frontier));
        save_profile_file(&path, EffortProfile::Micro).expect("overwrite profile");
        assert_eq!(load_profile_file(&path), Some(EffortProfile::Micro));

        // Oversized/unknown files are rejected (caller falls back to Macro).
        fs::write(&path, "not-a-profile\n").expect("write invalid profile");
        assert_eq!(load_profile_file(&path), None);
        fs::write(&path, "x".repeat(65)).expect("write oversized profile");
        assert_eq!(load_profile_file(&path), None);

        // Missing file is simply absent.
        assert_eq!(load_profile_file(&dir.join("missing")), None);

        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(&dir);
    }
}
