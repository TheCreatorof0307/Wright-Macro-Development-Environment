use crate::ffi_arena::{UniversalParser, detect_language, extract_fallback_proximity};
use crate::wire::{MsgValue, decode_raw, encode_raw};
use crate::{PremiseRule, PremiseViolation, validate_patch_with_rules};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{CString, c_int, c_ulonglong, c_void};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[path = "vcs_bridge.rs"]
pub mod bridge;

pub const MIN_CHUNK: usize = 4096;
pub const AVG_CHUNK: usize = 16384;
pub const MAX_CHUNK: usize = 65536;
pub const SINGLE_CHUNK_FAST_PATH: usize = 8192;
const ZSTD_DEFAULT_LEVEL: i32 = 3;
const MAX_DECOMPRESS_BYTES: usize = 64 * 1024 * 1024;
const MASK_S: u64 = 0x0000_d90f_0353_0000;
const MASK_L: u64 = 0x0000_d903_0353_0000;

const _: () = assert!(MASK_S.count_ones() == 15 && MASK_L.count_ones() == 13);

const fn build_gear_table() -> [u64; 256] {
    // [wright:premise_guard]
    debug_assert!(core::mem::size_of::<usize>() >= 4);
    let mut table = [0u64; 256];
    let mut i = 0usize;
    let mut z = 0x9e37_79b9_7f4a_7c15u64;
    while i < 256 {
        z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut x = z;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        table[i] = x ^ (x >> 31);
        i += 1;
    }
    table
}

const GEAR_TABLE: [u64; 256] = build_gear_table();
pub(crate) static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

unsafe extern "C" {
    fn wright_blake3_hash(data: *const u8, len: usize, out: *mut u8);
    fn wright_blake3_hash_parts(
        parts: *const *const u8,
        lens: *const usize,
        count: usize,
        out: *mut u8,
    );
    fn wright_zstd_compress_bound(src_size: usize) -> usize;
    fn wright_zstd_compress(
        dst: *mut c_void,
        dst_cap: usize,
        src: *const c_void,
        src_size: usize,
        level: c_int,
    ) -> usize;
    #[allow(dead_code)]
    fn wright_zstd_content_size(src: *const c_void, src_size: usize) -> c_ulonglong;
    fn wright_zstd_content_size_checked(
        src: *const c_void,
        src_size: usize,
        out_size: *mut usize,
    ) -> c_int;
    fn wright_zstd_decompress(
        dst: *mut c_void,
        dst_cap: usize,
        src: *const c_void,
        src_size: usize,
    ) -> usize;
    fn wright_zstd_is_error(code: usize) -> c_int;
}

#[derive(Debug)]
pub enum VcsError {
    Io(std::io::Error),
    Sqlite(rusqlite::Error),
    Zstd(String),
    CorruptChunk { expected: String, actual: String },
    EccUncorrectable(String),
    Integrity(String),
    OpNotFound(String),
    NotInitialized(String),
    InvalidRepo(String),
}

impl fmt::Display for VcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "vcs I/O error: {e}"),
            Self::Sqlite(e) => write!(f, "vcs sqlite error: {e}"),
            Self::Zstd(s) => write!(f, "vcs zstd error: {s}"),
            Self::CorruptChunk { expected, actual } => {
                write!(f, "corrupt CAS chunk: expected blake3 {expected}, got {actual}")
            }
            Self::EccUncorrectable(s) => write!(f, "ECC_UNCORRECTABLE: {s}"),
            Self::Integrity(s) => write!(f, "VCS_INTEGRITY_ERROR: {s}"),
            Self::OpNotFound(op) => write!(f, "operation not found: {op}"),
            Self::NotInitialized(p) => write!(f, "wright repository not initialized at {p}"),
            Self::InvalidRepo(s) => write!(f, "invalid repository: {s}"),
        }
    }
}

#[cfg(test)]
thread_local! {
    static TEST_STATE_DATA_DIR_OVERRIDE: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
    static TEST_RESTORE_BEFORE_PHASE2: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    static TEST_RESTORE_BEFORE_PHASE3: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Deterministic test-only helper: gives the current thread an isolated private state directory
/// under the OS temp dir (never `HOME` or `XDG_DATA_HOME`), installs it as the sticky thread-local
/// override, and ensures a valid provisioned anchor key exists. Safe to call repeatedly per thread.
#[cfg(test)]
pub(crate) fn ensure_test_machine_anchor_key() -> PathBuf {
    static TEST_STATE_SEQ: AtomicU64 = AtomicU64::new(1);
    let existing = TEST_STATE_DATA_DIR_OVERRIDE.with(|slot| slot.borrow().clone());
    let dir = match existing {
        Some(dir) => dir,
        None => {
            let seq = TEST_STATE_SEQ.fetch_add(1, Ordering::Relaxed);
            let raw_tid = format!("{:?}", std::thread::current().id());
            let tid: String = raw_tid
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect();
            let dir = std::env::temp_dir().join(format!(
                "wright-sde-test-state-{}-{}-{}",
                std::process::id(),
                tid,
                seq
            ));
            TEST_STATE_DATA_DIR_OVERRIDE.with(|slot| *slot.borrow_mut() = Some(dir.clone()));
            dir
        }
    };
    if !dir.join("anchor.key").exists() {
        provision_machine_anchor_key_in(&dir)
            .expect("provision isolated test machine anchor key");
    } else {
        load_machine_anchor_key_in(&dir).expect("verify isolated test machine anchor key");
    }
    dir
}

/// Bind a parent's test state directory on this thread without provisioning anything.
/// Keep the guard alive for the entire read and drop nested guards in reverse order.
#[cfg(test)]
#[must_use = "bind the guard for the lifetime of the thread-local override"]
pub(crate) fn inherit_test_state_data_dir(dir: &Path) -> impl Drop {
    struct StateDirOverride {
        previous: Option<PathBuf>,
        // Drop must restore the same thread's slot, even during unwinding.
        _thread_bound: std::marker::PhantomData<std::rc::Rc<()>>,
    }

    impl Drop for StateDirOverride {
        fn drop(&mut self) {
            TEST_STATE_DATA_DIR_OVERRIDE.set(self.previous.take());
        }
    }

    StateDirOverride {
        previous: TEST_STATE_DATA_DIR_OVERRIDE.replace(Some(dir.to_path_buf())),
        _thread_bound: std::marker::PhantomData,
    }
}

fn wright_state_data_dir() -> PathBuf {
    #[cfg(test)]
    if let Some(path) = TEST_STATE_DATA_DIR_OVERRIDE.with(|slot| slot.borrow().clone()) {
        return path;
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("wright-sde");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home).join(".local/share/wright-sde");
    }
    // SAFETY: `geteuid` is always safe.
    let uid = unsafe { libc::geteuid() };
    std::env::temp_dir().join(format!("wright-sde-state-{uid}"))
}

fn current_euid() -> u32 {
    // SAFETY: `geteuid` is always safe and thread-safe.
    unsafe { libc::geteuid() }
}

/// True when one path component names a protected metadata root or secret/credential file.
/// Matching is case-insensitive and applies to every component in a path.
pub fn is_protected_workspace_component(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    let lower = seg.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        ".git"
            | ".wright"
            | ".ssh"
            | ".gnupg"
            | ".aws"
            | ".kube"
            | ".docker"
            | ".gemini"
            | ".agents"
            | ".env"
            | ".secrets"
            | "auth.json"
            | ".npmrc"
            | ".pypirc"
            | ".git-credentials"
            | ".netrc"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | "credentials"
            | "credentials.json"
            | "credentials.yaml"
            | "credentials.yml"
            | "credentials.vault"
            | ".kubeconfig"
    ) {
        return true;
    }
    lower.starts_with(".env.")
        || lower.starts_with(".secrets")
        || lower.ends_with(".key")
        || lower.ends_with(".pem")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".gpg")
        || lower.ends_with(".kdbx")
        || lower.starts_with("credentials.")
}

/// Shared C2 secret/protected-path policy used by CRUD, VCS restore, audit source reads,
/// and sovereign workflow target validation.
pub fn is_protected_workspace_path(rel: &Path, is_dir: bool) -> bool {
    let comps: Vec<String> = rel
        .components()
        .filter_map(|comp| match comp {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if comps.is_empty() {
        return false;
    }
    // Secret/metadata names are rejected in ANY component (directories or files).
    for comp in &comps {
        if is_protected_workspace_component(comp) {
            return true;
        }
    }
    let dir_check_len = if is_dir {
        comps.len()
    } else {
        comps.len().saturating_sub(1)
    };
    for comp in &comps[..dir_check_len] {
        if crate::workspace_scan::is_hard_excluded_dir_name(comp) {
            return true;
        }
    }
    if let Some(last) = comps.last() {
        if crate::workspace_scan::is_hard_excluded_file_name(last) {
            return true;
        }
    }
    false
}

fn map_nofollow_open_error(context: &str, err: std::io::Error) -> VcsError {
    match err.raw_os_error() {
        Some(code)
            if code == libc::ELOOP
                || code == libc::ENOTSUP
                || code == libc::EOPNOTSUPP =>
        {
            VcsError::Integrity(format!("symlink path component rejected: {context}"))
        }
        Some(code) if code == libc::ENOTDIR => {
            VcsError::Integrity(format!("unsafe non-directory path component: {context}"))
        }
        _ => VcsError::Io(err),
    }
}

/// Opens an absolute directory path component-by-component with `openat(..., O_DIRECTORY|O_NOFOLLOW)`.
/// Any symlink component (including the final component) is rejected fail-closed.
pub fn open_dir_path_nofollow(path: &Path) -> Result<fs::File, VcsError> {
    if !path.is_absolute() {
        return Err(VcsError::Integrity(format!(
            "non-absolute directory path rejected: {}",
            path.display()
        )));
    }
    let mut cur = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open("/")?;
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(os) => {
                let name = os.to_str().ok_or_else(|| {
                    VcsError::Integrity(format!(
                        "non-UTF8 path component rejected: {}",
                        path.display()
                    ))
                })?;
                if name.is_empty() || name.contains('/') || name.contains('\0') {
                    return Err(VcsError::Integrity(format!(
                        "invalid path component rejected: {}",
                        path.display()
                    )));
                }
                let c = CString::new(name)
                    .map_err(|_| VcsError::Integrity("NUL in path component".into()))?;
                // SAFETY: `cur` is a valid open directory fd and `c` is a valid NUL-terminated
                // C string; `openat` returns a new fd or -1 without borrowing either pointer.
                let fd = unsafe {
                    libc::openat(
                        cur.as_raw_fd(),
                        c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    let err = std::io::Error::last_os_error();
                    return Err(map_nofollow_open_error(
                        &format!("'{}'", path.display()),
                        err,
                    ));
                }
                // SAFETY: `fd` is a freshly opened valid descriptor exclusively owned here.
                cur = unsafe { fs::File::from_raw_fd(fd) };
                if name == ".wright" {
                    let meta = cur.metadata()?;
                    if !meta.is_dir() || meta.uid() != current_euid() {
                        return Err(VcsError::Integrity(
                            "foreign or unsafe .wright directory".into(),
                        ));
                    }
                }
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(VcsError::Integrity(format!(
                    "path traversal/prefix rejected: {}",
                    path.display()
                )));
            }
        }
    }
    Ok(cur)
}

/// Creates/opens an absolute directory path component-by-component without following
/// symlinks. Used by public CAS helpers that receive a directory path directly.
pub fn ensure_dir_path_nofollow(path: &Path, mode: u32) -> Result<fs::File, VcsError> {
    if !path.is_absolute() {
        return Err(VcsError::Integrity(format!(
            "non-absolute directory path rejected: {}",
            path.display()
        )));
    }
    let mut cur = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open("/")?;
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(os) => {
                let name = os.to_str().ok_or_else(|| {
                    VcsError::Integrity(format!(
                        "non-UTF8 path component rejected: {}",
                        path.display()
                    ))
                })?;
                let next = open_or_create_child_dir(&cur, name, mode, false)?;
                cur = next;
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(VcsError::Integrity(format!(
                    "path traversal/prefix rejected: {}",
                    path.display()
                )));
            }
        }
    }
    Ok(cur)
}

/// Opens a single direct child file/dir via `openat` with `O_NOFOLLOW|O_CLOEXEC` forced on.
pub fn open_file_at_nofollow(
    dir: &fs::File,
    name: &str,
    flags: c_int,
    mode: u32,
) -> Result<fs::File, VcsError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(VcsError::Integrity(format!(
            "invalid child name rejected: '{name}'"
        )));
    }
    let c = CString::new(name)
        .map_err(|_| VcsError::Integrity("NUL in child name rejected".into()))?;
    // SAFETY: `dir` is a valid open directory fd and `c` is a valid NUL-terminated C string;
    // `openat` either returns a new descriptor or -1 and does not retain either pointer.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(map_nofollow_open_error(&format!("child '{name}'"), err));
    }
    // SAFETY: `fd` is a freshly opened valid descriptor owned exclusively here.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

/// Opens an existing direct child directory, rejecting symlinks, non-directories,
/// and (when `require_owner` is set) foreign-owned directories.
pub fn open_existing_child_dir(
    parent: &fs::File,
    name: &str,
    require_owner: bool,
) -> Result<fs::File, VcsError> {
    let dir = open_file_at_nofollow(parent, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    let meta = dir.metadata()?;
    if !meta.is_dir() {
        return Err(VcsError::Integrity(format!("unsafe directory '{name}'")));
    }
    if require_owner && meta.uid() != current_euid() {
        return Err(VcsError::Integrity(format!(
            "foreign-owned directory '{name}'"
        )));
    }
    Ok(dir)
}

/// Opens or creates a direct child directory without following symlinks.
/// Newly created directories with `mode == 0o700` are fchmod'd to 0700; other modes
/// respect the process umask (matching `create_dir_all`).
pub fn open_or_create_child_dir(
    parent: &fs::File,
    name: &str,
    mode: u32,
    require_owner: bool,
) -> Result<fs::File, VcsError> {
    let check_owner = require_owner || name == ".wright";
    match open_file_at_nofollow(parent, name, libc::O_RDONLY | libc::O_DIRECTORY, 0) {
        Ok(dir) => {
            let meta = dir.metadata()?;
            if !meta.is_dir() {
                return Err(VcsError::Integrity(format!("unsafe directory '{name}'")));
            }
            if check_owner && meta.uid() != current_euid() {
                return Err(VcsError::Integrity(format!(
                    "foreign-owned directory '{name}'"
                )));
            }
            Ok(dir)
        }
        Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            if name.is_empty()
                || name == "."
                || name == ".."
                || name.contains('/')
                || name.contains('\0')
            {
                return Err(VcsError::Integrity(format!(
                    "invalid child dir name rejected: '{name}'"
                )));
            }
            let c = CString::new(name)
                .map_err(|_| VcsError::Integrity("NUL in child dir name rejected".into()))?;
            // SAFETY: `parent` is a valid directory fd and `c` is a valid NUL-terminated string;
            // `mkdirat` creates a directory or fails with errno.
            let rc = unsafe { libc::mkdirat(parent.as_raw_fd(), c.as_ptr(), mode) };
            let mut created = false;
            if rc == 0 {
                created = true;
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(VcsError::Io(err));
                }
            }
            let dir = open_file_at_nofollow(parent, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
            let meta = dir.metadata()?;
            if !meta.is_dir() {
                return Err(VcsError::Integrity(format!("unsafe directory '{name}'")));
            }
            if check_owner && meta.uid() != current_euid() {
                return Err(VcsError::Integrity(format!(
                    "foreign-owned directory '{name}'"
                )));
            }
            if created && mode == 0o700 {
                let _ = dir.set_permissions(fs::Permissions::from_mode(0o700));
            }
            Ok(dir)
        }
        Err(e) => Err(e),
    }
}

/// Opens (creating only when requested) `<canon_root>/.wright` as a verified dirfd.
/// Rejects symlinks, non-directories, foreign owners, and permission failures fail-closed.
/// Never chmods a pre-existing `.wright` directory.
pub fn open_wright_dir_verified(
    canon_root: &Path,
    create_if_missing: bool,
) -> Result<fs::File, VcsError> {
    let root_fd = open_dir_path_nofollow(canon_root).map_err(|e| match e {
        VcsError::Io(err) => VcsError::Integrity(format!(
            "cannot open workspace root '{}': {err}",
            canon_root.display()
        )),
        other => other,
    })?;
    let root_meta = root_fd.metadata()?;
    if !root_meta.is_dir() {
        return Err(VcsError::Integrity(
            "workspace root is not a directory".into(),
        ));
    }
    let name = ".wright";
    let open_existing = || open_file_at_nofollow(&root_fd, name, libc::O_RDONLY | libc::O_DIRECTORY, 0);
    let mut created = false;
    let dir = match open_existing() {
        Ok(f) => f,
        Err(VcsError::Io(e))
            if e.kind() == std::io::ErrorKind::NotFound && create_if_missing =>
        {
            let c = CString::new(name)
                .map_err(|_| VcsError::Integrity("invalid .wright name".into()))?;
            // SAFETY: `root_fd` is a valid directory fd and `c` is a valid NUL-terminated string;
            // `mkdirat` creates `.wright` with mode 0700 or fails.
            let rc = unsafe { libc::mkdirat(root_fd.as_raw_fd(), c.as_ptr(), 0o700) };
            if rc == 0 {
                created = true;
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(VcsError::Integrity(format!(
                        "unsafe .wright directory in '{}': {err}",
                        canon_root.display()
                    )));
                }
            }
            open_existing().map_err(|e| match e {
                VcsError::Integrity(_) => VcsError::Integrity("unsafe .wright directory".into()),
                VcsError::Io(err) => VcsError::Integrity(format!(
                    "unsafe .wright directory in '{}': {err}",
                    canon_root.display()
                )),
                other => other,
            })?
        }
        Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(VcsError::NotInitialized(
                canon_root.to_string_lossy().into_owned(),
            ));
        }
        Err(VcsError::Integrity(_)) => {
            return Err(VcsError::Integrity("unsafe .wright directory".into()));
        }
        Err(VcsError::Io(e)) => {
            return Err(VcsError::Integrity(format!(
                "unsafe .wright directory in '{}': {e}",
                canon_root.display()
            )));
        }
        Err(other) => return Err(other),
    };
    let dir_meta = dir.metadata()?;
    if !dir_meta.is_dir() {
        return Err(VcsError::Integrity("unsafe .wright directory".into()));
    }
    if dir_meta.uid() != current_euid() {
        return Err(VcsError::Integrity("foreign .wright directory".into()));
    }
    if created {
        let _ = dir.set_permissions(fs::Permissions::from_mode(0o700));
        let _ = root_fd.sync_all();
    }
    Ok(dir)
}

/// Creates/opens a nested directory chain under the verified `.wright` dirfd.
pub fn ensure_wright_subdir(
    canon_root: &Path,
    wright_fd: &fs::File,
    components: &[&str],
    mode: u32,
) -> Result<PathBuf, VcsError> {
    let mut cur = wright_fd.try_clone()?;
    let mut path = canon_root.join(".wright");
    for comp in components {
        let next = open_or_create_child_dir(&cur, *comp, mode, true)?;
        cur = next;
        path.push(*comp);
    }
    Ok(path)
}

/// Creates/opens workspace subdirectories relative to the canonical root without following
/// symlink components. Existing non-directory components are rejected.
pub fn ensure_workspace_dir_path_nofollow(
    canon_root: &Path,
    rel_dir: &Path,
) -> Result<(), VcsError> {
    let mut cur = open_dir_path_nofollow(canon_root)?;
    for comp in rel_dir.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(os) => {
                let name = os.to_str().ok_or_else(|| {
                    VcsError::Integrity("non-UTF8 directory component rejected".into())
                })?;
                let next = open_or_create_child_dir(&cur, name, 0o777, false)?;
                cur = next;
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(VcsError::Integrity(format!(
                    "workspace directory traversal rejected: {}",
                    rel_dir.display()
                )));
            }
        }
    }
    Ok(())
}

/// Opens or creates an exclusive lock file inside a verified `.wright` dirfd with
/// `O_NOFOLLOW|O_NONBLOCK`, verifying regular-file/owner/nlink/mode invariants.
pub fn open_lock_file_verified(dir: &fs::File, name: &str) -> Result<fs::File, VcsError> {
    let open_existing = |flags: c_int, mode: u32| open_file_at_nofollow(dir, name, flags, mode);
    let (file, created) = match open_existing(
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
        0o600,
    ) {
        Ok(f) => (f, true),
        Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            match open_existing(libc::O_RDWR | libc::O_NONBLOCK, 0) {
                Ok(f) => (f, false),
                Err(VcsError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                    let f = open_existing(
                        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
                        0o600,
                    )?;
                    (f, true)
                }
                Err(e) => {
                    return Err(VcsError::Integrity(format!(
                        "unsafe lock file '{name}': {e}"
                    )));
                }
            }
        }
        Err(e) => {
            return Err(VcsError::Integrity(format!(
                "unsafe lock file '{name}': {e}"
            )));
        }
    };
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != current_euid()
        || (meta.mode() & 0o077) != 0
    {
        return Err(VcsError::Integrity(format!(
            "lock file '{name}' failed regular-file/owner/mode verification"
        )));
    }
    if created {
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

/// Safe mode for a workspace regular file: owner-readable/writable as needed, never
/// group/other-writable, and no setuid/setgid/sticky special bits.
fn is_safe_regular_file_mode(mode: u32) -> bool {
    (mode & 0o022) == 0 && (mode & 0o7000) == 0
}

/// Reads a regular file with `O_NOFOLLOW|O_NONBLOCK`, verifying on the opened descriptor
/// that it is an owned, non-hardlinked (`nlink == 1`), safely-moded regular file before
/// reading, and bounds the read to `max_bytes` (returning `(bytes, full_len, truncated)`).
/// FIFOs and other special files return immediately without blocking.
pub fn read_regular_file_nofollow_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, u64, bool), std::io::Error> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("'{}' is not a regular file", path.display()),
        ));
    }
    if meta.uid() != current_euid() || meta.nlink() != 1 || !is_safe_regular_file_mode(meta.mode())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "'{}' failed regular-file owner/nlink/mode verification",
                path.display()
            ),
        ));
    }
    let full_len = meta.len();
    let truncated = full_len > max_bytes as u64;
    let mut buf = Vec::with_capacity(full_len.min(max_bytes as u64) as usize);
    let mut limited = (&mut file).take(max_bytes as u64);
    limited.read_to_end(&mut buf)?;
    Ok((buf, full_len, truncated))
}

fn stat_at_nofollow(dir: &fs::File, name: &str) -> Result<libc::stat, std::io::Error> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid child name for fstatat",
        ));
    }
    let c = CString::new(name)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in child name"))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir` is a valid open directory fd, `c` is a valid NUL-terminated string, and
    // `st` is a valid writable `libc::stat`; `fstatat` writes only into `st`.
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            c.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        Ok(st)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn is_regular_stat(st: &libc::stat) -> bool {
    ((st.st_mode as u32) & libc::S_IFMT) == libc::S_IFREG
}

fn absolute_state_dir(dir: &Path) -> Result<PathBuf, VcsError> {
    if dir.is_absolute() {
        Ok(dir.to_path_buf())
    } else {
        std::path::absolute(dir).map_err(VcsError::from)
    }
}

fn verify_anchor_state_dir_fd(dir_fd: &fs::File) -> Result<(), VcsError> {
    let meta = dir_fd.metadata()?;
    if !meta.is_dir() || meta.uid() != current_euid() || (meta.mode() & 0o077) != 0 {
        return Err(VcsError::Integrity(
            "machine state data directory must be an owner-owned directory with no group/other bits"
                .into(),
        ));
    }
    Ok(())
}

fn open_anchor_state_dir(dir: &Path, create: bool) -> Result<fs::File, VcsError> {
    let abs = absolute_state_dir(dir)?;
    let fd = if create {
        ensure_dir_path_nofollow(&abs, 0o700)?
    } else {
        open_dir_path_nofollow(&abs).map_err(|e| match e {
            VcsError::Io(err) if err.kind() == std::io::ErrorKind::NotFound => {
                VcsError::Integrity("machine state data directory missing".into())
            }
            other => other,
        })?
    };
    verify_anchor_state_dir_fd(&fd)?;
    Ok(fd)
}

fn read_verified_anchor_key_at(dir_fd: &fs::File, name: &str) -> Result<[u8; 32], VcsError> {
    let euid = current_euid();
    let mut file = open_file_at_nofollow(dir_fd, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)
        .map_err(|e| VcsError::Integrity(format!("anchor.key open failed: {e}")))?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file()
        || fmeta.nlink() != 1
        || fmeta.uid() != euid
        || (fmeta.mode() & 0o077) != 0
        || fmeta.len() != 32
    {
        return Err(VcsError::Integrity(
            "anchor.key failed regular-file/owner/nlink/mode/size verification".into(),
        ));
    }
    let entry = stat_at_nofollow(dir_fd, name)
        .map_err(|e| VcsError::Integrity(format!("anchor.key entry stat failed: {e}")))?;
    if entry.st_dev as u64 != fmeta.dev()
        || entry.st_ino as u64 != fmeta.ino()
        || !is_regular_stat(&entry)
    {
        return Err(VcsError::Integrity(
            "anchor.key changed identity/type during open".into(),
        ));
    }
    let mut raw = Vec::with_capacity(33);
    (&mut file).take(33).read_to_end(&mut raw)?;
    drop(file);
    if raw.len() != 32 {
        return Err(VcsError::Integrity(
            "anchor.key length changed during verification".into(),
        ));
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&raw);
    if k.iter().all(|&b| b == 0) {
        return Err(VcsError::Integrity(
            "anchor.key is all-zero (corrupt key rejected)".into(),
        ));
    }
    Ok(k)
}

/// Runtime loader: fail-closed, never creates directories or keys. Missing/tampered keys produce
/// a structured `VcsError::Integrity` (`VCS_INTEGRITY_ERROR`) and must be provisioned explicitly
/// via [`provision_machine_anchor_key`]. Re-verifies on every call (no in-process stale cache).
pub fn load_or_create_machine_anchor_key() -> Result<[u8; 32], VcsError> {
    load_machine_anchor_key_in(&wright_state_data_dir())
}

fn load_machine_anchor_key_in(dir: &Path) -> Result<[u8; 32], VcsError> {
    let dir_fd = open_anchor_state_dir(dir, false)?;
    match stat_at_nofollow(&dir_fd, "anchor.key") {
        Ok(_) => read_verified_anchor_key_at(&dir_fd, "anchor.key"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(VcsError::Integrity(
            "machine anchor key missing (explicit provisioning required)".into(),
        )),
        Err(e) => Err(VcsError::Integrity(format!(
            "anchor.key stat failed: {e}"
        ))),
    }
}

/// Explicit provisioning API: creates the owner-only state directory and installs a fresh
/// 256-bit anchor key no-clobber via dirfd-relative `linkat`; existing keys are verified and
/// returned unchanged (never rotated).
pub fn provision_machine_anchor_key() -> Result<[u8; 32], VcsError> {
    provision_machine_anchor_key_in(&wright_state_data_dir())
}

pub(crate) fn provision_machine_anchor_key_in(dir: &Path) -> Result<[u8; 32], VcsError> {
    let euid = current_euid();
    let dir_fd = open_anchor_state_dir(dir, true)?;
    // fchmod via the opened dirfd (never path-based); pre-existing dirs with group/other bits
    // were already rejected before this point.
    dir_fd.set_permissions(fs::Permissions::from_mode(0o700))?;
    verify_anchor_state_dir_fd(&dir_fd)?;
    match stat_at_nofollow(&dir_fd, "anchor.key") {
        Ok(_) => return read_verified_anchor_key_at(&dir_fd, "anchor.key"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(VcsError::Integrity(format!(
                "anchor.key stat failed: {e}"
            )));
        }
    }
    let mut k = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut k)?;
    if k.iter().all(|&b| b == 0) {
        return Err(VcsError::Integrity(
            "refusing all-zero generated anchor key".into(),
        ));
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!("anchor.key.tmp.{}.{}", std::process::id(), seq);
    let tmp_identity: Result<(u64, u64), VcsError> = (|| {
        let mut f = open_file_at_nofollow(
            &dir_fd,
            &tmp_name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
            0o600,
        )?;
        let initial = f.metadata()?;
        if !initial.is_file()
            || initial.nlink() != 1
            || initial.uid() != euid
            || (initial.mode() & 0o077) != 0
        {
            return Err(VcsError::Integrity(
                "temporary anchor.key failed verification".into(),
            ));
        }
        f.write_all(&k)?;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        let fm = f.metadata()?;
        if !fm.is_file()
            || fm.nlink() != 1
            || fm.uid() != euid
            || (fm.mode() & 0o077) != 0
            || fm.len() != 32
        {
            return Err(VcsError::Integrity(
                "temporary anchor.key failed post-write verification".into(),
            ));
        }
        let st = stat_at_nofollow(&dir_fd, &tmp_name)
            .map_err(|e| VcsError::Integrity(format!("temporary anchor.key stat failed: {e}")))?;
        if st.st_dev as u64 != fm.dev()
            || st.st_ino as u64 != fm.ino()
            || !is_regular_stat(&st)
        {
            return Err(VcsError::Integrity(
                "temporary anchor.key changed identity/type before install".into(),
            ));
        }
        f.sync_all()?;
        Ok((fm.dev(), fm.ino()))
    })();
    let (tmp_dev, tmp_ino) = match tmp_identity {
        Ok(v) => v,
        Err(e) => {
            unlinkat_quiet(&dir_fd, &tmp_name);
            return Err(e);
        }
    };
    let c_tmp = CString::new(tmp_name.as_str())
        .map_err(|_| VcsError::Integrity("invalid temporary anchor name".into()))?;
    let c_key =
        CString::new("anchor.key").map_err(|_| VcsError::Integrity("invalid anchor name".into()))?;
    // Atomic no-clobber install via dirfd-relative linkat: never rotate/overwrite an existing key.
    // SAFETY: both names are valid NUL-terminated strings and `dir_fd` is a verified directory fd.
    let rc = unsafe {
        libc::linkat(
            dir_fd.as_raw_fd(),
            c_tmp.as_ptr(),
            dir_fd.as_raw_fd(),
            c_key.as_ptr(),
            0,
        )
    };
    unlinkat_quiet(&dir_fd, &tmp_name);
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            return Err(VcsError::Integrity(
                "anchor.key appeared concurrently; refusing to overwrite".into(),
            ));
        }
        return Err(VcsError::Io(err));
    }
    let key = read_verified_anchor_key_at(&dir_fd, "anchor.key")?;
    let installed = stat_at_nofollow(&dir_fd, "anchor.key")
        .map_err(|e| VcsError::Integrity(format!("installed anchor.key stat failed: {e}")))?;
    if installed.st_dev as u64 != tmp_dev || installed.st_ino as u64 != tmp_ino {
        return Err(VcsError::Integrity(
            "installed anchor.key identity mismatch".into(),
        ));
    }
    let _ = dir_fd.sync_all();
    Ok(key)
}

fn anchor_root_id(canon_root: &Path) -> String {
    let raw = canon_root.as_os_str().as_bytes();
    let len_b = (raw.len() as u64).to_be_bytes();
    blake3_hex(&blake3_hash_parts(&[
        b"wright-vcs-anchor-name-v3",
        &len_b,
        raw,
    ]))
}

fn framed_anchor_mac(domain: &[u8], fields: &[&[u8]]) -> String {
    let mut buf = Vec::new();
    let mut push = |part: &[u8]| {
        buf.extend_from_slice(&(part.len() as u64).to_be_bytes());
        buf.extend_from_slice(part);
    };
    push(domain);
    for field in fields {
        push(field);
    }
    blake3_hex(&buf)
}

fn vcs_anchor_file_path(canon_root: &Path) -> PathBuf {
    let id = anchor_root_id(canon_root);
    wright_state_data_dir()
        .join("vcs_anchors")
        .join(format!("{id}.anchor"))
}

fn compute_vcs_anchor_mac(
    key: &[u8; 32],
    canon_root: &Path,
    seq: i64,
    op_hash: &str,
    tree_hash: &str,
) -> String {
    let seq_b = seq.to_be_bytes();
    let root_raw = canon_root.as_os_str().as_bytes();
    framed_anchor_mac(
        b"wright-vcs-head-anchor-v3",
        &[
            &key[..],
            root_raw,
            &seq_b,
            op_hash.as_bytes(),
            tree_hash.as_bytes(),
        ],
    )
}

fn vcs_anchor_pending_path(canon_root: &Path) -> PathBuf {
    let id = anchor_root_id(canon_root);
    wright_state_data_dir()
        .join("vcs_anchors")
        .join(format!("{id}.anchor.pending"))
}

fn compute_vcs_pending_mac(
    key: &[u8; 32],
    canon_root: &Path,
    seq: i64,
    op_hash: &str,
    tree_hash: &str,
    parent_op_hash: &str,
) -> String {
    let seq_b = seq.to_be_bytes();
    let root_raw = canon_root.as_os_str().as_bytes();
    framed_anchor_mac(
        b"wright-vcs-head-pending-v3",
        &[
            &key[..],
            root_raw,
            &seq_b,
            op_hash.as_bytes(),
            tree_hash.as_bytes(),
            parent_op_hash.as_bytes(),
        ],
    )
}

fn open_vcs_anchors_dir_verified(create: bool) -> Result<fs::File, VcsError> {
    let state_fd = open_anchor_state_dir(&wright_state_data_dir(), false)?;
    let anchors = if create {
        open_or_create_child_dir(&state_fd, "vcs_anchors", 0o700, true)?
    } else {
        open_existing_child_dir(&state_fd, "vcs_anchors", true)?
    };
    let meta = anchors.metadata()?;
    if !meta.is_dir() || meta.uid() != current_euid() || (meta.mode() & 0o077) != 0 {
        return Err(VcsError::Integrity(
            "vcs_anchors state directory must be owner-owned with no group/other bits".into(),
        ));
    }
    Ok(anchors)
}

fn write_vcs_anchor_file_dirfd(file_name: &str, payload: &str) -> Result<(), VcsError> {
    let euid = current_euid();
    let anchors_fd = open_vcs_anchors_dir_verified(true)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.tmp.{}.{}", std::process::id(), seq);
    let tmp_identity: Result<(u64, u64), VcsError> = (|| {
        let mut f = open_file_at_nofollow(
            &anchors_fd,
            &tmp_name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
            0o600,
        )?;
        f.write_all(payload.as_bytes())?;
        // fchmod through the opened fd (no path-based chmod race).
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        let fm = f.metadata()?;
        if !fm.is_file()
            || fm.nlink() != 1
            || fm.uid() != euid
            || (fm.mode() & 0o077) != 0
            || fm.len() != payload.len() as u64
        {
            return Err(VcsError::Integrity(
                "temporary VCS anchor failed verification".into(),
            ));
        }
        let st = stat_at_nofollow(&anchors_fd, &tmp_name)
            .map_err(|e| VcsError::Integrity(format!("temporary VCS anchor stat failed: {e}")))?;
        if st.st_dev as u64 != fm.dev()
            || st.st_ino as u64 != fm.ino()
            || !is_regular_stat(&st)
        {
            return Err(VcsError::Integrity(
                "temporary VCS anchor changed identity/type before rename".into(),
            ));
        }
        f.sync_all()?;
        Ok((fm.dev(), fm.ino()))
    })();
    let (tmp_dev, tmp_ino) = match tmp_identity {
        Ok(v) => v,
        Err(e) => {
            unlinkat_quiet(&anchors_fd, &tmp_name);
            return Err(e);
        }
    };
    if let Err(e) = renameat_nofollow(&anchors_fd, &tmp_name, &anchors_fd, file_name) {
        unlinkat_quiet(&anchors_fd, &tmp_name);
        return Err(VcsError::Io(e));
    }
    let installed = stat_at_nofollow(&anchors_fd, file_name)
        .map_err(|e| VcsError::Integrity(format!("installed VCS anchor stat failed: {e}")))?;
    if installed.st_dev as u64 != tmp_dev
        || installed.st_ino as u64 != tmp_ino
        || !is_regular_stat(&installed)
    {
        return Err(VcsError::Integrity(
            "installed VCS anchor identity/type mismatch".into(),
        ));
    }
    let _ = anchors_fd.sync_all();
    Ok(())
}

fn remove_vcs_anchor_file_quiet(file_name: &str) {
    if let Ok(anchors_fd) = open_vcs_anchors_dir_verified(false) {
        unlinkat_quiet(&anchors_fd, file_name);
    }
}

/// 2-phase commit Step 1: stage a MAC-authenticated pending anchor BEFORE SQLite `COMMIT`
/// so a crash between SQLite commit and final anchor rename can be safely reconciled without
/// bricking verification or weakening fail-closed tamper detection.
pub(crate) fn stage_vcs_head_anchor_pending(
    canon_root: &Path,
    seq: i64,
    op_hash: &str,
    tree_hash: &str,
    parent_op_hash: &str,
) -> Result<(), VcsError> {
    let key = load_or_create_machine_anchor_key()?;
    let mac = compute_vcs_pending_mac(&key, canon_root, seq, op_hash, tree_hash, parent_op_hash);
    let payload = format!("{seq}\n{op_hash}\n{tree_hash}\n{parent_op_hash}\n{mac}\n");
    let file_name = format!("{}.anchor.pending", anchor_root_id(canon_root));
    write_vcs_anchor_file_dirfd(&file_name, &payload)
}

pub(crate) fn write_vcs_head_anchor(
    canon_root: &Path,
    seq: i64,
    op_hash: &str,
    tree_hash: &str,
) -> Result<(), VcsError> {
    let key = load_or_create_machine_anchor_key()?;
    let mac = compute_vcs_anchor_mac(&key, canon_root, seq, op_hash, tree_hash);
    let payload = format!("{seq}\n{op_hash}\n{tree_hash}\n{mac}\n");
    let file_name = format!("{}.anchor", anchor_root_id(canon_root));
    write_vcs_anchor_file_dirfd(&file_name, &payload)?;
    remove_vcs_anchor_file_quiet(&format!("{}.anchor.pending", anchor_root_id(canon_root)));
    Ok(())
}

fn verify_vcs_head_anchor(
    canon_root: &Path,
    head_seq: i64,
    head_op_hash: &str,
    head_tree_hash: &str,
    head_parent_op_hash: &str,
) -> Result<(), VcsError> {
    let anchor_path = vcs_anchor_file_path(canon_root);
    // Fail closed whenever a non-empty repository lacks its external HEAD anchor.
    match fs::symlink_metadata(&anchor_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(VcsError::Integrity(
                    "external VCS anchor is not a regular file".into(),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(VcsError::Integrity(format!(
                "missing external VCS HEAD anchor for '{}'",
                canon_root.display()
            )));
        }
        Err(e) => return Err(e.into()),
    }
    let (anchor_bytes, full_len, _) = read_regular_file_nofollow_bounded(&anchor_path, 64 * 1024)
        .map_err(|e| VcsError::Integrity(format!("external VCS anchor unreadable: {e}")))?;
    if full_len > 64 * 1024 {
        return Err(VcsError::Integrity(
            "external VCS anchor exceeds size ceiling".into(),
        ));
    }
    let text = String::from_utf8(anchor_bytes)
        .map_err(|_| VcsError::Integrity("external VCS anchor is not valid UTF-8".into()))?;
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() < 4 {
        return Err(VcsError::Integrity("malformed external VCS anchor".into()));
    }
    let exp_seq: i64 = lines[0]
        .parse()
        .map_err(|_| VcsError::Integrity("invalid seq in external VCS anchor".into()))?;
    let exp_op = lines[1];
    let exp_tree = lines[2];
    let stored_mac = lines[3];
    let key = load_or_create_machine_anchor_key()?;
    let expect_mac = compute_vcs_anchor_mac(&key, canon_root, exp_seq, exp_op, exp_tree);
    if expect_mac != stored_mac {
        return Err(VcsError::Integrity(
            "external VCS anchor MAC mismatch (anchor tampered)".into(),
        ));
    }
    if head_seq == exp_seq && head_op_hash == exp_op && head_tree_hash == exp_tree {
        return Ok(());
    }
    // 2PC crash recovery: if the process crashed right after SQLite commit and before final anchor
    // rename, `.anchor.pending` holds a valid MAC-signed intent whose `parent_op_hash` equals the
    // committed anchor `exp_op` and whose `(seq, op, tree)` matches the live DB head.
    let pend_path = vcs_anchor_pending_path(canon_root);
    let pending_text = (|| -> Option<String> {
        let pmeta = fs::symlink_metadata(&pend_path).ok()?;
        if pmeta.file_type().is_symlink() || !pmeta.is_file() {
            return None;
        }
        let (bytes, full_len, _) = read_regular_file_nofollow_bounded(&pend_path, 64 * 1024).ok()?;
        if full_len > 64 * 1024 {
            return None;
        }
        String::from_utf8(bytes).ok()
    })();
    if let Some(ptext) = pending_text {
        let plines: Vec<&str> = ptext.lines().collect();
        if plines.len() >= 5
            && let Ok(pseq) = plines[0].parse::<i64>()
        {
            let pop = plines[1];
            let ptree = plines[2];
            let pparent = plines[3];
            let pmac = plines[4];
            let expect_pmac = compute_vcs_pending_mac(&key, canon_root, pseq, pop, ptree, pparent);
            if expect_pmac == pmac
                && pseq == head_seq
                && pop == head_op_hash
                && ptree == head_tree_hash
                && pparent == head_parent_op_hash
                && pparent == exp_op
            {
                write_vcs_head_anchor(canon_root, head_seq, head_op_hash, head_tree_hash)?;
                return Ok(());
            }
        }
    }
    Err(VcsError::Integrity(format!(
        "oplog HEAD mismatch against external anchor: db=({head_seq},{head_op_hash},{head_tree_hash}) vs anchor=({exp_seq},{exp_op},{exp_tree})"
    )))
}

/// Cross-process + in-process exclusive lock guard for a repository's `.wright/` state.
/// Acquires the process-local mutex first, then an exclusive advisory `flock(LOCK_EX)` on
/// `<canon_root>/.wright/vcs.lock` so concurrent daemon + CLI operations cannot fork `oplog.db`.
pub(crate) struct WorkspaceVcsGuard {
    _flock_file: fs::File,
    _wright_dir: fs::File,
    _proc_guard: std::sync::MutexGuard<'static, ()>,
}

impl Drop for WorkspaceVcsGuard {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `self._flock_file` is an open file descriptor owned by this guard.
        unsafe {
            libc::flock(self._flock_file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn workspace_vcs_lock_static(canon_root: &Path) -> &'static Mutex<()> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, &'static Mutex<()>>>> = OnceLock::new();
    let map = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    *guard
        .entry(canon_root.to_path_buf())
        .or_insert_with(|| Box::leak(Box::new(Mutex::new(()))))
}

pub(crate) fn acquire_workspace_vcs_lock(canon_root: &Path) -> Result<WorkspaceVcsGuard, VcsError> {
    use std::os::unix::io::AsRawFd;

    let proc_guard = workspace_vcs_lock_static(canon_root)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let wright_dir = open_wright_dir_verified(canon_root, true)?;
    let file = open_lock_file_verified(&wright_dir, "vcs.lock")?;
    loop {
        // SAFETY: `file` is a valid open descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(VcsError::Io(err));
    }
    Ok(WorkspaceVcsGuard {
        _flock_file: file,
        _wright_dir: wright_dir,
        _proc_guard: proc_guard,
    })
}

/// Verifies the repository's current `oplog.db` HEAD against the external MAC-authenticated
/// anchor BEFORE any mutating operation (`commit`, `snapshot`, `restore`, `vcs_merge`,
/// `vcs_git_import`), preventing anchor laundering of forged unkeyed operations.
pub(crate) fn verify_current_head_against_anchor(
    canon_root: &Path,
    conn: &Connection,
) -> Result<Option<OperationRecord>, VcsError> {
    let cur = latest_op(conn)?;
    match cur {
        Some(ref head) => {
            verify_vcs_head_anchor(
                canon_root,
                head.seq,
                &head.op_hash,
                &head.tree_hash,
                &head.parent_op_hash,
            )?;
        }
        None => {
            if vcs_anchor_file_path(canon_root).exists() {
                return Err(VcsError::Integrity(format!(
                    "oplog.db is empty while external VCS HEAD anchor already exists for '{}' (possible DB wipe/replacement)",
                    canon_root.display()
                )));
            }
        }
    }
    Ok(cur)
}

/// Strictly confines a VCS relative path inside `canon_root`, rejecting traversal (`..`),
/// protected metadata dirs (`.git`/`.wright`), and ANY symlink component along the path.
pub fn resolve_confined_vcs_dest(canon_root: &Path, rel_path: &str) -> Result<PathBuf, VcsError> {
    use std::path::Component;
    if rel_path.is_empty() || rel_path.contains('\0') {
        return Err(VcsError::Integrity(format!("invalid empty/NUL VCS path: '{rel_path}'")));
    }
    let mut clean_parts: Vec<std::ffi::OsString> = Vec::new();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(s) => clean_parts.push(s.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(VcsError::Integrity(format!(
                    "path traversal or absolute VCS path rejected: '{rel_path}'"
                )));
            }
        }
    }
    if clean_parts.is_empty() {
        return Err(VcsError::Integrity("VCS path resolves to repo root".into()));
    }
    let rel_clean: PathBuf = clean_parts.iter().collect();
    if is_protected_workspace_path(&rel_clean, false) {
        return Err(VcsError::Integrity(format!(
            "secret or protected path rejected in VCS materialization: '{rel_path}'"
        )));
    }
    let mut cur = canon_root.to_path_buf();
    let total = clean_parts.len();
    for (idx, part) in clean_parts.iter().enumerate() {
        cur.push(part);
        let last = idx + 1 == total;
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(VcsError::Integrity(format!(
                        "symlink escape component rejected during VCS materialization: '{}' at '{}'",
                        rel_path,
                        cur.display()
                    )));
                }
                if !last {
                    if !meta.is_dir() {
                        return Err(VcsError::Integrity(format!(
                            "non-directory parent component rejected during VCS materialization: '{}'",
                            rel_path
                        )));
                    }
                } else if !meta.is_dir() && !meta.is_file() {
                    return Err(VcsError::Integrity(format!(
                        "unsupported non-regular VCS destination type rejected: '{}'",
                        rel_path
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(VcsError::Integrity(format!(
                    "cannot inspect VCS destination '{}': {e}",
                    rel_path
                )));
            }
        }
    }
    Ok(cur)
}

fn unlinkat_entry(dir: &fs::File, name: &str) -> Result<(), VcsError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(VcsError::Integrity(format!(
            "invalid child name for unlinkat: '{name}'"
        )));
    }
    let c = CString::new(name)
        .map_err(|_| VcsError::Integrity("NUL in unlinkat child name".into()))?;
    // SAFETY: `dir` is a valid directory fd and `c` is a valid NUL-terminated string; flags=0
    // removes only a non-directory entry relative to `dir` and never follows symlinks.
    let rc = unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(VcsError::Io(std::io::Error::last_os_error()))
    }
}

/// Walks a workspace-relative parent directory from a verified root dirfd using
/// `openat(O_NOFOLLOW|O_DIRECTORY)` at every component. No path-based re-resolution occurs.
fn open_workspace_parent_dir_fd(
    root_fd: &fs::File,
    rel_parent: &Path,
    create_missing: bool,
) -> Result<fs::File, VcsError> {
    let mut cur = root_fd.try_clone()?;
    for comp in rel_parent.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(os) => {
                let name = os.to_str().ok_or_else(|| {
                    VcsError::Integrity("non-UTF8 workspace parent component rejected".into())
                })?;
                cur = if create_missing {
                    open_or_create_child_dir(&cur, name, 0o777, false)?
                } else {
                    open_existing_child_dir(&cur, name, false)?
                };
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(VcsError::Integrity(format!(
                    "workspace parent traversal rejected: {}",
                    rel_parent.display()
                )));
            }
        }
    }
    let meta = cur.metadata()?;
    if !meta.is_dir() || meta.uid() != current_euid() {
        return Err(VcsError::Integrity(
            "workspace parent directory failed owner/type verification".into(),
        ));
    }
    Ok(cur)
}

fn verify_optional_regular_entry(parent_fd: &fs::File, name: &str) -> Result<(), VcsError> {
    match open_file_at_nofollow(parent_fd, name, libc::O_RDONLY | libc::O_NONBLOCK, 0) {
        Ok(f) => {
            let m = f.metadata()?;
            if !m.is_file() || m.uid() != current_euid() {
                return Err(VcsError::Integrity(format!(
                    "unsafe existing restore destination entry '{name}'"
                )));
            }
            Ok(())
        }
        Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(VcsError::Integrity(format!(
            "unsafe existing restore destination entry '{name}': {e}"
        ))),
    }
}

/// Restore materialization using dirfd-relative temp creation, fd `fchmod`, inode re-verification,
/// `renameat` against the verified parent fd, and a post-rename inode/type check. Never touches a
/// path-derived destination after Phase 1 confinement.
fn materialize_restore_file_dirfd(
    tmp_fd: &fs::File,
    parent_fd: &fs::File,
    tmp_name: &str,
    dest_name: &str,
    bytes: &[u8],
    perm_mode: u32,
) -> Result<(), VcsError> {
    let euid = current_euid();
    let tmp_identity: Result<(u64, u64), VcsError> = (|| {
        let mut f = open_file_at_nofollow(
            tmp_fd,
            tmp_name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
            0o600,
        )?;
        f.write_all(bytes)?;
        f.set_permissions(fs::Permissions::from_mode(perm_mode))?;
        f.sync_all()?;
        let fm = f.metadata()?;
        if !fm.is_file()
            || fm.nlink() != 1
            || fm.uid() != euid
            || (fm.mode() & 0o777) != perm_mode
            || fm.len() != bytes.len() as u64
        {
            return Err(VcsError::Integrity(format!(
                "temporary restore file '{tmp_name}' failed verification"
            )));
        }
        let st = stat_at_nofollow(tmp_fd, tmp_name).map_err(|e| {
            VcsError::Integrity(format!("temporary restore file stat failed: {e}"))
        })?;
        if st.st_dev as u64 != fm.dev()
            || st.st_ino as u64 != fm.ino()
            || !is_regular_stat(&st)
        {
            return Err(VcsError::Integrity(format!(
                "temporary restore file '{tmp_name}' changed identity/type"
            )));
        }
        Ok((fm.dev(), fm.ino()))
    })();
    let (tmp_dev, tmp_ino) = match tmp_identity {
        Ok(v) => v,
        Err(e) => {
            unlinkat_quiet(tmp_fd, tmp_name);
            return Err(e);
        }
    };
    if let Err(e) = verify_optional_regular_entry(parent_fd, dest_name) {
        unlinkat_quiet(tmp_fd, tmp_name);
        return Err(e);
    }
    let pmeta = parent_fd.metadata()?;
    if !pmeta.is_dir() || pmeta.uid() != euid {
        unlinkat_quiet(tmp_fd, tmp_name);
        return Err(VcsError::Integrity(
            "restore parent directory failed owner/type verification at use".into(),
        ));
    }
    if let Err(e) = renameat_nofollow(tmp_fd, tmp_name, parent_fd, dest_name) {
        unlinkat_quiet(tmp_fd, tmp_name);
        return Err(VcsError::Io(e));
    }
    let installed = stat_at_nofollow(parent_fd, dest_name)
        .map_err(|e| VcsError::Integrity(format!("restored destination stat failed: {e}")))?;
    if installed.st_dev as u64 != tmp_dev
        || installed.st_ino as u64 != tmp_ino
        || !is_regular_stat(&installed)
    {
        return Err(VcsError::Integrity(format!(
            "restored file '{dest_name}' identity/type mismatch after rename"
        )));
    }
    Ok(())
}

fn unlink_confined_workspace_file(root_fd: &fs::File, rel_path: &str) -> Result<(), VcsError> {
    let path = Path::new(rel_path);
    let rel_parent = path.parent().unwrap_or_else(|| Path::new(""));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| VcsError::Integrity(format!("invalid workspace file name: '{rel_path}'")))?;
    let parent_fd = open_workspace_parent_dir_fd(root_fd, rel_parent, false)?;
    let entry = open_file_at_nofollow(&parent_fd, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)
        .map_err(|e| {
            VcsError::Integrity(format!("unsafe workspace removal target '{rel_path}': {e}"))
        })?;
    let em = entry.metadata()?;
    if !em.is_file() || em.uid() != current_euid() {
        return Err(VcsError::Integrity(format!(
            "workspace removal target '{rel_path}' failed regular-file/owner verification"
        )));
    }
    let st = stat_at_nofollow(&parent_fd, name)
        .map_err(|e| VcsError::Integrity(format!("workspace removal target stat failed: {e}")))?;
    if st.st_dev as u64 != em.dev()
        || st.st_ino as u64 != em.ino()
        || !is_regular_stat(&st)
    {
        return Err(VcsError::Integrity(format!(
            "workspace removal target '{rel_path}' changed identity/type at use"
        )));
    }
    drop(entry);
    unlinkat_entry(&parent_fd, name)
}

const MAX_OPLOG_ECC_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB cap for large oplog.db ECC verification

fn read_oplog_bytes_bounded(db_path: &Path) -> Result<Vec<u8>, VcsError> {
    let (bytes, full_len, truncated) =
        read_regular_file_nofollow_bounded(db_path, MAX_OPLOG_ECC_BYTES as usize)
            .map_err(|e| VcsError::Integrity(format!("oplog.db unreadable: {e}")))?;
    if full_len > MAX_OPLOG_ECC_BYTES || truncated {
        return Err(VcsError::Integrity(format!(
            "oplog.db size {full_len} exceeds 512 MiB ECC verification ceiling"
        )));
    }
    Ok(bytes)
}

pub(crate) fn harden_oplog_and_sidecar(conn: &Connection, wright_dir: &Path) -> Result<(), VcsError> {
    if wright_dir.file_name().and_then(|s| s.to_str()) != Some(".wright") {
        return Err(VcsError::Integrity(
            "harden_oplog_and_sidecar requires a .wright state directory".into(),
        ));
    }
    let root = wright_dir
        .parent()
        .ok_or_else(|| VcsError::Integrity("invalid .wright parent path".into()))?;
    let wright_fd = open_wright_dir_verified(root, false)?;
    let ecc_dir = ensure_wright_subdir(root, &wright_fd, &["ecc"], 0o700)?;
    let db_file = open_file_at_nofollow(
        &wright_fd,
        "oplog.db",
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    )
    .map_err(|e| VcsError::Integrity(format!("unsafe oplog.db: {e}")))?;
    let db_meta = db_file.metadata()?;
    if !db_meta.is_file()
        || db_meta.nlink() != 1
        || db_meta.uid() != current_euid()
        || !is_safe_regular_file_mode(db_meta.mode())
    {
        return Err(VcsError::Integrity(
            "oplog.db failed regular-file/owner/hardlink/mode verification".into(),
        ));
    }
    let _ = db_file.set_permissions(fs::Permissions::from_mode(0o600));
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    let oplog_bytes = read_oplog_bytes_bounded(&wright_dir.join("oplog.db"))?;
    crate::integrity::write_ecc_sidecar(&ecc_dir, "oplog.db", &oplog_bytes)
        .map_err(|e| VcsError::Integrity(format!("write oplog.db ECC sidecar failed: {e}")))?;
    Ok(())
}

pub(crate) fn verify_oplog_ecc_sidecar(conn: &Connection, wright_dir: &Path) -> Result<(), VcsError> {
    if wright_dir.file_name().and_then(|s| s.to_str()) != Some(".wright") {
        return Err(VcsError::Integrity(
            "verify_oplog_ecc_sidecar requires a .wright state directory".into(),
        ));
    }
    let root = wright_dir
        .parent()
        .ok_or_else(|| VcsError::Integrity("invalid .wright parent path".into()))?;
    let wright_fd = open_wright_dir_verified(root, false)?;
    let _ecc_dir_fd = match open_existing_child_dir(&wright_fd, "ecc", true) {
        Ok(f) => f,
        Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(VcsError::Integrity(
                "oplog.db ECC sidecar missing".into(),
            ));
        }
        Err(e) => {
            return Err(VcsError::Integrity(format!(
                "unsafe oplog.db ECC directory: {e}"
            )));
        }
    };
    let ecc_dir = wright_dir.join("ecc");
    let sidecar_file = open_file_at_nofollow(
        &_ecc_dir_fd,
        "oplog.db.ecc",
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    )
    .map_err(|_| VcsError::Integrity("oplog.db ECC sidecar missing".into()))?;
    let sidecar_meta = sidecar_file.metadata()?;
    if !sidecar_meta.is_file()
        || sidecar_meta.nlink() != 1
        || sidecar_meta.uid() != current_euid()
        || !is_safe_regular_file_mode(sidecar_meta.mode())
    {
        return Err(VcsError::Integrity(
            "oplog.db ECC sidecar is not a private regular file".into(),
        ));
    }
    drop(sidecar_file);
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    let db_path = wright_dir.join("oplog.db");
    let oplog_bytes = read_oplog_bytes_bounded(&db_path)?;
    let recovered = crate::integrity::recover_from_ecc_sidecar(&ecc_dir, "oplog.db", &oplog_bytes)
        .map_err(|e| VcsError::Integrity(format!("oplog.db ECC sidecar verification failed: {e}")))?;
    if recovered != oplog_bytes {
        return Err(VcsError::Integrity(format!(
            "oplog.db ECC sidecar stale or diverged (db={} bytes, sidecar={} bytes)",
            oplog_bytes.len(),
            recovered.len()
        )));
    }
    Ok(())
}

impl std::error::Error for VcsError {}

impl From<std::io::Error> for VcsError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rusqlite::Error> for VcsError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

pub fn hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let ptr = if data.is_empty() {
        std::ptr::null()
    } else {
        data.as_ptr()
    };
    // SAFETY: `out` is a valid 32-byte writable buffer; `ptr`/`data.len()` are valid.
    unsafe { wright_blake3_hash(ptr, data.len(), out.as_mut_ptr()) };
    out
}

pub fn blake3_hash_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let ptrs: Vec<*const u8> = parts
        .iter()
        .map(|p| if p.is_empty() { std::ptr::null() } else { p.as_ptr() })
        .collect();
    let lens: Vec<usize> = parts.iter().map(|p| p.len()).collect();
    // SAFETY: `ptrs` and `lens` have matching length `parts.len()`, and `out` is 32 bytes.
    unsafe { wright_blake3_hash_parts(ptrs.as_ptr(), lens.as_ptr(), parts.len(), out.as_mut_ptr()) };
    out
}

pub fn blake3_hex(data: &[u8]) -> String {
    hex_32(&blake3_hash(data))
}

pub fn zstd_compress(src: &[u8], level: i32) -> Result<Vec<u8>, VcsError> {
    // SAFETY: Pure C size calculation via libzstd.
    let bound = unsafe { wright_zstd_compress_bound(src.len()) };
    if unsafe { wright_zstd_is_error(bound) } != 0 {
        return Err(VcsError::Zstd("ZSTD_compressBound failed".into()));
    }
    let mut dst = vec![0u8; bound];
    let src_ptr = if src.is_empty() {
        std::ptr::null()
    } else {
        src.as_ptr().cast::<c_void>()
    };
    // SAFETY: `dst` has capacity `bound` bytes and `src` is valid for `src.len()`.
    let rc = unsafe {
        wright_zstd_compress(
            dst.as_mut_ptr().cast::<c_void>(),
            dst.len(),
            src_ptr,
            src.len(),
            level,
        )
    };
    if unsafe { wright_zstd_is_error(rc) } != 0 {
        return Err(VcsError::Zstd(format!("ZSTD_compress error code {rc}")));
    }
    dst.truncate(rc);
    Ok(dst)
}

pub fn zstd_decompress(src: &[u8], expected_len: Option<usize>) -> Result<Vec<u8>, VcsError> {
    if src.is_empty() {
        return Err(VcsError::Zstd("empty zstd frame".into()));
    }
    let mut frame_size = 0usize;
    // SAFETY: `src` is non-empty and `frame_size` points to a valid `usize`.
    let rc_sz = unsafe {
        wright_zstd_content_size_checked(src.as_ptr().cast::<c_void>(), src.len(), &mut frame_size)
    };
    let cap = match rc_sz {
        0 => frame_size,
        _ => expected_len.ok_or_else(|| VcsError::Zstd("unknown or invalid zstd frame size".into()))?,
    };
    if cap > MAX_DECOMPRESS_BYTES {
        return Err(VcsError::Zstd(format!("decompressed size {cap} exceeds limit")));
    }
    if cap == 0 {
        // Still run 1-byte scratch validation to verify zstd frame trailer/header.
        let mut dummy = [0u8; 1];
        let rc = unsafe {
            wright_zstd_decompress(
                dummy.as_mut_ptr().cast::<c_void>(),
                0,
                src.as_ptr().cast::<c_void>(),
                src.len(),
            )
        };
        if unsafe { wright_zstd_is_error(rc) } != 0 || rc != 0 {
            return Err(VcsError::Zstd("failed decompressing empty zstd frame".into()));
        }
        return Ok(Vec::new());
    }
    let mut dst = vec![0u8; cap];
    // SAFETY: `dst` has exact capacity `cap` from `ZSTD_getFrameContentSize`.
    let rc = unsafe {
        wright_zstd_decompress(
            dst.as_mut_ptr().cast::<c_void>(),
            dst.len(),
            src.as_ptr().cast::<c_void>(),
            src.len(),
        )
    };
    if unsafe { wright_zstd_is_error(rc) } != 0 {
        return Err(VcsError::Zstd(format!("ZSTD_decompress error code {rc}")));
    }
    dst.truncate(rc);
    Ok(dst)
}

/// Content-defined FastCDC byte ranges `(start, end)` splitting `data` into deduplicable chunks.
pub fn fastcdc_chunk(data: &[u8]) -> Vec<(usize, usize)> {
    let total = data.len();
    if total == 0 {
        return Vec::new();
    }
    if total <= SINGLE_CHUNK_FAST_PATH {
        return vec![(0, total)];
    }

    let mut chunks = Vec::with_capacity((total / AVG_CHUNK).max(1) + 2);
    let mut start = 0usize;
    while start < total {
        let remaining = total - start;
        if remaining <= MIN_CHUNK {
            chunks.push((start, total));
            break;
        }
        let max_end = (start + MAX_CHUNK).min(total);
        let normal_end = (start + AVG_CHUNK).min(max_end);
        let mut h = 0u64;
        let warmup_start = start + MIN_CHUNK - 64;
        for &b in &data[warmup_start..start + MIN_CHUNK] {
            h = (h << 1).wrapping_add(GEAR_TABLE[b as usize]);
        }

        let mut cut = max_end;
        let mut i = start + MIN_CHUNK;
        while i < normal_end {
            h = (h << 1).wrapping_add(GEAR_TABLE[data[i] as usize]);
            if (h & MASK_S) == 0 {
                cut = i + 1;
                break;
            }
            i += 1;
        }
        if cut == max_end && i < max_end {
            while i < max_end {
                h = (h << 1).wrapping_add(GEAR_TABLE[data[i] as usize]);
                if (h & MASK_L) == 0 {
                    cut = i + 1;
                    break;
                }
                i += 1;
            }
        }
        chunks.push((start, cut));
        start = cut;
    }
    chunks
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkRef {
    pub blake3_hex: String,
    pub raw_len: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AstSymbolEntry {
    pub node_kind: String,
    pub symbol_name: String,
    pub ordinal_index: u32,
    pub raw_blake3: String,
    pub canonical_blake3: String,
}

#[derive(Clone, Debug)]
pub(crate) struct CachedFileManifest {
    pub(crate) byte_len: u64,
    pub(crate) ast_merkle_root: String,
    pub(crate) chunks: Vec<ChunkRef>,
    pub(crate) symbols: Vec<AstSymbolEntry>,
}

#[derive(Clone, Debug)]
pub(crate) struct RepoTreeFile {
    pub(crate) rel_path: String,
    pub(crate) mode: u32,
    pub(crate) file_blake3: String,
    pub(crate) lang: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymbolDeltaKind {
    Added,
    Removed,
    Modified,
    Reordered,
    FormattedOnly,
}

impl SymbolDeltaKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Added => "ADDED",
            Self::Removed => "REMOVED",
            Self::Modified => "MODIFIED",
            Self::Reordered => "REORDERED",
            Self::FormattedOnly => "FORMATTED_ONLY",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolDelta {
    pub path: String,
    pub node_kind: String,
    pub symbol_name: String,
    pub status: SymbolDeltaKind,
    pub old_ordinal: Option<u32>,
    pub new_ordinal: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiffSummary {
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    pub reordered: usize,
    pub formatted_only: usize,
}

#[derive(Clone, Debug)]
pub struct VcsDiffResult {
    pub base_op: String,
    pub target_op: String,
    pub summary: DiffSummary,
    pub deltas: Vec<SymbolDelta>,
}

#[derive(Clone, Debug)]
pub struct OperationRecord {
    pub seq: i64,
    pub op_hash: String,
    pub parent_op_hash: String,
    pub kind: String,
    pub tree_hash: String,
    pub ast_merkle_hash: String,
    pub premise_receipt_hash: String,
    pub message: String,
    pub timestamp_ns: i64,
}

#[derive(Clone, Debug)]
pub struct SnapshotResult {
    pub op: OperationRecord,
    pub file_count: usize,
    pub total_chunks: usize,
    pub new_chunks: usize,
    pub reused_chunks: usize,
    pub bytes_ingested: u64,
}

#[derive(Clone, Debug)]
pub enum CommitOutcome {
    Committed(SnapshotResult),
    Rejected(Vec<PremiseViolation>),
}

#[derive(Clone, Debug)]
pub struct RestoreResult {
    pub op: OperationRecord,
    pub restored_from: String,
    pub files_written: usize,
    pub files_removed: usize,
    pub chunks_verified: usize,
}

pub(crate) struct CachedRepoHandle {
    pub(crate) conn: Connection,
    pub(crate) db_dev: u64,
    pub(crate) db_ino: u64,
    pub(crate) manifests: HashMap<(String, String), Arc<CachedFileManifest>>,
}

/// Persistent WrightVCS state caching WAL SQLite handles and verified file manifests.
#[derive(Default)]
pub struct VcsEngine {
    repos: HashMap<PathBuf, CachedRepoHandle>,
}

impl VcsEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn init_repo(&mut self, repo_root: &Path) -> Result<OperationRecord, VcsError> {
        let root = canonical_repo_root(repo_root, true)?;
        let _ws_guard = acquire_workspace_vcs_lock(&root)?;
        let wright_fd = open_wright_dir_verified(&root, true)?;
        let _ = ensure_wright_subdir(&root, &wright_fd, &["cas"], 0o700)?;
        let _ = ensure_wright_subdir(&root, &wright_fd, &["cas", "tmp"], 0o700)?;
        let wright_dir = root.join(".wright");
        let db_path = wright_dir.join("oplog.db");
        let conn = open_oplog_db(&db_path)?;
        let db_file = open_file_at_nofollow(
            &wright_fd,
            "oplog.db",
            libc::O_RDONLY | libc::O_NONBLOCK,
            0,
        )
        .map_err(|e| VcsError::Integrity(format!("unsafe oplog.db: {e}")))?;
        let meta = db_file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 || meta.uid() != current_euid() {
            return Err(VcsError::Integrity(
                "oplog.db failed regular-file/owner/hardlink verification".into(),
            ));
        }
        let _ = db_file.set_permissions(fs::Permissions::from_mode(0o600));
        let mut handle = CachedRepoHandle {
            conn,
            db_dev: meta.dev(),
            db_ino: meta.ino(),
            manifests: HashMap::new(),
        };

        let existing: Option<OperationRecord> = latest_op(&handle.conn)?;
        let rec = if let Some(op) = existing {
            op
        } else {
            // Prevent anchor laundering: if an external anchor already exists for `root`,
            // deleting/emptying `oplog.db` and calling `init_repo` must NEVER overwrite it.
            if vcs_anchor_file_path(&root).exists() {
                return Err(VcsError::Integrity(format!(
                    "refusing init_repo on empty oplog while external VCS HEAD anchor already exists for '{}'",
                    root.display()
                )));
            }
            let empty_tree = compute_tree_hash(&[]);
            let empty_ast = compute_repo_ast_merkle(&[]);
            let ts = now_ns();
            let op_hash = compute_op_hash("", "init", &empty_tree, &empty_ast, "", "init repository");
            let tx = handle
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT INTO operations
                 (op_hash, parent_op_hash, kind, tree_hash, ast_merkle_hash, premise_receipt_hash, message, timestamp_ns)
                 VALUES (?1, '', 'init', ?2, ?3, '', 'init repository', ?4)",
                params![op_hash, empty_tree, empty_ast, ts],
            )?;
            let seq = tx.last_insert_rowid();
            tx.commit()?;
            harden_oplog_and_sidecar(&handle.conn, &wright_dir)?;
            write_vcs_head_anchor(&root, seq, &op_hash, &empty_tree)?;
            OperationRecord {
                seq,
                op_hash,
                parent_op_hash: String::new(),
                kind: "init".into(),
                tree_hash: empty_tree,
                ast_merkle_hash: empty_ast,
                premise_receipt_hash: String::new(),
                message: "init repository".into(),
                timestamp_ns: ts,
            }
        };

        self.repos.insert(root, handle);
        Ok(rec)
    }

    /// Walks EVERY operation in `oplog.db` from genesis to HEAD, recomputing each op's
    /// BLAKE3 `op_hash`, verifying `parent_op_hash` linkage, recomputing each op's `tree_hash`
    /// from the `trees` table, and verifying HEAD against the external HMAC-authenticated anchor.
    pub fn verify_history_chain(&mut self, repo_root: &Path) -> Result<usize, VcsError> {
        let (root, handle) = self.repo_handle_mut(repo_root)?;
        let mut stmt = handle.conn.prepare(
            "SELECT seq, op_hash, parent_op_hash, kind, tree_hash, ast_merkle_hash,
                    premise_receipt_hash, message, timestamp_ns
             FROM operations ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], row_to_op)?;
        let mut ops = Vec::new();
        for r in rows {
            ops.push(r?);
        }
        drop(stmt);
        if ops.is_empty() {
            return Err(VcsError::Integrity("oplog contains zero operations".into()));
        }
        let mut seen_ops: BTreeSet<String> = BTreeSet::new();
        for (idx, op) in ops.iter().enumerate() {
            if idx == 0 {
                if !op.parent_op_hash.is_empty() {
                    return Err(VcsError::Integrity(format!(
                        "genesis op seq={} has non-empty parent '{}'",
                        op.seq, op.parent_op_hash
                    )));
                }
            } else if op.parent_op_hash.is_empty() || !seen_ops.contains(&op.parent_op_hash) {
                return Err(VcsError::Integrity(format!(
                    "op seq={} ({}) references missing/empty/non-ancestor parent '{}'",
                    op.seq, op.op_hash, op.parent_op_hash
                )));
            }
            let expect_op = compute_op_hash(
                &op.parent_op_hash,
                &op.kind,
                &op.tree_hash,
                &op.ast_merkle_hash,
                &op.premise_receipt_hash,
                &op.message,
            );
            if expect_op != op.op_hash {
                return Err(VcsError::Integrity(format!(
                    "op hash mismatch at seq={}: stored={} recomputed={expect_op}",
                    op.seq, op.op_hash
                )));
            }
            let tree_files = load_tree_files(&handle.conn, &op.tree_hash)?;
            let expect_tree = compute_tree_hash(&tree_files);
            if expect_tree != op.tree_hash {
                return Err(VcsError::Integrity(format!(
                    "tree hash mismatch at seq={} ({}): stored={} recomputed={expect_tree}",
                    op.seq, op.op_hash, op.tree_hash
                )));
            }
            seen_ops.insert(op.op_hash.clone());
        }
        if let Some(head) = ops.last() {
            verify_vcs_head_anchor(
                &root,
                head.seq,
                &head.op_hash,
                &head.tree_hash,
                &head.parent_op_hash,
            )?;
            verify_oplog_ecc_sidecar(&handle.conn, &root.join(".wright"))?;
        }
        Ok(ops.len())
    }

    /// Explicit Tier 3 migration / ECC-repair command for repositories whose `oplog.db`
    /// predates external HEAD anchors or has a stale ECC sidecar.
    ///
    /// First verifies EVERY op-hash, parent link, and tree-hash internally, AND if an external
    /// HEAD anchor already exists on disk, verifies that the oplog HEAD matches that anchor
    /// (refusing to launder a forged/tampered op into a trusted anchor). Only creates a brand-new
    /// anchor when none exists yet (legacy migration) or refreshes an already-verified anchor/ECC.
    pub fn reanchor_repo(&mut self, repo_root: &Path) -> Result<OperationRecord, VcsError> {
        self.reanchor_repo_inner(repo_root, false)
    }

    /// Break-glass local-CLI-only re-anchor that intentionally replaces an existing mismatched
    /// external anchor after full internal chain verification. Never exposed over default RPC.
    pub fn reanchor_repo_force_break_glass(
        &mut self,
        repo_root: &Path,
    ) -> Result<OperationRecord, VcsError> {
        self.reanchor_repo_inner(repo_root, true)
    }

    fn reanchor_repo_inner(
        &mut self,
        repo_root: &Path,
        allow_overwrite_existing_anchor: bool,
    ) -> Result<OperationRecord, VcsError> {
        let root_canon = canonical_repo_root(repo_root, false)?;
        let _ws_guard = acquire_workspace_vcs_lock(&root_canon)?;
        let (root, handle) = self.repo_handle_mut(&root_canon)?;
        let mut stmt = handle.conn.prepare(
            "SELECT seq, op_hash, parent_op_hash, kind, tree_hash, ast_merkle_hash,
                    premise_receipt_hash, message, timestamp_ns
             FROM operations ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(OperationRecord {
                seq: r.get(0)?,
                op_hash: r.get(1)?,
                parent_op_hash: r.get(2)?,
                kind: r.get(3)?,
                tree_hash: r.get(4)?,
                ast_merkle_hash: r.get(5)?,
                premise_receipt_hash: r.get(6)?,
                message: r.get(7)?,
                timestamp_ns: r.get(8)?,
            })
        })?;
        let mut ops = Vec::new();
        for row in rows {
            ops.push(row?);
        }
        drop(stmt);
        let mut seen_ops = std::collections::HashSet::with_capacity(ops.len());
        for (idx, op) in ops.iter().enumerate() {
            if idx == 0 {
                if !op.parent_op_hash.is_empty() {
                    return Err(VcsError::Integrity(format!(
                        "genesis op seq={} has non-empty parent '{}'",
                        op.seq, op.parent_op_hash
                    )));
                }
            } else if op.parent_op_hash.is_empty() || !seen_ops.contains(&op.parent_op_hash) {
                return Err(VcsError::Integrity(format!(
                    "op seq={} ({}) references missing/empty/non-ancestor parent '{}'",
                    op.seq, op.op_hash, op.parent_op_hash
                )));
            }
            let expect_op = compute_op_hash(
                &op.parent_op_hash,
                &op.kind,
                &op.tree_hash,
                &op.ast_merkle_hash,
                &op.premise_receipt_hash,
                &op.message,
            );
            if expect_op != op.op_hash {
                return Err(VcsError::Integrity(format!(
                    "cannot reanchor corrupt oplog: op hash mismatch at seq={}",
                    op.seq
                )));
            }
            let tree_files = load_tree_files(&handle.conn, &op.tree_hash)?;
            let expect_tree = compute_tree_hash(&tree_files);
            if expect_tree != op.tree_hash {
                return Err(VcsError::Integrity(format!(
                    "cannot reanchor corrupt oplog: tree hash mismatch at seq={}",
                    op.seq
                )));
            }
            seen_ops.insert(op.op_hash.clone());
        }
        let Some(head) = ops.pop() else {
            return Err(VcsError::InvalidRepo("oplog has no operations to anchor".into()));
        };
        if !allow_overwrite_existing_anchor && vcs_anchor_file_path(&root).exists() {
            verify_vcs_head_anchor(
                &root,
                head.seq,
                &head.op_hash,
                &head.tree_hash,
                &head.parent_op_hash,
            )?;
        }
        let wright_dir = root.join(".wright");
        harden_oplog_and_sidecar(&handle.conn, &wright_dir)?;
        write_vcs_head_anchor(&root, head.seq, &head.op_hash, &head.tree_hash)?;
        Ok(head)
    }

    pub(crate) fn repo_handle_mut(&mut self, repo_root: &Path) -> Result<(PathBuf, &mut CachedRepoHandle), VcsError> {
        let root = canonical_repo_root(repo_root, false)?;
        let wright_fd = open_wright_dir_verified(&root, false)?;
        for subdir in ["cas", "ecc"] {
            match open_existing_child_dir(&wright_fd, subdir, true) {
                Ok(_) => {}
                Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(VcsError::Integrity(format!(
                        "unsafe .wright/{subdir} directory: {e}"
                    )));
                }
            }
        }
        let db_path = root.join(".wright/oplog.db");
        let db_file = match open_file_at_nofollow(
            &wright_fd,
            "oplog.db",
            libc::O_RDONLY | libc::O_NONBLOCK,
            0,
        ) {
            Ok(f) => f,
            Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(VcsError::NotInitialized(root.to_string_lossy().into_owned()));
            }
            Err(e) => {
                return Err(VcsError::Integrity(format!("unsafe oplog.db: {e}")));
            }
        };
        let meta = db_file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 || meta.uid() != current_euid() {
            return Err(VcsError::Integrity(
                "oplog.db failed regular-file/owner/hardlink verification".into(),
            ));
        }
        drop(db_file);
        let dev = meta.dev();
        let ino = meta.ino();
        let needs_open = match self.repos.get(&root) {
            Some(h) => h.db_dev != dev || h.db_ino != ino,
            None => true,
        };
        if needs_open {
            let conn = open_oplog_db(&db_path)?;
            if self.repos.len() >= 16 {
                self.repos.clear();
            }
            self.repos.insert(
                root.clone(),
                CachedRepoHandle {
                    conn,
                    db_dev: dev,
                    db_ino: ino,
                    manifests: HashMap::new(),
                },
            );
        }
        let handle = self.repos.get_mut(&root).expect("inserted");
        Ok((root, handle))
    }

    pub fn snapshot(
        &mut self,
        repo_root: &Path,
        note: &str,
        parser: &mut UniversalParser,
    ) -> Result<SnapshotResult, VcsError> {
        let root = canonical_repo_root(repo_root, false)?;
        let _ws_guard = acquire_workspace_vcs_lock(&root)?;
        self.record_tree_op(repo_root, "snapshot", "", note, parser, None)
    }

    pub fn commit(
        &mut self,
        repo_root: &Path,
        message: &str,
        rules: &[PremiseRule],
        rules_sha256_hex: &str,
        parser: &mut UniversalParser,
    ) -> Result<CommitOutcome, VcsError> {
        let canon_root = canonical_repo_root(repo_root, false)?;
        let _ws_guard = acquire_workspace_vcs_lock(&canon_root)?;
        let (root, handle) = self.repo_handle_mut(repo_root)?;
        // Verify existing external HEAD anchor BEFORE appending so forged ops cannot be laundered.
        let _verified_head = verify_current_head_against_anchor(&root, &handle.conn)?;
        let wright_dir = root.join(".wright");
        let workdir_files = collect_workspace_files(&root)?;

        // Read all current files safely in memory first so failed Premise writes ZERO rows/chunks.
        let mut live_entries: Vec<(String, u32, Vec<u8>, String, String)> =
            Vec::with_capacity(workdir_files.len());
        for (rel_path, abs_path, mode) in &workdir_files {
            let bytes = read_file_safe(abs_path)?;
            let f_hash = blake3_hex(&bytes);
            let lang = detect_language(Path::new(rel_path), &bytes);
            live_entries.push((rel_path.clone(), *mode, bytes, f_hash, lang));
        }

        // Diff against latest committed tree (or empty tree if none exists).
        let base_commit = latest_op_of_kind(&handle.conn, "commit")?;
        let base_files: BTreeMap<String, RepoTreeFile> = match base_commit {
            Some(ref op) => load_tree_files(&handle.conn, &op.tree_hash)?
                .into_iter()
                .map(|f| (f.rel_path.clone(), f))
                .collect(),
            None => BTreeMap::new(),
        };

        let mut live_map: BTreeMap<&str, (&Vec<u8>, &str)> = BTreeMap::new();
        for (rel, _, bytes, f_hash, _) in &live_entries {
            live_map.insert(rel.as_str(), (bytes, f_hash.as_str()));
        }

        let mut changed_paths: Vec<String> = Vec::new();
        for (rel, _, _, f_hash, _) in &live_entries {
            match base_files.get(rel.as_str()) {
                Some(b) if b.file_blake3 == *f_hash => {}
                _ => changed_paths.push(rel.clone()),
            }
        }
        for rel in base_files.keys() {
            if !live_map.contains_key(rel.as_str()) {
                changed_paths.push(rel.clone());
            }
        }
        let changed_count = changed_paths.len();

        let mut pending_checks: Vec<(String, String, String)> = Vec::with_capacity(changed_count);
        let mut net_lines = 0usize;
        for rel in &changed_paths {
            let before_bytes = match base_files.get(rel.as_str()) {
                Some(bf) => reconstruct_file_from_cas(&handle.conn, &wright_dir, &bf.file_blake3, &bf.lang)?.0,
                None => Vec::new(),
            };
            let after_bytes: &[u8] = live_map.get(rel.as_str()).map(|v| v.0.as_slice()).unwrap_or(&[]);
            let before_str = String::from_utf8_lossy(&before_bytes).into_owned();
            let after_str = String::from_utf8_lossy(after_bytes).into_owned();
            net_lines += before_str.lines().count().abs_diff(after_str.lines().count());
            pending_checks.push((rel.clone(), before_str, after_str));
        }

        let mut all_violations = Vec::new();
        for (rel, before_str, after_str) in &pending_checks {
            if let Err(vs) = validate_patch_with_rules(
                rules,
                Some(rel.as_str()),
                before_str,
                after_str,
                Some(changed_count),
                Some(net_lines),
            ) {
                all_violations.extend(vs);
            }
        }
        if !all_violations.is_empty() {
            return Ok(CommitOutcome::Rejected(all_violations));
        }

        // Commit the EXACT pre-validated `live_entries` snapshot (eliminates disk rescan TOCTOU).
        let res = self.record_tree_op(
            repo_root,
            "commit",
            rules_sha256_hex,
            message,
            parser,
            Some(&live_entries),
        )?;
        Ok(CommitOutcome::Committed(res))
    }

    pub fn log(&mut self, repo_root: &Path, limit: usize) -> Result<Vec<OperationRecord>, VcsError> {
        let (_, handle) = self.repo_handle_mut(repo_root)?;
        let cap = limit.clamp(1, 500) as i64;
        let mut stmt = handle.conn.prepare(
            "SELECT seq, op_hash, parent_op_hash, kind, tree_hash, ast_merkle_hash,
                    premise_receipt_hash, message, timestamp_ns
             FROM operations ORDER BY seq DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![cap], row_to_op)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn diff(
        &mut self,
        repo_root: &Path,
        from_op: Option<&str>,
        to_op: Option<&str>,
        parser: &mut UniversalParser,
    ) -> Result<VcsDiffResult, VcsError> {
        let (root, handle) = self.repo_handle_mut(repo_root)?;

        let (base_label, base_map) = match from_op {
            Some("EMPTY") | Some("") => ("EMPTY".to_string(), BTreeMap::new()),
            Some(sel) => {
                let op = resolve_op(&handle.conn, sel)?;
                let m = load_tree_with_symbols(handle, &op.tree_hash)?;
                (op.op_hash, m)
            }
            None => match latest_op(&handle.conn)? {
                Some(op) => {
                    let m = load_tree_with_symbols(handle, &op.tree_hash)?;
                    (op.op_hash, m)
                }
                None => ("EMPTY".to_string(), BTreeMap::new()),
            },
        };

        let (target_label, target_map) = match to_op {
            None | Some("") | Some("WORKDIR") | Some("workdir") => {
                let work = scan_workdir_transient(&root, parser)?;
                ("WORKDIR".to_string(), work)
            }
            Some(sel) => {
                let op = resolve_op(&handle.conn, sel)?;
                let m = load_tree_with_symbols(handle, &op.tree_hash)?;
                (op.op_hash, m)
            }
        };

        let mut all_paths: BTreeSet<&str> = BTreeSet::new();
        for p in base_map.keys() {
            all_paths.insert(p.as_str());
        }
        for p in target_map.keys() {
            all_paths.insert(p.as_str());
        }

        let mut deltas = Vec::new();
        let mut summary = DiffSummary::default();

        for path in all_paths {
            match (base_map.get(path), target_map.get(path)) {
                (None, Some(tf)) => {
                    for sym in &tf.symbols {
                        summary.added += 1;
                        deltas.push(SymbolDelta {
                            path: path.to_string(),
                            node_kind: sym.node_kind.clone(),
                            symbol_name: sym.symbol_name.clone(),
                            status: SymbolDeltaKind::Added,
                            old_ordinal: None,
                            new_ordinal: Some(sym.ordinal_index),
                        });
                    }
                }
                (Some(bf), None) => {
                    for sym in &bf.symbols {
                        summary.removed += 1;
                        deltas.push(SymbolDelta {
                            path: path.to_string(),
                            node_kind: sym.node_kind.clone(),
                            symbol_name: sym.symbol_name.clone(),
                            status: SymbolDeltaKind::Removed,
                            old_ordinal: Some(sym.ordinal_index),
                            new_ordinal: None,
                        });
                    }
                }
                (Some(bf), Some(tf)) => {
                    if bf.file_blake3 == tf.file_blake3 && bf.lang == tf.lang {
                        continue;
                    }
                    diff_symbol_lists(path, &bf.symbols, &tf.symbols, &mut deltas, &mut summary);
                }
                (None, None) => {}
            }
        }

        Ok(VcsDiffResult {
            base_op: base_label,
            target_op: target_label,
            summary,
            deltas,
        })
    }

    pub fn restore(&mut self, repo_root: &Path, target_op: &str) -> Result<RestoreResult, VcsError> {
        let canon_root = canonical_repo_root(repo_root, false)?;
        let _ws_guard = acquire_workspace_vcs_lock(&canon_root)?;
        // Fail closed if oplog history chain, tree hashes, or external HEAD anchor were tampered.
        self.verify_history_chain(&canon_root)?;

        let (root, handle) = self.repo_handle_mut(&canon_root)?;
        let root_fd = open_dir_path_nofollow(&root)?;
        let wright_fd = open_wright_dir_verified(&root, false)?;
        let cas_fd = open_or_create_child_dir(&wright_fd, "cas", 0o700, true)?;
        let tmp_fd = open_or_create_child_dir(&cas_fd, "tmp", 0o700, true)?;
        for priv_fd in [&cas_fd, &tmp_fd] {
            let pm = priv_fd.metadata()?;
            if !pm.is_dir() || pm.uid() != current_euid() || (pm.mode() & 0o077) != 0 {
                return Err(VcsError::Integrity(
                    "restore CAS/tmp directory failed owner/mode verification".into(),
                ));
            }
        }
        let wright_dir = root.join(".wright");

        let target = resolve_op(&handle.conn, target_op)?;
        let target_files = load_tree_files(&handle.conn, &target.tree_hash)?;
        let head = latest_op(&handle.conn)?;
        let parent_hash = head.as_ref().map(|h| h.op_hash.clone()).unwrap_or_default();

        // Phase 1: Confine every destination path AND decompress + BLAKE3-verify EVERY file in memory!
        let mut materialized: Vec<(String, u32, Vec<u8>)> = Vec::with_capacity(target_files.len());
        let mut chunks_verified = 0usize;
        for tf in &target_files {
            let _validated = resolve_confined_vcs_dest(&root, &tf.rel_path)?;
            let (bytes, chunk_cnt) =
                reconstruct_file_from_cas(&handle.conn, &wright_dir, &tf.file_blake3, &tf.lang)?;
            chunks_verified += chunk_cnt;
            materialized.push((tf.rel_path.clone(), tf.mode, bytes));
        }

        #[cfg(test)]
        TEST_RESTORE_BEFORE_PHASE2.with(|slot| {
            if let Some(f) = slot.borrow_mut().take() {
                f();
            }
        });

        // Phase 2: dirfd-relative atomic write-temp + fd fchmod + renameat for target files.
        let mut target_set: HashMap<&str, ()> = HashMap::with_capacity(materialized.len());
        for (rel_path, mode, bytes) in &materialized {
            target_set.insert(rel_path.as_str(), ());
            let rel_path_obj = Path::new(rel_path);
            let rel_parent = rel_path_obj.parent().unwrap_or_else(|| Path::new(""));
            let dest_name = rel_path_obj
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| {
                    VcsError::Integrity(format!("invalid restore target name: '{rel_path}'"))
                })?;
            let parent_fd = open_workspace_parent_dir_fd(&root_fd, rel_parent, true)?;
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!("restore_{}_{}.tmp", std::process::id(), seq);
            let perm_mode = if (*mode & 0o777) == 0 {
                0o644
            } else {
                *mode & 0o777
            };
            materialize_restore_file_dirfd(
                &tmp_fd,
                &parent_fd,
                &tmp_name,
                dest_name,
                bytes,
                perm_mode,
            )?;
        }

        // Phase 3: Remove extra tracked/untracked workspace files absent in `target_op`.
        let current_files = collect_workspace_files(&root)?;
        #[cfg(test)]
        TEST_RESTORE_BEFORE_PHASE3.with(|slot| {
            if let Some(f) = slot.borrow_mut().take() {
                f();
            }
        });
        let mut files_removed = 0usize;
        for (rel_path, _abs_path, _) in current_files {
            if !target_set.contains_key(rel_path.as_str()) {
                unlink_confined_workspace_file(&root_fd, &rel_path)?;
                files_removed += 1;
            }
        }

        // Phase 4: Append non-destructive `restore` op node.
        let msg = format!("restore {}", target.op_hash);
        let ts = now_ns();
        let new_op_hash = compute_op_hash(
            &parent_hash,
            "restore",
            &target.tree_hash,
            &target.ast_merkle_hash,
            &target.premise_receipt_hash,
            &msg,
        );
        let tx = handle
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO operations
             (op_hash, parent_op_hash, kind, tree_hash, ast_merkle_hash, premise_receipt_hash, message, timestamp_ns)
             VALUES (?1, ?2, 'restore', ?3, ?4, ?5, ?6, ?7)",
            params![
                new_op_hash,
                parent_hash,
                target.tree_hash,
                target.ast_merkle_hash,
                target.premise_receipt_hash,
                msg,
                ts
            ],
        )?;
        let seq = tx.last_insert_rowid();
        stage_vcs_head_anchor_pending(&root, seq, &new_op_hash, &target.tree_hash, &parent_hash)?;
        tx.commit()?;
        harden_oplog_and_sidecar(&handle.conn, &wright_dir)?;
        write_vcs_head_anchor(&root, seq, &new_op_hash, &target.tree_hash)?;

        Ok(RestoreResult {
            op: OperationRecord {
                seq,
                op_hash: new_op_hash,
                parent_op_hash: parent_hash,
                kind: "restore".into(),
                tree_hash: target.tree_hash,
                ast_merkle_hash: target.ast_merkle_hash,
                premise_receipt_hash: target.premise_receipt_hash,
                message: msg,
                timestamp_ns: ts,
            },
            restored_from: target.op_hash,
            files_written: materialized.len(),
            files_removed,
            chunks_verified,
        })
    }

    fn record_tree_op(
        &mut self,
        repo_root: &Path,
        kind: &str,
        rules_sha256_hex: &str,
        message: &str,
        parser: &mut UniversalParser,
        pre_scanned: Option<&[(String, u32, Vec<u8>, String, String)]>,
    ) -> Result<SnapshotResult, VcsError> {
        let (root, handle) = self.repo_handle_mut(repo_root)?;
        // Verify existing external HEAD anchor BEFORE appending so forged ops cannot be laundered.
        let _verified_head = verify_current_head_against_anchor(&root, &handle.conn)?;
        let wright_fd = open_wright_dir_verified(&root, false)?;
        let _ = ensure_wright_subdir(&root, &wright_fd, &["cas"], 0o700)?;
        let _ = ensure_wright_subdir(&root, &wright_fd, &["cas", "tmp"], 0o700)?;
        let wright_dir = root.join(".wright");
        let cas_dir = wright_dir.join("cas");

        let owned_scanned: Vec<(String, u32, Vec<u8>, String, String)>;
        let entries_slice: &[(String, u32, Vec<u8>, String, String)] = match pre_scanned {
            Some(s) => s,
            None => {
                let files = collect_workspace_files(&root)?;
                let mut tmp = Vec::with_capacity(files.len());
                for (rel_path, abs_path, mode) in &files {
                    let bytes = read_file_safe(abs_path)?;
                    let file_hash = blake3_hex(&bytes);
                    let lang = detect_language(Path::new(rel_path), &bytes);
                    tmp.push((rel_path.clone(), *mode, bytes, file_hash, lang));
                }
                owned_scanned = tmp;
                &owned_scanned
            }
        };

        let mut tree_files: Vec<RepoTreeFile> = Vec::with_capacity(entries_slice.len());
        let mut ast_roots: Vec<(String, String)> = Vec::with_capacity(entries_slice.len());
        let mut new_manifests: Vec<(String, String, Arc<CachedFileManifest>)> = Vec::new();
        let mut total_chunks = 0usize;
        let mut new_chunks = 0usize;
        let mut reused_chunks = 0usize;
        let mut bytes_ingested = 0u64;

        for (rel_path, mode, bytes, file_hash, lang) in entries_slice {
            bytes_ingested += bytes.len() as u64;
            let file_hash = file_hash.clone();
            let lang = lang.clone();
            let mkey = (file_hash.clone(), lang.clone());

            let manifest = if let Some(cached) = handle.manifests.get(&mkey) {
                total_chunks += cached.chunks.len();
                reused_chunks += cached.chunks.len();
                Arc::clone(cached)
            } else if let Some(from_db) = load_manifest_from_db(&handle.conn, &file_hash, &lang)? {
                total_chunks += from_db.chunks.len();
                reused_chunks += from_db.chunks.len();
                let arc = Arc::new(from_db);
                handle.manifests.insert(mkey.clone(), Arc::clone(&arc));
                arc
            } else {
                let ranges = fastcdc_chunk(&bytes);
                let mut chunk_refs = Vec::with_capacity(ranges.len());
                for (st, en) in ranges {
                    let slice = &bytes[st..en];
                    let ch_hex = blake3_hex(slice);
                    let wrote = write_cas_chunk(&cas_dir, &ch_hex, slice)?;
                    total_chunks += 1;
                    if wrote {
                        new_chunks += 1;
                    } else {
                        reused_chunks += 1;
                    }
                    chunk_refs.push(ChunkRef {
                        blake3_hex: ch_hex,
                        raw_len: slice.len() as u64,
                    });
                }
                let (ast_root, symbols) = extract_merkle_symbols(parser, Path::new(rel_path), &lang, &bytes);
                let built = Arc::new(CachedFileManifest {
                    byte_len: bytes.len() as u64,
                    ast_merkle_root: ast_root,
                    chunks: chunk_refs,
                    symbols,
                });
                handle.manifests.insert(mkey.clone(), Arc::clone(&built));
                new_manifests.push((file_hash.clone(), lang.clone(), Arc::clone(&built)));
                built
            };

            ast_roots.push((rel_path.clone(), manifest.ast_merkle_root.clone()));
            tree_files.push(RepoTreeFile {
                rel_path: rel_path.clone(),
                mode: *mode,
                file_blake3: file_hash,
                lang,
            });
        }

        let tree_hash = compute_tree_hash(&tree_files);
        let ast_merkle_hash = compute_repo_ast_merkle(&ast_roots);
        let parent_hash = latest_op(&handle.conn)?
            .map(|o| o.op_hash)
            .unwrap_or_default();

        let premise_receipt_hash = if kind == "commit" {
            hex_32(&blake3_hash_parts(&[
                rules_sha256_hex.as_bytes(),
                b"PASS",
                tree_hash.as_bytes(),
                ast_merkle_hash.as_bytes(),
            ]))
        } else {
            String::new()
        };
        let op_hash = compute_op_hash(
            &parent_hash,
            kind,
            &tree_hash,
            &ast_merkle_hash,
            &premise_receipt_hash,
            message,
        );
        let ts = now_ns();

        let tx = handle
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (fhash, lang, mf) in &new_manifests {
            let chunks_blob = encode_chunks_blob(&mf.chunks);
            let symbols_blob = encode_symbols_blob(&mf.symbols);
            tx.execute(
                "INSERT OR IGNORE INTO file_manifests
                 (file_blake3, lang, byte_len, ast_merkle_root, chunks_blob, symbols_blob)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    fhash,
                    lang,
                    mf.byte_len as i64,
                    mf.ast_merkle_root,
                    chunks_blob,
                    symbols_blob
                ],
            )?;
        }
        let tree_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM trees WHERE tree_hash = ?1 LIMIT 1",
                params![tree_hash],
                |r| r.get(0),
            )
            .optional()?;
        if tree_exists.is_none() {
            for tf in &tree_files {
                tx.execute(
                    "INSERT INTO trees (tree_hash, rel_path, mode, file_blake3, lang)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![tree_hash, tf.rel_path, tf.mode as i64, tf.file_blake3, tf.lang],
                )?;
            }
        }
        tx.execute(
            "INSERT INTO operations
             (op_hash, parent_op_hash, kind, tree_hash, ast_merkle_hash, premise_receipt_hash, message, timestamp_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                op_hash,
                parent_hash,
                kind,
                tree_hash,
                ast_merkle_hash,
                premise_receipt_hash,
                message,
                ts
            ],
        )?;
        let seq = tx.last_insert_rowid();
        // 2PC Step 1: persist MAC-signed pending anchor intent before SQLite commit.
        stage_vcs_head_anchor_pending(&root, seq, &op_hash, &tree_hash, &parent_hash)?;
        tx.commit()?;
        harden_oplog_and_sidecar(&handle.conn, &wright_dir)?;
        write_vcs_head_anchor(&root, seq, &op_hash, &tree_hash)?;

        Ok(SnapshotResult {
            op: OperationRecord {
                seq,
                op_hash,
                parent_op_hash: parent_hash,
                kind: kind.to_string(),
                tree_hash,
                ast_merkle_hash,
                premise_receipt_hash,
                message: message.to_string(),
                timestamp_ns: ts,
            },
            file_count: tree_files.len(),
            total_chunks,
            new_chunks,
            reused_chunks,
            bytes_ingested,
        })
    }
}

fn canonical_repo_root(repo_root: &Path, create_if_missing: bool) -> Result<PathBuf, VcsError> {
    if create_if_missing && !repo_root.exists() {
        fs::create_dir_all(repo_root)?;
    }
    let canon = fs::canonicalize(repo_root)?;
    if !canon.is_dir() {
        return Err(VcsError::InvalidRepo(format!(
            "{} is not a directory",
            canon.display()
        )));
    }
    if crate::workspace_scan::is_unbounded_workspace_root(&canon) {
        return Err(VcsError::InvalidRepo(format!(
            "unbounded workspace root rejected: {}",
            canon.display()
        )));
    }
    Ok(canon)
}

fn open_oplog_db(db_path: &Path) -> Result<Connection, VcsError> {
    match fs::symlink_metadata(db_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(VcsError::Integrity(format!(
                    "unsafe oplog.db target: {}",
                    db_path.display()
                )));
            }
            if meta.nlink() != 1 || meta.uid() != current_euid() {
                return Err(VcsError::Integrity(
                    "oplog.db failed regular-file/owner/hardlink verification".into(),
                ));
            }
            // Probe with O_NOFOLLOW|O_NONBLOCK so FIFOs/symlinks never reach SQLite.
            let probe = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(db_path)
                .map_err(|e| VcsError::Integrity(format!("unsafe oplog.db open: {e}")))?;
            let pmeta = probe.metadata()?;
            if !pmeta.is_file() {
                return Err(VcsError::Integrity(
                    "oplog.db is not a regular file".into(),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let after_meta = fs::symlink_metadata(db_path)
        .map_err(|e| VcsError::Integrity(format!("oplog.db stat failed: {e}")))?;
    if after_meta.file_type().is_symlink()
        || !after_meta.is_file()
        || after_meta.nlink() != 1
        || after_meta.uid() != current_euid()
    {
        return Err(VcsError::Integrity(
            "oplog.db failed post-open regular-file/owner/hardlink verification".into(),
        ));
    }
    conn.busy_timeout(Duration::from_millis(3000))?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=FULL;
         CREATE TABLE IF NOT EXISTS operations (
             seq INTEGER PRIMARY KEY AUTOINCREMENT,
             op_hash TEXT UNIQUE NOT NULL,
             parent_op_hash TEXT NOT NULL,
             kind TEXT NOT NULL,
             tree_hash TEXT NOT NULL,
             ast_merkle_hash TEXT NOT NULL,
             premise_receipt_hash TEXT NOT NULL,
             message TEXT NOT NULL,
             timestamp_ns INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS file_manifests (
             file_blake3 TEXT NOT NULL,
             lang TEXT NOT NULL,
             byte_len INTEGER NOT NULL,
             ast_merkle_root TEXT NOT NULL,
             chunks_blob BLOB NOT NULL,
             symbols_blob BLOB NOT NULL,
             PRIMARY KEY (file_blake3, lang)
         );
         CREATE TABLE IF NOT EXISTS trees (
             tree_hash TEXT NOT NULL,
             rel_path TEXT NOT NULL,
             mode INTEGER NOT NULL,
             file_blake3 TEXT NOT NULL,
             lang TEXT NOT NULL,
             PRIMARY KEY (tree_hash, rel_path)
         );
         CREATE INDEX IF NOT EXISTS idx_ops_kind_seq ON operations(kind, seq DESC);",
    )?;
    let qc: String = conn.query_row("PRAGMA quick_check;", [], |r| r.get(0))?;
    if !qc.eq_ignore_ascii_case("ok") {
        return Err(VcsError::InvalidRepo(format!("oplog SQLite quick_check failed: {qc}")));
    }
    Ok(conn)
}

pub(crate) fn read_file_safe(path: &Path) -> Result<Vec<u8>, VcsError> {
    let cap = crate::ffi_arena::DEFAULT_BOUNDED_OPEN_BYTES;
    let (buf, full_len, truncated) = read_regular_file_nofollow_bounded(path, cap)
        .map_err(|e| VcsError::InvalidRepo(format!("bounded read failed for {}: {e}", path.display())))?;
    if truncated || full_len > cap as u64 {
        return Err(VcsError::InvalidRepo(format!(
            "file exceeds {} byte bounded-read cap: {}",
            cap,
            path.display()
        )));
    }
    Ok(buf)
}

/// Reads one CAS chunk via dirfd-relative `openat(O_NOFOLLOW)` so symlinked shard
/// directories or chunk files cannot escape `.wright/cas`.
fn read_cas_chunk_bytes(wright_dir: &Path, hex_hash: &str) -> Result<Vec<u8>, VcsError> {
    if hex_hash.len() < 2 || !hex_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VcsError::InvalidRepo(format!(
            "invalid CAS chunk hash rejected: '{hex_hash}'"
        )));
    }
    let cas_dir = wright_dir.join("cas");
    let cas_fd = open_dir_path_nofollow(&cas_dir)
        .map_err(|e| VcsError::InvalidRepo(format!("CAS directory unsafe: {e}")))?;
    let shard_fd = open_existing_child_dir(&cas_fd, &hex_hash[..2], true)
        .map_err(|e| VcsError::InvalidRepo(format!("CAS shard directory unsafe: {e}")))?;
    let file_name = format!("{hex_hash}.zst");
    let mut file = open_file_at_nofollow(
        &shard_fd,
        &file_name,
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    )
    .map_err(|e| {
        VcsError::InvalidRepo(format!("bounded read failed for {file_name}: {e}"))
    })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(VcsError::InvalidRepo(
            "CAS chunk is not a regular file".into(),
        ));
    }
    if meta.uid() != current_euid() || meta.nlink() != 1 || !is_safe_regular_file_mode(meta.mode())
    {
        return Err(VcsError::InvalidRepo(
            "CAS chunk failed owner/hardlink/mode verification".into(),
        ));
    }
    let cap = crate::ffi_arena::DEFAULT_BOUNDED_OPEN_BYTES;
    if meta.len() > cap as u64 {
        return Err(VcsError::InvalidRepo(format!(
            "CAS chunk exceeds {cap} byte bounded-read cap"
        )));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    let mut limited = (&mut file).take(cap as u64 + 1);
    limited.read_to_end(&mut buf)?;
    if buf.len() > cap {
        return Err(VcsError::InvalidRepo(format!(
            "CAS chunk grew past {cap} byte bounded-read cap"
        )));
    }
    Ok(buf)
}

fn validate_cas_chunk_dirs(wright_dir: &Path, hex_hash: &str) -> Result<(), VcsError> {
    if hex_hash.len() < 2 || !hex_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VcsError::Integrity(format!(
            "invalid CAS chunk hash rejected: '{hex_hash}'"
        )));
    }
    let wright_fd = open_dir_path_nofollow(wright_dir)?;
    let cas_fd = match open_existing_child_dir(&wright_fd, "cas", true) {
        Ok(f) => f,
        Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(VcsError::Integrity(
                "unsafe/missing .wright/cas directory".into(),
            ));
        }
        Err(e) => {
            return Err(VcsError::Integrity(format!(
                "unsafe .wright/cas directory: {e}"
            )));
        }
    };
    match open_existing_child_dir(&cas_fd, &hex_hash[..2], true) {
        Ok(_) => {}
        Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(VcsError::Integrity(format!(
                "unsafe .wright/cas/{} shard directory: {e}",
                &hex_hash[..2]
            )));
        }
    }
    match open_existing_child_dir(&wright_fd, "ecc", true) {
        Ok(_) => {}
        Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(VcsError::Integrity(format!(
                "unsafe .wright/ecc directory: {e}"
            )));
        }
    }
    Ok(())
}

pub fn collect_workspace_files(root: &Path) -> Result<Vec<(String, PathBuf, u32)>, VcsError> {
    collect_workspace_files_cancellable(root, None)
}

pub(crate) fn collect_workspace_files_cancellable(
    root: &Path,
    cancel_flag: Option<&AtomicBool>,
) -> Result<Vec<(String, PathBuf, u32)>, VcsError> {
    let outcome = crate::workspace_scan::scan_workspace(
        root,
        &crate::workspace_scan::ScanLimits::default(),
        cancel_flag,
    )
    .map_err(VcsError::InvalidRepo)?;
    Ok(outcome
        .files
        .into_iter()
        .filter(|f| !is_protected_workspace_path(Path::new(&f.rel_path), false))
        .map(|f| (f.rel_path, f.abs_path, f.mode))
        .collect())
}

pub(crate) fn renameat_nofollow(
    from_dir: &fs::File,
    from_name: &str,
    to_dir: &fs::File,
    to_name: &str,
) -> std::io::Result<()> {
    let c_from = CString::new(from_name)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in source name"))?;
    let c_to = CString::new(to_name)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in dest name"))?;
    // SAFETY: both directory fds are valid open descriptors and both names are valid
    // NUL-terminated C strings; `renameat` does not follow symlinks on either final component.
    let rc = unsafe {
        libc::renameat(
            from_dir.as_raw_fd(),
            c_from.as_ptr(),
            to_dir.as_raw_fd(),
            c_to.as_ptr(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub(crate) fn unlinkat_quiet(dir: &fs::File, name: &str) {
    if let Ok(c_name) = CString::new(name) {
        // SAFETY: `dir` is a valid directory fd and `c_name` is a valid NUL-terminated string;
        // failure is intentionally ignored during temp-file cleanup.
        unsafe {
            libc::unlinkat(dir.as_raw_fd(), c_name.as_ptr(), 0);
        }
    }
}

pub(crate) fn write_cas_chunk(cas_dir: &Path, hex_hash: &str, data: &[u8]) -> Result<bool, VcsError> {
    if hex_hash.len() < 2 || !hex_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VcsError::Integrity(format!(
            "invalid CAS chunk hash rejected: '{hex_hash}'"
        )));
    }
    let cas_fd = open_dir_path_nofollow(cas_dir)?;
    let cas_meta = cas_fd.metadata()?;
    if !cas_meta.is_dir() || cas_meta.uid() != current_euid() {
        return Err(VcsError::Integrity(format!(
            "unsafe CAS directory '{}'",
            cas_dir.display()
        )));
    }
    let prefix = &hex_hash[..2];
    let shard_fd = open_or_create_child_dir(&cas_fd, prefix, 0o700, true)?;
    let tmp_fd = open_or_create_child_dir(&cas_fd, "tmp", 0o700, true)?;
    let final_name = format!("{hex_hash}.zst");
    match open_file_at_nofollow(&shard_fd, &final_name, libc::O_RDONLY | libc::O_NONBLOCK, 0) {
        Ok(existing) => {
            let meta = existing.metadata()?;
            if !meta.is_file() || meta.nlink() != 1 || meta.uid() != current_euid() {
                return Err(VcsError::Integrity(
                    "unsafe existing CAS chunk file".into(),
                ));
            }
            return Ok(false);
        }
        Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(VcsError::Integrity(format!(
                "unsafe CAS chunk path: {e}"
            )));
        }
    }
    let compressed = zstd_compress(data, ZSTD_DEFAULT_LEVEL)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!("chunk_{}_{}.tmp", std::process::id(), seq);
    {
        let mut f = open_file_at_nofollow(
            &tmp_fd,
            &tmp_name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
            0o600,
        )?;
        f.write_all(&compressed)?;
        f.sync_all()?;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = renameat_nofollow(&tmp_fd, &tmp_name, &shard_fd, &final_name) {
        unlinkat_quiet(&tmp_fd, &tmp_name);
        let final_is_regular = open_file_at_nofollow(
            &shard_fd,
            &final_name,
            libc::O_RDONLY | libc::O_NONBLOCK,
            0,
        )
        .ok()
        .and_then(|f| f.metadata().ok())
        .is_some_and(|m| m.is_file());
        if !final_is_regular {
            return Err(VcsError::Io(e));
        }
    }
    let parent = cas_dir
        .parent()
        .ok_or_else(|| VcsError::Integrity("CAS directory has no parent".into()))?;
    let parent_fd = open_dir_path_nofollow(parent)?;
    let ecc_path = parent.join("ecc");
    let _ecc_fd = open_or_create_child_dir(&parent_fd, "ecc", 0o700, true)?;
    crate::integrity::write_ecc_sidecar(&ecc_path, hex_hash, &compressed)
        .map_err(|e| VcsError::InvalidRepo(e.to_string()))?;
    Ok(true)
}

/// Public CAS helper for Swarm overlays: splits `bytes` via FastCDC, compresses chunks with Zstd,
/// stores them into `.wright/cas` with ECC sidecars, and returns `(file_blake3, [(chunk_hash, raw_len)])`.
pub fn store_cas_blob_chunks(
    cas_dir: &Path,
    bytes: &[u8],
) -> Result<(String, Vec<(String, u64)>), VcsError> {
    let _cas_fd = ensure_dir_path_nofollow(cas_dir, 0o700)?;
    let file_hash = blake3_hex(bytes);
    let ranges = fastcdc_chunk(bytes);
    let mut chunks = Vec::with_capacity(ranges.len());
    for (st, en) in ranges {
        let slice = &bytes[st..en];
        let ch_hex = blake3_hex(slice);
        let _ = write_cas_chunk(cas_dir, &ch_hex, slice)?;
        chunks.push((ch_hex, slice.len() as u64));
    }
    Ok((file_hash, chunks))
}

/// Public CAS reader for Swarm overlays: reconstructs & BLAKE3-verifies `bytes` from `.wright/cas`.
pub fn load_cas_blob_chunks(
    wright_dir: &Path,
    expected_file_blake3: &str,
    chunks: &[(String, u64)],
) -> Result<Vec<u8>, VcsError> {
    let wright_fd = open_dir_path_nofollow(wright_dir)?;
    for subdir in ["cas", "ecc"] {
        match open_existing_child_dir(&wright_fd, subdir, true) {
            Ok(_) => {}
            Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(VcsError::Integrity(format!(
                    "unsafe .wright/{subdir} directory: {e}"
                )));
            }
        }
    }
    let cas_dir = wright_dir.join("cas");
    let ecc_dir = wright_dir.join("ecc");
    let total_len: usize = chunks.iter().map(|(_, l)| *l as usize).sum();
    let mut out = Vec::with_capacity(total_len);
    for (ch_hex, raw_len) in chunks {
        let raw = match read_cas_chunk_bytes(wright_dir, ch_hex) {
            Ok(compressed) => {
                let direct = zstd_decompress(&compressed, Some(*raw_len as usize))
                    .ok()
                    .and_then(|r| {
                        if blake3_hex(&r) == *ch_hex && r.len() as u64 == *raw_len {
                            Some(r)
                        } else {
                            None
                        }
                    });
                if let Some(valid) = direct {
                    valid
                } else {
                    validate_cas_chunk_dirs(wright_dir, ch_hex)?;
                    crate::integrity::recover_zst_chunk_and_heal(
                        &cas_dir,
                        &ecc_dir,
                        ch_hex,
                        Some(*raw_len as usize),
                        &compressed,
                    )
                    .map_err(|e| VcsError::EccUncorrectable(e.to_string()))?
                }
            }
            Err(_) => {
                validate_cas_chunk_dirs(wright_dir, ch_hex)?;
                crate::integrity::recover_zst_chunk_and_heal(
                    &cas_dir,
                    &ecc_dir,
                    ch_hex,
                    Some(*raw_len as usize),
                    &[],
                )
                .map_err(|e| VcsError::EccUncorrectable(e.to_string()))?
            }
        };
        out.extend_from_slice(&raw);
    }
    let full_hex = blake3_hex(&out);
    if full_hex != expected_file_blake3 {
        return Err(VcsError::CorruptChunk {
            expected: expected_file_blake3.to_string(),
            actual: full_hex,
        });
    }
    Ok(out)
}

pub(crate) fn reconstruct_file_from_cas(
    conn: &Connection,
    wright_dir: &Path,
    file_blake3: &str,
    lang: &str,
) -> Result<(Vec<u8>, usize), VcsError> {
    let mf = load_manifest_from_db(conn, file_blake3, lang)?
        .ok_or_else(|| VcsError::OpNotFound(format!("missing manifest {file_blake3} ({lang})")))?;
    let mut out = Vec::with_capacity(mf.byte_len as usize);
    let cas_dir = wright_dir.join("cas");
    let ecc_dir = wright_dir.join("ecc");
    for c in &mf.chunks {
        let raw = match read_cas_chunk_bytes(wright_dir, &c.blake3_hex) {
            Ok(compressed) => {
                let valid_direct = zstd_decompress(&compressed, Some(c.raw_len as usize))
                    .ok()
                    .and_then(|r| {
                        if blake3_hex(&r) == c.blake3_hex && r.len() as u64 == c.raw_len {
                            Some(r)
                        } else {
                            None
                        }
                    });
                if let Some(valid) = valid_direct {
                    valid
                } else {
                    validate_cas_chunk_dirs(wright_dir, &c.blake3_hex)?;
                    crate::integrity::recover_zst_chunk_and_heal(
                        &cas_dir,
                        &ecc_dir,
                        &c.blake3_hex,
                        Some(c.raw_len as usize),
                        &compressed,
                    )
                    .map_err(|e| VcsError::EccUncorrectable(e.to_string()))?
                }
            }
            Err(_) => {
                validate_cas_chunk_dirs(wright_dir, &c.blake3_hex)?;
                crate::integrity::recover_zst_chunk_and_heal(
                    &cas_dir,
                    &ecc_dir,
                    &c.blake3_hex,
                    Some(c.raw_len as usize),
                    &[],
                )
                .map_err(|e| VcsError::EccUncorrectable(e.to_string()))?
            }
        };
        out.extend_from_slice(&raw);
    }
    let full_hex = blake3_hex(&out);
    if full_hex != file_blake3 {
        return Err(VcsError::CorruptChunk {
            expected: file_blake3.to_string(),
            actual: full_hex,
        });
    }
    Ok((out, mf.chunks.len()))
}

pub(crate) fn row_to_op(row: &rusqlite::Row<'_>) -> rusqlite::Result<OperationRecord> {
    Ok(OperationRecord {
        seq: row.get(0)?,
        op_hash: row.get(1)?,
        parent_op_hash: row.get(2)?,
        kind: row.get(3)?,
        tree_hash: row.get(4)?,
        ast_merkle_hash: row.get(5)?,
        premise_receipt_hash: row.get(6)?,
        message: row.get(7)?,
        timestamp_ns: row.get(8)?,
    })
}

pub(crate) fn latest_op(conn: &Connection) -> Result<Option<OperationRecord>, VcsError> {
    Ok(conn
        .query_row(
            "SELECT seq, op_hash, parent_op_hash, kind, tree_hash, ast_merkle_hash,
                    premise_receipt_hash, message, timestamp_ns
             FROM operations ORDER BY seq DESC LIMIT 1",
            [],
            row_to_op,
        )
        .optional()?)
}

fn latest_op_of_kind(conn: &Connection, kind: &str) -> Result<Option<OperationRecord>, VcsError> {
    Ok(conn
        .query_row(
            "SELECT seq, op_hash, parent_op_hash, kind, tree_hash, ast_merkle_hash,
                    premise_receipt_hash, message, timestamp_ns
             FROM operations WHERE kind = ?1 ORDER BY seq DESC LIMIT 1",
            params![kind],
            row_to_op,
        )
        .optional()?)
}

pub(crate) fn resolve_op(conn: &Connection, selector: &str) -> Result<OperationRecord, VcsError> {
    if selector == "HEAD" || selector == "LATEST" {
        return latest_op(conn)?.ok_or_else(|| VcsError::OpNotFound(selector.to_string()));
    }
    if selector == "PREV" {
        return conn
            .query_row(
                "SELECT seq, op_hash, parent_op_hash, kind, tree_hash, ast_merkle_hash,
                        premise_receipt_hash, message, timestamp_ns
                 FROM operations ORDER BY seq DESC LIMIT 1 OFFSET 1",
                [],
                row_to_op,
            )
            .optional()?
            .ok_or_else(|| VcsError::OpNotFound("PREV".into()));
    }
    if let Some(exact) = conn
        .query_row(
            "SELECT seq, op_hash, parent_op_hash, kind, tree_hash, ast_merkle_hash,
                    premise_receipt_hash, message, timestamp_ns
             FROM operations WHERE op_hash = ?1",
            params![selector],
            row_to_op,
        )
        .optional()?
    {
        return Ok(exact);
    }
    if selector.len() >= 4 {
        let like_pat = format!("{selector}%");
        let mut stmt = conn.prepare(
            "SELECT seq, op_hash, parent_op_hash, kind, tree_hash, ast_merkle_hash,
                    premise_receipt_hash, message, timestamp_ns
             FROM operations WHERE op_hash LIKE ?1 ORDER BY seq DESC LIMIT 2",
        )?;
        let matches: Vec<OperationRecord> = stmt
            .query_map(params![like_pat], row_to_op)?
            .collect::<Result<Vec<_>, _>>()?;
        if matches.len() == 1 {
            return Ok(matches.into_iter().next().unwrap());
        }
    }
    Err(VcsError::OpNotFound(selector.to_string()))
}

pub(crate) fn load_tree_files(conn: &Connection, tree_hash: &str) -> Result<Vec<RepoTreeFile>, VcsError> {
    let mut stmt = conn.prepare(
        "SELECT rel_path, mode, file_blake3, lang FROM trees WHERE tree_hash = ?1 ORDER BY rel_path ASC",
    )?;
    let rows = stmt.query_map(params![tree_hash], |row| {
        Ok(RepoTreeFile {
            rel_path: row.get(0)?,
            mode: row.get::<_, i64>(1)? as u32,
            file_blake3: row.get(2)?,
            lang: row.get(3)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

struct DiffFileView {
    file_blake3: String,
    lang: String,
    symbols: Vec<AstSymbolEntry>,
}

fn load_tree_with_symbols(
    handle: &mut CachedRepoHandle,
    tree_hash: &str,
) -> Result<BTreeMap<String, DiffFileView>, VcsError> {
    let files = load_tree_files(&handle.conn, tree_hash)?;
    let mut map = BTreeMap::new();
    for f in files {
        let mkey = (f.file_blake3.clone(), f.lang.clone());
        let mf = if let Some(cached) = handle.manifests.get(&mkey) {
            Arc::clone(cached)
        } else {
            let loaded = load_manifest_from_db(&handle.conn, &f.file_blake3, &f.lang)?
                .ok_or_else(|| VcsError::OpNotFound(format!("manifest {}", f.file_blake3)))?;
            let arc = Arc::new(loaded);
            handle.manifests.insert(mkey, Arc::clone(&arc));
            arc
        };
        map.insert(
            f.rel_path,
            DiffFileView {
                file_blake3: f.file_blake3,
                lang: f.lang,
                symbols: mf.symbols.clone(),
            },
        );
    }
    Ok(map)
}

fn scan_workdir_transient(
    root: &Path,
    parser: &mut UniversalParser,
) -> Result<BTreeMap<String, DiffFileView>, VcsError> {
    let files = collect_workspace_files(root)?;
    let mut map = BTreeMap::new();
    for (rel_path, abs_path, _) in files {
        let bytes = read_file_safe(&abs_path)?;
        let file_blake3 = blake3_hex(&bytes);
        let lang = detect_language(Path::new(&rel_path), &bytes);
        let (_ast_root, symbols) = extract_merkle_symbols(parser, Path::new(&rel_path), &lang, &bytes);
        map.insert(
            rel_path,
            DiffFileView {
                file_blake3,
                lang,
                symbols,
            },
        );
    }
    Ok(map)
}

pub(crate) fn load_manifest_from_db(
    conn: &Connection,
    file_blake3: &str,
    lang: &str,
) -> Result<Option<CachedFileManifest>, VcsError> {
    let row: Option<(i64, String, Vec<u8>, Vec<u8>)> = conn
        .query_row(
            "SELECT byte_len, ast_merkle_root, chunks_blob, symbols_blob
             FROM file_manifests WHERE file_blake3 = ?1 AND lang = ?2",
            params![file_blake3, lang],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((byte_len, ast_merkle_root, chunks_blob, symbols_blob)) = row else {
        return Ok(None);
    };
    let chunks = decode_chunks_blob(&chunks_blob)?;
    let symbols = decode_symbols_blob(&symbols_blob)?;
    Ok(Some(CachedFileManifest {
        byte_len: byte_len as u64,
        ast_merkle_root,
        chunks,
        symbols,
    }))
}

pub(crate) fn encode_chunks_blob(chunks: &[ChunkRef]) -> Vec<u8> {
    let arr: Vec<MsgValue> = chunks
        .iter()
        .map(|c| {
            MsgValue::Array(vec![
                MsgValue::Str(c.blake3_hex.clone()),
                MsgValue::Uint(c.raw_len),
            ])
        })
        .collect();
    encode_raw(&MsgValue::Array(arr)).unwrap_or_default()
}

fn decode_chunks_blob(blob: &[u8]) -> Result<Vec<ChunkRef>, VcsError> {
    let val = decode_raw(blob).map_err(|e| VcsError::InvalidRepo(e.to_string()))?;
    let MsgValue::Array(items) = val else {
        return Err(VcsError::InvalidRepo("corrupt chunks_blob".into()));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let MsgValue::Array(parts) = item else {
            return Err(VcsError::InvalidRepo("corrupt chunk tuple".into()));
        };
        if parts.len() != 2 {
            return Err(VcsError::InvalidRepo("corrupt chunk tuple len".into()));
        }
        let MsgValue::Str(ref hex) = parts[0] else {
            return Err(VcsError::InvalidRepo("corrupt chunk hash".into()));
        };
        let MsgValue::Uint(raw_len) = parts[1] else {
            return Err(VcsError::InvalidRepo("corrupt chunk len".into()));
        };
        out.push(ChunkRef {
            blake3_hex: hex.clone(),
            raw_len,
        });
    }
    Ok(out)
}

pub(crate) fn encode_symbols_blob(symbols: &[AstSymbolEntry]) -> Vec<u8> {
    let arr: Vec<MsgValue> = symbols
        .iter()
        .map(|s| {
            MsgValue::Array(vec![
                MsgValue::Str(s.node_kind.clone()),
                MsgValue::Str(s.symbol_name.clone()),
                MsgValue::Uint(s.ordinal_index as u64),
                MsgValue::Str(s.raw_blake3.clone()),
                MsgValue::Str(s.canonical_blake3.clone()),
            ])
        })
        .collect();
    encode_raw(&MsgValue::Array(arr)).unwrap_or_default()
}

fn decode_symbols_blob(blob: &[u8]) -> Result<Vec<AstSymbolEntry>, VcsError> {
    let val = decode_raw(blob).map_err(|e| VcsError::InvalidRepo(e.to_string()))?;
    let MsgValue::Array(items) = val else {
        return Err(VcsError::InvalidRepo("corrupt symbols_blob".into()));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let MsgValue::Array(parts) = item else {
            return Err(VcsError::InvalidRepo("corrupt symbol tuple".into()));
        };
        if parts.len() != 5 {
            return Err(VcsError::InvalidRepo("corrupt symbol tuple len".into()));
        }
        let (
            MsgValue::Str(node_kind),
            MsgValue::Str(symbol_name),
            MsgValue::Uint(ordinal_index),
            MsgValue::Str(raw_blake3),
            MsgValue::Str(canonical_blake3),
        ) = (&parts[0], &parts[1], &parts[2], &parts[3], &parts[4])
        else {
            return Err(VcsError::InvalidRepo("corrupt symbol fields".into()));
        };
        out.push(AstSymbolEntry {
            node_kind: node_kind.clone(),
            symbol_name: symbol_name.clone(),
            ordinal_index: *ordinal_index as u32,
            raw_blake3: raw_blake3.clone(),
            canonical_blake3: canonical_blake3.clone(),
        });
    }
    Ok(out)
}

/// Extracts semantic declarations + canonical whitespace/comment-invariant Merkle-AST hashes.
pub fn extract_merkle_symbols(
    parser: &mut UniversalParser,
    _path: &Path,
    lang: &str,
    source: &[u8],
) -> (String, Vec<AstSymbolEntry>) {
    if source.is_empty() {
        return (blake3_hex(b""), Vec::new());
    }

    // Fast skip for non-UTF8 / NUL-containing binary payloads.
    if source.contains(&0) {
        let raw_hex = blake3_hex(source);
        let canon = hex_32(&blake3_hash_parts(&[
            b"binary_blob\0binary\0",
            source,
        ]));
        let sym = AstSymbolEntry {
            node_kind: "binary_blob".into(),
            symbol_name: "binary".into(),
            ordinal_index: 0,
            raw_blake3: raw_hex,
            canonical_blake3: canon.clone(),
        };
        let root = hex_32(&blake3_hash_parts(&[
            b"binary_blob\0binary\0",
            canon.as_bytes(),
        ]));
        return (root, vec![sym]);
    }

    let spans = match parser.parse_tree(lang, source, None) {
        Ok(Some(tree)) => {
            let s = UniversalParser::extract_proximity_from_tree(&tree, source, 0);
            if s.is_empty() {
                extract_fallback_proximity(source, 0)
            } else {
                s
            }
        }
        _ => extract_fallback_proximity(source, 0),
    };

    let mut symbols = Vec::with_capacity(spans.len());
    for (idx, sp) in spans.into_iter().enumerate() {
        let start = sp.start_byte as usize;
        let end = sp.end_byte as usize;
        if start > end || end > source.len() {
            continue;
        }
        let decl_slice = &source[start..end];
        let symbol_name = extract_symbol_name(lang, &sp.node_kind, decl_slice, idx);
        let raw_blake3 = blake3_hex(decl_slice);
        let tokens = normalize_token_stream(lang, decl_slice);
        let canonical_blake3 = hex_32(&blake3_hash_parts(&[
            sp.node_kind.as_bytes(),
            b"\0",
            symbol_name.as_bytes(),
            b"\0",
            &tokens,
        ]));
        symbols.push(AstSymbolEntry {
            node_kind: sp.node_kind,
            symbol_name,
            ordinal_index: idx as u32,
            raw_blake3,
            canonical_blake3,
        });
    }

    let mut sorted_idx: Vec<usize> = (0..symbols.len()).collect();
    sorted_idx.sort_by(|&a, &b| {
        (
            &symbols[a].node_kind,
            &symbols[a].symbol_name,
            &symbols[a].canonical_blake3,
        )
            .cmp(&(
                &symbols[b].node_kind,
                &symbols[b].symbol_name,
                &symbols[b].canonical_blake3,
            ))
    });

    let mut merkle_acc = Vec::with_capacity(sorted_idx.len() * 80);
    for idx in sorted_idx {
        let s = &symbols[idx];
        merkle_acc.extend_from_slice(s.node_kind.as_bytes());
        merkle_acc.push(0);
        merkle_acc.extend_from_slice(s.symbol_name.as_bytes());
        merkle_acc.push(0);
        merkle_acc.extend_from_slice(s.canonical_blake3.as_bytes());
        merkle_acc.push(0);
    }
    let ast_root = blake3_hex(&merkle_acc);
    (ast_root, symbols)
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

fn uses_hash_comments(lang: &str) -> bool {
    matches!(lang, "python" | "bash" | "r" | "julia")
}

fn uses_dash_comments(lang: &str) -> bool {
    matches!(lang, "sql" | "lua")
}

/// Normalizes declaration source into whitespace-separated tokens excluding comments.
pub(crate) fn normalize_token_stream(lang: &str, src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len());
    let mut i = 0usize;
    let n = src.len();
    let hash_comment = uses_hash_comments(lang);
    let dash_comment = uses_dash_comments(lang);

    let push_tok = |out: &mut Vec<u8>, tok: &[u8]| {
        if !tok.is_empty() {
            if !out.is_empty() {
                out.push(b' ');
            }
            out.extend_from_slice(tok);
        }
    };

    while i < n {
        let b = src[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment: `//`
        if b == b'/' && i + 1 < n && src[i + 1] == b'/' {
            i += 2;
            while i < n && src[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment: `/* ... */`
        if b == b'/' && i + 1 < n && src[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(src[i] == b'*' && src[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            continue;
        }
        // Hash line comment for Python/Bash/R/Julia
        if hash_comment && b == b'#' {
            i += 1;
            while i < n && src[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Dash line comment for SQL/Lua
        if dash_comment && b == b'-' && i + 1 < n && src[i + 1] == b'-' {
            i += 2;
            while i < n && src[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // String / char literals preserved verbatim as a single token
        if b == b'"' || b == b'\'' {
            let quote = b;
            let st = i;
            i += 1;
            while i < n {
                if src[i] == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if src[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            push_tok(&mut out, &src[st..i]);
            continue;
        }
        // Identifiers & numbers
        if is_ident_cont(b) {
            let st = i;
            i += 1;
            while i < n && is_ident_cont(src[i]) {
                i += 1;
            }
            push_tok(&mut out, &src[st..i]);
            continue;
        }
        // 2-byte operators commonly paired
        if i + 1 < n {
            let two = &src[i..i + 2];
            if matches!(
                two,
                b"->" | b"=>" | b"::" | b"==" | b"!=" | b"<=" | b">=" | b"&&" | b"||"
            ) {
                push_tok(&mut out, two);
                i += 2;
                continue;
            }
        }
        push_tok(&mut out, &src[i..i + 1]);
        i += 1;
    }
    out
}

fn lex_header_tokens(decl: &[u8]) -> Vec<&[u8]> {
    let mut toks = Vec::with_capacity(16);
    let mut i = 0usize;
    let limit = decl.len().min(512);
    while i < limit {
        let b = decl[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < limit && decl[i + 1] == b'/' {
            while i < limit && decl[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if is_ident_start(b) || b.is_ascii_digit() {
            let st = i;
            i += 1;
            while i < limit && is_ident_cont(decl[i]) {
                i += 1;
            }
            toks.push(&decl[st..i]);
        } else {
            toks.push(&decl[i..i + 1]);
            i += 1;
        }
    }
    toks
}

pub(crate) fn extract_symbol_name(lang: &str, node_kind: &str, decl: &[u8], ordinal: usize) -> String {
    let toks = lex_header_tokens(decl);
    for (idx, t) in toks.iter().enumerate() {
        let kw = String::from_utf8_lossy(t).to_ascii_lowercase();
        if matches!(
            kw.as_str(),
            "fn" | "def" | "function" | "subroutine" | "struct" | "enum" | "trait" | "class"
                | "interface" | "module" | "mod" | "schema" | "task" | "type"
        ) && let Some(next) = toks.get(idx + 1)
            && is_ident_start(next[0])
        {
            return String::from_utf8_lossy(next).into_owned();
        }
        if kw == "func" {
            // Handle Go method receiver `func (r *Type) methodName(...)`
            if toks.get(idx + 1).copied() == Some(b"(") {
                let mut j = idx + 2;
                let mut depth = 1usize;
                while j < toks.len() && depth > 0 {
                    if toks[j] == b"(" {
                        depth += 1;
                    } else if toks[j] == b")" {
                        depth -= 1;
                    }
                    j += 1;
                }
                if let Some(name_tok) = toks.get(j)
                    && is_ident_start(name_tok[0])
                {
                    return String::from_utf8_lossy(name_tok).into_owned();
                }
            } else if let Some(next) = toks.get(idx + 1)
                && is_ident_start(next[0])
            {
                return String::from_utf8_lossy(next).into_owned();
            }
        }
    }

    // C/C++/TS/Rust method fallback: identifier directly preceding `(`
    for (idx, t) in toks.iter().enumerate() {
        if *t == b"(" && idx > 0 && is_ident_start(toks[idx - 1][0]) {
            let candidate = String::from_utf8_lossy(toks[idx - 1]);
            if !matches!(candidate.as_ref(), "if" | "for" | "while" | "switch" | "catch") {
                return candidate.into_owned();
            }
        }
    }

    if let Some(first_ident) = toks.iter().find(|t| is_ident_start(t[0])) {
        return format!(
            "{}_{}",
            String::from_utf8_lossy(first_ident),
            ordinal
        );
    }
    let _ = lang;
    format!("{node_kind}#{ordinal}")
}

fn diff_symbol_lists(
    path: &str,
    base_syms: &[AstSymbolEntry],
    target_syms: &[AstSymbolEntry],
    out: &mut Vec<SymbolDelta>,
    summary: &mut DiffSummary,
) {
    let mut base_buckets: HashMap<(&str, &str), Vec<&AstSymbolEntry>> = HashMap::new();
    for s in base_syms {
        base_buckets
            .entry((s.node_kind.as_str(), s.symbol_name.as_str()))
            .or_default()
            .push(s);
    }
    let mut target_buckets: HashMap<(&str, &str), Vec<&AstSymbolEntry>> = HashMap::new();
    for s in target_syms {
        target_buckets
            .entry((s.node_kind.as_str(), s.symbol_name.as_str()))
            .or_default()
            .push(s);
    }

    let mut all_keys: BTreeSet<(&str, &str)> = BTreeSet::new();
    for k in base_buckets.keys() {
        all_keys.insert(*k);
    }
    for k in target_buckets.keys() {
        all_keys.insert(*k);
    }

    for key in all_keys {
        let b_list = base_buckets.get(&key).map(Vec::as_slice).unwrap_or(&[]);
        let t_list = target_buckets.get(&key).map(Vec::as_slice).unwrap_or(&[]);
        let shared = b_list.len().min(t_list.len());
        for i in 0..shared {
            let b = b_list[i];
            let t = t_list[i];
            if b.canonical_blake3 != t.canonical_blake3 {
                summary.modified += 1;
                out.push(SymbolDelta {
                    path: path.to_string(),
                    node_kind: t.node_kind.clone(),
                    symbol_name: t.symbol_name.clone(),
                    status: SymbolDeltaKind::Modified,
                    old_ordinal: Some(b.ordinal_index),
                    new_ordinal: Some(t.ordinal_index),
                });
            } else if b.ordinal_index != t.ordinal_index {
                summary.reordered += 1;
                out.push(SymbolDelta {
                    path: path.to_string(),
                    node_kind: t.node_kind.clone(),
                    symbol_name: t.symbol_name.clone(),
                    status: SymbolDeltaKind::Reordered,
                    old_ordinal: Some(b.ordinal_index),
                    new_ordinal: Some(t.ordinal_index),
                });
            } else if b.raw_blake3 != t.raw_blake3 {
                summary.formatted_only += 1;
                out.push(SymbolDelta {
                    path: path.to_string(),
                    node_kind: t.node_kind.clone(),
                    symbol_name: t.symbol_name.clone(),
                    status: SymbolDeltaKind::FormattedOnly,
                    old_ordinal: Some(b.ordinal_index),
                    new_ordinal: Some(t.ordinal_index),
                });
            }
        }
        for b in &b_list[shared..] {
            summary.removed += 1;
            out.push(SymbolDelta {
                path: path.to_string(),
                node_kind: b.node_kind.clone(),
                symbol_name: b.symbol_name.clone(),
                status: SymbolDeltaKind::Removed,
                old_ordinal: Some(b.ordinal_index),
                new_ordinal: None,
            });
        }
        for t in &t_list[shared..] {
            summary.added += 1;
            out.push(SymbolDelta {
                path: path.to_string(),
                node_kind: t.node_kind.clone(),
                symbol_name: t.symbol_name.clone(),
                status: SymbolDeltaKind::Added,
                old_ordinal: None,
                new_ordinal: Some(t.ordinal_index),
            });
        }
    }
}

pub(crate) fn compute_tree_hash(files: &[RepoTreeFile]) -> String {
    let mut buf = Vec::with_capacity(files.len() * 96);
    for f in files {
        buf.extend_from_slice(f.rel_path.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&f.mode.to_le_bytes());
        buf.extend_from_slice(f.file_blake3.as_bytes());
        buf.push(0);
    }
    blake3_hex(&buf)
}

pub(crate) fn compute_repo_ast_merkle(roots: &[(String, String)]) -> String {
    let mut buf = Vec::with_capacity(roots.len() * 96);
    for (rel, ast) in roots {
        buf.extend_from_slice(rel.as_bytes());
        buf.push(0);
        buf.extend_from_slice(ast.as_bytes());
        buf.push(0);
    }
    blake3_hex(&buf)
}

pub fn compute_op_hash(
    parent_op_hash: &str,
    kind: &str,
    tree_hash: &str,
    ast_merkle_hash: &str,
    premise_receipt_hash: &str,
    message: &str,
) -> String {
    hex_32(&blake3_hash_parts(&[
        parent_op_hash.as_bytes(),
        b"\0",
        kind.as_bytes(),
        b"\0",
        tree_hash.as_bytes(),
        b"\0",
        ast_merkle_hash.as_bytes(),
        b"\0",
        premise_receipt_hash.as_bytes(),
        b"\0",
        message.as_bytes(),
    ]))
}

pub(crate) fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct ResetRestoreHooks;

    fn override_state_dir(path: &Path) -> (impl Drop, ResetRestoreHooks) {
        (inherit_test_state_data_dir(path), ResetRestoreHooks)
    }

    impl Drop for ResetRestoreHooks {
        fn drop(&mut self) {
            TEST_RESTORE_BEFORE_PHASE2.with(|slot| {
                *slot.borrow_mut() = None;
            });
            TEST_RESTORE_BEFORE_PHASE3.with(|slot| {
                *slot.borrow_mut() = None;
            });
        }
    }

    struct VcsScratch {
        root: PathBuf,
    }

    impl VcsScratch {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "wright-r2-vcs-{tag}-{}-{nanos}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&root).expect("create vcs scratch");
            Self { root }
        }
    }

    impl Drop for VcsScratch {
        fn drop(&mut self) {
            if self.root.to_string_lossy().contains("wright-r2-vcs-") {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    fn make_fifo(path: &Path) {
        let c_path = CString::new(path.to_str().expect("utf8 fifo path")).unwrap();
        // SAFETY: `c_path` is a valid NUL-terminated path string; mkfifo writes no Rust memory.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());
    }

    fn dir_mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn anchor_key_verification_rejects_tamper_and_never_rotates() {
        let sb = VcsScratch::new("anchor");
        let dir = sb.root.join("state");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        // Missing key runtime load fails closed and writes nothing.
        assert!(load_machine_anchor_key_in(&dir).is_err());
        assert!(!dir.join("anchor.key").exists());

        let key1 = provision_machine_anchor_key_in(&dir).expect("fresh key generation");
        assert_ne!(key1, [0u8; 32]);
        assert_eq!(provision_machine_anchor_key_in(&dir).unwrap(), key1);
        assert_eq!(load_machine_anchor_key_in(&dir).unwrap(), key1);
        let key_path = dir.join("anchor.key");
        assert_eq!(dir_mode(&key_path), 0o600);
        let original = fs::read(&key_path).unwrap();
        assert_eq!(original.len(), 32);

        // Zeroed 32-byte key: rejected, bytes unchanged, no rotation.
        fs::write(&key_path, [0u8; 32]).unwrap();
        let zero_bytes = fs::read(&key_path).unwrap();
        assert!(provision_machine_anchor_key_in(&dir).is_err());
        assert_eq!(fs::read(&key_path).unwrap(), zero_bytes);

        // Truncated key: rejected, bytes unchanged (no overwrite/rotation).
        fs::write(&key_path, b"").unwrap();
        assert!(provision_machine_anchor_key_in(&dir).is_err());
        assert_eq!(fs::read(&key_path).unwrap().len(), 0);

        // Restore valid key, then reject wrong mode without rewriting.
        fs::write(&key_path, &original).unwrap();
        assert_eq!(provision_machine_anchor_key_in(&dir).unwrap(), key1);
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        let perm_before = fs::read(&key_path).unwrap();
        assert!(provision_machine_anchor_key_in(&dir).is_err());
        assert_eq!(dir_mode(&key_path), 0o644);
        assert_eq!(fs::read(&key_path).unwrap(), perm_before);
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

        // Hardlink (nlink != 1) rejected without modifying the trust root.
        let hardlink_path = sb.root.join("anchor.hardlink");
        fs::hard_link(&key_path, &hardlink_path).unwrap();
        let hardlink_before = fs::read(&key_path).unwrap();
        assert!(provision_machine_anchor_key_in(&dir).is_err());
        assert_eq!(fs::symlink_metadata(&key_path).unwrap().nlink(), 2);
        assert_eq!(fs::read(&key_path).unwrap(), hardlink_before);
        fs::remove_file(&hardlink_path).unwrap();

        // Symlink key rejected and its target left untouched.
        let target_path = sb.root.join("anchor_target");
        let target_bytes = [0x5Au8; 32];
        fs::write(&target_path, target_bytes).unwrap();
        fs::set_permissions(&target_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&key_path).unwrap();
        symlink(&target_path, &key_path).unwrap();
        assert!(provision_machine_anchor_key_in(&dir).is_err());
        assert_eq!(fs::read(&target_path).unwrap(), target_bytes);
        assert!(fs::symlink_metadata(&key_path).unwrap().file_type().is_symlink());
        fs::remove_file(&key_path).unwrap();

        // FIFO key rejected without blocking.
        make_fifo(&key_path);
        assert!(provision_machine_anchor_key_in(&dir).is_err());
        assert!(fs::symlink_metadata(&key_path).unwrap().file_type().is_fifo());
    }

    #[test]
    fn wright_symlink_and_regular_file_fail_closed_without_outside_writes() {
        let sb = VcsScratch::new("wright");
        let ws = sb.root.join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("file.txt"), "hello").unwrap();
        let outside = sb.root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("marker.txt"), "SYNTHETIC_OUTSIDE_R2\n").unwrap();
        let outside_mode_before = dir_mode(&outside);
        let outside_entries_before: Vec<_> = fs::read_dir(&outside)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();

        symlink(&outside, ws.join(".wright")).unwrap();
        assert!(open_wright_dir_verified(&ws, true).is_err());
        assert!(open_wright_dir_verified(&ws, false).is_err());
        assert!(acquire_workspace_vcs_lock(&ws).is_err());
        let mut engine = VcsEngine::new();
        assert!(engine.init_repo(&ws).is_err());
        assert!(engine.repo_handle_mut(&ws).is_err());
        assert!(engine.log(&ws, 5).is_err());

        assert_eq!(dir_mode(&outside), outside_mode_before);
        let outside_entries_after: Vec<_> = fs::read_dir(&outside)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(outside_entries_before, outside_entries_after);
        assert_eq!(
            fs::read_to_string(outside.join("marker.txt")).unwrap(),
            "SYNTHETIC_OUTSIDE_R2\n"
        );
        assert!(ws.join("file.txt").is_file());
        assert!(fs::symlink_metadata(ws.join(".wright")).unwrap().file_type().is_symlink());

        // Regular file at .wright is also rejected (no silent fallback / no replacement).
        let ws_file = sb.root.join("ws_file");
        fs::create_dir_all(&ws_file).unwrap();
        fs::write(ws_file.join(".wright"), "not a directory").unwrap();
        assert!(acquire_workspace_vcs_lock(&ws_file).is_err());
        assert!(VcsEngine::new().init_repo(&ws_file).is_err());
        assert_eq!(fs::read_to_string(ws_file.join(".wright")).unwrap(), "not a directory");
    }

    #[test]
    fn wright_subdir_symlink_fifo_and_lock_safety() {
        let sb = VcsScratch::new("subdirs");
        let ws = sb.root.join("ws");
        fs::create_dir_all(&ws).unwrap();
        let canon = fs::canonicalize(&ws).unwrap();
        fs::create_dir(ws.join(".wright")).unwrap();
        let outside = sb.root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let outside_mode_before = dir_mode(&outside);

        // Symlinked .wright/cas rejected by subdir creation and CAS writer.
        symlink(&outside, ws.join(".wright/cas")).unwrap();
        let wright_fd = open_wright_dir_verified(&canon, false).unwrap();
        assert!(ensure_wright_subdir(&canon, &wright_fd, &["cas"], 0o700).is_err());
        let hash = blake3_hex(b"cas chunk payload");
        let cas_dir = ws.join(".wright/cas");
        assert!(write_cas_chunk(&cas_dir, &hash, b"cas chunk payload").is_err());
        assert_eq!(dir_mode(&outside), outside_mode_before);
        assert!(fs::read_dir(&outside).unwrap().next().is_none());

        // Symlinked vcs.lock rejected and target untouched.
        let lock_target = sb.root.join("lock_target.txt");
        fs::write(&lock_target, "LOCK_TARGET_R2\n").unwrap();
        symlink(&lock_target, ws.join(".wright/vcs.lock")).unwrap();
        let err = acquire_workspace_vcs_lock(&canon).err();
        assert!(err.is_some(), "symlinked vcs.lock must be rejected");
        assert_eq!(fs::read_to_string(&lock_target).unwrap(), "LOCK_TARGET_R2\n");
        fs::remove_file(ws.join(".wright/vcs.lock")).unwrap();
        fs::remove_file(ws.join(".wright/cas")).unwrap();

        // FIFO vcs.lock rejected without blocking.
        make_fifo(&ws.join(".wright/vcs.lock"));
        assert!(acquire_workspace_vcs_lock(&canon).is_err());
        fs::remove_file(ws.join(".wright/vcs.lock")).unwrap();

        // FIFO oplog.db rejected without blocking (no SQLite open).
        fs::create_dir(ws.join(".wright/ecc")).unwrap();
        fs::create_dir(ws.join(".wright/cas")).unwrap();
        make_fifo(&ws.join(".wright/oplog.db"));
        let mut engine = VcsEngine::new();
        let res = engine.repo_handle_mut(&ws);
        assert!(res.is_err(), "FIFO oplog.db must be rejected");
        fs::remove_file(ws.join(".wright/oplog.db")).unwrap();

        // Pre-existing 0755 .wright must not be chmod-repaired by lock acquisition.
        fs::set_permissions(ws.join(".wright"), fs::Permissions::from_mode(0o755)).unwrap();
        {
            let _guard = acquire_workspace_vcs_lock(&canon).expect("lock on 0755 .wright");
            assert_eq!(dir_mode(&ws.join(".wright")), 0o755);
            let lock_meta = fs::symlink_metadata(ws.join(".wright/vcs.lock")).unwrap();
            assert!(lock_meta.is_file());
            assert_eq!(lock_meta.permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn read_file_safe_and_confined_dest_reject_symlinks_fifos_and_secrets() {
        let sb = VcsScratch::new("reads");
        let root = &sb.root;
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/ok.rs"), "pub fn ok() {}\n").unwrap();
        assert_eq!(read_file_safe(&root.join("src/ok.rs")).unwrap(), b"pub fn ok() {}\n");

        // Symlink final component rejected.
        let target = root.join("src/ok.rs");
        symlink(&target, root.join("src/link.rs")).unwrap();
        assert!(read_file_safe(&root.join("src/link.rs")).is_err());

        // FIFO rejected without blocking.
        make_fifo(&root.join("src/pipe"));
        assert!(read_file_safe(&root.join("src/pipe")).is_err());

        // Confined restore destination rejects traversal, symlink components, metadata and secrets.
        let outside = root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, root.join("docs")).unwrap();
        assert!(resolve_confined_vcs_dest(root, "docs/pwn.txt").is_err());
        for bad in [
            "../escape.txt",
            "/etc/passwd",
            ".wright/secret.json",
            "foo/.wright/x",
            ".git/config",
            "foo/.git/config",
            ".env",
            ".env.local",
            ".secrets.env",
            ".ssh/config",
            ".gnupg/key",
            ".aws/credentials",
            ".kube/config",
            ".docker/config.json",
            "server.key",
            "cert.pem",
            "id_rsa",
            "auth.json",
            "credentials.json",
        ] {
            assert!(
                resolve_confined_vcs_dest(root, bad).is_err(),
                "path should be rejected: {bad}"
            );
        }
        let ok = resolve_confined_vcs_dest(root, "src/new.rs").unwrap();
        assert!(ok.ends_with("src/new.rs"));
        assert!(ok.starts_with(fs::canonicalize(root).unwrap()));
    }

    #[test]
    fn cas_writer_hardened_path_still_roundtrips() {
        let sb = VcsScratch::new("cas");
        let ws = sb.root.join("ws");
        fs::create_dir_all(&ws).unwrap();
        let canon = fs::canonicalize(&ws).unwrap();
        let wright_fd = open_wright_dir_verified(&canon, true).unwrap();
        let _ = ensure_wright_subdir(&canon, &wright_fd, &["cas"], 0o700).unwrap();
        let cas_dir = ws.join(".wright/cas");
        let payload = b"roundtrip cas payload r2";
        let hash = blake3_hex(payload);
        assert!(write_cas_chunk(&cas_dir, &hash, payload).unwrap());
        assert!(!write_cas_chunk(&cas_dir, &hash, payload).unwrap());
        let chunk_path = cas_dir
            .join(&hash[..2])
            .join(format!("{hash}.zst"));
        let stored = read_file_safe(&chunk_path).unwrap();
        let decoded = zstd_decompress(&stored, Some(payload.len())).unwrap();
        assert_eq!(decoded, payload);
        assert!(ws.join(".wright/ecc").join(format!("{hash}.ecc")).is_file());
    }

    #[test]
    fn ensure_test_machine_anchor_key_is_isolated_sticky_and_idempotent() {
        let dir = ensure_test_machine_anchor_key();
        assert!(dir.starts_with(std::env::temp_dir()));
        assert_eq!(dir_mode(&dir), 0o700);
        let key_path = dir.join("anchor.key");
        assert_eq!(dir_mode(&key_path), 0o600);
        let first_key = fs::read(&key_path).unwrap();
        assert_eq!(first_key.len(), 32);
        assert_eq!(ensure_test_machine_anchor_key(), dir);
        assert_eq!(fs::read(&key_path).unwrap(), first_key);
        assert_eq!(
            wright_state_data_dir(),
            dir,
            "helper must install its private dir as the thread-local state override"
        );
    }

    #[test]
    fn inherited_state_restores_nested_overrides_on_drop_and_unwind() {
        let sb = VcsScratch::new("inherit-nested");
        let outer = sb.root.join("outer");
        let inner = sb.root.join("inner");
        let _outer = inherit_test_state_data_dir(&outer);
        {
            let _inner = inherit_test_state_data_dir(&inner);
            assert_eq!(wright_state_data_dir(), inner);
        }
        assert_eq!(wright_state_data_dir(), outer);
        let panic = std::panic::catch_unwind(|| {
            let _inner = inherit_test_state_data_dir(&inner);
            assert_eq!(wright_state_data_dir(), inner);
            std::panic::resume_unwind(Box::new("unwind fixture"));
        });
        let payload = panic.expect_err("expected fixture unwind");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"unwind fixture"));
        assert_eq!(wright_state_data_dir(), outer);
        assert!(!inner.exists() && !outer.exists());
    }

    #[test]
    fn inherited_state_is_thread_local_and_restores_empty_slot() {
        let _parent = inherit_test_state_data_dir(Path::new("parent"));
        std::thread::spawn(|| {
            assert!(TEST_STATE_DATA_DIR_OVERRIDE.with_borrow(Option::is_none));
            {
                let _child = inherit_test_state_data_dir(Path::new("child"));
                assert_eq!(wright_state_data_dir(), Path::new("child"));
            }
            assert!(TEST_STATE_DATA_DIR_OVERRIDE.with_borrow(Option::is_none));
        })
        .join()
        .expect("isolated child");
        assert_eq!(wright_state_data_dir(), Path::new("parent"));
    }

    fn read_anchor_in_child(root: &Path, dir: &Path) -> Result<(), VcsError> {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _guard = inherit_test_state_data_dir(dir);
                    verify_vcs_head_anchor(root, 1, "op", "tree", "")
                })
                .join()
                .expect("anchor reader")
        })
    }

    #[test]
    fn inherited_state_authenticates_parent_anchor_in_child() {
        let sb = VcsScratch::new("inherit-read");
        let state = sb.root.join("state");
        let _parent = inherit_test_state_data_dir(&state);
        let dir = ensure_test_machine_anchor_key();
        write_vcs_head_anchor(&sb.root, 1, "op", "tree").expect("write parent anchor");
        read_anchor_in_child(&sb.root, &dir).expect("authenticate parent anchor");
    }

    #[test]
    fn inherited_state_rejects_parent_anchor_with_wrong_fixture() {
        let sb = VcsScratch::new("inherit-wrong");
        let state = sb.root.join("state");
        let _parent = inherit_test_state_data_dir(&state);
        ensure_test_machine_anchor_key();
        write_vcs_head_anchor(&sb.root, 1, "op", "tree").expect("write parent anchor");
        let anchor = vcs_anchor_file_path(&sb.root);

        // Supply the same record so a missing file cannot satisfy the negative case.
        let wrong = sb.root.join("wrong");
        let dir = {
            let _other = inherit_test_state_data_dir(&wrong);
            let dir = ensure_test_machine_anchor_key();
            open_vcs_anchors_dir_verified(true).expect("create second anchor directory");
            fs::copy(anchor, vcs_anchor_file_path(&sb.root)).expect("copy parent anchor");
            dir
        };
        assert!(matches!(
            read_anchor_in_child(&sb.root, &dir),
            Err(VcsError::Integrity(msg)) if msg.contains("anchor MAC mismatch")
        ));
        verify_vcs_head_anchor(&sb.root, 1, "op", "tree", "").expect("parent still authenticates");
    }

    #[test]
    fn runtime_anchor_loader_fails_closed_and_requires_explicit_provisioning() {
        let sb = VcsScratch::new("anchor-runtime");
        let state = sb.root.join("nested/state");
        let _override = override_state_dir(&state);

        let err = load_or_create_machine_anchor_key().unwrap_err();
        assert!(
            matches!(err, VcsError::Integrity(_)),
            "missing anchor must be structured INTEGRITY_ERROR: {err}"
        );
        assert!(err.to_string().contains("INTEGRITY_ERROR"));
        assert!(!state.exists(), "runtime loader must not create state dir");
        assert!(
            !sb.root.join("nested").exists(),
            "runtime loader must not create parent dirs"
        );

        let provisioned = provision_machine_anchor_key().expect("explicit provisioning");
        assert_ne!(provisioned, [0u8; 32]);
        assert_eq!(dir_mode(&state), 0o700);
        assert_eq!(dir_mode(&state.join("anchor.key")), 0o600);
        assert_eq!(
            load_or_create_machine_anchor_key().unwrap(),
            provisioned,
            "runtime loader verifies and returns the provisioned key"
        );

        // Deleting the key must fail closed immediately with no silent re-provision/rotation.
        fs::remove_file(state.join("anchor.key")).unwrap();
        let err = load_or_create_machine_anchor_key().unwrap_err();
        assert!(matches!(err, VcsError::Integrity(_)));
        assert!(!state.join("anchor.key").exists());
    }

    #[test]
    fn anchor_state_dir_rejects_group_other_bits_without_creating_key() {
        let sb = VcsScratch::new("anchor-dir-mode");
        let dir = sb.root.join("insecure-state");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let err = load_machine_anchor_key_in(&dir).unwrap_err();
        assert!(matches!(err, VcsError::Integrity(_)));
        assert!(!dir.join("anchor.key").exists());
        assert!(provision_machine_anchor_key_in(&dir).is_err());
        assert!(!dir.join("anchor.key").exists());
        assert_eq!(dir_mode(&dir), 0o755, "unsafe pre-existing dir must not be silently repaired");

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let key = provision_machine_anchor_key_in(&dir).unwrap();
        assert_eq!(load_machine_anchor_key_in(&dir).unwrap(), key);
        assert_eq!(dir_mode(&dir), 0o700);
        assert_eq!(dir_mode(&dir.join("anchor.key")), 0o600);
    }

    fn non_utf8_root(base: &Path, tail: &[u8]) -> PathBuf {
        let mut bytes = base.as_os_str().as_bytes().to_vec();
        bytes.push(b'/');
        bytes.extend_from_slice(tail);
        PathBuf::from(std::ffi::OsString::from_vec(bytes))
    }

    #[test]
    fn anchor_identity_uses_raw_non_utf8_bytes_with_length_framing() {
        let sb = VcsScratch::new("anchor-raw");
        let state = sb.root.join("state");
        let _override = override_state_dir(&state);
        let root_a = non_utf8_root(&sb.root, b"ws-\xff-a");
        let root_b = non_utf8_root(&sb.root, b"ws-\xfe-a");
        let root_c = non_utf8_root(&sb.root, b"ws-\xff-a-extra");
        assert_ne!(vcs_anchor_file_path(&root_a), vcs_anchor_file_path(&root_b));
        assert_ne!(vcs_anchor_file_path(&root_a), vcs_anchor_file_path(&root_c));
        assert_ne!(
            vcs_anchor_pending_path(&root_a),
            vcs_anchor_pending_path(&root_b)
        );
        let key = [0x3Cu8; 32];
        assert_ne!(
            compute_vcs_anchor_mac(&key, &root_a, 7, "op", "tree"),
            compute_vcs_anchor_mac(&key, &root_b, 7, "op", "tree")
        );
        assert_ne!(
            compute_vcs_pending_mac(&key, &root_a, 7, "op", "tree", "parent"),
            compute_vcs_pending_mac(&key, &root_b, 7, "op", "tree", "parent")
        );
        assert_eq!(
            compute_vcs_anchor_mac(&key, &root_a, 7, "op", "tree"),
            compute_vcs_anchor_mac(&key, &root_a, 7, "op", "tree")
        );
    }

    #[test]
    fn regular_file_reads_reject_hardlink_aliases_and_unsafe_modes() {
        let sb = VcsScratch::new("hardlink-read");
        let root = &sb.root;
        let secret = root.join(".env");
        let alias = root.join("innocent.rs");
        fs::write(&secret, b"SECRET=SYNTHETIC_R2\n").unwrap();
        fs::hard_link(&secret, &alias).unwrap();
        assert!(read_file_safe(&alias).is_err(), "hardlink alias must be rejected");
        assert!(read_file_safe(&secret).is_err(), "nlink>1 original must be rejected");
        assert!(read_regular_file_nofollow_bounded(&alias, 1024).is_err());

        let ok = root.join("ok.txt");
        fs::write(&ok, b"ok\n").unwrap();
        assert_eq!(read_file_safe(&ok).unwrap(), b"ok\n");
        fs::set_permissions(&ok, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read_file_safe(&ok).is_err(), "world-writable mode must be rejected");
        fs::set_permissions(&ok, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(read_file_safe(&ok).is_err(), "group-writable mode must be rejected");
        fs::set_permissions(&ok, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_file_safe(&ok).unwrap(), b"ok\n");

        // Confined CAS reader rejects hardlink aliases too.
        let wright = root.join(".wright");
        let hex = format!("ab{}", "0".repeat(62));
        let shard = wright.join("cas").join(&hex[..2]);
        fs::create_dir_all(&shard).unwrap();
        let chunk = shard.join(format!("{hex}.zst"));
        let chunk_alias = root.join("chunk-alias.bin");
        fs::write(&chunk, b"chunk-bytes").unwrap();
        fs::hard_link(&chunk, &chunk_alias).unwrap();
        assert!(read_cas_chunk_bytes(&wright, &hex).is_err());
        fs::remove_file(&chunk_alias).unwrap();
        assert_eq!(read_cas_chunk_bytes(&wright, &hex).unwrap(), b"chunk-bytes");
    }

    #[test]
    fn restore_dirfd_detects_parent_swap_after_confinement_without_escape() {
        let sb = VcsScratch::new("restore-swap-write");
        let state = sb.root.join("state");
        let _override = override_state_dir(&state);
        provision_machine_anchor_key().unwrap();
        let ws = sb.root.join("ws");
        fs::create_dir_all(ws.join("dir")).unwrap();
        fs::write(ws.join("dir/keep.txt"), b"v1").unwrap();
        let outside = sb.root.join("outside");
        fs::create_dir_all(&outside).unwrap();

        let mut engine = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        engine.init_repo(&ws).unwrap();
        let snap = engine.snapshot(&ws, "base", &mut parser).unwrap();

        let ws_hook = ws.clone();
        let outside_hook = outside.clone();
        TEST_RESTORE_BEFORE_PHASE2.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                fs::rename(ws_hook.join("dir"), ws_hook.join("dir_orig")).unwrap();
                symlink(&outside_hook, ws_hook.join("dir")).unwrap();
            }));
        });
        let err = engine.restore(&ws, &snap.op.op_hash).unwrap_err();
        assert!(
            matches!(err, VcsError::Integrity(_)),
            "parent swap after confinement must fail closed: {err}"
        );
        assert!(
            !outside.join("keep.txt").exists(),
            "restore must not write through swapped parent"
        );
        assert_eq!(fs::read(ws.join("dir_orig/keep.txt")).unwrap(), b"v1");
    }

    #[test]
    fn restore_removal_rejects_swapped_parent_without_deleting_outside() {
        let sb = VcsScratch::new("restore-swap-remove");
        let state = sb.root.join("state");
        let _override = override_state_dir(&state);
        provision_machine_anchor_key().unwrap();
        let ws = sb.root.join("ws");
        fs::create_dir_all(ws.join("dir")).unwrap();
        fs::write(ws.join("dir/keep.txt"), b"keep").unwrap();
        let outside = sb.root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("extra.txt"), b"OUTSIDE_SENTINEL").unwrap();

        let mut engine = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        engine.init_repo(&ws).unwrap();
        let snap = engine.snapshot(&ws, "base", &mut parser).unwrap();
        fs::write(ws.join("dir/extra.txt"), b"extra").unwrap();

        let ws_hook = ws.clone();
        let outside_hook = outside.clone();
        TEST_RESTORE_BEFORE_PHASE3.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                fs::rename(ws_hook.join("dir"), ws_hook.join("dir_orig")).unwrap();
                symlink(&outside_hook, ws_hook.join("dir")).unwrap();
            }));
        });
        let err = engine.restore(&ws, &snap.op.op_hash).unwrap_err();
        assert!(
            matches!(err, VcsError::Integrity(_)),
            "swapped removal parent must fail closed: {err}"
        );
        assert_eq!(
            fs::read(outside.join("extra.txt")).unwrap(),
            b"OUTSIDE_SENTINEL",
            "unlink must never follow swapped parent into outside dir"
        );
        assert!(ws.join("dir_orig/extra.txt").is_file());
    }
}
