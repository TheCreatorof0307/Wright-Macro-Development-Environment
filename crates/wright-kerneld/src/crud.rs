//! Sovereign Transactional Workspace CRUD Engine (M22 v2.2.0).
//!
//! Enforces strict workspace confinement, non-overridable secret/metadata denylists,
//! Optimistic Concurrency Control (BLAKE3 ETag), Premise AST invariant validation,
//! pre-image rollback journaling (`.wright/tx/`), atomic synced writes + parent directory
//! fsyncs, and non-destructive Delete-to-Sovereign-Trash (`.wright/trash/<tombstone_id>/`)
//! with cryptographic BLAKE3 integrity verification on deterministic restore.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::PremiseRule;
use crate::ffi_arena::{atomic_write_synced_at, detect_language};
use crate::semantic::{AstPremiseViolation, AstQueryEngine, validate_premise_ast};
use crate::vcs::{
    VcsError, blake3_hash, blake3_hash_parts, blake3_hex, is_protected_workspace_path,
    open_dir_path_nofollow, open_existing_child_dir, open_file_at_nofollow,
    open_lock_file_verified, open_or_create_child_dir, open_wright_dir_verified,
};
use crate::wire::MsgValue;
use crate::workspace_scan::is_unbounded_workspace_root;
use crate::wright_bus::{BusTopic, WrightBus};

pub const CRUD_MAX_READ_BYTES: usize = 4 * 1024 * 1024;

static CRUD_TX_SEQ: AtomicU64 = AtomicU64::new(1);
static CRUD_TRASH_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug)]
pub struct CrudError {
    pub code: String,
    pub message: String,
    pub current_etag: Option<String>,
    pub violations: Vec<AstPremiseViolation>,
}

impl CrudError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
            current_etag: None,
            violations: Vec::new(),
        }
    }

    pub fn policy(msg: impl Into<String>) -> Self {
        Self::new("POLICY_BLOCKED", msg)
    }

    pub fn conflict(current_etag: String, rel_path: &str) -> Self {
        Self {
            code: "CONFLICT_ETAG_MISMATCH".to_string(),
            message: format!(
                "CONFLICT_ETAG_MISMATCH: '{rel_path}' was modified on disk (current etag={})",
                &current_etag[..current_etag.len().min(16)]
            ),
            current_etag: Some(current_etag),
            violations: Vec::new(),
        }
    }

    pub fn premise(rel_path: &str, violations: Vec<AstPremiseViolation>) -> Self {
        let summary = violations
            .iter()
            .map(|v| format!("[{}] {}", v.kind, v.detail))
            .collect::<Vec<_>>()
            .join("; ");
        Self {
            code: "PREMISE_BLOCKED".to_string(),
            message: format!("PREMISE_BLOCKED on '{rel_path}': {summary}"),
            current_etag: None,
            violations,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CrudCreateResult {
    pub rel_path: String,
    pub abs_path: String,
    pub kind: String,
    pub blake3_hash: String,
    pub etag: String,
    pub byte_len: u64,
}

#[derive(Clone, Debug)]
pub struct CrudReadResult {
    pub rel_path: String,
    pub content: String,
    pub byte_len: u64,
    pub full_byte_len: u64,
    pub blake3_hash: String,
    pub etag: String,
    pub mtime_ns: i64,
    pub truncated_read_only: bool,
}

#[derive(Clone, Debug)]
pub struct CrudUpdateResult {
    pub rel_path: String,
    pub blake3_hash: String,
    pub etag: String,
    pub byte_len: u64,
}

#[derive(Clone, Debug)]
pub struct CrudRenameResult {
    pub from_rel: String,
    pub to_rel: String,
}

#[derive(Clone, Debug)]
pub struct CrudDeleteResult {
    pub tombstone_id: String,
    pub original_rel_path: String,
    pub kind: String,
    pub blake3_hash: String,
    pub byte_len: u64,
    pub deleted_epoch_ms: u64,
}

#[derive(Clone, Debug)]
pub struct CrudRestoreResult {
    pub tombstone_id: String,
    pub restored_rel_path: String,
    pub kind: String,
    pub blake3_hash: String,
}

#[derive(Clone, Debug)]
pub struct TrashEntry {
    pub tombstone_id: String,
    pub original_rel_path: String,
    pub kind: String,
    pub blake3_hash: String,
    pub byte_len: u64,
    pub deleted_epoch_ms: u64,
    pub actor_id: String,
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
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

fn extract_json_str(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = text.find(&needle)?;
    let rest = &text[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let bytes = after.as_bytes();
    if bytes.first().copied() != Some(b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if b == b'"' {
            return Some(out);
        }
        if b == b'\\' && i < bytes.len() {
            let esc = bytes[i];
            i += 1;
            match esc {
                b'\\' => out.push('\\'),
                b'"' => out.push('"'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                other => out.push(other as char),
            }
        } else {
            out.push(b as char);
        }
    }
    None
}

fn extract_json_u64(text: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let idx = text.find(&needle)?;
    let rest = &text[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let end = after
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(after.len());
    after[..end].parse::<u64>().ok()
}

fn is_protected_crud_rel(rel: &str, is_dir: bool) -> bool {
    is_protected_workspace_path(Path::new(rel), is_dir)
}

fn crud_from_vcs(err: VcsError) -> CrudError {
    match err {
        VcsError::Integrity(msg) => {
            CrudError::new("INTEGRITY_ERROR", format!("INTEGRITY_ERROR: {msg}"))
        }
        VcsError::Io(e) => CrudError::new("IO_ERROR", format!("I/O error: {e}")),
        other => CrudError::new("INTEGRITY_ERROR", format!("INTEGRITY_ERROR: {other}")),
    }
}

fn current_euid() -> u32 {
    // SAFETY: `geteuid` is always safe and thread-safe.
    unsafe { libc::geteuid() }
}

fn is_safe_regular_mode(mode: u32) -> bool {
    (mode & 0o7022) == 0
}

/// A `.wright` trust root must be an owner-only directory: no group/other
/// permission bits and no setuid/setgid/sticky special bits.
fn is_safe_wright_dir_mode(mode: u32) -> bool {
    (mode & 0o077) == 0 && (mode & 0o7000) == 0
}

fn wright_dir_identity_ok(is_dir: bool, uid: u32, euid: u32, mode: u32) -> bool {
    is_dir && uid == euid && is_safe_wright_dir_mode(mode)
}

/// Validates a verified `.wright` directory handle fail-closed on type, ownership,
/// and mode. Never chmod-repairs a pre-existing directory.
fn validate_wright_dir_handle(dir: &File) -> Result<(), CrudError> {
    let meta = dir
        .metadata()
        .map_err(|e| CrudError::new("IO_ERROR", format!("fstat .wright trust root failed: {e}")))?;
    let euid = current_euid();
    if !meta.is_dir() {
        return Err(CrudError::policy(
            "POLICY_BLOCKED: .wright trust root is not a directory",
        ));
    }
    if meta.uid() != euid {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: foreign-owned .wright trust root (uid={}, euid={euid})",
            meta.uid()
        )));
    }
    if !wright_dir_identity_ok(true, meta.uid(), euid, meta.mode()) {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: unsafe .wright trust root mode {:o} (must be euid-owned private owner-only directory, group/other and special bits clear)",
            meta.mode() & 0o7777
        )));
    }
    Ok(())
}

fn verify_owned_regular_meta(meta: &fs::Metadata, context: &str) -> Result<(), CrudError> {
    if !meta.is_file()
        || meta.uid() != current_euid()
        || meta.nlink() != 1
        || !is_safe_regular_mode(meta.mode())
    {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: {context} failed owned non-hardlinked regular-file mode verification"
        )));
    }
    Ok(())
}

fn map_leaf_open_err(err: VcsError, context: &str) -> CrudError {
    match err {
        VcsError::Integrity(msg) => CrudError::policy(format!("POLICY_BLOCKED: {context}: {msg}")),
        VcsError::Io(e) if e.kind() == std::io::ErrorKind::NotFound => {
            CrudError::new("NOT_FOUND", format!("NOT_FOUND: {context}"))
        }
        other => crud_from_vcs(other),
    }
}

fn read_bounded_from_file(
    mut file: File,
    meta: &fs::Metadata,
    max_bytes: usize,
    context: &str,
) -> Result<(Vec<u8>, u64, bool), CrudError> {
    let full_len = meta.len();
    let truncated = full_len > max_bytes as u64;
    let mut buf = Vec::with_capacity(full_len.min(max_bytes as u64) as usize);
    let mut limited = (&mut file).take(max_bytes as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| CrudError::new("IO_ERROR", format!("read {context} failed: {e}")))?;
    Ok((buf, full_len, truncated))
}

/// Opens a direct child regular file via `openat(..., O_NOFOLLOW|O_NONBLOCK)` against the
/// caller's verified parent dirfd and validates owner/nlink/mode on the opened fd before reading.
fn read_regular_bytes_at_verified(
    parent: &File,
    name: &str,
    max_bytes: usize,
    context: &str,
) -> Result<(Vec<u8>, u64, bool, fs::Metadata), CrudError> {
    let file = open_file_at_nofollow(parent, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)
        .map_err(|e| map_leaf_open_err(e, context))?;
    let meta = file
        .metadata()
        .map_err(|e| CrudError::new("IO_ERROR", format!("fstat {context} failed: {e}")))?;
    verify_owned_regular_meta(&meta, context)?;
    let (buf, full_len, truncated) = read_bounded_from_file(file, &meta, max_bytes, context)?;
    Ok((buf, full_len, truncated, meta))
}

/// Path-based regular-file read retained for the public payload-hash helper. Verifies
/// owner/nlink/mode on the opened fd before reading content.
fn read_regular_bytes_crud(
    path: &Path,
    max_bytes: usize,
    context: &str,
) -> Result<(Vec<u8>, u64, bool), CrudError> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(code)
                if code == libc::ELOOP || code == libc::ENOTSUP || code == libc::EOPNOTSUPP =>
            {
                CrudError::policy(format!("POLICY_BLOCKED: symlink rejected for {context}"))
            }
            _ => CrudError::new("IO_ERROR", format!("read {context} failed: {e}")),
        })?;
    let meta = file
        .metadata()
        .map_err(|e| CrudError::new("IO_ERROR", format!("fstat {context} failed: {e}")))?;
    verify_owned_regular_meta(&meta, context)?;
    read_bounded_from_file(file, &meta, max_bytes, context)
}

fn c_child_name(name: &str) -> Result<CString, CrudError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: invalid path component '{name}'"
        )));
    }
    CString::new(name)
        .map_err(|_| CrudError::policy("POLICY_BLOCKED: NUL in path component rejected"))
}

fn fstatat_raw(dir: &File, name: &str) -> Result<Option<libc::stat>, CrudError> {
    let c = c_child_name(name)?;
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `dir` is an open dir fd, `c` is NUL-terminated, and `st` is writable storage.
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            c.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(CrudError::new(
            "IO_ERROR",
            format!("fstatat '{name}' failed: {err}"),
        ));
    }
    // SAFETY: successful `fstatat` initialized `st`.
    Ok(Some(unsafe { st.assume_init() }))
}

fn leaf_type_bits(st: &libc::stat) -> libc::mode_t {
    st.st_mode & libc::S_IFMT
}

/// Probes a direct child via `fstatat(AT_SYMLINK_NOFOLLOW)` at use time, rejecting symlinks
/// and non-regular/non-directory entries with `POLICY_BLOCKED`.
fn probe_leaf_at(
    dir: &File,
    name: &str,
    rel: &str,
) -> Result<Option<libc::mode_t>, CrudError> {
    let Some(st) = fstatat_raw(dir, name)? else {
        return Ok(None);
    };
    let ftype = leaf_type_bits(&st);
    if ftype == libc::S_IFLNK {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: symlink path component rejected: '{rel}'"
        )));
    }
    if ftype != libc::S_IFREG && ftype != libc::S_IFDIR {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: unsupported non-regular target type: '{rel}'"
        )));
    }
    Ok(Some(ftype))
}

fn unlinkat_name(dir: &File, name: &str, flags: libc::c_int) -> std::io::Result<()> {
    let c = CString::new(name).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "NUL in unlinkat name rejected",
        )
    })?;
    // SAFETY: `dir` is a valid dir fd and `c` is a valid NUL-terminated name.
    let rc = unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), flags) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn renameat_nofollow(
    src_dir: &File,
    src_name: &str,
    dst_dir: &File,
    dst_name: &str,
) -> std::io::Result<()> {
    let src_c = CString::new(src_name).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "NUL in rename source rejected",
        )
    })?;
    let dst_c = CString::new(dst_name).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "NUL in rename destination rejected",
        )
    })?;
    // SAFETY: both dir fds are open and both C strings are NUL-terminated; `renameat` retains no pointers.
    let rc = unsafe {
        libc::renameat(
            src_dir.as_raw_fd(),
            src_c.as_ptr(),
            dst_dir.as_raw_fd(),
            dst_c.as_ptr(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn read_dir_names(dir: &File) -> Result<Vec<String>, CrudError> {
    let fd_path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let rd = fs::read_dir(&fd_path)
        .map_err(|e| CrudError::new("IO_ERROR", format!("read_dir on dirfd failed: {e}")))?;
    let mut names = Vec::new();
    for ent in rd {
        let ent = ent.map_err(|e| CrudError::new("IO_ERROR", format!("dir entry error: {e}")))?;
        let os = ent.file_name();
        let name = os.to_str().ok_or_else(|| {
            CrudError::policy("POLICY_BLOCKED: non-UTF8 directory entry name rejected")
        })?;
        names.push(name.to_string());
    }
    names.sort();
    Ok(names)
}

#[cfg(test)]
thread_local! {
    static CRUD_TEST_POST_PARENT_OPEN_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn run_crud_test_post_parent_open_hook() {
    CRUD_TEST_POST_PARENT_OPEN_HOOK.with(|hook| {
        if let Some(f) = hook.borrow_mut().take() {
            f();
        }
    });
}

#[cfg(not(test))]
#[inline]
fn run_crud_test_post_parent_open_hook() {}

struct ResolvedCrudPath {
    canon_root: PathBuf,
    clean_rel_path: PathBuf,
    rel_str: String,
    abs_path: PathBuf,
}

fn canonical_workspace_root(workspace_root: &Path) -> Result<PathBuf, CrudError> {
    let canon_root = fs::canonicalize(workspace_root).map_err(|e| {
        CrudError::policy(format!(
            "POLICY_BLOCKED: invalid workspace root '{}': {e}",
            workspace_root.display()
        ))
    })?;
    if !canon_root.is_dir() || is_unbounded_workspace_root(&canon_root) {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: unbounded or non-directory workspace root '{}'",
            canon_root.display()
        )));
    }
    Ok(canon_root)
}

fn clean_crud_rel(
    canon_root: &Path,
    raw_path: &str,
    is_dir: bool,
) -> Result<(PathBuf, String), CrudError> {
    if raw_path.trim().is_empty() || raw_path.contains('\0') {
        return Err(CrudError::policy(
            "POLICY_BLOCKED: empty or invalid target path",
        ));
    }
    let raw_candidate = Path::new(raw_path);
    let rel_candidate: PathBuf = if raw_candidate.is_absolute() {
        raw_candidate
            .strip_prefix(canon_root)
            .map_err(|_| {
                CrudError::policy(format!(
                    "POLICY_BLOCKED: path '{}' escapes workspace root '{}'",
                    raw_path,
                    canon_root.display()
                ))
            })?
            .to_path_buf()
    } else {
        raw_candidate.to_path_buf()
    };
    let mut clean_rel_path = PathBuf::new();
    for comp in rel_candidate.components() {
        match comp {
            Component::Normal(p) => clean_rel_path.push(p),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CrudError::policy(format!(
                    "POLICY_BLOCKED: path traversal rejected: '{raw_path}'"
                )));
            }
        }
    }
    if clean_rel_path.as_os_str().is_empty() {
        return Err(CrudError::policy(
            "POLICY_BLOCKED: cannot target workspace root directly",
        ));
    }
    let rel_str = clean_rel_path.to_string_lossy().replace('\\', "/");
    if is_protected_crud_rel(&rel_str, is_dir) {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: secret or protected metadata path denied: '{rel_str}'"
        )));
    }
    Ok((clean_rel_path, rel_str))
}

fn resolve_crud_path(
    workspace_root: &Path,
    raw_path: &str,
    is_dir: bool,
) -> Result<ResolvedCrudPath, CrudError> {
    let canon_root = canonical_workspace_root(workspace_root)?;
    // Fail closed on an existing symlinked/non-directory/foreign/unreadable/unsafe-mode .wright
    // trust root even for read-only CRUD operations that do not otherwise take the CRUD lock.
    match open_wright_dir_verified(&canon_root, false) {
        Ok(dir) => validate_wright_dir_handle(&dir)?,
        Err(VcsError::NotInitialized(_)) => {}
        Err(e) => return Err(crud_from_vcs(e)),
    }
    let (clean_rel_path, rel_str) = clean_crud_rel(&canon_root, raw_path, is_dir)?;
    let abs_path = canon_root.join(&clean_rel_path);
    Ok(ResolvedCrudPath {
        canon_root,
        clean_rel_path,
        rel_str,
        abs_path,
    })
}

/// Opens the verified parent directory of `clean_rel_path` component-by-component via
/// `openat(..., O_DIRECTORY|O_NOFOLLOW)` from a held workspace-root dirfd. Returns the held
/// parent dirfd plus the final leaf name for all subsequent dirfd-relative syscalls.
fn open_verified_parent_dir(
    canon_root: &Path,
    clean_rel_path: &Path,
    create_missing: bool,
    rel_label: &str,
) -> Result<(File, String), CrudError> {
    let mut names: Vec<String> = Vec::new();
    for comp in clean_rel_path.components() {
        match comp {
            Component::Normal(os) => {
                let name = os.to_str().ok_or_else(|| {
                    CrudError::policy("POLICY_BLOCKED: non-UTF8 path component rejected")
                })?;
                names.push(name.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CrudError::policy(format!(
                    "POLICY_BLOCKED: path traversal rejected: '{rel_label}'"
                )));
            }
        }
    }
    let leaf = names.pop().ok_or_else(|| {
        CrudError::policy("POLICY_BLOCKED: cannot target workspace root directly")
    })?;
    let mut cur = open_dir_path_nofollow(canon_root).map_err(|e| match e {
        VcsError::Integrity(msg) => CrudError::policy(format!("POLICY_BLOCKED: {msg}")),
        other => crud_from_vcs(other),
    })?;
    for name in names {
        let next = if create_missing {
            open_or_create_child_dir(&cur, &name, 0o777, false)
        } else {
            open_existing_child_dir(&cur, &name, false)
        };
        cur = match next {
            Ok(dir) => dir,
            Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(CrudError::new(
                    "NOT_FOUND",
                    format!("NOT_FOUND: '{rel_label}'"),
                ));
            }
            Err(VcsError::Integrity(msg)) => {
                return Err(CrudError::policy(format!("POLICY_BLOCKED: {msg}")));
            }
            Err(other) => return Err(crud_from_vcs(other)),
        };
    }
    Ok((cur, leaf))
}

/// Validates workspace confinement + non-overridable secret/metadata denylist and rejects
/// any symlink path component under the canonical workspace root. Retained as a public
/// compatibility checker; mutating/reading callers use held parent dirfds instead.
pub fn validate_crud_target(
    workspace_root: &Path,
    raw_path: &str,
    is_dir: bool,
) -> Result<(PathBuf, String, PathBuf), CrudError> {
    let resolved = resolve_crud_path(workspace_root, raw_path, is_dir)?;
    let canon_root = resolved.canon_root;
    let clean_rel_path = resolved.clean_rel_path;
    let rel_str = resolved.rel_str;
    // Walk existing components via lstat: reject symlinks, non-directory parents,
    // and FIFOs/sockets/devices as targets before any operation.
    let total = clean_rel_path.components().count();
    let mut cur = canon_root.clone();
    for (idx, comp) in clean_rel_path.components().enumerate() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            let last = idx + 1 == total;
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(CrudError::policy(format!(
                            "POLICY_BLOCKED: symlink path component rejected: '{rel_str}'"
                        )));
                    }
                    if !last && !meta.is_dir() {
                        return Err(CrudError::policy(format!(
                            "POLICY_BLOCKED: parent component is not a directory: '{rel_str}'"
                        )));
                    }
                    if last && !meta.is_dir() && !meta.is_file() {
                        return Err(CrudError::policy(format!(
                            "POLICY_BLOCKED: unsupported non-regular target type: '{rel_str}'"
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => {
                    return Err(CrudError::policy(format!(
                        "POLICY_BLOCKED: cannot inspect target '{rel_str}': {e}"
                    )));
                }
            }
        }
    }
    let abs_path = canon_root.join(&clean_rel_path);
    Ok((canon_root, rel_str, abs_path))
}

fn readlink_at(dir: &File, name: &str) -> Result<String, CrudError> {
    let c = c_child_name(name)?;
    let mut buf = vec![0u8; 4096];
    // SAFETY: `dir` is a valid dir fd, `c` is NUL-terminated, and `buf` is writable memory.
    let n = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            c.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if n < 0 {
        return Err(CrudError::new(
            "IO_ERROR",
            format!(
                "readlinkat '{name}' failed: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    let n = n as usize;
    if n >= buf.len() {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: symlink target too long for '{name}'"
        )));
    }
    Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
}

fn collect_tree_hashes_at(
    dir: &File,
    prefix: &str,
    out: &mut Vec<(String, bool, [u8; 32], u64)>,
    total_bytes: &mut u64,
) -> Result<(), CrudError> {
    for name in read_dir_names(dir)? {
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let st = fstatat_raw(dir, &name)?.ok_or_else(|| {
            CrudError::new(
                "IO_ERROR",
                format!("dir entry vanished during hashing: '{rel}'"),
            )
        })?;
        let ftype = leaf_type_bits(&st);
        let is_dir = ftype == libc::S_IFDIR;
        if is_protected_workspace_path(Path::new(&rel), is_dir) {
            return Err(CrudError::policy(format!(
                "POLICY_BLOCKED: secret or protected path inside directory payload rejected: '{rel}'"
            )));
        }
        if ftype == libc::S_IFLNK {
            let target = readlink_at(dir, &name)?;
            let h = blake3_hash(target.as_bytes());
            out.push((rel, false, h, 0));
        } else if ftype == libc::S_IFDIR {
            out.push((rel.clone(), true, blake3_hash(b"dir"), 0));
            let child = open_existing_child_dir(dir, &name, false).map_err(|e| match e {
                VcsError::Integrity(msg) => CrudError::policy(format!("POLICY_BLOCKED: {msg}")),
                other => crud_from_vcs(other),
            })?;
            collect_tree_hashes_at(&child, &rel, out, total_bytes)?;
        } else if ftype == libc::S_IFREG {
            let (bytes, _, truncated, _) = read_regular_bytes_at_verified(
                dir,
                &name,
                CRUD_PAYLOAD_HASH_MAX_BYTES,
                &format!("payload '{rel}'"),
            )?;
            if truncated {
                return Err(CrudError::new(
                    "IO_ERROR",
                    format!("payload '{rel}' exceeds payload hashing cap"),
                ));
            }
            let sz = bytes.len() as u64;
            *total_bytes = total_bytes.saturating_add(sz);
            out.push((rel, false, blake3_hash(&bytes), sz));
        } else {
            return Err(CrudError::policy(format!(
                "POLICY_BLOCKED: unsupported non-regular entry '{rel}' in directory payload"
            )));
        }
    }
    Ok(())
}

fn compute_payload_blake3_at(
    parent: &File,
    name: &str,
    context: &str,
) -> Result<(String, u64), CrudError> {
    let st = fstatat_raw(parent, name)?.ok_or_else(|| {
        CrudError::new(
            "NOT_FOUND",
            format!("NOT_FOUND: payload '{context}' missing"),
        )
    })?;
    let ftype = leaf_type_bits(&st);
    if ftype == libc::S_IFLNK {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: refusing symlink payload '{context}'"
        )));
    }
    if ftype == libc::S_IFREG {
        let (bytes, _, truncated, _) = read_regular_bytes_at_verified(
            parent,
            name,
            CRUD_PAYLOAD_HASH_MAX_BYTES,
            &format!("payload '{context}'"),
        )?;
        if truncated {
            return Err(CrudError::new(
                "IO_ERROR",
                format!("payload '{context}' exceeds payload hashing cap"),
            ));
        }
        return Ok((blake3_hex(&bytes), bytes.len() as u64));
    }
    if ftype == libc::S_IFDIR {
        let root_dir = open_existing_child_dir(parent, name, false).map_err(|e| match e {
            VcsError::Integrity(msg) => CrudError::policy(format!("POLICY_BLOCKED: {msg}")),
            other => crud_from_vcs(other),
        })?;
        let mut entries: Vec<(String, bool, [u8; 32], u64)> = Vec::new();
        let mut total_bytes = 0u64;
        collect_tree_hashes_at(&root_dir, "", &mut entries, &mut total_bytes)?;
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut manifest_buf = Vec::with_capacity(entries.len() * 64 + 32);
        manifest_buf.extend_from_slice(b"wright-trash-dir-v1\n");
        for (rel, is_dir, h, sz) in entries {
            let tag = if is_dir { "D" } else { "F" };
            let line = format!("{tag}:{rel}:{}:{sz}\n", crate::vcs::hex_32(&h));
            manifest_buf.extend_from_slice(line.as_bytes());
        }
        return Ok((blake3_hex(&manifest_buf), total_bytes));
    }
    Err(CrudError::policy(format!(
        "POLICY_BLOCKED: unsupported non-regular/non-dir target '{context}'"
    )))
}

fn is_source_code_path(path: &Path, content: &[u8]) -> bool {
    let lang = detect_language(path, content);
    !matches!(lang.as_str(), "plain" | "text" | "unknown" | "")
}

fn contains_ident_token(haystack: &str, token: &str) -> bool {
    let hb = haystack.as_bytes();
    let tb = token.as_bytes();
    if tb.is_empty() || tb.len() > hb.len() {
        return false;
    }
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(token) {
        let idx = start + rel;
        let end = idx + tb.len();
        let left_ok = idx == 0 || !is_ident(hb[idx - 1]);
        let right_ok = end == hb.len() || !is_ident(hb[end]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

/// Checks live-code quad-precision narrowing casts (e.g. `f128` -> `as f64`) on newly created source files,
/// strictly stripping comments and string literals via simple lexer pass so test/doc strings never false-positive.
pub fn detect_static_precision_narrowing(path: &Path, content: &str) -> Vec<AstPremiseViolation> {
    if !is_source_code_path(path, content.as_bytes()) {
        return Vec::new();
    }
    let is_rust = path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("rs"));
    let stripped = strip_comments_and_strings(content, is_rust);
    // Collapse whitespace runs to single ASCII space so `as  f64` / `as\nf64` / `static_cast< double >` cannot bypass.
    let mut norm = String::with_capacity(stripped.len());
    let mut prev_ws = false;
    for ch in stripped.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                norm.push(' ');
                prev_ws = true;
            }
        } else {
            norm.push(ch);
            prev_ws = false;
        }
    }
    let compact_upper: String = norm
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let has_quad = contains_ident_token(&norm, "f128")
        || contains_ident_token(&norm, "__float128")
        || compact_upper.contains("REAL(16)");
    let has_narrow = contains_ident_token(&norm, "as f64")
        || contains_ident_token(&norm, "as f32")
        || compact_upper.contains("STATIC_CAST<DOUBLE>")
        || compact_upper.contains("STATIC_CAST<FLOAT>")
        || compact_upper.contains("DBLE(");
    if has_quad && has_narrow {
        return vec![AstPremiseViolation {
            kind: "QuadPrecisionDowngrade".to_string(),
            detail: "blocked live-code quad-precision narrowing cast (f128/REAL(16)/__float128 -> f64/double)".to_string(),
        }];
    }
    Vec::new()
}

fn strip_comments_and_strings(src: &str, nested_block_comments: bool) -> String {
    let bytes = src.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        // Line comment //
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(b' ');
            continue;
        }
        // Block comment /* ... */ (nested for Rust, flat for C/C++)
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if nested_block_comments && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out.push(b' ');
            continue;
        }
        // Rust raw string literal r"..." / r#"..."# / br#"..."#
        let raw_start = if b == b'r'
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            Some(i + 1)
        } else if b == b'b'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'r'
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_start {
            let mut hashes = 0usize;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'"' {
                        let mut k = 0usize;
                        while k < hashes && j + 1 + k < bytes.len() && bytes[j + 1 + k] == b'#' {
                            k += 1;
                        }
                        if k == hashes {
                            j += 1 + hashes;
                            break;
                        }
                    }
                    j += 1;
                }
                i = j;
                out.push(b' ');
                continue;
            }
        }
        // Character literal (e.g. '"' or '\'') so embedded quotes never flip string state.
        if b == b'\'' && i + 2 < bytes.len() {
            if bytes[i + 1] == b'\\' && i + 3 < bytes.len() && bytes[i + 3] == b'\'' {
                i += 4;
                out.push(b' ');
                continue;
            }
            if bytes[i + 1] != b'\'' && bytes[i + 1] != b'\n' && bytes[i + 2] == b'\'' {
                i += 3;
                out.push(b' ');
                continue;
            }
        }
        // Double-quoted string literal (handles b"..." too since `b` is non-harmful prefix)
        if b == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(b' ');
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn run_crud_premise_check(
    abs_path: &Path,
    rel_path: &str,
    before: &str,
    after: &str,
    premise_rules: &[PremiseRule],
    ast_engine: &mut AstQueryEngine,
) -> Result<(), CrudError> {
    if !is_source_code_path(abs_path, after.as_bytes())
        && !is_source_code_path(abs_path, before.as_bytes())
    {
        return Ok(());
    }
    let res = validate_premise_ast(ast_engine, abs_path, before, after, premise_rules, &[]);
    if !res.ok {
        return Err(CrudError::premise(rel_path, res.violations));
    }
    let static_vs = detect_static_precision_narrowing(abs_path, after);
    if !static_vs.is_empty() {
        return Err(CrudError::premise(rel_path, static_vs));
    }
    Ok(())
}

const CRUD_PAYLOAD_HASH_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Deterministic recursive BLAKE3 hash for a file or directory payload (used for Sovereign Trash & Restore).
pub fn compute_payload_blake3(path: &Path) -> Result<(String, u64), CrudError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| CrudError::new("IO_ERROR", format!("stat '{}' failed: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: refusing symlink payload '{}'",
            path.display()
        )));
    }
    if meta.is_file() {
        let (bytes, _, truncated) = read_regular_bytes_crud(
            path,
            CRUD_PAYLOAD_HASH_MAX_BYTES,
            &format!("payload '{}'", path.display()),
        )?;
        if truncated {
            return Err(CrudError::new(
                "IO_ERROR",
                format!("payload '{}' exceeds payload hashing cap", path.display()),
            ));
        }
        return Ok((blake3_hex(&bytes), bytes.len() as u64));
    }
    if meta.is_dir() {
        let mut entries: Vec<(String, bool, [u8; 32], u64)> = Vec::new();
        let mut total_bytes = 0u64;
        collect_tree_hashes(path, path, &mut entries, &mut total_bytes)?;
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut manifest_buf = Vec::with_capacity(entries.len() * 64 + 32);
        manifest_buf.extend_from_slice(b"wright-trash-dir-v1\n");
        for (rel, is_dir, h, sz) in entries {
            let tag = if is_dir { "D" } else { "F" };
            let line = format!("{tag}:{rel}:{}:{sz}\n", crate::vcs::hex_32(&h));
            manifest_buf.extend_from_slice(line.as_bytes());
        }
        return Ok((blake3_hex(&manifest_buf), total_bytes));
    }
    Err(CrudError::policy(format!(
        "POLICY_BLOCKED: unsupported non-regular/non-dir target '{}'",
        path.display()
    )))
}

fn collect_tree_hashes(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, bool, [u8; 32], u64)>,
    total_bytes: &mut u64,
) -> Result<(), CrudError> {
    let rd = fs::read_dir(cur)
        .map_err(|e| CrudError::new("IO_ERROR", format!("read_dir '{}' failed: {e}", cur.display())))?;
    for ent in rd {
        let ent = ent.map_err(|e| CrudError::new("IO_ERROR", format!("dir entry error: {e}")))?;
        let p = ent.path();
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| CrudError::new("IO_ERROR", format!("stat '{}' failed: {e}", p.display())))?;
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        if is_protected_workspace_path(Path::new(&rel), meta.is_dir()) {
            return Err(CrudError::policy(format!(
                "POLICY_BLOCKED: secret or protected path inside directory payload rejected: '{rel}'"
            )));
        }
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&p).unwrap_or_default();
            let h = blake3_hash(link_target.to_string_lossy().as_bytes());
            out.push((rel, false, h, 0));
        } else if meta.is_dir() {
            out.push((rel, true, blake3_hash(b"dir"), 0));
            collect_tree_hashes(root, &p, out, total_bytes)?;
        } else if meta.is_file() {
            let (bytes, _, truncated) = read_regular_bytes_crud(
                &p,
                CRUD_PAYLOAD_HASH_MAX_BYTES,
                &format!("payload '{}'", p.display()),
            )?;
            if truncated {
                return Err(CrudError::new(
                    "IO_ERROR",
                    format!("payload '{}' exceeds payload hashing cap", p.display()),
                ));
            }
            let sz = bytes.len() as u64;
            *total_bytes = total_bytes.saturating_add(sz);
            out.push((rel, false, blake3_hash(&bytes), sz));
        } else {
            return Err(CrudError::policy(format!(
                "POLICY_BLOCKED: unsupported non-regular entry '{}' in directory payload",
                p.display()
            )));
        }
    }
    Ok(())
}

struct CrudLock {
    _lock: File,
    wright_dir: File,
}

/// Cross-process exclusive advisory flock guarding CRUD OCC check-and-mutate sequences.
/// Opens `.wright` via `openat(..., O_NOFOLLOW|O_DIRECTORY)` and rejects symlinked/foreign roots
/// as well as pre-existing directories with unsafe group/other/special mode bits.
fn acquire_crud_flock(canon_root: &Path) -> Result<CrudLock, CrudError> {
    let wright_dir = open_wright_dir_verified(canon_root, true).map_err(crud_from_vcs)?;
    validate_wright_dir_handle(&wright_dir)?;
    let f = open_lock_file_verified(&wright_dir, ".crud.lock").map_err(crud_from_vcs)?;
    // SAFETY: `f.as_raw_fd()` is a valid open file descriptor; `flock` blocks until acquired.
    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(CrudError::new(
            "IO_ERROR",
            format!("flock(.crud.lock) failed: {}", std::io::Error::last_os_error()),
        ));
    }
    Ok(CrudLock {
        _lock: f,
        wright_dir,
    })
}

pub fn crud_create(
    workspace_root: &Path,
    rel_path: &str,
    kind: &str,
    content: &str,
    overwrite: bool,
    premise_rules: &[PremiseRule],
    ast_engine: &mut AstQueryEngine,
) -> Result<CrudCreateResult, CrudError> {
    let is_dir = match kind {
        "file" => false,
        "dir" => true,
        other => {
            return Err(CrudError::new(
                "INVALID_ARG",
                format!("crud_create kind must be 'file' or 'dir', got '{other}'"),
            ));
        }
    };
    let canon_root_pre = canonical_workspace_root(workspace_root)?;
    let crud_lock = acquire_crud_flock(&canon_root_pre)?;
    let _ = &crud_lock;
    let resolved = resolve_crud_path(&canon_root_pre, rel_path, is_dir)?;
    let (parent_fd, leaf) = open_verified_parent_dir(
        &resolved.canon_root,
        &resolved.clean_rel_path,
        true,
        &resolved.rel_str,
    )?;
    run_crud_test_post_parent_open_hook();
    let existing_type = probe_leaf_at(&parent_fd, &leaf, &resolved.rel_str)?;
    let existed = existing_type.is_some();

    if is_dir {
        if existed && !overwrite {
            return Err(CrudError::new(
                "ALREADY_EXISTS",
                format!("ALREADY_EXISTS: '{}' already exists", resolved.rel_str),
            ));
        }
        if let Some(ftype) = existing_type
            && ftype != libc::S_IFDIR
        {
            return Err(CrudError::policy(format!(
                "POLICY_BLOCKED: target '{}' exists and is not a directory",
                resolved.rel_str
            )));
        }
        if !existed {
            let c = c_child_name(&leaf)?;
            // SAFETY: `parent_fd` is a valid dir fd and `c` is a NUL-terminated leaf name;
            // `mkdirat` creates the directory or fails without retaining pointers.
            let rc = unsafe { libc::mkdirat(parent_fd.as_raw_fd(), c.as_ptr(), 0o777) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EEXIST) {
                    return Err(CrudError::new(
                        "ALREADY_EXISTS",
                        format!("ALREADY_EXISTS: '{}' already exists", resolved.rel_str),
                    ));
                }
                return Err(CrudError::new(
                    "IO_ERROR",
                    format!("create dir '{}': {err}", resolved.rel_str),
                ));
            }
        }
        parent_fd.sync_all().map_err(|e| {
            CrudError::new(
                "IO_ERROR",
                format!("fsync dir '{}' failed: {e}", resolved.rel_str),
            )
        })?;
        return Ok(CrudCreateResult {
            rel_path: resolved.rel_str,
            abs_path: resolved.abs_path.to_string_lossy().into_owned(),
            kind: "dir".to_string(),
            blake3_hash: String::new(),
            etag: String::new(),
            byte_len: 0,
        });
    }

    if existed && !overwrite {
        return Err(CrudError::new(
            "ALREADY_EXISTS",
            format!("ALREADY_EXISTS: '{}' already exists", resolved.rel_str),
        ));
    }
    if let Some(ftype) = existing_type
        && ftype != libc::S_IFREG
    {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: target '{}' is not a regular file",
            resolved.rel_str
        )));
    }

    let before_str = if existed {
        let context = format!("existing '{}'", resolved.rel_str);
        let (buf, _, trunc, _) =
            read_regular_bytes_at_verified(&parent_fd, &leaf, CRUD_MAX_READ_BYTES, &context)?;
        if trunc {
            return Err(CrudError::new(
                "IO_ERROR",
                format!(
                    "existing file '{}' exceeds 4 MiB transactional cap",
                    resolved.rel_str
                ),
            ));
        }
        String::from_utf8_lossy(&buf).into_owned()
    } else {
        String::new()
    };

    run_crud_premise_check(
        &resolved.abs_path,
        &resolved.rel_str,
        &before_str,
        content,
        premise_rules,
        ast_engine,
    )?;

    atomic_write_synced_at(&parent_fd, &leaf, content.as_bytes(), None).map_err(|e| {
        CrudError::new(
            "IO_ERROR",
            format!("atomic write '{}': {e}", resolved.rel_str),
        )
    })?;

    let digest = blake3_hex(content.as_bytes());
    Ok(CrudCreateResult {
        rel_path: resolved.rel_str,
        abs_path: resolved.abs_path.to_string_lossy().into_owned(),
        kind: "file".to_string(),
        blake3_hash: digest.clone(),
        etag: digest,
        byte_len: content.len() as u64,
    })
}

pub fn crud_read(
    workspace_root: &Path,
    rel_path: &str,
    offset: u64,
    max_bytes: usize,
) -> Result<CrudReadResult, CrudError> {
    let resolved = resolve_crud_path(workspace_root, rel_path, false)?;
    let (parent_fd, leaf) = open_verified_parent_dir(
        &resolved.canon_root,
        &resolved.clean_rel_path,
        false,
        &resolved.rel_str,
    )?;
    run_crud_test_post_parent_open_hook();
    match probe_leaf_at(&parent_fd, &leaf, &resolved.rel_str)? {
        None => {
            return Err(CrudError::new(
                "NOT_FOUND",
                format!("NOT_FOUND: '{}'", resolved.rel_str),
            ));
        }
        Some(ftype) if ftype != libc::S_IFREG => {
            return Err(CrudError::new(
                "INVALID_ARG",
                format!("'{}' is not a regular file", resolved.rel_str),
            ));
        }
        Some(_) => {}
    }
    let context = format!("'{}'", resolved.rel_str);
    let (all_bytes, full_byte_len, truncated_read_only, meta) =
        read_regular_bytes_at_verified(&parent_fd, &leaf, CRUD_MAX_READ_BYTES, &context)?;
    let mtime_ns = meta.mtime() * 1_000_000_000 + meta.mtime_nsec();
    let digest = blake3_hex(&all_bytes);

    let cap = if max_bytes == 0 {
        CRUD_MAX_READ_BYTES
    } else {
        max_bytes.min(CRUD_MAX_READ_BYTES)
    };
    let start = (offset as usize).min(all_bytes.len());
    let end = start.saturating_add(cap).min(all_bytes.len());
    let slice = &all_bytes[start..end];
    let content = String::from_utf8_lossy(slice).into_owned();

    Ok(CrudReadResult {
        rel_path: resolved.rel_str,
        content,
        byte_len: slice.len() as u64,
        full_byte_len,
        blake3_hash: digest.clone(),
        etag: digest,
        mtime_ns,
        truncated_read_only,
    })
}

pub fn crud_update(
    workspace_root: &Path,
    rel_path: &str,
    content: &str,
    expected_etag: Option<&str>,
    run_premise: bool,
    premise_rules: &[PremiseRule],
    ast_engine: &mut AstQueryEngine,
) -> Result<CrudUpdateResult, CrudError> {
    let canon_root_pre = canonical_workspace_root(workspace_root)?;
    let crud_lock = acquire_crud_flock(&canon_root_pre)?;
    let resolved = resolve_crud_path(&canon_root_pre, rel_path, false)?;
    let (parent_fd, leaf) = open_verified_parent_dir(
        &resolved.canon_root,
        &resolved.clean_rel_path,
        false,
        &resolved.rel_str,
    )?;
    run_crud_test_post_parent_open_hook();
    match probe_leaf_at(&parent_fd, &leaf, &resolved.rel_str)? {
        None => {
            return Err(CrudError::new(
                "NOT_FOUND",
                format!("NOT_FOUND: '{}'", resolved.rel_str),
            ));
        }
        Some(ftype) if ftype != libc::S_IFREG => {
            return Err(CrudError::policy(format!(
                "POLICY_BLOCKED: target '{}' is not a regular file",
                resolved.rel_str
            )));
        }
        Some(_) => {}
    }
    let context = format!("'{}'", resolved.rel_str);
    let (before_buf, _, truncated, _) =
        read_regular_bytes_at_verified(&parent_fd, &leaf, CRUD_MAX_READ_BYTES, &context)?;
    if truncated {
        return Err(CrudError::new(
            "IO_ERROR",
            format!(
                "'{}' exceeds 4 MiB read-only cap (0 bytes written)",
                resolved.rel_str
            ),
        ));
    }
    let before_bytes = before_buf.as_slice();
    let current_etag = blake3_hex(before_bytes);
    if let Some(exp) = expected_etag
        && !exp.is_empty()
        && exp != current_etag
    {
        return Err(CrudError::conflict(current_etag, &resolved.rel_str));
    }

    if run_premise {
        let before_str = String::from_utf8_lossy(before_bytes);
        run_crud_premise_check(
            &resolved.abs_path,
            &resolved.rel_str,
            &before_str,
            content,
            premise_rules,
            ast_engine,
        )?;
    }

    // Write pre-image rollback journal under .wright/tx/<tx_id>/ before touching target.
    let seq = CRUD_TX_SEQ.fetch_add(1, Ordering::AcqRel);
    let now_ms = epoch_ms();
    let tx_id = format!("crud_{now_ms}_{}_{seq}", std::process::id());
    let tx_root_fd = open_or_create_child_dir(&crud_lock.wright_dir, "tx", 0o700, true)
        .map_err(crud_from_vcs)?;
    let tx_fd = open_or_create_child_dir(&tx_root_fd, &tx_id, 0o700, true)
        .map_err(crud_from_vcs)?;
    atomic_write_synced_at(&tx_fd, "pre_0.bak", before_bytes, Some(0o600))
        .map_err(|e| CrudError::new("IO_ERROR", format!("write pre-image failed: {e}")))?;

    let write_journal = |status: &str| -> Result<(), CrudError> {
        let j = format!(
            "{{\n  \"tx_id\": \"{}\",\n  \"status\": \"{}\",\n  \"created_epoch_ms\": {},\n  \"files\": [\n    {{\"abs_path\":\"{}\",\"existed\":true,\"backup\":\"pre_0.bak\"}}\n  ]\n}}\n",
            json_escape(&tx_id),
            json_escape(status),
            now_ms,
            json_escape(&resolved.abs_path.to_string_lossy()),
        );
        atomic_write_synced_at(&tx_fd, "journal.json", j.as_bytes(), Some(0o600))
            .map_err(|e| CrudError::new("IO_ERROR", format!("write journal failed: {e}")))?;
        tx_fd.sync_all().map_err(|e| {
            CrudError::new("IO_ERROR", format!("fsync tx dir failed: {e}"))
        })
    };
    write_journal("IN_PROGRESS")?;

    let commit_res = (|| -> Result<(), CrudError> {
        atomic_write_synced_at(&parent_fd, &leaf, content.as_bytes(), None).map_err(|e| {
            CrudError::new(
                "IO_ERROR",
                format!("atomic update '{}': {e}", resolved.rel_str),
            )
        })?;
        Ok(())
    })();

    if let Err(err) = commit_res {
        // Deterministic rollback from pre-image
        let _ = atomic_write_synced_at(&parent_fd, &leaf, before_bytes, None);
        let _ = parent_fd.sync_all();
        let _ = write_journal("ROLLED_BACK");
        cleanup_tx_dir(&tx_root_fd, &tx_fd, &tx_id);
        return Err(err);
    }

    write_journal("COMMITTED")?;
    cleanup_tx_dir(&tx_root_fd, &tx_fd, &tx_id);

    let new_etag = blake3_hex(content.as_bytes());
    Ok(CrudUpdateResult {
        rel_path: resolved.rel_str,
        blake3_hash: new_etag.clone(),
        etag: new_etag,
        byte_len: content.len() as u64,
    })
}

fn cleanup_tx_dir(tx_root_fd: &File, tx_fd: &File, tx_id: &str) {
    let _ = unlinkat_name(tx_fd, "pre_0.bak", 0);
    let _ = unlinkat_name(tx_fd, "journal.json", 0);
    let _ = unlinkat_name(tx_root_fd, tx_id, libc::AT_REMOVEDIR);
}

pub fn crud_rename(
    workspace_root: &Path,
    from_rel: &str,
    to_rel: &str,
    overwrite: bool,
) -> Result<CrudRenameResult, CrudError> {
    let canon_root_pre = canonical_workspace_root(workspace_root)?;
    let _crud_lock = acquire_crud_flock(&canon_root_pre)?;
    let resolved_from = resolve_crud_path(&canon_root_pre, from_rel, false)?;
    let (from_parent_fd, from_leaf) = open_verified_parent_dir(
        &resolved_from.canon_root,
        &resolved_from.clean_rel_path,
        false,
        &resolved_from.rel_str,
    )?;
    run_crud_test_post_parent_open_hook();
    let from_type = match probe_leaf_at(&from_parent_fd, &from_leaf, &resolved_from.rel_str)? {
        None => {
            return Err(CrudError::new(
                "NOT_FOUND",
                format!("NOT_FOUND: '{}'", resolved_from.rel_str),
            ));
        }
        Some(ftype) => ftype,
    };
    let is_dir = from_type == libc::S_IFDIR;
    if is_protected_crud_rel(&resolved_from.rel_str, is_dir) {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: protected source path '{}'",
            resolved_from.rel_str
        )));
    }
    let canon_root = resolved_from.canon_root.clone();
    let (to_clean_rel_path, clean_to) = clean_crud_rel(&canon_root, to_rel, is_dir)?;
    if resolved_from.rel_str == clean_to {
        return Ok(CrudRenameResult {
            from_rel: resolved_from.rel_str,
            to_rel: clean_to,
        });
    }
    let (to_parent_fd, to_leaf) =
        open_verified_parent_dir(&canon_root, &to_clean_rel_path, true, &clean_to)?;
    if let Some(dest_type) = probe_leaf_at(&to_parent_fd, &to_leaf, &clean_to)? {
        let _ = dest_type;
        if !overwrite {
            return Err(CrudError::new(
                "ALREADY_EXISTS",
                format!("ALREADY_EXISTS: destination '{clean_to}' already exists"),
            ));
        }
    }
    renameat_nofollow(&from_parent_fd, &from_leaf, &to_parent_fd, &to_leaf).map_err(|e| {
        CrudError::new(
            "IO_ERROR",
            format!(
                "rename '{}' -> '{}' failed: {e}",
                resolved_from.rel_str, clean_to
            ),
        )
    })?;
    from_parent_fd.sync_all().map_err(|e| {
        CrudError::new("IO_ERROR", format!("fsync source parent failed: {e}"))
    })?;
    to_parent_fd.sync_all().map_err(|e| {
        CrudError::new("IO_ERROR", format!("fsync destination parent failed: {e}"))
    })?;
    Ok(CrudRenameResult {
        from_rel: resolved_from.rel_str,
        to_rel: clean_to,
    })
}

pub fn crud_delete(
    workspace_root: &Path,
    rel_path: &str,
    recursive: bool,
    actor_id: &str,
) -> Result<CrudDeleteResult, CrudError> {
    let canon_root_pre = canonical_workspace_root(workspace_root)?;
    let crud_lock = acquire_crud_flock(&canon_root_pre)?;
    let resolved = resolve_crud_path(&canon_root_pre, rel_path, false)?;
    let (source_parent_fd, source_leaf) = open_verified_parent_dir(
        &resolved.canon_root,
        &resolved.clean_rel_path,
        false,
        &resolved.rel_str,
    )?;
    run_crud_test_post_parent_open_hook();
    let target_type = match probe_leaf_at(&source_parent_fd, &source_leaf, &resolved.rel_str)? {
        None => {
            return Err(CrudError::new(
                "NOT_FOUND",
                format!("NOT_FOUND: '{}'", resolved.rel_str),
            ));
        }
        Some(ftype) => ftype,
    };
    let is_dir = target_type == libc::S_IFDIR;
    if is_protected_crud_rel(&resolved.rel_str, is_dir) {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: protected path cannot be deleted: '{}'",
            resolved.rel_str
        )));
    }
    if is_dir && !recursive {
        let child_dir = open_existing_child_dir(&source_parent_fd, &source_leaf, false)
            .map_err(|e| match e {
                VcsError::Integrity(msg) => CrudError::policy(format!("POLICY_BLOCKED: {msg}")),
                other => crud_from_vcs(other),
            })?;
        if !read_dir_names(&child_dir)?.is_empty() {
            return Err(CrudError::new(
                "DIR_NOT_EMPTY",
                format!(
                    "DIR_NOT_EMPTY: directory '{}' is not empty (pass recursive=true)",
                    resolved.rel_str
                ),
            ));
        }
    }

    let (blake3_hash_hex, byte_len) =
        compute_payload_blake3_at(&source_parent_fd, &source_leaf, &resolved.rel_str)?;
    let deleted_epoch_ms = epoch_ms();
    let seq = CRUD_TRASH_SEQ.fetch_add(1, Ordering::AcqRel);
    let seq_b = seq.to_be_bytes();
    let ts_b = deleted_epoch_ms.to_be_bytes();
    let short_sig = blake3_hex(&blake3_hash_parts(&[
        resolved.rel_str.as_bytes(),
        blake3_hash_hex.as_bytes(),
        &ts_b,
        &seq_b,
    ]));
    let tombstone_id = format!("tomb_{deleted_epoch_ms}_{seq}_{}", &short_sig[..8]);

    let trash_fd = open_or_create_child_dir(&crud_lock.wright_dir, "trash", 0o700, true)
        .map_err(crud_from_vcs)?;
    let tomb_fd = open_or_create_child_dir(&trash_fd, &tombstone_id, 0o700, true)
        .map_err(crud_from_vcs)?;

    renameat_nofollow(&source_parent_fd, &source_leaf, &tomb_fd, "payload").map_err(|e| {
        let _ = unlinkat_name(&trash_fd, &tombstone_id, libc::AT_REMOVEDIR);
        CrudError::new(
            "IO_ERROR",
            format!(
                "move '{}' to sovereign trash failed: {e}",
                resolved.rel_str
            ),
        )
    })?;

    let kind_str = if is_dir { "dir" } else { "file" };
    let manifest_json = format!(
        "{{\n  \"tombstone_id\": \"{}\",\n  \"original_rel_path\": \"{}\",\n  \"kind\": \"{}\",\n  \"blake3_hash\": \"{}\",\n  \"byte_len\": {},\n  \"deleted_epoch_ms\": {},\n  \"actor_id\": \"{}\"\n}}\n",
        json_escape(&tombstone_id),
        json_escape(&resolved.rel_str),
        kind_str,
        json_escape(&blake3_hash_hex),
        byte_len,
        deleted_epoch_ms,
        json_escape(actor_id),
    );
    if let Err(e) = atomic_write_synced_at(
        &tomb_fd,
        "manifest.json",
        manifest_json.as_bytes(),
        Some(0o600),
    ) {
        // Roll back payload move if manifest persistence fails.
        let _ = renameat_nofollow(&tomb_fd, "payload", &source_parent_fd, &source_leaf);
        let _ = unlinkat_name(&trash_fd, &tombstone_id, libc::AT_REMOVEDIR);
        return Err(CrudError::new(
            "IO_ERROR",
            format!("write trash manifest failed: {e}"),
        ));
    }

    tomb_fd
        .sync_all()
        .map_err(|e| CrudError::new("IO_ERROR", format!("fsync tomb dir failed: {e}")))?;
    trash_fd
        .sync_all()
        .map_err(|e| CrudError::new("IO_ERROR", format!("fsync trash root failed: {e}")))?;
    source_parent_fd
        .sync_all()
        .map_err(|e| CrudError::new("IO_ERROR", format!("fsync original parent failed: {e}")))?;

    Ok(CrudDeleteResult {
        tombstone_id,
        original_rel_path: resolved.rel_str,
        kind: kind_str.to_string(),
        blake3_hash: blake3_hash_hex,
        byte_len,
        deleted_epoch_ms,
    })
}

fn validate_tombstone_id(tombstone_id: &str) -> Result<(), CrudError> {
    if tombstone_id.is_empty()
        || tombstone_id.contains('/')
        || tombstone_id.contains('\\')
        || tombstone_id.contains('\0')
        || tombstone_id == "."
        || tombstone_id == ".."
    {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: invalid tombstone_id '{tombstone_id}'"
        )));
    }
    let mut comps = Path::new(tombstone_id).components();
    if !matches!(comps.next(), Some(Component::Normal(_))) || comps.next().is_some() {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: unsafe tombstone_id '{tombstone_id}'"
        )));
    }
    Ok(())
}

fn parse_trash_manifest(tomb_fd: &File, tombstone_id: &str) -> Result<TrashEntry, CrudError> {
    match fstatat_raw(tomb_fd, "manifest.json")? {
        None => {
            return Err(CrudError::new(
                "NOT_FOUND",
                format!(
                    "NOT_FOUND: trash manifest missing for tombstone '{tombstone_id}'"
                ),
            ));
        }
        Some(st) => {
            let ftype = leaf_type_bits(&st);
            if ftype == libc::S_IFLNK || ftype != libc::S_IFREG {
                return Err(CrudError::new(
                    "INTEGRITY_ERROR",
                    format!(
                        "INTEGRITY_ERROR: unsafe trash manifest (symlink/non-regular) in tombstone '{tombstone_id}'"
                    ),
                ));
            }
        }
    }
    let (buf, _, truncated, _) = read_regular_bytes_at_verified(
        tomb_fd,
        "manifest.json",
        1024 * 1024,
        "trash manifest",
    )?;
    if truncated {
        return Err(CrudError::new(
            "INTEGRITY_ERROR",
            "INTEGRITY_ERROR: trash manifest exceeds 1 MiB cap",
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        CrudError::new(
            "INTEGRITY_ERROR",
            "INTEGRITY_ERROR: trash manifest is not valid UTF-8",
        )
    })?;
    let tombstone_id = extract_json_str(&text, "tombstone_id")
        .ok_or_else(|| CrudError::new("INTEGRITY_ERROR", "manifest missing tombstone_id"))?;
    let original_rel_path = extract_json_str(&text, "original_rel_path")
        .ok_or_else(|| CrudError::new("INTEGRITY_ERROR", "manifest missing original_rel_path"))?;
    let kind = extract_json_str(&text, "kind").unwrap_or_else(|| "file".to_string());
    let blake3_hash = extract_json_str(&text, "blake3_hash")
        .ok_or_else(|| CrudError::new("INTEGRITY_ERROR", "manifest missing blake3_hash"))?;
    let byte_len = extract_json_u64(&text, "byte_len").unwrap_or(0);
    let deleted_epoch_ms = extract_json_u64(&text, "deleted_epoch_ms").unwrap_or(0);
    let actor_id =
        extract_json_str(&text, "actor_id").unwrap_or_else(|| "local-operator".to_string());
    Ok(TrashEntry {
        tombstone_id,
        original_rel_path,
        kind,
        blake3_hash,
        byte_len,
        deleted_epoch_ms,
        actor_id,
    })
}

pub fn crud_restore(
    workspace_root: &Path,
    tombstone_id: &str,
) -> Result<CrudRestoreResult, CrudError> {
    validate_tombstone_id(tombstone_id)?;
    let canon_root = canonical_workspace_root(workspace_root)?;
    let crud_lock = acquire_crud_flock(&canon_root)?;
    let trash_fd = match open_existing_child_dir(&crud_lock.wright_dir, "trash", true) {
        Ok(f) => f,
        Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CrudError::new(
                "NOT_FOUND",
                format!("NOT_FOUND: tombstone '{tombstone_id}' not found in Sovereign Trash"),
            ));
        }
        Err(e) => return Err(crud_from_vcs(e)),
    };
    let tomb_fd = match open_existing_child_dir(&trash_fd, tombstone_id, true) {
        Ok(f) => f,
        Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CrudError::new(
                "NOT_FOUND",
                format!("NOT_FOUND: tombstone '{tombstone_id}' not found in Sovereign Trash"),
            ));
        }
        Err(e) => return Err(crud_from_vcs(e)),
    };

    let entry = parse_trash_manifest(&tomb_fd, tombstone_id)?;
    let is_dir = entry.kind == "dir";
    let (dest_clean_rel_path, clean_rel) =
        clean_crud_rel(&canon_root, &entry.original_rel_path, is_dir)?;

    match fstatat_raw(&tomb_fd, "payload")? {
        None => {
            return Err(CrudError::new(
                "INTEGRITY_ERROR",
                format!("INTEGRITY_ERROR: tombstone payload missing for '{tombstone_id}'"),
            ));
        }
        Some(st) if leaf_type_bits(&st) == libc::S_IFLNK => {
            return Err(CrudError::new(
                "INTEGRITY_ERROR",
                format!("INTEGRITY_ERROR: tombstone payload is a symlink for '{tombstone_id}'"),
            ));
        }
        Some(_) => {}
    }
    let (actual_hash, _) = compute_payload_blake3_at(&tomb_fd, "payload", tombstone_id)?;
    if actual_hash != entry.blake3_hash {
        return Err(CrudError::new(
            "INTEGRITY_ERROR",
            format!(
                "INTEGRITY_ERROR: BLAKE3 mismatch for '{tombstone_id}' (expected {}, got {})",
                entry.blake3_hash, actual_hash
            ),
        ));
    }

    let mut dest_parent_state: Option<(File, String)> =
        match open_verified_parent_dir(&canon_root, &dest_clean_rel_path, false, &clean_rel) {
            Ok(v) => Some(v),
            Err(e) if e.code == "NOT_FOUND" => None,
            Err(e) => return Err(e),
        };
    run_crud_test_post_parent_open_hook();
    if let Some((parent_fd, leaf)) = &dest_parent_state
        && probe_leaf_at(parent_fd, leaf, &clean_rel)?.is_some()
    {
        return Err(CrudError::new(
            "ALREADY_EXISTS",
            format!("ALREADY_EXISTS: cannot restore '{clean_rel}' because target already exists"),
        ));
    }
    if dest_parent_state.is_none() {
        let created = open_verified_parent_dir(&canon_root, &dest_clean_rel_path, true, &clean_rel)?;
        if probe_leaf_at(&created.0, &created.1, &clean_rel)?.is_some() {
            return Err(CrudError::new(
                "ALREADY_EXISTS",
                format!(
                    "ALREADY_EXISTS: cannot restore '{clean_rel}' because target already exists"
                ),
            ));
        }
        dest_parent_state = Some(created);
    }
    let (dest_parent_fd, dest_leaf) = dest_parent_state.ok_or_else(|| {
        CrudError::policy("POLICY_BLOCKED: restore destination parent unavailable")
    })?;

    renameat_nofollow(&tomb_fd, "payload", &dest_parent_fd, &dest_leaf)
        .map_err(|e| CrudError::new("IO_ERROR", format!("atomic restore rename failed: {e}")))?;
    dest_parent_fd.sync_all().map_err(|e| {
        CrudError::new(
            "IO_ERROR",
            format!("fsync restored parent failed: {e}"),
        )
    })?;

    let _ = unlinkat_name(&tomb_fd, "manifest.json", 0);
    let _ = unlinkat_name(&trash_fd, tombstone_id, libc::AT_REMOVEDIR);
    let _ = trash_fd.sync_all();

    Ok(CrudRestoreResult {
        tombstone_id: entry.tombstone_id,
        restored_rel_path: clean_rel,
        kind: entry.kind,
        blake3_hash: actual_hash,
    })
}

pub fn crud_list_trash(workspace_root: &Path) -> Result<Vec<TrashEntry>, CrudError> {
    let canon_root = canonical_workspace_root(workspace_root)?;
    let crud_lock = acquire_crud_flock(&canon_root)?;
    let trash_fd = match open_existing_child_dir(&crud_lock.wright_dir, "trash", true) {
        Ok(f) => f,
        Err(VcsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(e) => return Err(crud_from_vcs(e)),
    };
    let mut entries = Vec::new();
    for name in read_dir_names(&trash_fd)? {
        let tomb_fd = match open_existing_child_dir(&trash_fd, &name, true) {
            Ok(f) => f,
            Err(_) => continue,
        };
        if let Ok(te) = parse_trash_manifest(&tomb_fd, &name) {
            entries.push(te);
        }
    }
    entries.sort_by(|a, b| {
        b.deleted_epoch_ms
            .cmp(&a.deleted_epoch_ms)
            .then_with(|| a.tombstone_id.cmp(&b.tombstone_id))
    });
    Ok(entries)
}

/// Emits a structured `BusTopic::CrudMutated` vertical control-bus event after
/// any transactional workspace CRUD mutation (`crud_create`, `crud_update`,
/// `crud_rename`, `crud_delete`, `crud_restore`).
pub fn emit_crud_bus_event(
    bus: &WrightBus,
    op: &str,
    actor_id: &str,
    workspace_root: &Path,
    rel_path: &str,
    detail: &str,
) -> u64 {
    let ws = fs::canonicalize(workspace_root)
        .unwrap_or_else(|_| workspace_root.to_path_buf())
        .to_string_lossy()
        .into_owned();
    bus.publish(
        BusTopic::CrudMutated,
        actor_id,
        format!("{op} {rel_path}"),
        MsgValue::Map(vec![
            (MsgValue::Str("op".into()), MsgValue::Str(op.into())),
            (MsgValue::Str("workspace_root".into()), MsgValue::Str(ws)),
            (MsgValue::Str("rel_path".into()), MsgValue::Str(rel_path.into())),
            (MsgValue::Str("detail".into()), MsgValue::Str(detail.into())),
        ]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::semantic::AstQueryEngine;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct CrudScratch {
        root: PathBuf,
    }

    impl CrudScratch {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "wright-r2-crud-{tag}-{}-{nanos}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&root).expect("create crud scratch");
            Self { root }
        }
    }

    impl Drop for CrudScratch {
        fn drop(&mut self) {
            if self.root.to_string_lossy().contains("wright-r2-crud-") {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    fn make_fifo(path: &Path) {
        let c_path = std::ffi::CString::new(path.to_str().expect("utf8 fifo path")).unwrap();
        // SAFETY: `c_path` is a valid NUL-terminated path string; mkfifo writes no Rust memory.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());
    }

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn scratch_ast_engine() -> AstQueryEngine {
        AstQueryEngine::new().expect("ast query engine")
    }

    #[test]
    fn crud_rejects_symlinked_wright_and_leaves_outside_untouched() {
        let sb = CrudScratch::new("wright");
        let ws = sb.root.join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("notes.txt"), "KEEP_R2\n").unwrap();
        let outside = sb.root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("marker.txt"), "OUTSIDE_R2\n").unwrap();
        let outside_mode_before = mode_of(&outside);
        let outside_entries_before: Vec<_> = fs::read_dir(&outside)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        symlink(&outside, ws.join(".wright")).unwrap();

        let mut eng = scratch_ast_engine();
        let rules: Vec<PremiseRule> = Vec::new();
        assert!(crud_create(&ws, "new.txt", "file", "x", false, &rules, &mut eng).is_err());
        assert!(crud_update(&ws, "notes.txt", "x", None, false, &rules, &mut eng).is_err());
        assert!(crud_read(&ws, "notes.txt", 0, 0).is_err());
        assert!(crud_rename(&ws, "notes.txt", "renamed.txt", false).is_err());
        assert!(crud_delete(&ws, "notes.txt", false, "actor").is_err());
        assert!(crud_restore(&ws, "tomb_missing").is_err());
        assert!(crud_list_trash(&ws).is_err());

        assert_eq!(mode_of(&outside), outside_mode_before);
        let outside_entries_after: Vec<_> = fs::read_dir(&outside)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(outside_entries_before, outside_entries_after);
        assert_eq!(fs::read_to_string(outside.join("marker.txt")).unwrap(), "OUTSIDE_R2\n");
        assert_eq!(fs::read_to_string(ws.join("notes.txt")).unwrap(), "KEEP_R2\n");
        assert!(fs::symlink_metadata(ws.join(".wright")).unwrap().file_type().is_symlink());

        // Regular file at .wright is rejected without replacement.
        let ws_file = sb.root.join("ws_file");
        fs::create_dir_all(&ws_file).unwrap();
        fs::write(ws_file.join(".wright"), "NOT_A_DIR_R2").unwrap();
        assert!(crud_create(&ws_file, "a.txt", "file", "x", false, &rules, &mut eng).is_err());
        assert_eq!(fs::read_to_string(ws_file.join(".wright")).unwrap(), "NOT_A_DIR_R2");
    }

    #[test]
    fn crud_rejects_symlink_components_fifos_secrets_and_traversal() {
        let sb = CrudScratch::new("policy");
        let ws = sb.root.join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("ok.txt"), "OK_R2\n").unwrap();
        let mut eng = scratch_ast_engine();
        let rules: Vec<PremiseRule> = Vec::new();

        // Symlinked file alias to a secret is rejected; secret remains untouched.
        fs::write(ws.join(".env"), "SYNTHETIC_ENV_R2=1\n").unwrap();
        symlink(ws.join(".env"), ws.join("alias.txt")).unwrap();
        assert_eq!(crud_read(&ws, "alias.txt", 0, 0).unwrap_err().code, "POLICY_BLOCKED");
        assert_eq!(
            crud_create(&ws, "alias.txt", "file", "evil", true, &rules, &mut eng)
                .unwrap_err()
                .code,
            "POLICY_BLOCKED"
        );
        assert_eq!(
            crud_delete(&ws, "alias.txt", false, "actor").unwrap_err().code,
            "POLICY_BLOCKED"
        );
        assert_eq!(fs::read_to_string(ws.join(".env")).unwrap(), "SYNTHETIC_ENV_R2=1\n");

        // Symlinked directory component cannot be traversed for writes/moves.
        let outside = sb.root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, ws.join("linkdir")).unwrap();
        assert_eq!(
            crud_create(&ws, "linkdir/escape.txt", "file", "x", false, &rules, &mut eng)
                .unwrap_err()
                .code,
            "POLICY_BLOCKED"
        );
        assert!(fs::read_dir(&outside).unwrap().next().is_none());

        // Path traversal and absolute escapes rejected.
        assert_eq!(
            crud_create(&ws, "../escape.txt", "file", "x", false, &rules, &mut eng)
                .unwrap_err()
                .code,
            "POLICY_BLOCKED"
        );
        assert_eq!(
            crud_rename(&ws, "ok.txt", "../escape.txt", false).unwrap_err().code,
            "POLICY_BLOCKED"
        );
        assert!(ws.join("ok.txt").is_file());

        // Secret/protected denylist applies to create/read/delete/rename.
        for secret in [
            ".env",
            ".env.local",
            ".secrets.env",
            ".secrets",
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
            let c = crud_create(&ws, secret, "file", "x", true, &rules, &mut eng).unwrap_err();
            assert_eq!(c.code, "POLICY_BLOCKED", "create secret={secret}");
            let r = crud_read(&ws, secret, 0, 0).unwrap_err();
            assert_eq!(r.code, "POLICY_BLOCKED", "read secret={secret}");
            let d = crud_delete(&ws, secret, false, "actor").unwrap_err();
            assert_eq!(d.code, "POLICY_BLOCKED", "delete secret={secret}");
            let rn = crud_rename(&ws, "ok.txt", secret, true).unwrap_err();
            assert_eq!(rn.code, "POLICY_BLOCKED", "rename secret={secret}");
        }
        assert_eq!(fs::read_to_string(ws.join(".env")).unwrap(), "SYNTHETIC_ENV_R2=1\n");

        // Recursive delete of a directory containing a secret file is denied without reading it.
        fs::create_dir_all(ws.join("withsecret")).unwrap();
        fs::write(ws.join("withsecret/.env"), "NESTED_SECRET_R2=1\n").unwrap();
        let nested_del = crud_delete(&ws, "withsecret", true, "actor").unwrap_err();
        assert_eq!(nested_del.code, "POLICY_BLOCKED");
        assert_eq!(
            fs::read_to_string(ws.join("withsecret/.env")).unwrap(),
            "NESTED_SECRET_R2=1\n"
        );

        // FIFO target is rejected without blocking.
        let fifo_path = ws.join("pipe.txt");
        make_fifo(&fifo_path);
        assert_eq!(crud_read(&ws, "pipe.txt", 0, 0).unwrap_err().code, "POLICY_BLOCKED");
        assert_eq!(
            crud_delete(&ws, "pipe.txt", false, "actor").unwrap_err().code,
            "POLICY_BLOCKED"
        );
        assert_eq!(
            crud_update(&ws, "pipe.txt", "x", None, false, &rules, &mut eng)
                .unwrap_err()
                .code,
            "POLICY_BLOCKED"
        );
        assert_eq!(
            crud_create(&ws, "pipe.txt", "file", "x", true, &rules, &mut eng)
                .unwrap_err()
                .code,
            "POLICY_BLOCKED"
        );

        // Symlinked .wright/trash is rejected and no move lands outside.
        let ws2 = sb.root.join("ws_trash_symlink");
        fs::create_dir_all(ws2.join(".wright")).unwrap();
        fs::set_permissions(ws2.join(".wright"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(ws2.join("victim.txt"), "VICTIM_R2\n").unwrap();
        let trash_out = sb.root.join("trash_outside");
        fs::create_dir_all(&trash_out).unwrap();
        symlink(&trash_out, ws2.join(".wright/trash")).unwrap();
        assert!(crud_delete(&ws2, "victim.txt", false, "actor").is_err());
        assert!(crud_list_trash(&ws2).is_err());
        assert!(ws2.join("victim.txt").is_file());
        assert!(fs::read_dir(&trash_out).unwrap().next().is_none());

        // FIFO .crud.lock is rejected without blocking.
        let ws3 = sb.root.join("ws_lock_fifo");
        fs::create_dir_all(ws3.join(".wright")).unwrap();
        fs::set_permissions(ws3.join(".wright"), fs::Permissions::from_mode(0o700)).unwrap();
        make_fifo(&ws3.join(".wright/.crud.lock"));
        assert!(crud_list_trash(&ws3).is_err());
    }

    #[test]
    fn crud_roundtrip_rename_delete_restore_preserves_private_wright_mode() {
        let sb = CrudScratch::new("roundtrip");
        let ws = sb.root.join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir(ws.join(".wright")).unwrap();
        fs::set_permissions(ws.join(".wright"), fs::Permissions::from_mode(0o755)).unwrap();
        let mut eng = scratch_ast_engine();
        let rules: Vec<PremiseRule> = Vec::new();

        // Pre-existing unsafe .wright mode is rejected fail-closed, never chmod-repaired.
        assert_eq!(
            crud_create(&ws, "pkg/sub", "dir", "", false, &rules, &mut eng)
                .unwrap_err()
                .code,
            "POLICY_BLOCKED"
        );
        assert_eq!(mode_of(&ws.join(".wright")), 0o755);
        fs::set_permissions(ws.join(".wright"), fs::Permissions::from_mode(0o700)).unwrap();

        let d = crud_create(&ws, "pkg/sub", "dir", "", false, &rules, &mut eng).unwrap();
        assert_eq!(d.kind, "dir");
        let c = crud_create(
            &ws,
            "pkg/sub/note.txt",
            "file",
            "hello r2\n",
            false,
            &rules,
            &mut eng,
        )
        .unwrap();
        assert_eq!(c.byte_len, 9);
        let r = crud_read(&ws, "pkg/sub/note.txt", 0, 0).unwrap();
        assert_eq!(r.content, "hello r2\n");
        let u = crud_update(
            &ws,
            "pkg/sub/note.txt",
            "updated r2\n",
            Some(&r.etag),
            false,
            &rules,
            &mut eng,
        )
        .unwrap();
        assert_eq!(u.byte_len, 11);
        crud_rename(&ws, "pkg/sub/note.txt", "pkg/sub/renamed.txt", false).unwrap();
        assert!(!ws.join("pkg/sub/note.txt").exists());
        assert_eq!(fs::read_to_string(ws.join("pkg/sub/renamed.txt")).unwrap(), "updated r2\n");

        let del = crud_delete(&ws, "pkg/sub/renamed.txt", false, "actor").unwrap();
        assert_eq!(del.kind, "file");
        assert!(!ws.join("pkg/sub/renamed.txt").exists());
        assert!(ws.join(".wright/trash").join(&del.tombstone_id).join("manifest.json").is_file());
        let listed = crud_list_trash(&ws).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].tombstone_id, del.tombstone_id);

        let restored = crud_restore(&ws, &del.tombstone_id).unwrap();
        assert_eq!(restored.restored_rel_path, "pkg/sub/renamed.txt");
        assert_eq!(fs::read_to_string(ws.join("pkg/sub/renamed.txt")).unwrap(), "updated r2\n");
        // Existing .wright mode is preserved (never silently chmod-repaired).
        assert_eq!(mode_of(&ws.join(".wright")), 0o700);
    }

    #[test]
    fn crud_rejects_unsafe_wright_modes_foreign_and_symlink_without_chmod_repair() {
        let sb = CrudScratch::new("wright-modes");
        let rules: Vec<PremiseRule> = Vec::new();

        for mode in [0o755u32, 0o777, 0o000, 0o555] {
            let ws = sb.root.join(format!("ws_{mode:o}"));
            fs::create_dir_all(ws.join(".wright")).unwrap();
            fs::write(ws.join("probe.txt"), "PROBE_R2\n").unwrap();
            let wright = ws.join(".wright");
            fs::set_permissions(&wright, fs::Permissions::from_mode(mode)).unwrap();
            let mut eng = scratch_ast_engine();

            let read_err = crud_read(&ws, "probe.txt", 0, 0).unwrap_err();
            if mode == 0o000 {
                assert!(
                    matches!(read_err.code.as_str(), "POLICY_BLOCKED" | "INTEGRITY_ERROR"),
                    "mode={mode:o} code={}",
                    read_err.code
                );
            } else {
                assert_eq!(read_err.code, "POLICY_BLOCKED", "mode={mode:o}");
            }
            let create_err =
                crud_create(&ws, "new.txt", "file", "x", false, &rules, &mut eng).unwrap_err();
            assert!(
                matches!(create_err.code.as_str(), "POLICY_BLOCKED" | "INTEGRITY_ERROR"),
                "mode={mode:o} code={}",
                create_err.code
            );
            assert_eq!(mode_of(&wright), mode, "mode must not be chmod-repaired");
            assert_eq!(fs::read_to_string(ws.join("probe.txt")).unwrap(), "PROBE_R2\n");
            // Restore access before scratch cleanup.
            fs::set_permissions(&wright, fs::Permissions::from_mode(0o700)).unwrap();
        }

        // Exact private 0700 owner-only mode is accepted and preserved.
        let ws_ok = sb.root.join("ws_0700_ok");
        fs::create_dir_all(ws_ok.join(".wright")).unwrap();
        let wright_ok = ws_ok.join(".wright");
        fs::set_permissions(&wright_ok, fs::Permissions::from_mode(0o700)).unwrap();
        let mut eng = scratch_ast_engine();
        crud_create(&ws_ok, "ok.txt", "file", "OK_R2\n", false, &rules, &mut eng).unwrap();
        assert_eq!(crud_read(&ws_ok, "ok.txt", 0, 0).unwrap().content, "OK_R2\n");
        assert_eq!(mode_of(&wright_ok), 0o700);

        // Symlinked .wright is rejected without touching the outside target or modes.
        let ws_sym = sb.root.join("ws_symlink");
        let outside = sb.root.join("outside_symlink");
        fs::create_dir_all(&ws_sym).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&outside, ws_sym.join(".wright")).unwrap();
        let mut eng = scratch_ast_engine();
        assert!(crud_read(&ws_sym, "probe.txt", 0, 0).is_err());
        assert!(crud_create(&ws_sym, "new.txt", "file", "x", false, &rules, &mut eng).is_err());
        assert!(fs::symlink_metadata(ws_sym.join(".wright")).unwrap().file_type().is_symlink());
        assert_eq!(mode_of(&outside), 0o700);
        assert!(fs::read_dir(&outside).unwrap().next().is_none());

        // Foreign ownership is covered deterministically via the pure identity predicate;
        // unprivileged tests cannot chown a real directory to another uid.
        let euid = current_euid();
        assert!(!wright_dir_identity_ok(true, euid.wrapping_add(1), euid, 0o700));
        assert!(wright_dir_identity_ok(true, euid, euid, 0o700));
        assert!(!wright_dir_identity_ok(false, euid, euid, 0o700));
    }

    fn install_parent_swap_hook(
        verified_parent: PathBuf,
        moved_parent: PathBuf,
        outside: PathBuf,
    ) {
        CRUD_TEST_POST_PARENT_OPEN_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                fs::rename(&verified_parent, &moved_parent)
                    .expect("move verified parent aside");
                symlink(&outside, &verified_parent).expect("install parent symlink swap");
            }));
        });
    }

    #[test]
    fn crud_parent_symlink_swap_uses_held_dirfds_for_read_update_create() {
        let sb = CrudScratch::new("parent-swap-a");
        let ws = sb.root.join("ws");
        let outside = sb.root.join("outside");
        let sub = ws.join("sub");
        let moved = ws.join("sub_moved");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(sub.join("orig.txt"), "INSIDE\n").unwrap();
        fs::write(outside.join("orig.txt"), "OUTSIDE_SECRET\n").unwrap();
        let mut eng = scratch_ast_engine();
        let rules: Vec<PremiseRule> = Vec::new();

        install_parent_swap_hook(sub.clone(), moved.clone(), outside.clone());
        let r = crud_read(&ws, "sub/orig.txt", 0, 0).unwrap();
        assert_eq!(r.content, "INSIDE\n");
        assert_eq!(
            fs::read_to_string(outside.join("orig.txt")).unwrap(),
            "OUTSIDE_SECRET\n"
        );
        assert_eq!(fs::read_to_string(moved.join("orig.txt")).unwrap(), "INSIDE\n");
        assert!(fs::symlink_metadata(&sub).unwrap().file_type().is_symlink());

        fs::remove_file(&sub).unwrap();
        fs::rename(&moved, &sub).unwrap();

        install_parent_swap_hook(sub.clone(), moved.clone(), outside.clone());
        let u = crud_update(
            &ws,
            "sub/orig.txt",
            "UPDATED\n",
            None,
            false,
            &rules,
            &mut eng,
        )
        .unwrap();
        assert_eq!(u.byte_len, 8);
        assert_eq!(
            fs::read_to_string(moved.join("orig.txt")).unwrap(),
            "UPDATED\n"
        );
        assert_eq!(
            fs::read_to_string(outside.join("orig.txt")).unwrap(),
            "OUTSIDE_SECRET\n"
        );
        assert!(fs::symlink_metadata(&sub).unwrap().file_type().is_symlink());

        fs::remove_file(&sub).unwrap();
        fs::rename(&moved, &sub).unwrap();

        install_parent_swap_hook(sub.clone(), moved.clone(), outside.clone());
        let c = crud_create(
            &ws,
            "sub/new.txt",
            "file",
            "NEW\n",
            false,
            &rules,
            &mut eng,
        )
        .unwrap();
        assert_eq!(c.rel_path, "sub/new.txt");
        assert_eq!(fs::read_to_string(moved.join("new.txt")).unwrap(), "NEW\n");
        assert!(!outside.join("new.txt").exists());
        assert!(fs::symlink_metadata(&sub).unwrap().file_type().is_symlink());

        fs::remove_file(&sub).unwrap();
        fs::rename(&moved, &sub).unwrap();

        install_parent_swap_hook(sub.clone(), moved.clone(), outside.clone());
        let d = crud_create(&ws, "sub/newdir", "dir", "", false, &rules, &mut eng).unwrap();
        assert_eq!(d.kind, "dir");
        assert!(moved.join("newdir").is_dir());
        assert!(!outside.join("newdir").exists());
    }

    #[test]
    fn crud_parent_symlink_swap_blocks_rename_and_scopes_delete_restore() {
        let sb = CrudScratch::new("parent-swap-b");
        let ws = sb.root.join("ws");
        let outside = sb.root.join("outside");
        let sub = ws.join("sub");
        let moved = ws.join("sub_moved");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(sub.join("victim.txt"), "VICTIM\n").unwrap();
        fs::write(outside.join("victim.txt"), "OUTSIDE\n").unwrap();

        install_parent_swap_hook(sub.clone(), moved.clone(), outside.clone());
        let rename_res = crud_rename(&ws, "sub/victim.txt", "sub/renamed.txt", false);
        assert!(rename_res.is_err(), "dest parent swap must fail closed");
        assert!(!outside.join("renamed.txt").exists());
        assert_eq!(
            fs::read_to_string(outside.join("victim.txt")).unwrap(),
            "OUTSIDE\n"
        );
        assert_eq!(
            fs::read_to_string(moved.join("victim.txt")).unwrap(),
            "VICTIM\n"
        );

        fs::remove_file(&sub).unwrap();
        fs::rename(&moved, &sub).unwrap();

        install_parent_swap_hook(sub.clone(), moved.clone(), outside.clone());
        let del = crud_delete(&ws, "sub/victim.txt", false, "actor").unwrap();
        assert_eq!(del.kind, "file");
        assert_eq!(del.original_rel_path, "sub/victim.txt");
        assert_eq!(
            fs::read_to_string(outside.join("victim.txt")).unwrap(),
            "OUTSIDE\n"
        );
        assert!(!moved.join("victim.txt").exists());
        assert!(fs::symlink_metadata(&sub).unwrap().file_type().is_symlink());

        fs::remove_file(&sub).unwrap();
        fs::rename(&moved, &sub).unwrap();

        install_parent_swap_hook(sub.clone(), moved.clone(), outside.clone());
        let restored = crud_restore(&ws, &del.tombstone_id).unwrap();
        assert_eq!(restored.restored_rel_path, "sub/victim.txt");
        assert_eq!(
            fs::read_to_string(moved.join("victim.txt")).unwrap(),
            "VICTIM\n"
        );
        assert_eq!(
            fs::read_to_string(outside.join("victim.txt")).unwrap(),
            "OUTSIDE\n"
        );
        assert!(fs::symlink_metadata(&sub).unwrap().file_type().is_symlink());
    }

    #[test]
    fn crud_rejects_hardlink_aliases_and_unsafe_regular_file_modes() {
        let sb = CrudScratch::new("hardlink");
        let ws = sb.root.join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join(".env"), "SECRET_R2=1\n").unwrap();
        fs::hard_link(ws.join(".env"), ws.join("innocent.rs")).unwrap();
        let mut eng = scratch_ast_engine();
        let rules: Vec<PremiseRule> = Vec::new();

        assert_eq!(
            crud_read(&ws, "innocent.rs", 0, 0).unwrap_err().code,
            "POLICY_BLOCKED"
        );
        assert_eq!(
            crud_update(&ws, "innocent.rs", "x", None, false, &rules, &mut eng)
                .unwrap_err()
                .code,
            "POLICY_BLOCKED"
        );
        assert_eq!(
            crud_create(&ws, "innocent.rs", "file", "x", true, &rules, &mut eng)
                .unwrap_err()
                .code,
            "POLICY_BLOCKED"
        );
        assert_eq!(
            crud_delete(&ws, "innocent.rs", false, "actor").unwrap_err().code,
            "POLICY_BLOCKED"
        );
        assert_eq!(fs::read_to_string(ws.join(".env")).unwrap(), "SECRET_R2=1\n");

        let ws2 = sb.root.join("ws_mode");
        fs::create_dir_all(&ws2).unwrap();
        fs::write(ws2.join("unsafe.txt"), "UNSAFE\n").unwrap();
        fs::set_permissions(
            ws2.join("unsafe.txt"),
            fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        assert_eq!(
            crud_read(&ws2, "unsafe.txt", 0, 0).unwrap_err().code,
            "POLICY_BLOCKED"
        );
    }
}
