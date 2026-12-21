use memmap2::Mmap;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::ffi::{CStr, CString, c_char, c_void};
use std::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

unsafe extern "C" {
    fn wright_uring_read_fd(
        fd: libc::c_int,
        buf: *mut c_void,
        nbytes: libc::c_uint,
        offset: u64,
        out_res: *mut i32,
    ) -> libc::c_int;
}

#[repr(C)]
pub struct TSParser {
    _private: [u8; 0],
}

#[repr(C)]
pub struct TSTree {
    _private: [u8; 0],
}

#[repr(C)]
pub struct TSLanguage {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct TSPoint {
    pub row: u32,
    pub column: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct TSInputEdit {
    pub start_byte: u32,
    pub old_end_byte: u32,
    pub new_end_byte: u32,
    pub start_point: TSPoint,
    pub old_end_point: TSPoint,
    pub new_end_point: TSPoint,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct TSNode {
    context: [u32; 4],
    id: *const c_void,
    tree: *const TSTree,
}

unsafe extern "C" {
    fn ts_parser_new() -> *mut TSParser;
    fn ts_parser_delete(parser: *mut TSParser);
    fn ts_parser_set_language(parser: *mut TSParser, language: *const TSLanguage) -> bool;
    fn ts_parser_parse_string(
        parser: *mut TSParser,
        old_tree: *const TSTree,
        string: *const c_char,
        length: u32,
    ) -> *mut TSTree;
    fn ts_tree_edit(tree: *mut TSTree, edit: *const TSInputEdit);
    fn ts_tree_delete(tree: *mut TSTree);
    fn ts_tree_root_node(tree: *const TSTree) -> TSNode;
    fn ts_node_type(node: TSNode) -> *const c_char;
    fn ts_node_start_byte(node: TSNode) -> u32;
    fn ts_node_end_byte(node: TSNode) -> u32;
    fn ts_node_named_child_count(node: TSNode) -> u32;
    fn ts_node_named_child(node: TSNode, child_index: u32) -> TSNode;
    fn ts_node_is_null(node: TSNode) -> bool;
    fn ts_language_abi_version(lang: *const TSLanguage) -> u32;
}

type TsLangEntryFn = unsafe extern "C" fn() -> *const TSLanguage;

#[derive(Debug)]
pub enum ArenaError {
    Io(std::io::Error),
    Uring(i32),
    TreeSitterInit,
    ParseFailed,
    OutOfBounds,
}

impl fmt::Display for ArenaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Uring(rc) => write!(f, "io_uring error code: {rc}"),
            Self::TreeSitterInit => write!(f, "failed to initialize tree-sitter parser"),
            Self::ParseFailed => write!(f, "tree-sitter failed to parse source buffer"),
            Self::OutOfBounds => write!(f, "byte range out of bounds"),
        }
    }
}

impl std::error::Error for ArenaError {}

impl From<std::io::Error> for ArenaError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Reads up to `max_bytes` from `path` starting at `offset` via `liburing`.
pub fn uring_read_file(path: &Path, offset: u64, max_bytes: usize) -> Result<Vec<u8>, ArenaError> {
    let file = File::open(path)?;
    let meta_len = file.metadata()?.len();
    if offset >= meta_len || max_bytes == 0 {
        return Ok(Vec::new());
    }
    let to_read = ((meta_len - offset) as usize).min(max_bytes);
    let mut out = Vec::with_capacity(to_read);
    let mut pos = offset;
    let mut remaining = to_read;

    while remaining > 0 {
        let chunk_len = remaining.min(1024 * 1024) as libc::c_uint;
        let start_idx = out.len();
        out.resize(start_idx + chunk_len as usize, 0);
        let mut res: i32 = 0;
        // SAFETY: `out` slice is valid for `chunk_len` bytes and `fd` is open.
        let rc = unsafe {
            wright_uring_read_fd(
                file.as_raw_fd(),
                out[start_idx..].as_mut_ptr().cast::<c_void>(),
                chunk_len,
                pos,
                &mut res,
            )
        };
        if rc < 0 {
            return Err(ArenaError::Uring(rc));
        }
        if res < 0 {
            return Err(ArenaError::Uring(res));
        }
        let n = res as usize;
        out.truncate(start_idx + n);
        if n == 0 {
            break;
        }
        pos += n as u64;
        remaining -= n;
    }
    Ok(out)
}

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub const MAX_BUFFER_READ_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SEMANTIC_READ_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_EDITOR_DISPLAY_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_BOUNDED_OPEN_BYTES: usize = 64 * 1024 * 1024;

fn push_unique_dir(out: &mut Vec<PathBuf>, dir: PathBuf) {
    if dir.as_os_str().is_empty() {
        return;
    }
    if !out.iter().any(|existing| existing == &dir) {
        out.push(dir);
    }
}

/// Runtime-resolved grammar search directories (no operator home path is
/// compiled into the binary).
///
/// Order: explicit `WRIGHT_GRAMMAR_DIRS` (colon-separated), then
/// `$WRIGHT_SDE_DATA_DIR/grammars`, directories relative to the running
/// executable (`data/grammars`, `../data/grammars`, `../share/wright-sde/grammars`),
/// `$PWD/data/grammars`, `$XDG_DATA_HOME/wright-sde/grammars`,
/// `~/.local/share/wright-sde/grammars`, and finally system directories
/// (Python site-packages under `/usr/lib/python*/site-packages` and `/usr/lib`).
/// Integrity verification (`SHA256SUMS` manifest or root-owned system `.so`)
/// is still enforced per grammar by `verify_grammar_so_integrity`.
pub fn grammar_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(raw) = env::var("WRIGHT_GRAMMAR_DIRS") {
        for part in raw.split(':').filter(|s| !s.trim().is_empty()) {
            push_unique_dir(&mut dirs, PathBuf::from(part.trim()));
        }
    }
    if let Ok(data) = env::var("WRIGHT_SDE_DATA_DIR")
        && !data.trim().is_empty()
    {
        push_unique_dir(&mut dirs, PathBuf::from(data.trim()).join("grammars"));
    }
    if let Ok(exe) = env::current_exe()
        && let Some(bin_dir) = exe.parent()
    {
        push_unique_dir(&mut dirs, bin_dir.join("data/grammars"));
        if let Some(prefix_dir) = bin_dir.parent() {
            push_unique_dir(&mut dirs, prefix_dir.join("data/grammars"));
            push_unique_dir(
                &mut dirs,
                prefix_dir.join("share/wright-sde/grammars"),
            );
        }
    }
    if let Ok(cwd) = env::current_dir() {
        push_unique_dir(&mut dirs, cwd.join("data/grammars"));
        let mut anc: Option<&Path> = Some(cwd.as_path());
        for _ in 0..8 {
            let Some(dir) = anc else { break };
            let candidate = dir.join("data/grammars");
            if candidate.is_dir() {
                push_unique_dir(&mut dirs, candidate);
            }
            anc = dir.parent();
        }
    }
    if let Ok(repo) = env::var("WRIGHT_SDE_REPO_ROOT")
        && !repo.trim().is_empty()
    {
        push_unique_dir(&mut dirs, PathBuf::from(repo.trim()).join("data/grammars"));
    }
    if let Ok(xdg) = env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        push_unique_dir(&mut dirs, PathBuf::from(xdg.trim()).join("wright-sde/grammars"));
    }
    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        push_unique_dir(
            &mut dirs,
            PathBuf::from(home.trim()).join(".local/share/wright-sde/grammars"),
        );
    }
    if let Ok(lib) = fs::read_dir("/usr/lib") {
        let mut python_site_dirs = Vec::new();
        for entry in lib.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.starts_with("python") {
                let site = entry.path().join("site-packages");
                if site.is_dir() {
                    python_site_dirs.push(site);
                }
            }
        }
        python_site_dirs.sort();
        for site in python_site_dirs {
            push_unique_dir(&mut dirs, site);
        }
    }
    push_unique_dir(&mut dirs, PathBuf::from("/usr/lib"));
    dirs
}

/// Reads `path` into an owned heap buffer via `io_uring`, immune to `SIGBUS` truncation.
#[derive(Clone, Debug)]
pub struct OwnedBuffer {
    data: Arc<[u8]>,
}

impl OwnedBuffer {
    pub fn open(path: &Path) -> Result<Self, ArenaError> {
        let (buf, _, _) = Self::open_bounded(path, DEFAULT_BOUNDED_OPEN_BYTES)?;
        Ok(buf)
    }

    /// Reads at most `max_bytes` from `path`, returning `(buffer, full_file_bytes, truncated)`.
    /// Never passes unbounded `usize::MAX` into `uring_read_file`.
    pub fn open_bounded(path: &Path, max_bytes: usize) -> Result<(Self, u64, bool), ArenaError> {
        let meta_len = fs::metadata(path)?.len();
        let cap = max_bytes.min(DEFAULT_BOUNDED_OPEN_BYTES);
        let truncated = meta_len > cap as u64;
        let bytes = match uring_read_file(path, 0, cap) {
            Ok(b) => b,
            Err(ArenaError::Uring(_)) => {
                use std::io::Read;
                let mut f = File::open(path)?;
                let to_read = (meta_len as usize).min(cap);
                let mut buf = vec![0u8; to_read];
                let mut total = 0usize;
                while total < to_read {
                    let n = f.read(&mut buf[total..])?;
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                buf.truncate(total);
                buf
            }
            Err(e) => return Err(e),
        };
        Ok((
            Self {
                data: Arc::from(bytes),
            },
            meta_len,
            truncated,
        ))
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self {
            data: Arc::from(bytes),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    pub fn slice(&self, start: usize, end: usize) -> Result<&[u8], ArenaError> {
        if start > end || end > self.data.len() {
            return Err(ArenaError::OutOfBounds);
        }
        Ok(&self.data[start..end])
    }

    pub fn sha256(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(&self.data);
        hasher.finalize().into()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ExistingDestKind {
    Missing,
    Regular(u32),
    Unsafe,
}

fn fstatat_dest_mode(dir: &File, name_c: &CString) -> Result<ExistingDestKind, std::io::Error> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `dir.as_raw_fd()` is an open directory fd, `name_c` is NUL-terminated, and `st`
    // points to writable `libc::stat` storage for the duration of the call.
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name_c.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(ExistingDestKind::Missing);
        }
        return Err(err);
    }
    // SAFETY: `fstatat` succeeded and initialized `st`.
    let st = unsafe { st.assume_init() };
    let ftype = st.st_mode & libc::S_IFMT;
    if ftype == libc::S_IFREG {
        Ok(ExistingDestKind::Regular(
            ((st.st_mode & 0o777) as u32) & 0o777,
        ))
    } else {
        Ok(ExistingDestKind::Unsafe)
    }
}

fn open_dir_for_atomic_write(parent: &Path) -> Result<File, std::io::Error> {
    let start = if parent.is_absolute() { "/" } else { "." };
    let mut cur = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(start)?;
    for comp in parent.components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(os) => {
                let name = os.to_str().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "non-UTF8 parent component rejected",
                    )
                })?;
                let c = CString::new(name).map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "NUL in parent component rejected",
                    )
                })?;
                let open_flags =
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
                // SAFETY: `cur` is a valid open directory fd and `c` is a valid C string;
                // openat returns a fresh descriptor or -1 and retains neither pointer.
                let mut fd = unsafe { libc::openat(cur.as_raw_fd(), c.as_ptr(), open_flags) };
                if fd < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ENOENT) {
                        return Err(err);
                    }
                    // SAFETY: `cur` is a valid dir fd and `c` is a valid NUL-terminated name.
                    let rc = unsafe { libc::mkdirat(cur.as_raw_fd(), c.as_ptr(), 0o777) };
                    if rc != 0 {
                        let merr = std::io::Error::last_os_error();
                        if merr.raw_os_error() != Some(libc::EEXIST) {
                            return Err(merr);
                        }
                    }
                    // SAFETY: same as the openat above.
                    fd = unsafe { libc::openat(cur.as_raw_fd(), c.as_ptr(), open_flags) };
                    if fd < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                // SAFETY: `fd` is a freshly opened valid descriptor owned exclusively here.
                cur = unsafe { File::from_raw_fd(fd) };
            }
            std::path::Component::ParentDir => {
                let dotdot = b"..\0";
                // SAFETY: `cur` is a valid dir fd and the static byte string is NUL-terminated.
                let fd = unsafe {
                    libc::openat(
                        cur.as_raw_fd(),
                        dotdot.as_ptr().cast::<libc::c_char>(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // SAFETY: `fd` is a freshly opened valid descriptor owned exclusively here.
                cur = unsafe { File::from_raw_fd(fd) };
            }
            std::path::Component::Prefix(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "unsupported path prefix rejected",
                ));
            }
        }
    }
    Ok(cur)
}

/// Atomically writes `bytes` to a direct child `name` of an already-open verified `dir` fd.
/// Uses only dirfd-relative `openat`/`fstatat`/`fchmod`/`renameat`/`unlinkat` syscalls and
/// never canonicalizes or re-walks mutable parent paths after the caller's validation.
pub fn atomic_write_synced_at(
    dir: &File,
    name: &str,
    bytes: &[u8],
    explicit_mode: Option<u32>,
) -> Result<(), ArenaError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(ArenaError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid atomic-write destination name",
        )));
    }
    let name_c = CString::new(name).map_err(|_| {
        ArenaError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "NUL in atomic-write destination name",
        ))
    })?;
    let perm_mode = if let Some(m) = explicit_mode {
        m & 0o777
    } else {
        match fstatat_dest_mode(dir, &name_c)? {
            ExistingDestKind::Regular(mode) => {
                if mode == 0 { 0o644 } else { mode & 0o777 }
            }
            ExistingDestKind::Missing => 0o644,
            ExistingDestKind::Unsafe => {
                return Err(ArenaError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing atomic write over unsafe/non-regular destination",
                )));
            }
        }
    };

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        ".{name}.wright-tmp.{}.{nanos}.{seq}",
        std::process::id()
    );
    let tmp_c = CString::new(tmp_name).map_err(|_| {
        ArenaError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid temporary file name",
        ))
    })?;

    let write_res = (|| -> Result<(), std::io::Error> {
        // SAFETY: `dir` is a valid directory fd and `tmp_c` is a valid NUL-terminated name;
        // openat returns a fresh descriptor or -1 and retains neither pointer.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                tmp_c.as_ptr(),
                libc::O_WRONLY
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a freshly opened valid descriptor owned exclusively here.
        let mut f = unsafe { File::from_raw_fd(fd) };
        f.write_all(bytes)?;
        f.set_permissions(fs::Permissions::from_mode(perm_mode))?;
        f.sync_all()?;
        drop(f);
        // SAFETY: both fds are valid directory descriptors and both C strings are valid
        // NUL-terminated names; renameat does not retain pointers after returning.
        let rc = unsafe {
            libc::renameat(
                dir.as_raw_fd(),
                tmp_c.as_ptr(),
                dir.as_raw_fd(),
                name_c.as_ptr(),
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        dir.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        // SAFETY: `dir` is a valid directory fd and `tmp_c` is a valid NUL-terminated name;
        // cleanup targets only our own unique temp filename.
        unsafe {
            libc::unlinkat(dir.as_raw_fd(), tmp_c.as_ptr(), 0);
        }
        return Err(ArenaError::Io(e));
    }
    Ok(())
}

/// Atomically writes `bytes` to `dest` via verified dirfd-relative temp file, `sync_all()`,
/// mode preservation, `renameat()`, and parent directory fsync. Never canonicalizes mutable
/// parent paths; existing symlinked/non-directory path components fail closed.
pub fn atomic_write_synced(dest: &Path, bytes: &[u8], explicit_mode: Option<u32>) -> Result<(), ArenaError> {
    let parent = dest.parent().ok_or(ArenaError::OutOfBounds)?;
    let dir = open_dir_for_atomic_write(parent)?;
    let dest_name = dest
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(ArenaError::OutOfBounds)?;
    atomic_write_synced_at(&dir, dest_name, bytes, explicit_mode)
}

/// Read-only memory-mapped backing for explicitly immutable/sealed objects ONLY.
#[allow(dead_code)]
pub struct MmapFile {
    mmap: Option<Mmap>,
}

#[allow(dead_code)]
impl MmapFile {
    pub fn open(path: &Path) -> Result<Self, ArenaError> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        if len == 0 {
            return Ok(Self { mmap: None });
        }
        // SAFETY: Mapping is strictly restricted to sealed/immutable read-only objects.
        let mmap = unsafe { Mmap::map(&file)? };
        Ok(Self { mmap: Some(mmap) })
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.mmap.as_deref().unwrap_or(&[])
    }

    pub fn slice(&self, start: usize, end: usize) -> Result<&[u8], ArenaError> {
        let bytes = self.as_bytes();
        if start > end || end > bytes.len() {
            return Err(ArenaError::OutOfBounds);
        }
        Ok(&bytes[start..end])
    }

    pub fn sha256(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.as_bytes());
        hasher.finalize().into()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PieceSource {
    Original,
    Add,
}

#[derive(Copy, Clone, Debug)]
struct Piece {
    source: PieceSource,
    offset: usize,
    len: usize,
}

/// `SIGBUS`-proof piece table layered over an immutable `io_uring`-read `OwnedBuffer` and an append buffer.
pub struct PieceTable {
    original: OwnedBuffer,
    add_buf: Vec<u8>,
    pieces: Vec<Piece>,
    total_len: usize,
}

impl PieceTable {
    pub fn from_owned(original: OwnedBuffer) -> Self {
        let len = original.as_bytes().len();
        let pieces = if len > 0 {
            vec![Piece {
                source: PieceSource::Original,
                offset: 0,
                len,
            }]
        } else {
            Vec::new()
        };
        Self {
            original,
            add_buf: Vec::new(),
            pieces,
            total_len: len,
        }
    }

    pub fn open(path: &Path) -> Result<Self, ArenaError> {
        Ok(Self::from_owned(OwnedBuffer::open(path)?))
    }

    pub fn len(&self) -> usize {
        self.total_len
    }

    pub fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    pub fn insert(&mut self, byte_pos: usize, data: &[u8]) -> Result<(), ArenaError> {
        if byte_pos > self.total_len {
            return Err(ArenaError::OutOfBounds);
        }
        if data.is_empty() {
            return Ok(());
        }
        let add_offset = self.add_buf.len();
        self.add_buf.extend_from_slice(data);
        let new_piece = Piece {
            source: PieceSource::Add,
            offset: add_offset,
            len: data.len(),
        };

        let (idx, inner_off) = self.locate(byte_pos);
        if idx == self.pieces.len() {
            self.pieces.push(new_piece);
        } else if inner_off == 0 {
            self.pieces.insert(idx, new_piece);
        } else {
            let cur = self.pieces[idx];
            let left = Piece {
                source: cur.source,
                offset: cur.offset,
                len: inner_off,
            };
            let right = Piece {
                source: cur.source,
                offset: cur.offset + inner_off,
                len: cur.len - inner_off,
            };
            self.pieces[idx] = left;
            self.pieces.insert(idx + 1, new_piece);
            self.pieces.insert(idx + 2, right);
        }
        self.total_len += data.len();
        Ok(())
    }

    pub fn materialize_slice(&self, start: usize, end: usize) -> Result<Vec<u8>, ArenaError> {
        if start > end || end > self.total_len {
            return Err(ArenaError::OutOfBounds);
        }
        let mut out = Vec::with_capacity(end - start);
        let mut cursor = 0usize;
        for p in &self.pieces {
            let p_end = cursor + p.len;
            if p_end <= start {
                cursor = p_end;
                continue;
            }
            if cursor >= end {
                break;
            }
            let local_start = start.saturating_sub(cursor);
            let local_end = (end - cursor).min(p.len);
            let src = match p.source {
                PieceSource::Original => self.original.as_bytes(),
                PieceSource::Add => &self.add_buf,
            };
            out.extend_from_slice(&src[p.offset + local_start..p.offset + local_end]);
            cursor = p_end;
        }
        Ok(out)
    }

    fn locate(&self, byte_pos: usize) -> (usize, usize) {
        let mut acc = 0usize;
        for (i, p) in self.pieces.iter().enumerate() {
            if byte_pos < acc + p.len {
                return (i, byte_pos - acc);
            }
            acc += p.len;
        }
        (self.pieces.len(), 0)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HopKind {
    LocalBody = 0,
    ModuleSig = 1,
    CrossFfi = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProximitySpan {
    pub node_kind: String,
    pub start_byte: u32,
    pub end_byte: u32,
    pub hop_kind: HopKind,
    pub sha256: [u8; 32],
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum NodeFamily {
    LocalBodyCandidate,
    ModuleSig,
    Container,
    Skip,
}

fn classify_node_kind(kind: &str) -> NodeFamily {
    match kind {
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
        | "constructor_declaration" => NodeFamily::LocalBodyCandidate,

        "struct_item"
        | "enum_item"
        | "trait_item"
        | "type_item"
        | "foreign_mod_item"
        | "use_declaration"
        | "type_definition"
        | "struct_specifier"
        | "enum_specifier"
        | "interface_declaration"
        | "type_declaration"
        | "derived_type_definition"
        | "abstract_definition"
        | "struct_definition"
        | "preproc_include"
        | "import_statement"
        | "import_from_statement"
        | "import_declaration"
        | "export_statement"
        | "package_clause"
        | "module_statement"
        | "create_table_statement"
        | "select_statement" => NodeFamily::ModuleSig,

        "impl_item"
        | "mod_item"
        | "class_definition"
        | "class_declaration"
        | "class_specifier"
        | "namespace_definition"
        | "module_definition"
        | "module"
        | "program"
        | "decorated_definition"
        | "template_declaration"
        | "preproc_ifdef"
        | "declaration_list"
        | "field_declaration_list"
        | "internal_procedures"
        | "block"
        | "translation_unit" => NodeFamily::Container,

        _ => {
            if kind.ends_with("function_definition") || kind.ends_with("method_definition") {
                NodeFamily::LocalBodyCandidate
            } else if kind.ends_with("_declaration") || kind.ends_with("_specifier") {
                NodeFamily::ModuleSig
            } else {
                NodeFamily::Skip
            }
        }
    }
}

struct LoadedGrammar {
    _dl_handle: *mut c_void,
    lang: *const TSLanguage,
}

/// Discovers and dynamically loads `tree_sitter_<lang>` shared libraries via `dlopen`.
pub struct GrammarRegistry {
    discovered: HashMap<String, PathBuf>,
    loaded: HashMap<String, LoadedGrammar>,
}

/// Verifies integrity and ownership of a tree-sitter grammar `.so` before `libc::dlopen`.
///
/// - Rejects symlinks (on the entry itself), non-regular files, and group/world-writable files.
/// - For grammars under the repository `data/grammars` directory (or any directory containing a
///   `SHA256SUMS` manifest), requires an exact SHA-256 match against `SHA256SUMS`.
/// - For system directories (`/usr/lib/...`), requires root ownership (`uid == 0`) and
///   non-writable group/other bits (`mode & 0o022 == 0`).
/// - Rejects all other unverified user-writable directories (e.g., `$HOME/.cache`, `$HOME/.local/lib`).
pub fn verify_grammar_so_integrity(path: &Path) -> bool {
    let Ok(lmeta) = fs::symlink_metadata(path) else {
        return false;
    };
    let Ok(canon) = fs::canonicalize(path) else {
        return false;
    };
    let Ok(meta) = fs::metadata(&canon) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    if (meta.permissions().mode() & 0o022) != 0 {
        return false;
    }
    // Check for a pinned SHA256SUMS manifest in the grammar directory (primary trust anchor).
    if let Some(parent) = canon.parent() {
        let manifest_path = parent.join("SHA256SUMS");
        if manifest_path.is_file() {
            // Never follow symlinks when loading manifest-pinned grammars.
            if lmeta.file_type().is_symlink() {
                return false;
            }
            let Some(fname) = canon.file_name().and_then(|s| s.to_str()) else {
                return false;
            };
            let Ok(manifest_text) = fs::read_to_string(&manifest_path) else {
                return false;
            };
            let expected = manifest_text.lines().find_map(|line| {
                let mut parts = line.split_whitespace();
                let hash = parts.next()?;
                let name = parts.next()?;
                let clean_name = name.trim_start_matches('*');
                if clean_name == fname {
                    Some(hash.to_ascii_lowercase())
                } else {
                    None
                }
            });
            let Some(expected_hex) = expected else {
                return false;
            };
            let Ok(bytes) = fs::read(&canon) else {
                return false;
            };
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let actual_hex = format!("{:x}", hasher.finalize());
            return actual_hex == expected_hex;
        }
    }
    // System library fallback: must reside under `/usr/lib/` and be owned by root with 0o022 clear.
    let canon_str = canon.to_string_lossy();
    canon_str.starts_with("/usr/lib/") && meta.uid() == 0
}

impl GrammarRegistry {
    pub fn discover() -> Self {
        let mut discovered = HashMap::new();
        // Runtime-resolved dirs: explicit env, executable/CWD/XDG data, root-owned system `/usr/lib`.
        // Untrusted `$HOME/.cache` and `$HOME/.local/lib` paths are intentionally excluded.
        let dirs = grammar_search_dirs();

        for dir in dirs {
            Self::scan_dir_into(&dir, &mut discovered);
        }

        Self {
            discovered,
            loaded: HashMap::new(),
        }
    }

    fn scan_dir_into(dir: &Path, out: &mut HashMap<String, PathBuf>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !fname.contains(".so") {
                continue;
            }
            if let Some(lang) = Self::extract_lang_name(fname) {
                out.entry(lang).or_insert(path);
            }
        }
    }

    fn extract_lang_name(fname: &str) -> Option<String> {
        let stem = if let Some(idx) = fname.find(".so") {
            &fname[..idx]
        } else {
            return None;
        };
        let raw = stem
            .strip_prefix("libtree-sitter-")
            .or_else(|| stem.strip_prefix("libtree_sitter_"))?;
        if raw.is_empty() || raw.contains("abi3") {
            return None;
        }
        Some(raw.replace('-', "_"))
    }

    pub fn discovered_languages(&self) -> Vec<String> {
        let mut langs: Vec<String> = self.discovered.keys().cloned().collect();
        langs.sort();
        langs
    }

    /// Load every discovered, integrity-verified grammar shared library.
    /// Used only by high Effort Profiles (Frontier/Titan); failures are
    /// ignored so one unloadable grammar never blocks the others.
    pub fn preload_all(&mut self) -> usize {
        let names: Vec<String> = self.discovered.keys().cloned().collect();
        let mut loaded = 0usize;
        for name in names {
            if self.load_language(&name).is_some() {
                loaded += 1;
            }
        }
        loaded
    }

    pub fn load_language(&mut self, lang_name: &str) -> Option<*const TSLanguage> {
        if let Some(cached) = self.loaded.get(lang_name) {
            return Some(cached.lang);
        }
        let path = self.discovered.get(lang_name)?.clone();
        if !verify_grammar_so_integrity(&path) {
            return None;
        }
        let path_c = CString::new(path.to_string_lossy().as_bytes()).ok()?;
        let sym_name = format!("tree_sitter_{lang_name}");
        let sym_c = CString::new(sym_name.as_bytes()).ok()?;

        // SAFETY: `dlopen` loads a local shared library with `RTLD_LOCAL | RTLD_NOW`,
        // and `dlsym` resolves the standard `TSLanguage* tree_sitter_<lang>(void)` entrypoint.
        unsafe {
            let handle = libc::dlopen(path_c.as_ptr(), libc::RTLD_LOCAL | libc::RTLD_NOW);
            if handle.is_null() {
                return None;
            }
            let sym = libc::dlsym(handle, sym_c.as_ptr());
            if sym.is_null() {
                libc::dlclose(handle);
                return None;
            }
            let entry: TsLangEntryFn = std::mem::transmute(sym);
            let lang = entry();
            if lang.is_null() {
                libc::dlclose(handle);
                return None;
            }
            let abi = ts_language_abi_version(lang);
            if !(13..=16).contains(&abi) {
                libc::dlclose(handle);
                return None;
            }
            self.loaded.insert(
                lang_name.to_string(),
                LoadedGrammar {
                    _dl_handle: handle,
                    lang,
                },
            );
            Some(lang)
        }
    }
}

impl Drop for GrammarRegistry {
    fn drop(&mut self) {
        for (_, g) in self.loaded.drain() {
            if !g._dl_handle.is_null() {
                // SAFETY: `_dl_handle` was returned by `dlopen` and no trees/parsers remain alive.
                unsafe {
                    libc::dlclose(g._dl_handle);
                }
            }
        }
    }
}

/// Maps file extension and optional first-line shebang to a normalized language name.
pub fn detect_language(path: &Path, source: &[u8]) -> String {
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        let lower = ext.to_ascii_lowercase();
        let mapped = match lower.as_str() {
            "rs" => "rust",
            "go" => "go",
            "py" | "pyw" | "pyi" => "python",
            "f90" | "f95" | "f03" | "f08" | "f" => "fortran",
            "jl" => "julia",
            "r" => "r",
            "c" => "c",
            "h" => {
                if source.windows(9).any(|w| w == b"namespace")
                    || source.windows(6).any(|w| w == b"class ")
                    || source.windows(8).any(|w| w == b"template")
                {
                    "cpp"
                } else {
                    "c"
                }
            }
            "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" => "cpp",
            "lua" => "lua",
            "ts" | "tsx" => "typescript",
            "sql" => "sql",
            "sh" | "bash" | "zsh" => "bash",
            "md" | "markdown" => "markdown",
            "vim" => "vim",
            "scm" => "query",
            other => other,
        };
        if !mapped.is_empty() {
            return mapped.to_string();
        }
    }

    if source.starts_with(b"#!")
        && let Some(nl) = source.iter().position(|&b| b == b'\n')
    {
        let line = String::from_utf8_lossy(&source[..nl]).to_ascii_lowercase();
        if line.contains("python") {
            return "python".to_string();
        }
        if line.contains("julia") {
            return "julia".to_string();
        }
        if line.contains("bash") || line.ends_with("/sh") {
            return "bash".to_string();
        }
        if line.contains("lua") {
            return "lua".to_string();
        }
    }
    "unknown".to_string()
}

pub struct SyntaxTreeHandle {
    pub lang: String,
    raw: *mut TSTree,
}

impl Drop for SyntaxTreeHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` was allocated by `ts_parser_parse_string`.
            unsafe { ts_tree_delete(self.raw) };
        }
    }
}

/// Language-agnostic `tree-sitter` parser backed by `dlopen` grammars + fallback scanner.
/// Field ordering ensures `parser` drops before `registry` (`dlclose`).
pub struct UniversalParser {
    parser: *mut TSParser,
    registry: GrammarRegistry,
}

impl UniversalParser {
    pub fn new() -> Result<Self, ArenaError> {
        // SAFETY: `ts_parser_new` returns a valid pointer or null.
        let parser = unsafe { ts_parser_new() };
        if parser.is_null() {
            return Err(ArenaError::TreeSitterInit);
        }
        Ok(Self {
            parser,
            registry: GrammarRegistry::discover(),
        })
    }

    pub fn discovered_languages(&self) -> Vec<String> {
        self.registry.discovered_languages()
    }

    /// Preload every verified grammar shared library into the parser registry.
    pub fn preload_all_grammars(&mut self) -> usize {
        self.registry.preload_all()
    }

    pub fn parse_tree(
        &mut self,
        lang: &str,
        source: &[u8],
        old_tree: Option<&SyntaxTreeHandle>,
    ) -> Result<Option<SyntaxTreeHandle>, ArenaError> {
        let Some(ts_lang) = self.registry.load_language(lang) else {
            return Ok(None);
        };
        let len_u32 = u32::try_from(source.len()).map_err(|_| ArenaError::OutOfBounds)?;
        // SAFETY: `self.parser` and `ts_lang` are valid and non-null.
        unsafe {
            if !ts_parser_set_language(self.parser, ts_lang) {
                return Ok(None);
            }
            let old_ptr = old_tree.map_or(std::ptr::null(), |t| t.raw);
            let tree = ts_parser_parse_string(
                self.parser,
                old_ptr,
                source.as_ptr().cast::<c_char>(),
                len_u32,
            );
            if tree.is_null() {
                return Err(ArenaError::ParseFailed);
            }
            Ok(Some(SyntaxTreeHandle {
                lang: lang.to_string(),
                raw: tree,
            }))
        }
    }

    pub fn apply_edit(tree: &mut SyntaxTreeHandle, edit: &TSInputEdit) {
        if !tree.raw.is_null() {
            // SAFETY: `tree.raw` is a valid non-null `TSTree*`.
            unsafe { ts_tree_edit(tree.raw, edit) };
        }
    }

    pub fn extract_proximity_from_tree(
        tree: &SyntaxTreeHandle,
        source: &[u8],
        cursor_byte: u32,
    ) -> Vec<ProximitySpan> {
        let mut spans = Vec::new();
        if tree.raw.is_null() {
            return spans;
        }
        // SAFETY: `tree.raw` is valid for the duration of this borrow.
        unsafe {
            let root = ts_tree_root_node(tree.raw);
            Self::walk_node(root, source, cursor_byte, 0, &mut spans);
        }
        spans
    }

    pub fn extract_proximity(
        &mut self,
        path: &Path,
        source: &[u8],
        cursor_byte: u32,
    ) -> Result<(String, Vec<ProximitySpan>), ArenaError> {
        let lang = detect_language(path, source);
        if let Some(tree) = self.parse_tree(&lang, source, None)? {
            let spans = Self::extract_proximity_from_tree(&tree, source, cursor_byte);
            if !spans.is_empty() {
                return Ok((lang, spans));
            }
        }
        Ok((lang, extract_fallback_proximity(source, cursor_byte)))
    }

    unsafe fn walk_node(
        node: TSNode,
        source: &[u8],
        cursor_byte: u32,
        depth: u32,
        out: &mut Vec<ProximitySpan>,
    ) {
        // SAFETY: Caller guarantees `node` belongs to a live `TSTree` and `source` matches it.
        unsafe {
            if depth > 4 || ts_node_is_null(node) {
                return;
            }
            let child_count = ts_node_named_child_count(node);
            for i in 0..child_count {
                let child = ts_node_named_child(node, i);
                if ts_node_is_null(child) {
                    continue;
                }
                let kind_ptr = ts_node_type(child);
                let kind = if kind_ptr.is_null() {
                    "unknown".to_string()
                } else {
                    CStr::from_ptr(kind_ptr).to_string_lossy().into_owned()
                };
                let start = ts_node_start_byte(child);
                let end = ts_node_end_byte(child);
                if end as usize > source.len() || start > end {
                    continue;
                }
                let family = classify_node_kind(&kind);
                match family {
                    NodeFamily::LocalBodyCandidate => {
                        let hop_kind = if cursor_byte >= start && cursor_byte <= end {
                            HopKind::LocalBody
                        } else {
                            HopKind::ModuleSig
                        };
                        out.push(make_span(kind, start, end, hop_kind, source));
                    }
                    NodeFamily::ModuleSig => {
                        out.push(make_span(kind, start, end, HopKind::ModuleSig, source));
                    }
                    NodeFamily::Container => {
                        if depth < 4 {
                            let before = out.len();
                            Self::walk_node(child, source, cursor_byte, depth + 1, out);
                            if out.len() == before {
                                out.push(make_span(kind, start, end, HopKind::ModuleSig, source));
                            }
                        } else {
                            out.push(make_span(kind, start, end, HopKind::ModuleSig, source));
                        }
                    }
                    NodeFamily::Skip => {
                        if depth < 2 && ts_node_named_child_count(child) > 0 {
                            Self::walk_node(child, source, cursor_byte, depth + 1, out);
                        }
                    }
                }
            }
        }
    }
}

impl Drop for UniversalParser {
    fn drop(&mut self) {
        if !self.parser.is_null() {
            // SAFETY: `self.parser` was allocated by `ts_parser_new`.
            unsafe { ts_parser_delete(self.parser) };
        }
    }
}

fn make_span(kind: String, start: u32, end: u32, hop_kind: HopKind, source: &[u8]) -> ProximitySpan {
    let slice = &source[start as usize..end as usize];
    let mut hasher = Sha256::new();
    hasher.update(slice);
    ProximitySpan {
        node_kind: kind,
        start_byte: start,
        end_byte: end,
        hop_kind,
        sha256: hasher.finalize().into(),
    }
}

/// Deterministic brace & indentation block fallback scanner for unknown/custom DSLs.
pub fn extract_fallback_proximity(source: &[u8], cursor_byte: u32) -> Vec<ProximitySpan> {
    let mut spans = Vec::new();
    if source.is_empty() {
        return spans;
    }

    let mut brace_depth = 0usize;
    let mut block_start: Option<usize> = None;
    let mut line_start = 0usize;

    for (i, &b) in source.iter().enumerate() {
        if b == b'{' {
            if brace_depth == 0 {
                block_start = Some(line_start);
            }
            brace_depth += 1;
        } else if b == b'}' && brace_depth > 0 {
            brace_depth -= 1;
            if brace_depth == 0
                && let Some(start) = block_start.take()
            {
                let end = i + 1;
                let hop = if cursor_byte as usize >= start && (cursor_byte as usize) <= end {
                    HopKind::LocalBody
                } else {
                    HopKind::ModuleSig
                };
                spans.push(make_span(
                    "fallback_block".to_string(),
                    start as u32,
                    end as u32,
                    hop,
                    source,
                ));
            }
        } else if b == b'\n' {
            line_start = i + 1;
        }
    }

    if !spans.is_empty() {
        return spans;
    }

    // Indentation-block fallback for brace-free DSLs (e.g. Python-like or config DSLs).
    let mut cur_start: Option<usize> = None;
    let mut pos = 0usize;
    for line in source.split_inclusive(|&b| b == b'\n') {
        let trimmed_len = line.iter().take_while(|&&b| b == b' ' || b == b'\t').count();
        let is_blank = line.iter().all(|b| b.is_ascii_whitespace());
        if !is_blank && trimmed_len == 0 {
            if let Some(st) = cur_start.take()
                && pos > st
            {
                let hop = if cursor_byte as usize >= st && (cursor_byte as usize) <= pos {
                    HopKind::LocalBody
                } else {
                    HopKind::ModuleSig
                };
                spans.push(make_span(
                    "fallback_indent_block".to_string(),
                    st as u32,
                    pos as u32,
                    hop,
                    source,
                ));
            }
            cur_start = Some(pos);
        }
        pos += line.len();
    }
    if let Some(st) = cur_start
        && source.len() > st
    {
        let hop = if cursor_byte as usize >= st && (cursor_byte as usize) <= source.len() {
            HopKind::LocalBody
        } else {
            HopKind::ModuleSig
        };
        spans.push(make_span(
            "fallback_indent_block".to_string(),
            st as u32,
            source.len() as u32,
            hop,
            source,
        ));
    }

    if spans.is_empty() {
        spans.push(make_span(
            "fallback_document".to_string(),
            0,
            source.len() as u32,
            HopKind::ModuleSig,
            source,
        ));
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn scratch_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "wright-ffi-arena-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create ffi arena scratch dir");
        root
    }

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn atomic_write_synced_rejects_swapped_parent_symlink_and_preserves_outside() {
        let root = scratch_dir("swap");
        let ws = root.join("ws");
        let sub = ws.join("sub");
        let outside = root.join("outside");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("marker.txt"), "OUTSIDE\n").unwrap();

        fs::remove_dir(&sub).unwrap();
        symlink(&outside, &sub).unwrap();

        let res = atomic_write_synced(&sub.join("escaped.txt"), b"EVIL\n", None);
        assert!(res.is_err(), "symlinked parent must fail closed");
        assert!(!outside.join("escaped.txt").exists());
        assert_eq!(
            fs::read_to_string(outside.join("marker.txt")).unwrap(),
            "OUTSIDE\n"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn atomic_write_synced_at_uses_held_dirfd_after_parent_swap() {
        let root = scratch_dir("held");
        let sub = root.join("sub");
        let moved = root.join("moved");
        let outside = root.join("outside");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let held = File::open(&sub).unwrap();

        fs::rename(&sub, &moved).unwrap();
        symlink(&outside, &sub).unwrap();

        atomic_write_synced_at(&held, "inside.txt", b"HELD\n", Some(0o600)).unwrap();
        assert_eq!(
            fs::read_to_string(moved.join("inside.txt")).unwrap(),
            "HELD\n"
        );
        assert!(!outside.join("inside.txt").exists());
        assert_eq!(mode_of(&moved.join("inside.txt")), 0o600);
        drop(held);
        let _ = fs::remove_dir_all(&root);
    }
}
