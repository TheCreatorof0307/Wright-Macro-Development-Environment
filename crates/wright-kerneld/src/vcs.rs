use crate::ffi_arena::{
    OwnedBuffer, UniversalParser, detect_language, extract_fallback_proximity,
};
use crate::wire::{MsgValue, decode_raw, encode_raw};
use crate::{PremiseRule, PremiseViolation, validate_patch_with_rules};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{c_int, c_ulonglong, c_void};
use std::fmt;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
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
            Self::OpNotFound(op) => write!(f, "operation not found: {op}"),
            Self::NotInitialized(p) => write!(f, "wright repository not initialized at {p}"),
            Self::InvalidRepo(s) => write!(f, "invalid repository: {s}"),
        }
    }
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
        let wright_dir = root.join(".wright");
        fs::create_dir_all(wright_dir.join("cas/tmp"))?;
        let db_path = wright_dir.join("oplog.db");
        let conn = open_oplog_db(&db_path)?;
        let meta = fs::metadata(&db_path)?;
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

    pub(crate) fn repo_handle_mut(&mut self, repo_root: &Path) -> Result<(PathBuf, &mut CachedRepoHandle), VcsError> {
        let root = canonical_repo_root(repo_root, false)?;
        let db_path = root.join(".wright/oplog.db");
        if !db_path.exists() {
            return Err(VcsError::NotInitialized(root.to_string_lossy().into_owned()));
        }
        let meta = fs::metadata(&db_path)?;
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
        self.record_tree_op(repo_root, "snapshot", "", note, parser)
    }

    pub fn commit(
        &mut self,
        repo_root: &Path,
        message: &str,
        rules: &[PremiseRule],
        rules_sha256_hex: &str,
        parser: &mut UniversalParser,
    ) -> Result<CommitOutcome, VcsError> {
        let (root, handle) = self.repo_handle_mut(repo_root)?;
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

        let _ = live_entries;
        let res = self.record_tree_op(repo_root, "commit", rules_sha256_hex, message, parser)?;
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
        let (root, handle) = self.repo_handle_mut(repo_root)?;
        let wright_dir = root.join(".wright");
        let tmp_dir = wright_dir.join("cas/tmp");
        fs::create_dir_all(&tmp_dir)?;

        let target = resolve_op(&handle.conn, target_op)?;
        let target_files = load_tree_files(&handle.conn, &target.tree_hash)?;
        let head = latest_op(&handle.conn)?;
        let parent_hash = head.as_ref().map(|h| h.op_hash.clone()).unwrap_or_default();

        // Phase 1: Decompress + BLAKE3-verify EVERY file in memory before mutating workdir!
        let mut materialized: Vec<(String, u32, Vec<u8>)> = Vec::with_capacity(target_files.len());
        let mut chunks_verified = 0usize;
        for tf in &target_files {
            let (bytes, chunk_cnt) =
                reconstruct_file_from_cas(&handle.conn, &wright_dir, &tf.file_blake3, &tf.lang)?;
            chunks_verified += chunk_cnt;
            materialized.push((tf.rel_path.clone(), tf.mode, bytes));
        }

        // Phase 2: Atomic write-temp + chmod + rename for target files.
        let mut target_set: HashMap<&str, ()> = HashMap::with_capacity(materialized.len());
        for (rel_path, mode, bytes) in &materialized {
            target_set.insert(rel_path.as_str(), ());
            let dest = root.join(rel_path);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_file = tmp_dir.join(format!("restore_{}_{}.tmp", std::process::id(), seq));
            {
                let mut f = fs::File::create(&tmp_file)?;
                f.write_all(bytes)?;
            }
            let perm_mode = if (*mode & 0o777) == 0 { 0o644 } else { *mode & 0o777 };
            fs::set_permissions(&tmp_file, fs::Permissions::from_mode(perm_mode))?;
            fs::rename(&tmp_file, &dest)?;
        }

        // Phase 3: Remove extra tracked/untracked workspace files absent in `target_op`.
        let current_files = collect_workspace_files(&root)?;
        let mut files_removed = 0usize;
        for (rel_path, abs_path, _) in current_files {
            if !target_set.contains_key(rel_path.as_str()) {
                fs::remove_file(abs_path)?;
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
        tx.commit()?;
        if let Ok(oplog_bytes) = read_file_safe(&wright_dir.join("oplog.db")) {
            let _ = crate::integrity::write_ecc_sidecar(&wright_dir.join("ecc"), "oplog.db", &oplog_bytes);
        }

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
    ) -> Result<SnapshotResult, VcsError> {
        let (root, handle) = self.repo_handle_mut(repo_root)?;
        let wright_dir = root.join(".wright");
        let cas_dir = wright_dir.join("cas");
        fs::create_dir_all(cas_dir.join("tmp"))?;

        let files = collect_workspace_files(&root)?;
        let mut tree_files: Vec<RepoTreeFile> = Vec::with_capacity(files.len());
        let mut ast_roots: Vec<(String, String)> = Vec::with_capacity(files.len());
        let mut new_manifests: Vec<(String, String, Arc<CachedFileManifest>)> = Vec::new();
        let mut total_chunks = 0usize;
        let mut new_chunks = 0usize;
        let mut reused_chunks = 0usize;
        let mut bytes_ingested = 0u64;

        for (rel_path, abs_path, mode) in &files {
            let bytes = read_file_safe(abs_path)?;
            bytes_ingested += bytes.len() as u64;
            let file_hash = blake3_hex(&bytes);
            let lang = detect_language(Path::new(rel_path), &bytes);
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
        tx.commit()?;
        if let Ok(oplog_bytes) = read_file_safe(&wright_dir.join("oplog.db")) {
            let _ = crate::integrity::write_ecc_sidecar(&wright_dir.join("ecc"), "oplog.db", &oplog_bytes);
        }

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
    Ok(canon)
}

fn open_oplog_db(db_path: &Path) -> Result<Connection, VcsError> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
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
    let (buf, full_len, truncated) = OwnedBuffer::open_bounded(
        path,
        crate::ffi_arena::DEFAULT_BOUNDED_OPEN_BYTES,
    )
    .map_err(|e| VcsError::InvalidRepo(format!("bounded read failed for {}: {e}", path.display())))?;
    if truncated || full_len > crate::ffi_arena::DEFAULT_BOUNDED_OPEN_BYTES as u64 {
        return Err(VcsError::InvalidRepo(format!(
            "file exceeds {} byte bounded-read cap: {}",
            crate::ffi_arena::DEFAULT_BOUNDED_OPEN_BYTES,
            path.display()
        )));
    }
    Ok(buf.as_bytes().to_vec())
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
        .map(|f| (f.rel_path, f.abs_path, f.mode))
        .collect())
}

pub(crate) fn write_cas_chunk(cas_dir: &Path, hex_hash: &str, data: &[u8]) -> Result<bool, VcsError> {
    let prefix = &hex_hash[..2];
    let shard_dir = cas_dir.join(prefix);
    let final_path = shard_dir.join(format!("{hex_hash}.zst"));
    if final_path.exists() {
        return Ok(false);
    }
    fs::create_dir_all(&shard_dir)?;
    let compressed = zstd_compress(data, ZSTD_DEFAULT_LEVEL)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = cas_dir
        .join("tmp")
        .join(format!("chunk_{}_{}.tmp", std::process::id(), seq));
    {
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(&compressed)?;
        f.sync_all()?;
    }
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    if let Err(e) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        if !final_path.exists() {
            return Err(VcsError::Io(e));
        }
    }
    if let Some(wright_dir) = cas_dir.parent() {
        crate::integrity::write_ecc_sidecar(&wright_dir.join("ecc"), hex_hash, &compressed)
            .map_err(|e| VcsError::InvalidRepo(e.to_string()))?;
    }
    Ok(true)
}

/// Public CAS helper for Swarm overlays: splits `bytes` via FastCDC, compresses chunks with Zstd,
/// stores them into `.wright/cas` with ECC sidecars, and returns `(file_blake3, [(chunk_hash, raw_len)])`.
pub fn store_cas_blob_chunks(
    cas_dir: &Path,
    bytes: &[u8],
) -> Result<(String, Vec<(String, u64)>), VcsError> {
    fs::create_dir_all(cas_dir.join("tmp"))?;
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
    let cas_dir = wright_dir.join("cas");
    let ecc_dir = wright_dir.join("ecc");
    let total_len: usize = chunks.iter().map(|(_, l)| *l as usize).sum();
    let mut out = Vec::with_capacity(total_len);
    for (ch_hex, raw_len) in chunks {
        let path = cas_dir.join(&ch_hex[..2]).join(format!("{ch_hex}.zst"));
        let raw = match read_file_safe(&path) {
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
            Err(_) => crate::integrity::recover_zst_chunk_and_heal(
                &cas_dir,
                &ecc_dir,
                ch_hex,
                Some(*raw_len as usize),
                &[],
            )
            .map_err(|e| VcsError::EccUncorrectable(e.to_string()))?,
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
        let path = cas_dir.join(&c.blake3_hex[..2]).join(format!("{}.zst", c.blake3_hex));
        let raw = match read_file_safe(&path) {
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
            Err(_) => crate::integrity::recover_zst_chunk_and_heal(
                &cas_dir,
                &ecc_dir,
                &c.blake3_hex,
                Some(c.raw_len as usize),
                &[],
            )
            .map_err(|e| VcsError::EccUncorrectable(e.to_string()))?,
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

pub(crate) fn compute_op_hash(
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
