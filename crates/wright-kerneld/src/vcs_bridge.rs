use super::{
    CachedFileManifest, ChunkRef, OperationRecord, RepoTreeFile, TMP_SEQ, VcsEngine, VcsError,
    acquire_workspace_vcs_lock, blake3_hash_parts, blake3_hex, collect_workspace_files,
    compute_op_hash, compute_repo_ast_merkle, compute_tree_hash, encode_chunks_blob,
    encode_symbols_blob, ensure_workspace_dir_path_nofollow, ensure_wright_subdir,
    extract_merkle_symbols, extract_symbol_name, fastcdc_chunk, harden_oplog_and_sidecar, hex_32,
    latest_op, load_manifest_from_db, load_tree_files, normalize_token_stream, now_ns,
    open_dir_path_nofollow, open_file_at_nofollow, open_wright_dir_verified,
    reconstruct_file_from_cas, renameat_nofollow, resolve_confined_vcs_dest, resolve_op, row_to_op,
    stage_vcs_head_anchor_pending, unlinkat_quiet, verify_current_head_against_anchor,
    write_cas_chunk, write_vcs_head_anchor,
};
use crate::ffi_arena::{UniversalParser, detect_language, extract_fallback_proximity};
use crate::{PremiseRule, PremiseViolation, validate_patch_with_rules};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{CStr, CString, c_char, c_int};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// Resolves the full confined materialization destination under `canon_root`.
/// `resolve_confined_vcs_dest` validates existing components and rejects symlinks,
/// traversal, and protected paths, but stops at the first missing component. Rebuild
/// the complete normalized relative path after validation so nested missing
/// directories can be created and the temp file renamed to the actual target file.
fn confined_materialization_dest(
    canon_root: &Path,
    rel_path: &str,
) -> Result<PathBuf, VcsError> {
    let validated = resolve_confined_vcs_dest(canon_root, rel_path)?;
    let mut clean = PathBuf::new();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(VcsError::Integrity(format!(
                    "path traversal or absolute VCS path rejected: '{rel_path}'"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(VcsError::Integrity(
            "VCS path resolves to repo root".into(),
        ));
    }
    let full = canon_root.join(&clean);
    if !validated.starts_with(canon_root) || !full.starts_with(&validated) {
        return Err(VcsError::Integrity(format!(
            "confined VCS destination mismatch for '{rel_path}'"
        )));
    }
    Ok(full)
}

#[repr(C)]
struct WrightGitRepo {
    _private: [u8; 0],
}

#[repr(C)]
struct WrightGitTreeItem {
    name: *const c_char,
    oid: [u8; 20],
    is_dir: u32,
    posix_mode: u32,
}

#[repr(C)]
struct WrightGitFileEntry {
    rel_path: *mut c_char,
    posix_mode: u32,
    data: *mut u8,
    len: usize,
}

#[repr(C)]
struct WrightGitCommitRecord {
    oid: [u8; 20],
    message: *mut c_char,
    timestamp_sec: i64,
    parent_oids: *mut u8,
    parent_count: usize,
    files: *mut WrightGitFileEntry,
    file_count: usize,
}

unsafe extern "C" {
    fn wright_git_open(
        path: *const c_char,
        out: *mut *mut WrightGitRepo,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn wright_git_init(
        path: *const c_char,
        bare: c_int,
        out: *mut *mut WrightGitRepo,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn wright_git_close(h: *mut WrightGitRepo);
    fn wright_git_blob_create(
        h: *mut WrightGitRepo,
        data: *const u8,
        len: usize,
        out_oid: *mut u8,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn wright_git_tree_write(
        h: *mut WrightGitRepo,
        items: *const WrightGitTreeItem,
        count: usize,
        out_tree_oid: *mut u8,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn wright_git_commit_create(
        h: *mut WrightGitRepo,
        branch_name: *const c_char,
        author_name: *const c_char,
        author_email: *const c_char,
        timestamp_sec: i64,
        message: *const c_char,
        tree_oid_raw: *const u8,
        parent_oids_flat: *const u8,
        parent_count: usize,
        out_commit_oid: *mut u8,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn wright_git_walk_branch(
        h: *mut WrightGitRepo,
        branch_name: *const c_char,
        out_records: *mut *mut WrightGitCommitRecord,
        out_count: *mut usize,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn wright_git_commits_free(records: *mut WrightGitCommitRecord, count: usize);
}

struct GitRepoHandle(*mut WrightGitRepo);

impl GitRepoHandle {
    fn open(path: &Path) -> Result<Self, VcsError> {
        let p = path_to_cstr(path)?;
        let mut ptr: *mut WrightGitRepo = std::ptr::null_mut();
        let mut err = [0 as c_char; 512];
        // SAFETY: `p`, `&mut ptr`, and `err` point to valid initialized buffers.
        let rc = unsafe { wright_git_open(p.as_ptr(), &mut ptr, err.as_mut_ptr(), err.len()) };
        if rc < 0 || ptr.is_null() {
            return Err(VcsError::InvalidRepo(format!(
                "libgit2 open {}: {}",
                path.display(),
                c_err_str(&err)
            )));
        }
        Ok(Self(ptr))
    }

    fn init_or_open(path: &Path, bare: bool) -> Result<Self, VcsError> {
        let p = path_to_cstr(path)?;
        let mut ptr: *mut WrightGitRepo = std::ptr::null_mut();
        let mut err = [0 as c_char; 512];
        // SAFETY: `p`, `&mut ptr`, and `err` point to valid initialized buffers.
        let rc = unsafe {
            wright_git_init(
                p.as_ptr(),
                i32::from(bare),
                &mut ptr,
                err.as_mut_ptr(),
                err.len(),
            )
        };
        if rc < 0 || ptr.is_null() {
            return Err(VcsError::InvalidRepo(format!(
                "libgit2 init {}: {}",
                path.display(),
                c_err_str(&err)
            )));
        }
        Ok(Self(ptr))
    }
}

impl Drop for GitRepoHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `wright_git_open` / `wright_git_init`.
            unsafe { wright_git_close(self.0) };
        }
    }
}

struct GitWalkGuard {
    records: *mut WrightGitCommitRecord,
    count: usize,
}

impl Drop for GitWalkGuard {
    fn drop(&mut self) {
        if !self.records.is_null() {
            // SAFETY: `records` and `count` were returned by `wright_git_walk_branch`.
            unsafe { wright_git_commits_free(self.records, self.count) };
        }
    }
}

fn path_to_cstr(p: &Path) -> Result<CString, VcsError> {
    CString::new(p.to_string_lossy().as_bytes())
        .map_err(|e| VcsError::InvalidRepo(format!("NUL byte in path: {e}")))
}

fn c_err_str(buf: &[c_char]) -> String {
    // SAFETY: `buf` is NUL-terminated by `snprintf` in C shim.
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

fn oid_to_hex(oid: &[u8; 20]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(40);
    for &b in oid {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeStatus {
    Clean,
    Conflict,
    PremiseRejected,
}

impl MergeStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Clean => "CLEAN",
            Self::Conflict => "CONFLICT",
            Self::PremiseRejected => "PREMISE_REJECTED",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeConflict {
    pub path: String,
    pub symbol_name: String,
    pub node_kind: String,
    pub reason: String,
    pub preview: String,
}

#[derive(Clone, Debug)]
pub struct MergeResult {
    pub status: MergeStatus,
    pub op: Option<OperationRecord>,
    pub conflicts: Vec<MergeConflict>,
    pub violations: Vec<PremiseViolation>,
    pub merged_files: usize,
    pub auto_merged_symbols: usize,
}

#[derive(Clone, Debug)]
pub struct GitExportResult {
    pub exported_commits: usize,
    pub head_git_oid: String,
    pub branch: String,
}

#[derive(Clone, Debug)]
pub struct GitImportResult {
    pub imported_commits: usize,
    pub head_op_hash: String,
    pub tree_hash: String,
    pub ast_merkle_hash: String,
}

#[derive(Clone)]
struct SegSymbol {
    key: (String, String, usize),
    node_kind: String,
    symbol_name: String,
    raw_bytes: Vec<u8>,
    canonical_blake3: String,
}

struct AstSegmentedFile {
    preamble: Vec<u8>,
    symbols: Vec<SegSymbol>,
    epilogue: Vec<u8>,
}

fn segment_source_ast(parser: &mut UniversalParser, lang: &str, source: &[u8]) -> AstSegmentedFile {
    let raw_spans = match parser.parse_tree(lang, source, None) {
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

    let mut ordered: Vec<(u32, u32, String)> = raw_spans
        .into_iter()
        .filter(|s| s.start_byte < s.end_byte && (s.end_byte as usize) <= source.len())
        .map(|s| (s.start_byte, s.end_byte, s.node_kind))
        .collect();
    ordered.sort_by_key(|(st, en, _)| (*st, std::cmp::Reverse(*en)));

    let mut disjoint = Vec::with_capacity(ordered.len());
    let mut cursor = 0u32;
    for (st, en, kind) in ordered {
        if st >= cursor {
            disjoint.push((st, en, kind));
            cursor = en;
        }
    }

    if disjoint.is_empty() {
        return AstSegmentedFile {
            preamble: source.to_vec(),
            symbols: Vec::new(),
            epilogue: Vec::new(),
        };
    }

    let first_start = disjoint[0].0 as usize;
    let last_end = disjoint.last().expect("nonempty").1 as usize;
    let mut occ_counts: HashMap<(String, String), usize> = HashMap::new();
    let mut symbols = Vec::with_capacity(disjoint.len());

    for (idx, (st, en, node_kind)) in disjoint.into_iter().enumerate() {
        let slice = &source[st as usize..en as usize];
        let symbol_name = extract_symbol_name(lang, &node_kind, slice, idx);
        let occ = occ_counts
            .entry((node_kind.clone(), symbol_name.clone()))
            .or_insert(0);
        let occ_idx = *occ;
        *occ += 1;

        let tokens = normalize_token_stream(lang, slice);
        let canonical_blake3 = hex_32(&blake3_hash_parts(&[
            node_kind.as_bytes(),
            b"\0",
            symbol_name.as_bytes(),
            b"\0",
            &tokens,
        ]));
        symbols.push(SegSymbol {
            key: (node_kind.clone(), symbol_name.clone(), occ_idx),
            node_kind,
            symbol_name,
            raw_bytes: slice.to_vec(),
            canonical_blake3,
        });
    }

    AstSegmentedFile {
        preamble: source[..first_start].to_vec(),
        symbols,
        epilogue: source[last_end..].to_vec(),
    }
}

fn format_conflict_preview(label: &str, ours: &[u8], theirs: &[u8]) -> String {
    format!(
        "<<<<<<< OURS ({label})\n{}\n=======\n{}\n>>>>>>> THEIRS ({label})\n",
        String::from_utf8_lossy(ours),
        String::from_utf8_lossy(theirs)
    )
}

fn reconcile_boundary_slice(
    lang: &str,
    path: &str,
    boundary_name: &str,
    base_b: &[u8],
    ours_b: &[u8],
    theirs_b: &[u8],
) -> Result<Vec<u8>, MergeConflict> {
    let b_tok = normalize_token_stream(lang, base_b);
    let o_tok = normalize_token_stream(lang, ours_b);
    let t_tok = normalize_token_stream(lang, theirs_b);

    if o_tok == t_tok {
        return Ok(if !ours_b.is_empty() {
            ours_b.to_vec()
        } else {
            theirs_b.to_vec()
        });
    }
    if o_tok == b_tok {
        return Ok(theirs_b.to_vec());
    }
    if t_tok == b_tok {
        return Ok(ours_b.to_vec());
    }
    Err(MergeConflict {
        path: path.to_string(),
        symbol_name: boundary_name.to_string(),
        node_kind: boundary_name.to_string(),
        reason: format!("concurrent non-whitespace modification in {boundary_name}"),
        preview: format_conflict_preview(boundary_name, ours_b, theirs_b),
    })
}

fn merge_text_ast(
    parser: &mut UniversalParser,
    path: &str,
    lang: &str,
    base_src: &[u8],
    ours_src: &[u8],
    theirs_src: &[u8],
) -> Result<(Vec<u8>, usize), Vec<MergeConflict>> {
    let seg_b = segment_source_ast(parser, lang, base_src);
    let seg_o = segment_source_ast(parser, lang, ours_src);
    let seg_t = segment_source_ast(parser, lang, theirs_src);

    let mut conflicts = Vec::new();
    let merged_pre = match reconcile_boundary_slice(
        lang,
        path,
        "<preamble>",
        &seg_b.preamble,
        &seg_o.preamble,
        &seg_t.preamble,
    ) {
        Ok(p) => p,
        Err(c) => {
            conflicts.push(c);
            Vec::new()
        }
    };

    let map_b: HashMap<&(String, String, usize), &SegSymbol> =
        seg_b.symbols.iter().map(|s| (&s.key, s)).collect();
    let map_o: HashMap<&(String, String, usize), &SegSymbol> =
        seg_o.symbols.iter().map(|s| (&s.key, s)).collect();
    let map_t: HashMap<&(String, String, usize), &SegSymbol> =
        seg_t.symbols.iter().map(|s| (&s.key, s)).collect();

    // Deterministic emission order: `ours` symbol order first, then any `theirs`-added symbols.
    let mut emit_keys: Vec<(String, String, usize)> = Vec::new();
    let mut seen: BTreeSet<(String, String, usize)> = BTreeSet::new();
    for s in &seg_o.symbols {
        if seen.insert(s.key.clone()) {
            emit_keys.push(s.key.clone());
        }
    }
    for s in &seg_t.symbols {
        if seen.insert(s.key.clone()) {
            emit_keys.push(s.key.clone());
        }
    }

    let mut merged_decls: Vec<Vec<u8>> = Vec::with_capacity(emit_keys.len());
    let mut auto_merged = 0usize;

    for key in &emit_keys {
        match (map_b.get(key), map_o.get(key), map_t.get(key)) {
            (Some(b), Some(o), Some(t)) => {
                if o.canonical_blake3 == t.canonical_blake3 {
                    merged_decls.push(o.raw_bytes.clone());
                } else if o.canonical_blake3 == b.canonical_blake3 {
                    merged_decls.push(t.raw_bytes.clone());
                    auto_merged += 1;
                } else if t.canonical_blake3 == b.canonical_blake3 {
                    merged_decls.push(o.raw_bytes.clone());
                    auto_merged += 1;
                } else {
                    conflicts.push(MergeConflict {
                        path: path.to_string(),
                        symbol_name: o.symbol_name.clone(),
                        node_kind: o.node_kind.clone(),
                        reason: "concurrent semantic modification".to_string(),
                        preview: format_conflict_preview(&o.symbol_name, &o.raw_bytes, &t.raw_bytes),
                    });
                }
            }
            (Some(b), None, Some(t)) => {
                if t.canonical_blake3 != b.canonical_blake3 {
                    conflicts.push(MergeConflict {
                        path: path.to_string(),
                        symbol_name: t.symbol_name.clone(),
                        node_kind: t.node_kind.clone(),
                        reason: "deleted on ours while modified on theirs".to_string(),
                        preview: format_conflict_preview(&t.symbol_name, b"", &t.raw_bytes),
                    });
                }
            }
            (Some(b), Some(o), None) => {
                if o.canonical_blake3 != b.canonical_blake3 {
                    conflicts.push(MergeConflict {
                        path: path.to_string(),
                        symbol_name: o.symbol_name.clone(),
                        node_kind: o.node_kind.clone(),
                        reason: "modified on ours while deleted on theirs".to_string(),
                        preview: format_conflict_preview(&o.symbol_name, &o.raw_bytes, b""),
                    });
                }
            }
            (None, Some(o), None) => {
                merged_decls.push(o.raw_bytes.clone());
                auto_merged += 1;
            }
            (None, None, Some(t)) => {
                merged_decls.push(t.raw_bytes.clone());
                auto_merged += 1;
            }
            (None, Some(o), Some(t)) => {
                if o.canonical_blake3 == t.canonical_blake3 {
                    merged_decls.push(o.raw_bytes.clone());
                } else {
                    conflicts.push(MergeConflict {
                        path: path.to_string(),
                        symbol_name: o.symbol_name.clone(),
                        node_kind: o.node_kind.clone(),
                        reason: "concurrent incompatible addition of same symbol".to_string(),
                        preview: format_conflict_preview(&o.symbol_name, &o.raw_bytes, &t.raw_bytes),
                    });
                }
            }
            (Some(_), None, None) | (None, None, None) => {}
        }
    }

    let merged_epi = match reconcile_boundary_slice(
        lang,
        path,
        "<epilogue>",
        &seg_b.epilogue,
        &seg_o.epilogue,
        &seg_t.epilogue,
    ) {
        Ok(e) => e,
        Err(c) => {
            conflicts.push(c);
            Vec::new()
        }
    };

    if !conflicts.is_empty() {
        return Err(conflicts);
    }

    let mut out = Vec::with_capacity(ours_src.len().max(theirs_src.len()) + 64);
    if !merged_pre.is_empty() {
        out.extend_from_slice(&merged_pre);
        if !merged_decls.is_empty() && !out.ends_with(b"\n") {
            out.push(b'\n');
        }
    }
    for (idx, decl) in merged_decls.iter().enumerate() {
        if idx > 0 {
            if !out.ends_with(b"\n\n") {
                if !out.ends_with(b"\n") {
                    out.extend_from_slice(b"\n\n");
                } else {
                    out.push(b'\n');
                }
            }
        }
        out.extend_from_slice(decl);
    }
    if !merged_epi.is_empty() {
        if !out.is_empty() && !out.ends_with(b"\n") && !merged_epi.starts_with(b"\n") {
            out.push(b'\n');
        }
        out.extend_from_slice(&merged_epi);
    }
    if !out.is_empty() && !out.ends_with(b"\n") {
        out.push(b'\n');
    }

    Ok((out, auto_merged))
}

fn load_tree_raw_map(
    conn: &rusqlite::Connection,
    wright_dir: &Path,
    tree_hash: &str,
) -> Result<BTreeMap<String, (u32, String, String, Vec<u8>)>, VcsError> {
    let files = load_tree_files(conn, tree_hash)?;
    let mut map = BTreeMap::new();
    for f in files {
        let (bytes, _) = reconstruct_file_from_cas(conn, wright_dir, &f.file_blake3, &f.lang)?;
        map.insert(f.rel_path, (f.mode, f.file_blake3, f.lang, bytes));
    }
    Ok(map)
}

/// Structural 3-Way Merkle-AST Merge gated by Premise invariant rules.
pub fn vcs_merge(
    engine: &mut VcsEngine,
    repo_root: &Path,
    base_sel: &str,
    ours_sel: &str,
    theirs_sel: &str,
    message: &str,
    rules: &[PremiseRule],
    rules_sha256_hex: &str,
    parser: &mut UniversalParser,
) -> Result<MergeResult, VcsError> {
    let root_canon = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let _ws_guard = acquire_workspace_vcs_lock(&root_canon)?;
    let (root, handle) = engine.repo_handle_mut(repo_root)?;
    // Verify existing external HEAD anchor BEFORE mutating oplog/workspace (prevents anchor laundering).
    verify_current_head_against_anchor(&root, &handle.conn)?;
    let wright_dir = root.join(".wright");
    let cas_dir = wright_dir.join("cas");
    let wright_fd = open_wright_dir_verified(&root, false)?;
    let _ = ensure_wright_subdir(&root, &wright_fd, &["cas"], 0o700)?;
    let tmp_dir = ensure_wright_subdir(&root, &wright_fd, &["cas", "tmp"], 0o700)?;
    let tmp_fd = open_dir_path_nofollow(&tmp_dir)?;

    let base_op = resolve_op(&handle.conn, base_sel)?;
    let ours_op = resolve_op(&handle.conn, ours_sel)?;
    let theirs_op = resolve_op(&handle.conn, theirs_sel)?;

    let base_map = load_tree_raw_map(&handle.conn, &wright_dir, &base_op.tree_hash)?;
    let ours_map = load_tree_raw_map(&handle.conn, &wright_dir, &ours_op.tree_hash)?;
    let theirs_map = load_tree_raw_map(&handle.conn, &wright_dir, &theirs_op.tree_hash)?;

    let mut all_paths: BTreeSet<&str> = BTreeSet::new();
    for p in base_map.keys() {
        all_paths.insert(p.as_str());
    }
    for p in ours_map.keys() {
        all_paths.insert(p.as_str());
    }
    for p in theirs_map.keys() {
        all_paths.insert(p.as_str());
    }

    let mut merged_files: Vec<(String, u32, String, Vec<u8>)> = Vec::with_capacity(all_paths.len());
    let mut conflicts: Vec<MergeConflict> = Vec::new();
    let mut auto_merged_symbols = 0usize;

    for path in &all_paths {
        let b = base_map.get(*path);
        let o = ours_map.get(*path);
        let t = theirs_map.get(*path);

        match (b, o, t) {
            // Unchanged or identical on both sides
            (_, Some((om, oh, ol, ob)), Some((tm, th, _tl, _tb))) if oh == th && om == tm => {
                merged_files.push(((*path).to_string(), *om, ol.clone(), ob.clone()));
            }
            // Ours == Base -> take Theirs
            (Some((bm, bh, _, _)), Some((om, oh, _, _)), Some((tm, _th, tl, tb)))
                if bh == oh && bm == om =>
            {
                merged_files.push(((*path).to_string(), *tm, tl.clone(), tb.clone()));
            }
            // Theirs == Base -> take Ours
            (Some((bm, bh, _, _)), Some((om, _oh, ol, ob)), Some((tm, th, _, _)))
                if bh == th && bm == tm =>
            {
                merged_files.push(((*path).to_string(), *om, ol.clone(), ob.clone()));
            }
            // Deleted on one side while unchanged on the other
            (Some((bm, bh, _, _)), None, Some((tm, th, _, _))) if bh == th && bm == tm => {}
            (Some((bm, bh, _, _)), Some((om, oh, _, _)), None) if bh == oh && bm == om => {}
            (Some(_), None, None) => {}
            // Deleted on one side while modified on the other
            (Some(_), None, Some((_, _, _, tb))) => {
                conflicts.push(MergeConflict {
                    path: (*path).to_string(),
                    symbol_name: "<file>".into(),
                    node_kind: "file".into(),
                    reason: "file deleted on ours while modified on theirs".into(),
                    preview: format_conflict_preview(*path, b"", tb),
                });
            }
            (Some(_), Some((_, _, _, ob)), None) => {
                conflicts.push(MergeConflict {
                    path: (*path).to_string(),
                    symbol_name: "<file>".into(),
                    node_kind: "file".into(),
                    reason: "file modified on ours while deleted on theirs".into(),
                    preview: format_conflict_preview(*path, ob, b""),
                });
            }
            // Added cleanly on one side only
            (None, Some((om, _, ol, ob)), None) => {
                merged_files.push(((*path).to_string(), *om, ol.clone(), ob.clone()));
            }
            (None, None, Some((tm, _, tl, tb))) => {
                merged_files.push(((*path).to_string(), *tm, tl.clone(), tb.clone()));
            }
            // Both edited (or both added differently): invoke subtree-level AST merge
            (_, Some((om, _, ol, ob)), Some((tm, _, _tl, tb))) => {
                let bb = b.map(|v| v.3.as_slice()).unwrap_or(&[]);
                let merged_mode = match b {
                    Some((bm, _, _, _)) if om == bm => *tm,
                    Some((bm, _, _, _)) if tm == bm => *om,
                    _ => *om | (*tm & 0o111),
                };
                if bb.contains(&0) || ob.contains(&0) || tb.contains(&0) {
                    conflicts.push(MergeConflict {
                        path: (*path).to_string(),
                        symbol_name: "<binary>".into(),
                        node_kind: "binary_blob".into(),
                        reason: "binary file modified differently on both branches".into(),
                        preview: format!(
                            "<<<<<<< OURS ({path}: {} bytes)\n=======\n>>>>>>> THEIRS ({path}: {} bytes)\n",
                            ob.len(),
                            tb.len()
                        ),
                    });
                    continue;
                }
                match merge_text_ast(parser, path, ol, bb, ob, tb) {
                    Ok((merged_bytes, cnt)) => {
                        auto_merged_symbols += cnt;
                        let lang = detect_language(Path::new(path), &merged_bytes);
                        merged_files.push(((*path).to_string(), merged_mode, lang, merged_bytes));
                    }
                    Err(mut cs) => conflicts.append(&mut cs),
                }
            }
            (None, None, None) => {}
        }
    }

    if !conflicts.is_empty() {
        return Ok(MergeResult {
            status: MergeStatus::Conflict,
            op: None,
            conflicts,
            violations: Vec::new(),
            merged_files: 0,
            auto_merged_symbols: 0,
        });
    }

    // Premise Gate: check every changed/added/deleted merged file against `base_op`.
    let mut merged_lookup: BTreeMap<&str, &Vec<u8>> = BTreeMap::new();
    for (p, _, _, bytes) in &merged_files {
        merged_lookup.insert(p.as_str(), bytes);
    }
    let mut changed_count = 0usize;
    let mut net_lines = 0usize;
    let mut premise_pairs: Vec<(&str, String, String)> = Vec::new();
    for (p, _, _, merged_bytes) in &merged_files {
        let base_bytes = base_map.get(p.as_str()).map(|v| v.3.as_slice()).unwrap_or(&[]);
        if base_bytes != merged_bytes.as_slice() {
            changed_count += 1;
            let b_str = String::from_utf8_lossy(base_bytes).into_owned();
            let a_str = String::from_utf8_lossy(merged_bytes).into_owned();
            net_lines += b_str.lines().count().abs_diff(a_str.lines().count());
            premise_pairs.push((p.as_str(), b_str, a_str));
        }
    }
    for (p, (_, _, _, base_bytes)) in &base_map {
        if !merged_lookup.contains_key(p.as_str()) {
            changed_count += 1;
            let b_str = String::from_utf8_lossy(base_bytes).into_owned();
            net_lines += b_str.lines().count();
            premise_pairs.push((p.as_str(), b_str, String::new()));
        }
    }

    let mut all_violations = Vec::new();
    for (p, b_str, a_str) in &premise_pairs {
        if let Err(vs) = validate_patch_with_rules(
            rules,
            Some(p),
            b_str,
            a_str,
            Some(changed_count),
            Some(net_lines),
        ) {
            all_violations.extend(vs);
        }
    }
    if !all_violations.is_empty() {
        return Ok(MergeResult {
            status: MergeStatus::PremiseRejected,
            op: None,
            conflicts: Vec::new(),
            violations: all_violations,
            merged_files: 0,
            auto_merged_symbols: 0,
        });
    }

    // Ingest merged tree into FastCDC CAS + file_manifests
    let mut tree_files: Vec<RepoTreeFile> = Vec::with_capacity(merged_files.len());
    let mut ast_roots: Vec<(String, String)> = Vec::with_capacity(merged_files.len());
    let mut new_manifests: Vec<(String, String, Arc<CachedFileManifest>)> = Vec::new();

    for (rel_path, mode, lang, bytes) in &merged_files {
        let fhash = blake3_hex(bytes);
        let mkey = (fhash.clone(), lang.clone());
        let mf = if let Some(cached) = handle.manifests.get(&mkey) {
            Arc::clone(cached)
        } else if let Some(from_db) = load_manifest_from_db(&handle.conn, &fhash, lang)? {
            let arc = Arc::new(from_db);
            handle.manifests.insert(mkey, Arc::clone(&arc));
            arc
        } else {
            let ranges = fastcdc_chunk(bytes);
            let mut chunk_refs = Vec::with_capacity(ranges.len());
            for (st, en) in ranges {
                let slice = &bytes[st..en];
                let ch_hex = blake3_hex(slice);
                let _ = write_cas_chunk(&cas_dir, &ch_hex, slice)?;
                chunk_refs.push(ChunkRef {
                    blake3_hex: ch_hex,
                    raw_len: slice.len() as u64,
                });
            }
            let (ast_root, symbols) =
                extract_merkle_symbols(parser, Path::new(rel_path), lang, bytes);
            let built = Arc::new(CachedFileManifest {
                byte_len: bytes.len() as u64,
                ast_merkle_root: ast_root,
                chunks: chunk_refs,
                symbols,
            });
            handle.manifests.insert(mkey, Arc::clone(&built));
            new_manifests.push((fhash.clone(), lang.clone(), Arc::clone(&built)));
            built
        };
        ast_roots.push((rel_path.clone(), mf.ast_merkle_root.clone()));
        tree_files.push(RepoTreeFile {
            rel_path: rel_path.clone(),
            mode: *mode,
            file_blake3: fhash,
            lang: lang.clone(),
        });
    }

    let tree_hash = compute_tree_hash(&tree_files);
    let ast_merkle_hash = compute_repo_ast_merkle(&ast_roots);
    let premise_receipt_hash = hex_32(&blake3_hash_parts(&[
        rules_sha256_hex.as_bytes(),
        b"PASS",
        tree_hash.as_bytes(),
        ast_merkle_hash.as_bytes(),
    ]));
    let merge_msg = format!(
        "{}\n\nWright-Merge-Base: {}\nWright-Merge-Ours: {}\nWright-Merge-Theirs: {}",
        message, base_op.op_hash, ours_op.op_hash, theirs_op.op_hash
    );
    let op_hash = compute_op_hash(
        &ours_op.op_hash,
        "merge",
        &tree_hash,
        &ast_merkle_hash,
        &premise_receipt_hash,
        &merge_msg,
    );
    let ts = now_ns();

    // Commit oplog row + manifests atomically before touching workspace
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
         VALUES (?1, ?2, 'merge', ?3, ?4, ?5, ?6, ?7)",
        params![
            op_hash,
            ours_op.op_hash,
            tree_hash,
            ast_merkle_hash,
            premise_receipt_hash,
            merge_msg,
            ts
        ],
    )?;
    let seq = tx.last_insert_rowid();
    stage_vcs_head_anchor_pending(&root, seq, &op_hash, &tree_hash, &ours_op.op_hash)?;
    tx.commit()?;
    harden_oplog_and_sidecar(&handle.conn, &root.join(".wright"))?;
    write_vcs_head_anchor(&root, seq, &op_hash, &tree_hash)?;

    // Confine all merged target paths BEFORE mutating any workspace file.
    let mut confined_targets = Vec::with_capacity(merged_files.len());
    for (rel_path, mode, _, bytes) in &merged_files {
        let dest = confined_materialization_dest(&root, rel_path)?;
        confined_targets.push((rel_path.as_str(), dest, *mode, bytes.as_slice()));
    }

    // Materialize clean merged files into workspace atomically
    let mut keep_paths = BTreeSet::new();
    for (rel_path, dest, mode, bytes) in &confined_targets {
        keep_paths.insert(*rel_path);
        let parent = dest.parent().ok_or_else(|| {
            VcsError::Integrity(format!("merge target has no parent: '{rel_path}'"))
        })?;
        let rel_parent = Path::new(rel_path).parent().unwrap_or_else(|| Path::new(""));
        if !rel_parent.as_os_str().is_empty() {
            ensure_workspace_dir_path_nofollow(&root, rel_parent)?;
        }
        if !parent.starts_with(&root) {
            return Err(VcsError::Integrity(format!(
                "merge parent escaped workspace root: '{rel_path}'"
            )));
        }
        let canon_parent = fs::canonicalize(parent)?;
        if !canon_parent.starts_with(&root) {
            return Err(VcsError::Integrity(format!(
                "merge target escaped workspace root: '{rel_path}'"
            )));
        }
        let dest_name = dest
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                VcsError::Integrity(format!("invalid merge target name: '{rel_path}'"))
            })?;
        let parent_fd = open_dir_path_nofollow(parent)?;
        let s = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!("merge_{}_{}.tmp", std::process::id(), s);
        {
            let mut f = open_file_at_nofollow(
                &tmp_fd,
                &tmp_name,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
                0o600,
            )?;
            f.write_all(bytes)?;
            let perm_mode = if (*mode & 0o777) == 0 { 0o644 } else { *mode & 0o777 };
            f.set_permissions(fs::Permissions::from_mode(perm_mode))?;
            f.sync_all()?;
        }
        if let Err(e) = renameat_nofollow(&tmp_fd, &tmp_name, &parent_fd, dest_name) {
            unlinkat_quiet(&tmp_fd, &tmp_name);
            return Err(VcsError::Io(e));
        }
    }
    for (rel_path, abs_path, _) in collect_workspace_files(&root)? {
        if !keep_paths.contains(rel_path.as_str()) {
            let _ = fs::remove_file(abs_path);
        }
    }

    Ok(MergeResult {
        status: MergeStatus::Clean,
        op: Some(OperationRecord {
            seq,
            op_hash,
            parent_op_hash: ours_op.op_hash,
            kind: "merge".into(),
            tree_hash,
            ast_merkle_hash,
            premise_receipt_hash,
            message: merge_msg,
            timestamp_ns: ts,
        }),
        conflicts: Vec::new(),
        violations: Vec::new(),
        merged_files: merged_files.len(),
        auto_merged_symbols,
    })
}

enum DirNode<'a> {
    File { mode: u32, blob_oid: [u8; 20] },
    Dir(BTreeMap<&'a str, DirNode<'a>>),
}

fn write_nested_git_tree(
    repo: &GitRepoHandle,
    dir: &BTreeMap<&str, DirNode<'_>>,
) -> Result<[u8; 20], VcsError> {
    let mut name_cstrs: Vec<CString> = Vec::with_capacity(dir.len());
    let mut items: Vec<WrightGitTreeItem> = Vec::with_capacity(dir.len());

    for (name, node) in dir {
        let cname = CString::new(name.as_bytes())
            .map_err(|e| VcsError::InvalidRepo(format!("invalid path segment: {e}")))?;
        let (oid, is_dir, posix_mode) = match node {
            DirNode::File { mode, blob_oid } => (*blob_oid, 0u32, *mode),
            DirNode::Dir(sub) => (write_nested_git_tree(repo, sub)?, 1u32, 0o040000u32),
        };
        name_cstrs.push(cname);
        items.push(WrightGitTreeItem {
            name: name_cstrs.last().expect("pushed").as_ptr(),
            oid,
            is_dir,
            posix_mode,
        });
    }

    let mut out_oid = [0u8; 20];
    let mut err = [0 as c_char; 512];
    let ptr = if items.is_empty() {
        std::ptr::null()
    } else {
        items.as_ptr()
    };
    // SAFETY: `name_cstrs` remain alive across this call; `out_oid` & `err` are valid.
    let rc = unsafe {
        wright_git_tree_write(
            repo.0,
            ptr,
            items.len(),
            out_oid.as_mut_ptr(),
            err.as_mut_ptr(),
            err.len(),
        )
    };
    if rc < 0 {
        return Err(VcsError::InvalidRepo(format!(
            "git_treebuilder_write failed: {}",
            c_err_str(&err)
        )));
    }
    Ok(out_oid)
}

fn extract_trailer_value<'a>(msg: &'a str, key: &str) -> Option<&'a str> {
    for line in msg.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return Some(rest.trim());
        }
    }
    None
}

fn nearest_exported_parent(
    parent_start: &str,
    all_ops: &HashMap<String, OperationRecord>,
    exported: &HashMap<String, [u8; 20]>,
) -> Option<[u8; 20]> {
    let mut cur = parent_start;
    let mut guard = 0usize;
    while !cur.is_empty() && guard < 10_000 {
        if let Some(oid) = exported.get(cur) {
            return Some(*oid);
        }
        cur = match all_ops.get(cur) {
            Some(op) => op.parent_op_hash.as_str(),
            None => break,
        };
        guard += 1;
    }
    None
}

/// Lossless export of WrightVCS `commit` and `merge` operations into a real Git repo via `libgit2`.
pub fn vcs_git_export(
    engine: &mut VcsEngine,
    repo_root: &Path,
    git_dir: &Path,
    branch: &str,
) -> Result<GitExportResult, VcsError> {
    let (root, handle) = engine.repo_handle_mut(repo_root)?;
    let wright_dir = root.join(".wright");

    let mut all_stmt = handle.conn.prepare(
        "SELECT seq, op_hash, parent_op_hash, kind, tree_hash, ast_merkle_hash,
                premise_receipt_hash, message, timestamp_ns
         FROM operations ORDER BY seq ASC",
    )?;
    let all_ops_vec: Vec<OperationRecord> = all_stmt
        .query_map([], row_to_op)?
        .collect::<Result<Vec<_>, _>>()?;
    let mut all_ops_map: HashMap<String, OperationRecord> =
        HashMap::with_capacity(all_ops_vec.len());
    for op in &all_ops_vec {
        all_ops_map.insert(op.op_hash.clone(), op.clone());
    }

    let export_ops: Vec<&OperationRecord> = all_ops_vec
        .iter()
        .filter(|op| op.kind == "commit" || op.kind == "merge")
        .collect();
    if export_ops.is_empty() {
        return Err(VcsError::OpNotFound(
            "no commit or merge operations found to export".into(),
        ));
    }

    let git_repo = GitRepoHandle::init_or_open(git_dir, true)?;
    let branch_c = CString::new(branch.as_bytes())
        .map_err(|e| VcsError::InvalidRepo(format!("invalid branch: {e}")))?;
    let author_c = CString::new("WrightVCS").expect("static");
    let email_c = CString::new("wright@polyarch.local").expect("static");

    let mut exported_oids: HashMap<String, [u8; 20]> = HashMap::with_capacity(export_ops.len());
    let mut head_oid = [0u8; 20];
    let mut prev_exported_oid: Option<[u8; 20]> = None;

    for op in &export_ops {
        let tree_files = load_tree_files(&handle.conn, &op.tree_hash)?;
        let mut blobs: Vec<(String, u32, [u8; 20])> = Vec::with_capacity(tree_files.len());
        for tf in &tree_files {
            let (raw, _) =
                reconstruct_file_from_cas(&handle.conn, &wright_dir, &tf.file_blake3, &tf.lang)?;
            let mut blob_oid = [0u8; 20];
            let mut err = [0 as c_char; 512];
            let ptr = if raw.is_empty() {
                std::ptr::null()
            } else {
                raw.as_ptr()
            };
            // SAFETY: `git_repo.0`, `ptr`, and `blob_oid` are valid across call.
            let rc = unsafe {
                wright_git_blob_create(
                    git_repo.0,
                    ptr,
                    raw.len(),
                    blob_oid.as_mut_ptr(),
                    err.as_mut_ptr(),
                    err.len(),
                )
            };
            if rc < 0 {
                return Err(VcsError::InvalidRepo(format!(
                    "git_blob_create failed on {}: {}",
                    tf.rel_path,
                    c_err_str(&err)
                )));
            }
            blobs.push((tf.rel_path.clone(), tf.mode, blob_oid));
        }

        let mut root_map: BTreeMap<&str, DirNode<'_>> = BTreeMap::new();
        for (rel, mode, blob_oid) in &blobs {
            let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
            let Some((&leaf, parents)) = parts.split_last() else {
                continue;
            };
            let mut cur = &mut root_map;
            for dir_seg in parents {
                let entry = cur
                    .entry(dir_seg)
                    .or_insert_with(|| DirNode::Dir(BTreeMap::new()));
                let DirNode::Dir(sub) = entry else {
                    return Err(VcsError::InvalidRepo(format!(
                        "path conflict between file and dir at {rel}"
                    )));
                };
                cur = sub;
            }
            cur.insert(
                leaf,
                DirNode::File {
                    mode: *mode,
                    blob_oid: *blob_oid,
                },
            );
        }

        let tree_oid = write_nested_git_tree(&git_repo, &root_map)?;

        let mut parent_oids: Vec<[u8; 20]> = Vec::new();
        if let Some(p1) = nearest_exported_parent(&op.parent_op_hash, &all_ops_map, &exported_oids) {
            parent_oids.push(p1);
        } else if let Some(prev) = prev_exported_oid {
            parent_oids.push(prev);
        }
        if op.kind == "merge"
            && let Some(theirs_op) = extract_trailer_value(&op.message, "Wright-Merge-Theirs:")
            && let Some(p2) = nearest_exported_parent(theirs_op, &all_ops_map, &exported_oids)
            && !parent_oids.contains(&p2)
        {
            parent_oids.push(p2);
        }

        let flat_parents: Vec<u8> = parent_oids.iter().flat_map(|o| o.iter().copied()).collect();
        let full_msg = format!(
            "{}\n\nWright-Op-Hash: {}\nWright-AST-Merkle: {}\nWright-Premise-Receipt: {}\n",
            op.message.trim_end(),
            op.op_hash,
            op.ast_merkle_hash,
            op.premise_receipt_hash
        );
        let msg_c = CString::new(full_msg.as_bytes())
            .map_err(|e| VcsError::InvalidRepo(format!("NUL in commit msg: {e}")))?;
        let ts_sec = (op.timestamp_ns / 1_000_000_000).max(1);
        let mut commit_oid = [0u8; 20];
        let mut err = [0 as c_char; 512];
        let parent_ptr = if flat_parents.is_empty() {
            std::ptr::null()
        } else {
            flat_parents.as_ptr()
        };
        // SAFETY: all pointers and lengths match validated buffers for duration of call.
        let rc = unsafe {
            wright_git_commit_create(
                git_repo.0,
                branch_c.as_ptr(),
                author_c.as_ptr(),
                email_c.as_ptr(),
                ts_sec,
                msg_c.as_ptr(),
                tree_oid.as_ptr(),
                parent_ptr,
                parent_oids.len(),
                commit_oid.as_mut_ptr(),
                err.as_mut_ptr(),
                err.len(),
            )
        };
        if rc < 0 {
            return Err(VcsError::InvalidRepo(format!(
                "git_commit_create failed: {}",
                c_err_str(&err)
            )));
        }
        exported_oids.insert(op.op_hash.clone(), commit_oid);
        prev_exported_oid = Some(commit_oid);
        head_oid = commit_oid;
    }

    Ok(GitExportResult {
        exported_commits: export_ops.len(),
        head_git_oid: oid_to_hex(&head_oid),
        branch: branch.to_string(),
    })
}

/// Lossless import of a Git branch via `libgit2` into WrightVCS FastCDC CAS + Merkle-AST oplog.
pub fn vcs_git_import(
    engine: &mut VcsEngine,
    repo_root: &Path,
    git_dir: &Path,
    branch: &str,
    parser: &mut UniversalParser,
) -> Result<GitImportResult, VcsError> {
    if !repo_root.join(".wright/oplog.db").exists() {
        engine.init_repo(repo_root)?;
    }
    let root_canon = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let _ws_guard = acquire_workspace_vcs_lock(&root_canon)?;
    let (root, handle) = engine.repo_handle_mut(repo_root)?;
    // Verify existing external HEAD anchor BEFORE importing commits (prevents anchor laundering).
    verify_current_head_against_anchor(&root, &handle.conn)?;
    let wright_dir = root.join(".wright");
    let cas_dir = wright_dir.join("cas");
    let wright_fd = open_wright_dir_verified(&root, false)?;
    let _ = ensure_wright_subdir(&root, &wright_fd, &["cas"], 0o700)?;
    let tmp_dir = ensure_wright_subdir(&root, &wright_fd, &["cas", "tmp"], 0o700)?;
    let tmp_fd = open_dir_path_nofollow(&tmp_dir)?;

    let git_repo = GitRepoHandle::open(git_dir)?;
    let branch_c = CString::new(branch.as_bytes())
        .map_err(|e| VcsError::InvalidRepo(format!("invalid branch: {e}")))?;

    let mut raw_records: *mut WrightGitCommitRecord = std::ptr::null_mut();
    let mut rec_count = 0usize;
    let mut err = [0 as c_char; 512];
    // SAFETY: `git_repo.0`, `branch_c`, `raw_records`, `rec_count`, `err` are valid.
    let rc = unsafe {
        wright_git_walk_branch(
            git_repo.0,
            branch_c.as_ptr(),
            &mut raw_records,
            &mut rec_count,
            err.as_mut_ptr(),
            err.len(),
        )
    };
    let _walk_guard = GitWalkGuard {
        records: raw_records,
        count: rec_count,
    };
    if rc < 0 {
        return Err(VcsError::InvalidRepo(format!(
            "git_walk_branch failed: {}",
            c_err_str(&err)
        )));
    }
    if rec_count == 0 || raw_records.is_null() {
        return Err(VcsError::OpNotFound(format!("no commits on git branch {branch}")));
    }

    // SAFETY: `raw_records` points to `rec_count` valid initialized `WrightGitCommitRecord`s.
    let records = unsafe { std::slice::from_raw_parts(raw_records, rec_count) };
    let mut git_to_wright: HashMap<[u8; 20], String> = HashMap::with_capacity(rec_count);
    let mut prev_op_hash = latest_op(&handle.conn)?.map(|o| o.op_hash).unwrap_or_default();

    let mut tip_op_hash = String::new();
    let mut tip_tree_hash = String::new();
    let mut tip_ast_hash = String::new();
    let mut tip_files: Vec<(String, u32, Vec<u8>)> = Vec::new();

    for (idx, rec) in records.iter().enumerate() {
        let git_oid_hex = oid_to_hex(&rec.oid);
        let orig_msg = if rec.message.is_null() {
            String::new()
        } else {
            // SAFETY: `rec.message` is NUL-terminated heap string from C shim.
            unsafe { CStr::from_ptr(rec.message) }
                .to_string_lossy()
                .trim_end()
                .to_string()
        };

        let files_slice = if rec.file_count == 0 || rec.files.is_null() {
            &[]
        } else {
            // SAFETY: `rec.files` has `rec.file_count` initialized entries.
            unsafe { std::slice::from_raw_parts(rec.files, rec.file_count) }
        };

        let mut ingested_files: Vec<(String, u32, Vec<u8>)> = Vec::with_capacity(files_slice.len());
        for fe in files_slice {
            // SAFETY: `fe.rel_path` is valid C string; `fe.data` has `fe.len` bytes if > 0.
            let rel = unsafe { CStr::from_ptr(fe.rel_path) }
                .to_string_lossy()
                .into_owned();
            let data = if fe.len == 0 || fe.data.is_null() {
                Vec::new()
            } else {
                unsafe { std::slice::from_raw_parts(fe.data, fe.len) }.to_vec()
            };
            ingested_files.push((rel, fe.posix_mode & 0o777, data));
        }
        ingested_files.sort_by(|a, b| a.0.cmp(&b.0));

        let mut tree_files: Vec<RepoTreeFile> = Vec::with_capacity(ingested_files.len());
        let mut ast_roots: Vec<(String, String)> = Vec::with_capacity(ingested_files.len());
        let mut new_manifests: Vec<(String, String, Arc<CachedFileManifest>)> = Vec::new();

        for (rel_path, mode, bytes) in &ingested_files {
            let fhash = blake3_hex(bytes);
            let lang = detect_language(Path::new(rel_path), bytes);
            let mkey = (fhash.clone(), lang.clone());
            let mf = if let Some(cached) = handle.manifests.get(&mkey) {
                Arc::clone(cached)
            } else if let Some(from_db) = load_manifest_from_db(&handle.conn, &fhash, &lang)? {
                let arc = Arc::new(from_db);
                handle.manifests.insert(mkey, Arc::clone(&arc));
                arc
            } else {
                let ranges = fastcdc_chunk(bytes);
                let mut chunk_refs = Vec::with_capacity(ranges.len());
                for (st, en) in ranges {
                    let slice = &bytes[st..en];
                    let ch_hex = blake3_hex(slice);
                    let _ = write_cas_chunk(&cas_dir, &ch_hex, slice)?;
                    chunk_refs.push(ChunkRef {
                        blake3_hex: ch_hex,
                        raw_len: slice.len() as u64,
                    });
                }
                let (ast_root, symbols) =
                    extract_merkle_symbols(parser, Path::new(rel_path), &lang, bytes);
                let built = Arc::new(CachedFileManifest {
                    byte_len: bytes.len() as u64,
                    ast_merkle_root: ast_root,
                    chunks: chunk_refs,
                    symbols,
                });
                handle.manifests.insert(mkey, Arc::clone(&built));
                new_manifests.push((fhash.clone(), lang.clone(), Arc::clone(&built)));
                built
            };
            ast_roots.push((rel_path.clone(), mf.ast_merkle_root.clone()));
            tree_files.push(RepoTreeFile {
                rel_path: rel_path.clone(),
                mode: *mode,
                file_blake3: fhash,
                lang,
            });
        }

        let tree_hash = compute_tree_hash(&tree_files);
        let ast_merkle_hash = compute_repo_ast_merkle(&ast_roots);

        let parent_op_hash = if rec.parent_count > 0 && !rec.parent_oids.is_null() {
            let mut p0 = [0u8; 20];
            // SAFETY: `rec.parent_oids` has at least `20 * rec.parent_count` bytes.
            unsafe { std::ptr::copy_nonoverlapping(rec.parent_oids, p0.as_mut_ptr(), 20) };
            git_to_wright.get(&p0).cloned().unwrap_or_else(|| prev_op_hash.clone())
        } else {
            prev_op_hash.clone()
        };

        let msg = if orig_msg.is_empty() {
            format!("git_import {git_oid_hex}")
        } else {
            format!("{orig_msg}\n\nGit-Commit-OID: {git_oid_hex}")
        };
        let ts_ns = (rec.timestamp_sec.max(1)) * 1_000_000_000;
        let op_hash = compute_op_hash(
            &parent_op_hash,
            "git_import",
            &tree_hash,
            &ast_merkle_hash,
            "",
            &msg,
        );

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
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO operations
             (op_hash, parent_op_hash, kind, tree_hash, ast_merkle_hash, premise_receipt_hash, message, timestamp_ns)
             VALUES (?1, ?2, 'git_import', ?3, ?4, '', ?5, ?6)",
            params![op_hash, parent_op_hash, tree_hash, ast_merkle_hash, msg, ts_ns],
        )?;
        if inserted > 0 {
            let seq = tx.last_insert_rowid();
            stage_vcs_head_anchor_pending(&root, seq, &op_hash, &tree_hash, &parent_op_hash)?;
            tx.commit()?;
            write_vcs_head_anchor(&root, seq, &op_hash, &tree_hash)?;
        } else {
            tx.commit()?;
        }

        git_to_wright.insert(rec.oid, op_hash.clone());
        prev_op_hash = op_hash.clone();
        if idx + 1 == rec_count {
            tip_op_hash = op_hash;
            tip_tree_hash = tree_hash;
            tip_ast_hash = ast_merkle_hash;
            tip_files = ingested_files;
        }
    }

    // Confine EVERY imported path BEFORE mutating workspace (blocks traversal + symlink escapes).
    let mut confined_tip = Vec::with_capacity(tip_files.len());
    for (rel_path, mode, bytes) in &tip_files {
        let dest = confined_materialization_dest(&root, rel_path)?;
        confined_tip.push((rel_path.as_str(), dest, *mode, bytes.as_slice()));
    }

    // Materialize tip tree cleanly to `repo_root`, preserving executable bits (`0755` vs `0644`).
    let mut keep_paths = BTreeSet::new();
    for (rel_path, dest, mode, bytes) in &confined_tip {
        keep_paths.insert(*rel_path);
        let parent = dest.parent().ok_or_else(|| {
            VcsError::Integrity(format!("git_import target has no parent: '{rel_path}'"))
        })?;
        let rel_parent = Path::new(rel_path).parent().unwrap_or_else(|| Path::new(""));
        if !rel_parent.as_os_str().is_empty() {
            ensure_workspace_dir_path_nofollow(&root, rel_parent)?;
        }
        if !parent.starts_with(&root) {
            return Err(VcsError::Integrity(format!(
                "git_import parent escaped workspace root: '{rel_path}'"
            )));
        }
        let canon_parent = fs::canonicalize(parent)?;
        if !canon_parent.starts_with(&root) {
            return Err(VcsError::Integrity(format!(
                "git_import target escaped workspace root: '{rel_path}'"
            )));
        }
        let dest_name = dest
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                VcsError::Integrity(format!("invalid git_import target name: '{rel_path}'"))
            })?;
        let parent_fd = open_dir_path_nofollow(parent)?;
        let s = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!("import_{}_{}.tmp", std::process::id(), s);
        {
            let mut f = open_file_at_nofollow(
                &tmp_fd,
                &tmp_name,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
                0o600,
            )?;
            f.write_all(bytes)?;
            let perm_mode = if (*mode & 0o777) == 0 { 0o644 } else { *mode & 0o777 };
            f.set_permissions(fs::Permissions::from_mode(perm_mode))?;
            f.sync_all()?;
        }
        if let Err(e) = renameat_nofollow(&tmp_fd, &tmp_name, &parent_fd, dest_name) {
            unlinkat_quiet(&tmp_fd, &tmp_name);
            return Err(VcsError::Io(e));
        }
    }
    if latest_op(&handle.conn)?.is_some() {
        harden_oplog_and_sidecar(&handle.conn, &root.join(".wright"))?;
    }
    for (rel_path, abs_path, _) in collect_workspace_files(&root)? {
        if !keep_paths.contains(rel_path.as_str()) {
            let _ = fs::remove_file(abs_path);
        }
    }

    Ok(GitImportResult {
        imported_commits: rec_count,
        head_op_hash: tip_op_hash,
        tree_hash: tip_tree_hash,
        ast_merkle_hash: tip_ast_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vcs::CommitOutcome;
    use crate::{DEFAULT_PREMISE_CONF, PremiseViolationKind, default_premise_rules};
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempSandbox(PathBuf);

    impl TempSandbox {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = PathBuf::from(format!("/tmp/wright-vcs-{name}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&p).unwrap();
            // Every bridge test uses the isolated per-thread test anchor key store
            // before any VcsEngine init/repo operation (never the real HOME state).
            crate::vcs::ensure_test_machine_anchor_key();
            Self(p)
        }
    }

    impl Drop for TempSandbox {
        fn drop(&mut self) {
            if self.0.to_string_lossy().starts_with("/tmp/wright-vcs-") {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn test_vcs_structural_ast_automerge_beats_git() {
        let sb = TempSandbox::new("merge_clean");
        let rs_path = sb.0.join("math.rs");
        let py_path = sb.0.join("kernel.py");

        let rules = default_premise_rules();
        let rules_sha = blake3_hex(DEFAULT_PREMISE_CONF.as_bytes());
        let mut engine = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        engine.init_repo(&sb.0).unwrap();

        fs::write(
            &rs_path,
            "pub fn fn_alpha(x: f128) -> f128 {\n    x * 2.0\n}\n\npub fn fn_beta(y: f128) -> f128 {\n    y + 1.0\n}\n",
        )
        .unwrap();
        fs::write(
            &py_path,
            "def fn_alpha(x):\n    return x * 2\n\ndef fn_beta(y):\n    return y + 1\n",
        )
        .unwrap();
        let CommitOutcome::Committed(base_c) = engine
            .commit(&sb.0, "base", &rules, &rules_sha, &mut parser)
            .unwrap()
        else {
            panic!("base commit failed");
        };

        // Branch OURS: edits fn_alpha semantically cleanly
        fs::write(
            &rs_path,
            "pub fn fn_alpha(x: f128) -> f128 {\n    x * 4.0\n}\n\npub fn fn_beta(y: f128) -> f128 {\n    y + 1.0\n}\n",
        )
        .unwrap();
        fs::write(
            &py_path,
            "def fn_alpha(x):\n    return x * 4\n\ndef fn_beta(y):\n    return y + 1\n",
        )
        .unwrap();
        let CommitOutcome::Committed(ours_c) = engine
            .commit(&sb.0, "ours edit alpha", &rules, &rules_sha, &mut parser)
            .unwrap()
        else {
            panic!("ours commit failed");
        };

        // Branch THEIRS from base: swaps function order, reformats fn_alpha, AND edits fn_beta!
        engine.restore(&sb.0, &base_c.op.op_hash).unwrap();
        fs::write(
            &rs_path,
            "pub fn fn_beta(y: f128) -> f128 {\n    y + 99.0\n}\n\npub fn fn_alpha(  x: f128 ) -> f128 {\n    /* reordered */ x*2.0\n}\n",
        )
        .unwrap();
        fs::write(
            &py_path,
            "def fn_beta(y):\n    return y + 99\n\ndef fn_alpha( x ):\n    # reformatted + moved\n    return x*2\n",
        )
        .unwrap();
        let theirs_snap = engine.snapshot(&sb.0, "theirs reorder+beta", &mut parser).unwrap();

        let merge_res = vcs_merge(
            &mut engine,
            &sb.0,
            &base_c.op.op_hash,
            &ours_c.op.op_hash,
            &theirs_snap.op.op_hash,
            "structural 3-way merge",
            &rules,
            &rules_sha,
            &mut parser,
        )
        .unwrap();

        assert_eq!(merge_res.status, MergeStatus::Clean, "conflicts: {:?}", merge_res.conflicts);
        assert!(merge_res.conflicts.is_empty());
        assert!(merge_res.op.is_some());

        let merged_rs = fs::read_to_string(&rs_path).unwrap();
        let merged_py = fs::read_to_string(&py_path).unwrap();
        assert!(merged_rs.contains("x * 4.0"), "missing ours alpha in {merged_rs}");
        assert!(merged_rs.contains("y + 99.0"), "missing theirs beta in {merged_rs}");
        assert!(merged_py.contains("return x * 4"), "missing ours py alpha in {merged_py}");
        assert!(merged_py.contains("return y + 99"), "missing theirs py beta in {merged_py}");
    }

    #[test]
    fn test_vcs_true_semantic_conflict_caught() {
        let sb = TempSandbox::new("merge_conflict");
        let rs_path = sb.0.join("lib.rs");

        let rules = default_premise_rules();
        let rules_sha = blake3_hex(DEFAULT_PREMISE_CONF.as_bytes());
        let mut engine = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        engine.init_repo(&sb.0).unwrap();

        fs::write(&rs_path, "pub fn fn_alpha(x: f128) -> f128 { x + 1.0 }\n").unwrap();
        let base = engine.snapshot(&sb.0, "base", &mut parser).unwrap();

        fs::write(&rs_path, "pub fn fn_alpha(x: f128) -> f128 { x + 10.0 }\n").unwrap();
        let ours = engine.snapshot(&sb.0, "ours", &mut parser).unwrap();

        fs::write(&rs_path, "pub fn fn_alpha(x: f128) -> f128 { x + 20.0 }\n").unwrap();
        let theirs = engine.snapshot(&sb.0, "theirs", &mut parser).unwrap();

        let count_before = engine.log(&sb.0, 50).unwrap().len();
        let res = vcs_merge(
            &mut engine,
            &sb.0,
            &base.op.op_hash,
            &ours.op.op_hash,
            &theirs.op.op_hash,
            "conflicting merge",
            &rules,
            &rules_sha,
            &mut parser,
        )
        .unwrap();

        assert_eq!(res.status, MergeStatus::Conflict);
        assert!(res.op.is_none());
        assert!(
            res.conflicts.iter().any(|c| c.symbol_name == "fn_alpha"),
            "expected fn_alpha conflict, got {:?}",
            res.conflicts
        );
        let count_after = engine.log(&sb.0, 50).unwrap().len();
        assert_eq!(count_before, count_after, "conflicted merge wrote oplog rows");
    }

    #[test]
    fn test_vcs_premise_poisoned_merge_hard_rejected() {
        let sb = TempSandbox::new("merge_premise");
        let rs_path = sb.0.join("precision.rs");

        let rules = default_premise_rules();
        let rules_sha = blake3_hex(DEFAULT_PREMISE_CONF.as_bytes());
        let mut engine = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        engine.init_repo(&sb.0).unwrap();

        fs::write(
            &rs_path,
            "pub fn fn_alpha(x: f128) -> f128 { x * 1.0 }\npub fn fn_beta(y: f128) -> f128 { y + 1.0 }\n",
        )
        .unwrap();
        let base = engine.snapshot(&sb.0, "base", &mut parser).unwrap();

        fs::write(
            &rs_path,
            "pub fn fn_alpha(x: f128) -> f128 { x * 3.0 }\npub fn fn_beta(y: f128) -> f128 { y + 1.0 }\n",
        )
        .unwrap();
        let ours = engine.snapshot(&sb.0, "ours clean", &mut parser).unwrap();

        // Theirs downgrades f128 -> f64 inside fn_beta
        fs::write(
            &rs_path,
            "pub fn fn_alpha(x: f128) -> f128 { x * 1.0 }\npub fn fn_beta(y: f64) -> f64 { y + 1.0 }\n",
        )
        .unwrap();
        let theirs = engine.snapshot(&sb.0, "theirs poisoned", &mut parser).unwrap();

        engine.restore(&sb.0, &ours.op.op_hash).unwrap();
        let count_before = engine.log(&sb.0, 50).unwrap().len();
        let res = vcs_merge(
            &mut engine,
            &sb.0,
            &base.op.op_hash,
            &ours.op.op_hash,
            &theirs.op.op_hash,
            "poisoned merge",
            &rules,
            &rules_sha,
            &mut parser,
        )
        .unwrap();

        assert_eq!(res.status, MergeStatus::PremiseRejected);
        assert!(res.op.is_none());
        assert!(
            fs::read_to_string(&rs_path).unwrap().contains("f128"),
            "rejected merge must not overwrite clean workspace"
        );
        assert!(
            res.violations
                .iter()
                .any(|v| v.kind == PremiseViolationKind::QuadPrecisionDowngrade),
            "expected QuadPrecisionDowngrade, got {:?}",
            res.violations
        );
        let count_after = engine.log(&sb.0, 50).unwrap().len();
        assert_eq!(count_before, count_after, "rejected merge wrote oplog rows");
    }

    #[test]
    fn test_vcs_lossless_git_export_fsck_and_import_roundtrip() {
        let sb_src = TempSandbox::new("git_src");
        let sb_git = TempSandbox::new("git_bare");
        let sb_dst = TempSandbox::new("git_dst");

        let rules = default_premise_rules();
        let rules_sha = blake3_hex(DEFAULT_PREMISE_CONF.as_bytes());
        let mut engine = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        engine.init_repo(&sb_src.0).unwrap();

        fs::create_dir_all(sb_src.0.join("src")).unwrap();
        fs::write(
            sb_src.0.join("src/engine.rs"),
            "pub fn norm(x: f128) -> f128 {\n    x * x\n}\n",
        )
        .unwrap();
        let tool_sh = sb_src.0.join("scripts/run.sh");
        fs::create_dir_all(tool_sh.parent().unwrap()).unwrap();
        fs::write(&tool_sh, "#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&tool_sh, fs::Permissions::from_mode(0o755)).unwrap();

        let CommitOutcome::Committed(c1) = engine
            .commit(&sb_src.0, "initial polyglot repo", &rules, &rules_sha, &mut parser)
            .unwrap()
        else {
            panic!("commit 1 failed");
        };

        fs::write(
            sb_src.0.join("src/engine.rs"),
            "pub fn norm(x: f128) -> f128 {\n    x * x + 1.0\n}\n",
        )
        .unwrap();
        let CommitOutcome::Committed(c2) = engine
            .commit(&sb_src.0, "second verified commit", &rules, &rules_sha, &mut parser)
            .unwrap()
        else {
            panic!("commit 2 failed");
        };

        let exp = vcs_git_export(&mut engine, &sb_src.0, &sb_git.0, "main").unwrap();
        assert_eq!(exp.exported_commits, 2);
        assert_eq!(exp.head_git_oid.len(), 40);

        let fsck = Command::new("/usr/bin/git")
            .args(["-C", sb_git.0.to_str().unwrap(), "fsck", "--full", "--strict"])
            .output()
            .unwrap();
        println!(
            "GIT_FSCK_EXIT={}\nGIT_FSCK_STDOUT:\n{}\nGIT_FSCK_STDERR:\n{}",
            fsck.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&fsck.stdout),
            String::from_utf8_lossy(&fsck.stderr)
        );
        assert!(
            fsck.status.success(),
            "git fsck failed: stdout={} stderr={}",
            String::from_utf8_lossy(&fsck.stdout),
            String::from_utf8_lossy(&fsck.stderr)
        );

        let log_stat = Command::new("/usr/bin/git")
            .args(["-C", sb_git.0.to_str().unwrap(), "log", "--stat", "main"])
            .output()
            .unwrap();
        assert!(log_stat.status.success());
        println!(
            "GIT_LOG_STAT:\n{}",
            String::from_utf8_lossy(&log_stat.stdout)
        );

        let show = Command::new("/usr/bin/git")
            .args(["-C", sb_git.0.to_str().unwrap(), "log", "--format=%B", "-n", "1", "main"])
            .output()
            .unwrap();
        let log_body = String::from_utf8_lossy(&show.stdout);
        assert!(log_body.contains(&format!("Wright-Op-Hash: {}", c2.op.op_hash)));
        assert!(log_body.contains(&format!("Wright-AST-Merkle: {}", c2.op.ast_merkle_hash)));
        assert!(log_body.contains(&format!(
            "Wright-Premise-Receipt: {}",
            c2.op.premise_receipt_hash
        )));
        let _ = c1;

        let imp = vcs_git_import(&mut engine, &sb_dst.0, &sb_git.0, "main", &mut parser).unwrap();
        assert_eq!(imp.imported_commits, 2);
        assert_eq!(imp.tree_hash, c2.op.tree_hash, "lossless tree hash mismatch");
        assert_eq!(
            imp.ast_merkle_hash, c2.op.ast_merkle_hash,
            "lossless AST Merkle mismatch"
        );
        let imported_mode = fs::metadata(sb_dst.0.join("scripts/run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(imported_mode, 0o755, "executable POSIX bit lost across git bridge");
        assert_eq!(
            fs::read(sb_dst.0.join("src/engine.rs")).unwrap(),
            fs::read(sb_src.0.join("src/engine.rs")).unwrap()
        );
    }

    #[test]
    fn test_vcs_bridge_latency_bench_n100() {
        let sb_merge = TempSandbox::new("bench_merge");
        let sb_src = TempSandbox::new("bench_exp_src");
        let sb_git = TempSandbox::new("bench_exp_git");

        let rules = default_premise_rules();
        let rules_sha = blake3_hex(DEFAULT_PREMISE_CONF.as_bytes());
        let mut engine = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();

        // Setup 3-way AST merge fixture
        engine.init_repo(&sb_merge.0).unwrap();
        let f_merge = sb_merge.0.join("math.rs");
        fs::write(
            &f_merge,
            "pub fn fn_alpha(x: f128) -> f128 {\n    x * 2.0\n}\n\npub fn fn_beta(y: f128) -> f128 {\n    y + 1.0\n}\n",
        )
        .unwrap();
        let base = engine.snapshot(&sb_merge.0, "base", &mut parser).unwrap();
        fs::write(
            &f_merge,
            "pub fn fn_alpha(x: f128) -> f128 {\n    x * 4.0\n}\n\npub fn fn_beta(y: f128) -> f128 {\n    y + 1.0\n}\n",
        )
        .unwrap();
        let ours = engine.snapshot(&sb_merge.0, "ours", &mut parser).unwrap();
        fs::write(
            &f_merge,
            "pub fn fn_beta(y: f128) -> f128 {\n    y + 99.0\n}\n\npub fn fn_alpha(x: f128) -> f128 {\n    x * 2.0\n}\n",
        )
        .unwrap();
        let theirs = engine.snapshot(&sb_merge.0, "theirs", &mut parser).unwrap();

        // Setup 2-commit Git export fixture
        engine.init_repo(&sb_src.0).unwrap();
        fs::create_dir_all(sb_src.0.join("src")).unwrap();
        fs::write(
            sb_src.0.join("src/engine.rs"),
            "pub fn norm(x: f128) -> f128 { x * x }\n",
        )
        .unwrap();
        let CommitOutcome::Committed(_) = engine
            .commit(&sb_src.0, "c1", &rules, &rules_sha, &mut parser)
            .unwrap()
        else {
            panic!("c1 failed");
        };
        fs::write(
            sb_src.0.join("src/engine.rs"),
            "pub fn norm(x: f128) -> f128 { x * x + 1.0 }\n",
        )
        .unwrap();
        let CommitOutcome::Committed(_) = engine
            .commit(&sb_src.0, "c2", &rules, &rules_sha, &mut parser)
            .unwrap()
        else {
            panic!("c2 failed");
        };

        // Warmup
        for w in 0..5 {
            let m = vcs_merge(
                &mut engine,
                &sb_merge.0,
                &base.op.op_hash,
                &ours.op.op_hash,
                &theirs.op.op_hash,
                &format!("warmup_{w}"),
                &rules,
                &rules_sha,
                &mut parser,
            )
            .unwrap();
            assert_eq!(m.status, MergeStatus::Clean);
            let e = vcs_git_export(&mut engine, &sb_src.0, &sb_git.0, "main").unwrap();
            assert_eq!(e.exported_commits, 2);
        }

        const N: usize = 100;
        let mut t_merge = Vec::with_capacity(N);
        let mut t_export = Vec::with_capacity(N);

        for i in 0..N {
            let t0 = std::time::Instant::now();
            let m = vcs_merge(
                &mut engine,
                &sb_merge.0,
                &base.op.op_hash,
                &ours.op.op_hash,
                &theirs.op.op_hash,
                &format!("bench_{i}"),
                &rules,
                &rules_sha,
                &mut parser,
            )
            .unwrap();
            t_merge.push(t0.elapsed().as_micros() as u64);
            assert_eq!(m.status, MergeStatus::Clean);

            let t1 = std::time::Instant::now();
            let e = vcs_git_export(&mut engine, &sb_src.0, &sb_git.0, "main").unwrap();
            t_export.push(t1.elapsed().as_micros() as u64);
            assert_eq!(e.exported_commits, 2);
        }

        let pct = |v: &mut Vec<u64>| -> (u64, u64) {
            v.sort_unstable();
            (v[v.len() / 2], v[(v.len() * 99) / 100])
        };
        let (mp50, mp99) = pct(&mut t_merge);
        let (ep50, ep99) = pct(&mut t_export);
        println!(
            "WRIGHT_VCS_BRIDGE_BENCH_N100: vcs_merge p50={mp50}us p99={mp99}us | vcs_git_export p50={ep50}us p99={ep99}us"
        );
    }
}
