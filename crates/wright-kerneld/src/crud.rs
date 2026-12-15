//! Sovereign Transactional Workspace CRUD Engine (M22 v2.2.0).
//!
//! Enforces strict workspace confinement, non-overridable secret/metadata denylists,
//! Optimistic Concurrency Control (BLAKE3 ETag), Premise AST invariant validation,
//! pre-image rollback journaling (`.wright/tx/`), atomic synced writes + parent directory
//! fsyncs, and non-destructive Delete-to-Sovereign-Trash (`.wright/trash/<tombstone_id>/`)
//! with cryptographic BLAKE3 integrity verification on deterministic restore.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::PremiseRule;
use crate::ffi_arena::{OwnedBuffer, atomic_write_synced, detect_language};
use crate::semantic::{AstPremiseViolation, AstQueryEngine, validate_premise_ast};
use crate::vcs::{blake3_hash, blake3_hash_parts, blake3_hex};
use crate::wire::MsgValue;
use crate::workspace_scan::{
    is_hard_excluded_dir_name, is_hard_excluded_file_name, is_hard_excluded_rel,
    is_unbounded_workspace_root, resolve_confined_existing_or_target,
};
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

fn fsync_dir_strict(dir: &Path) -> Result<(), CrudError> {
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| CrudError::new("IO_ERROR", format!("fsync dir '{}' failed: {e}", dir.display())))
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

fn is_protected_crud_component(comp: &str) -> bool {
    matches!(
        comp,
        ".git" | ".wright" | ".ssh" | ".gnupg" | ".aws" | ".kube" | ".docker" | ".gemini" | ".agents"
    ) || is_hard_excluded_dir_name(comp)
        || is_hard_excluded_file_name(comp)
}

fn is_protected_crud_rel(rel: &str, is_dir: bool) -> bool {
    let rel_p = Path::new(rel);
    if is_hard_excluded_rel(rel_p, is_dir) {
        return true;
    }
    for c in rel_p.components() {
        if let Component::Normal(os) = c {
            let seg = os.to_string_lossy();
            // Reject .git, .wright, .ssh, and all hard-excluded secret filenames anywhere in path.
            if matches!(
                seg.as_ref(),
                ".git" | ".wright" | ".ssh" | ".gnupg" | ".aws" | ".kube" | ".docker" | ".gemini" | ".agents"
            ) || is_hard_excluded_file_name(&seg)
            {
                return true;
            }
        }
    }
    if is_dir
        && let Some(last) = rel_p.file_name().and_then(|s| s.to_str())
        && is_protected_crud_component(last)
    {
        return true;
    }
    false
}

/// Validates workspace confinement + non-overridable secret/metadata denylist.
pub fn validate_crud_target(
    workspace_root: &Path,
    raw_path: &str,
    is_dir: bool,
) -> Result<(PathBuf, String, PathBuf), CrudError> {
    if raw_path.trim().is_empty() || raw_path.contains('\0') {
        return Err(CrudError::policy("POLICY_BLOCKED: empty or invalid target path"));
    }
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
    // Reject obvious traversal segments early before symlink resolution.
    for comp in Path::new(raw_path).components() {
        if matches!(comp, Component::ParentDir) {
            return Err(CrudError::policy(format!(
                "POLICY_BLOCKED: path traversal rejected: '{raw_path}'"
            )));
        }
    }
    let (rel_str, canon_target) =
        resolve_confined_existing_or_target(&canon_root, raw_path).map_err(CrudError::policy)?;
    if rel_str.is_empty() || canon_target == canon_root {
        return Err(CrudError::policy(
            "POLICY_BLOCKED: cannot target workspace root directly",
        ));
    }
    if is_protected_crud_rel(&rel_str, is_dir) {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: secret or protected metadata path denied: '{rel_str}'"
        )));
    }
    // Check existing symlink target does not escape workspace root.
    let direct_path = canon_root.join(&rel_str);
    if let Ok(meta) = fs::symlink_metadata(&direct_path)
        && meta.file_type().is_symlink()
    {
        let resolved = fs::canonicalize(&direct_path).map_err(|e| {
            CrudError::policy(format!("POLICY_BLOCKED: broken or escaping symlink '{rel_str}': {e}"))
        })?;
        if !resolved.starts_with(&canon_root) {
            return Err(CrudError::policy(format!(
                "POLICY_BLOCKED: symlink escapes workspace root: '{rel_str}'"
            )));
        }
    }
    Ok((canon_root, rel_str, canon_target))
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

/// Deterministic recursive BLAKE3 hash for a file or directory payload (used for Sovereign Trash & Restore).
pub fn compute_payload_blake3(path: &Path) -> Result<(String, u64), CrudError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| CrudError::new("IO_ERROR", format!("stat '{}' failed: {e}", path.display())))?;
    if meta.is_file() {
        let bytes = fs::read(path)
            .map_err(|e| CrudError::new("IO_ERROR", format!("read '{}' failed: {e}", path.display())))?;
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
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&p).unwrap_or_default();
            let h = blake3_hash(link_target.to_string_lossy().as_bytes());
            out.push((rel, false, h, 0));
        } else if meta.is_dir() {
            out.push((rel, true, blake3_hash(b"dir"), 0));
            collect_tree_hashes(root, &p, out, total_bytes)?;
        } else if meta.is_file() {
            let bytes = fs::read(&p)
                .map_err(|e| CrudError::new("IO_ERROR", format!("read '{}' failed: {e}", p.display())))?;
            let sz = bytes.len() as u64;
            *total_bytes = total_bytes.saturating_add(sz);
            out.push((rel, false, blake3_hash(&bytes), sz));
        }
    }
    Ok(())
}

/// Cross-process exclusive advisory flock guarding CRUD OCC check-and-mutate sequences.
fn acquire_crud_flock(canon_root: &Path) -> Result<File, CrudError> {
    let wright_dir = canon_root.join(".wright");
    fs::create_dir_all(&wright_dir)
        .map_err(|e| CrudError::new("IO_ERROR", format!("create .wright dir failed: {e}")))?;
    let _ = fs::set_permissions(&wright_dir, fs::Permissions::from_mode(0o700));
    let lock_path = wright_dir.join(".crud.lock");
    let f = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|e| CrudError::new("IO_ERROR", format!("open .crud.lock failed: {e}")))?;
    // SAFETY: `f.as_raw_fd()` is a valid open file descriptor; `flock` blocks until acquired.
    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(CrudError::new(
            "IO_ERROR",
            format!("flock(.crud.lock) failed: {}", std::io::Error::last_os_error()),
        ));
    }
    Ok(f)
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
    let canon_root_pre = fs::canonicalize(workspace_root)
        .map_err(|e| CrudError::policy(format!("POLICY_BLOCKED: invalid workspace root: {e}")))?;
    let _crud_lock = acquire_crud_flock(&canon_root_pre)?;
    let (canon_root, clean_rel, abs_path) = validate_crud_target(&canon_root_pre, rel_path, is_dir)?;
    let existed = fs::symlink_metadata(&abs_path).is_ok();
    if existed && !overwrite {
        return Err(CrudError::new(
            "ALREADY_EXISTS",
            format!("ALREADY_EXISTS: '{clean_rel}' already exists"),
        ));
    }

    if is_dir {
        fs::create_dir_all(&abs_path)
            .map_err(|e| CrudError::new("IO_ERROR", format!("create_dir_all '{clean_rel}': {e}")))?;
        if let Some(parent) = abs_path.parent()
            && parent.starts_with(&canon_root)
        {
            fsync_dir_strict(parent)?;
        }
        return Ok(CrudCreateResult {
            rel_path: clean_rel,
            abs_path: abs_path.to_string_lossy().into_owned(),
            kind: "dir".to_string(),
            blake3_hash: String::new(),
            etag: String::new(),
            byte_len: 0,
        });
    }

    let before_str = if existed && abs_path.is_file() {
        let (buf, _, trunc) = OwnedBuffer::open_bounded(&abs_path, CRUD_MAX_READ_BYTES)
            .map_err(|e| CrudError::new("IO_ERROR", format!("read existing '{clean_rel}': {e}")))?;
        if trunc {
            return Err(CrudError::new(
                "IO_ERROR",
                format!("existing file '{clean_rel}' exceeds 4 MiB transactional cap"),
            ));
        }
        String::from_utf8_lossy(buf.as_bytes()).into_owned()
    } else {
        String::new()
    };

    run_crud_premise_check(&abs_path, &clean_rel, &before_str, content, premise_rules, ast_engine)?;

    atomic_write_synced(&abs_path, content.as_bytes(), None)
        .map_err(|e| CrudError::new("IO_ERROR", format!("atomic write '{clean_rel}': {e}")))?;
    if let Some(parent) = abs_path.parent()
        && parent.starts_with(&canon_root)
    {
        fsync_dir_strict(parent)?;
    }

    let digest = blake3_hex(content.as_bytes());
    Ok(CrudCreateResult {
        rel_path: clean_rel,
        abs_path: abs_path.to_string_lossy().into_owned(),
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
    let (_canon_root, clean_rel, abs_path) = validate_crud_target(workspace_root, rel_path, false)?;
    let meta = fs::metadata(&abs_path)
        .map_err(|_| CrudError::new("NOT_FOUND", format!("NOT_FOUND: '{clean_rel}'")))?;
    if !meta.is_file() {
        return Err(CrudError::new(
            "INVALID_ARG",
            format!("'{clean_rel}' is not a regular file"),
        ));
    }
    let mtime_ns = meta.mtime() * 1_000_000_000 + meta.mtime_nsec();
    let (owned, full_byte_len, truncated_read_only) =
        OwnedBuffer::open_bounded(&abs_path, CRUD_MAX_READ_BYTES)
            .map_err(|e| CrudError::new("IO_ERROR", format!("read '{clean_rel}': {e}")))?;
    let all_bytes = owned.as_bytes();
    let digest = blake3_hex(all_bytes);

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
        rel_path: clean_rel,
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
    let canon_root_pre = fs::canonicalize(workspace_root)
        .map_err(|e| CrudError::policy(format!("POLICY_BLOCKED: invalid workspace root: {e}")))?;
    let _crud_lock = acquire_crud_flock(&canon_root_pre)?;
    let (canon_root, clean_rel, abs_path) = validate_crud_target(&canon_root_pre, rel_path, false)?;
    let meta = fs::symlink_metadata(&abs_path)
        .map_err(|_| CrudError::new("NOT_FOUND", format!("NOT_FOUND: '{clean_rel}'")))?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: target '{clean_rel}' is not a regular file"
        )));
    }
    let (before_buf, _, truncated) = OwnedBuffer::open_bounded(&abs_path, CRUD_MAX_READ_BYTES)
        .map_err(|e| CrudError::new("IO_ERROR", format!("read '{clean_rel}': {e}")))?;
    if truncated {
        return Err(CrudError::new(
            "IO_ERROR",
            format!("'{clean_rel}' exceeds 4 MiB read-only cap (0 bytes written)"),
        ));
    }
    let before_bytes = before_buf.as_bytes();
    let current_etag = blake3_hex(before_bytes);
    if let Some(exp) = expected_etag
        && !exp.is_empty()
        && exp != current_etag
    {
        return Err(CrudError::conflict(current_etag, &clean_rel));
    }

    if run_premise {
        let before_str = String::from_utf8_lossy(before_bytes);
        run_crud_premise_check(&abs_path, &clean_rel, &before_str, content, premise_rules, ast_engine)?;
    }

    // Write pre-image rollback journal under .wright/tx/<tx_id>/ before touching target.
    let seq = CRUD_TX_SEQ.fetch_add(1, Ordering::AcqRel);
    let now_ms = epoch_ms();
    let tx_id = format!("crud_{now_ms}_{}_{seq}", std::process::id());
    let tx_root = canon_root.join(".wright").join("tx");
    let tx_dir = tx_root.join(&tx_id);
    fs::create_dir_all(&tx_dir)
        .map_err(|e| CrudError::new("IO_ERROR", format!("create tx dir failed: {e}")))?;
    let bak_path = tx_dir.join("pre_0.bak");
    atomic_write_synced(&bak_path, before_bytes, Some(0o600))
        .map_err(|e| CrudError::new("IO_ERROR", format!("write pre-image failed: {e}")))?;

    let write_journal = |status: &str| -> Result<(), CrudError> {
        let j = format!(
            "{{\n  \"tx_id\": \"{}\",\n  \"status\": \"{}\",\n  \"created_epoch_ms\": {},\n  \"files\": [\n    {{\"abs_path\":\"{}\",\"existed\":true,\"backup\":\"pre_0.bak\"}}\n  ]\n}}\n",
            json_escape(&tx_id),
            json_escape(status),
            now_ms,
            json_escape(&abs_path.to_string_lossy()),
        );
        atomic_write_synced(&tx_dir.join("journal.json"), j.as_bytes(), Some(0o600))
            .map_err(|e| CrudError::new("IO_ERROR", format!("write journal failed: {e}")))?;
        fsync_dir_strict(&tx_dir)
    };
    write_journal("IN_PROGRESS")?;

    let commit_res = (|| -> Result<(), CrudError> {
        atomic_write_synced(&abs_path, content.as_bytes(), None)
            .map_err(|e| CrudError::new("IO_ERROR", format!("atomic update '{clean_rel}': {e}")))?;
        if let Some(parent) = abs_path.parent()
            && parent.starts_with(&canon_root)
        {
            fsync_dir_strict(parent)?;
        }
        Ok(())
    })();

    if let Err(err) = commit_res {
        // Deterministic rollback from pre-image
        let _ = atomic_write_synced(&abs_path, before_bytes, None);
        if let Some(parent) = abs_path.parent() {
            let _ = fsync_dir_strict(parent);
        }
        let _ = write_journal("ROLLED_BACK");
        cleanup_tx_dir(&tx_dir);
        return Err(err);
    }

    write_journal("COMMITTED")?;
    cleanup_tx_dir(&tx_dir);

    let new_etag = blake3_hex(content.as_bytes());
    Ok(CrudUpdateResult {
        rel_path: clean_rel,
        blake3_hash: new_etag.clone(),
        etag: new_etag,
        byte_len: content.len() as u64,
    })
}

fn cleanup_tx_dir(tx_dir: &Path) {
    let _ = fs::remove_file(tx_dir.join("pre_0.bak"));
    let _ = fs::remove_file(tx_dir.join("journal.json"));
    let _ = fs::remove_dir(tx_dir);
}

pub fn crud_rename(
    workspace_root: &Path,
    from_rel: &str,
    to_rel: &str,
    overwrite: bool,
) -> Result<CrudRenameResult, CrudError> {
    let canon_root_pre = fs::canonicalize(workspace_root)
        .map_err(|e| CrudError::policy(format!("POLICY_BLOCKED: invalid workspace root: {e}")))?;
    let _crud_lock = acquire_crud_flock(&canon_root_pre)?;
    let (canon_root, clean_from, from_abs) = validate_crud_target(&canon_root_pre, from_rel, false)?;
    let from_meta = fs::symlink_metadata(&from_abs)
        .map_err(|_| CrudError::new("NOT_FOUND", format!("NOT_FOUND: '{clean_from}'")))?;
    let is_dir = from_meta.is_dir();
    if is_protected_crud_rel(&clean_from, is_dir) {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: protected source path '{clean_from}'"
        )));
    }
    let (_, clean_to, to_abs) = validate_crud_target(&canon_root, to_rel, is_dir)?;
    if clean_from == clean_to {
        return Ok(CrudRenameResult {
            from_rel: clean_from,
            to_rel: clean_to,
        });
    }
    if fs::symlink_metadata(&to_abs).is_ok() && !overwrite {
        return Err(CrudError::new(
            "ALREADY_EXISTS",
            format!("ALREADY_EXISTS: destination '{clean_to}' already exists"),
        ));
    }
    if let Some(to_parent) = to_abs.parent() {
        fs::create_dir_all(to_parent)
            .map_err(|e| CrudError::new("IO_ERROR", format!("create destination parent failed: {e}")))?;
    }
    fs::rename(&from_abs, &to_abs).map_err(|e| {
        CrudError::new(
            "IO_ERROR",
            format!("rename '{clean_from}' -> '{clean_to}' failed: {e}"),
        )
    })?;
    if let Some(fp) = from_abs.parent()
        && fp.starts_with(&canon_root)
    {
        fsync_dir_strict(fp)?;
    }
    if let Some(tp) = to_abs.parent()
        && tp.starts_with(&canon_root)
    {
        fsync_dir_strict(tp)?;
    }
    Ok(CrudRenameResult {
        from_rel: clean_from,
        to_rel: clean_to,
    })
}

pub fn crud_delete(
    workspace_root: &Path,
    rel_path: &str,
    recursive: bool,
    actor_id: &str,
) -> Result<CrudDeleteResult, CrudError> {
    let canon_root_pre = fs::canonicalize(workspace_root)
        .map_err(|e| CrudError::policy(format!("POLICY_BLOCKED: invalid workspace root: {e}")))?;
    let _crud_lock = acquire_crud_flock(&canon_root_pre)?;
    let (canon_root, clean_rel, abs_path) = validate_crud_target(&canon_root_pre, rel_path, false)?;
    let meta = fs::symlink_metadata(&abs_path)
        .map_err(|_| CrudError::new("NOT_FOUND", format!("NOT_FOUND: '{clean_rel}'")))?;
    let is_dir = meta.is_dir();
    if is_protected_crud_rel(&clean_rel, is_dir) {
        return Err(CrudError::policy(format!(
            "POLICY_BLOCKED: protected path cannot be deleted: '{clean_rel}'"
        )));
    }
    if is_dir && !recursive {
        let mut rd = fs::read_dir(&abs_path)
            .map_err(|e| CrudError::new("IO_ERROR", format!("read_dir '{clean_rel}': {e}")))?;
        if rd.next().is_some() {
            return Err(CrudError::new(
                "DIR_NOT_EMPTY",
                format!("DIR_NOT_EMPTY: directory '{clean_rel}' is not empty (pass recursive=true)"),
            ));
        }
    }

    let (blake3_hash_hex, byte_len) = compute_payload_blake3(&abs_path)?;
    let deleted_epoch_ms = epoch_ms();
    let seq = CRUD_TRASH_SEQ.fetch_add(1, Ordering::AcqRel);
    let seq_b = seq.to_be_bytes();
    let ts_b = deleted_epoch_ms.to_be_bytes();
    let short_sig = blake3_hex(&blake3_hash_parts(&[
        clean_rel.as_bytes(),
        blake3_hash_hex.as_bytes(),
        &ts_b,
        &seq_b,
    ]));
    let tombstone_id = format!("tomb_{deleted_epoch_ms}_{seq}_{}", &short_sig[..8]);

    let trash_root = canon_root.join(".wright").join("trash");
    let tomb_dir = trash_root.join(&tombstone_id);
    fs::create_dir_all(&tomb_dir)
        .map_err(|e| CrudError::new("IO_ERROR", format!("create trash tombstone dir failed: {e}")))?;

    let payload_dest = tomb_dir.join("payload");
    fs::rename(&abs_path, &payload_dest).map_err(|e| {
        let _ = fs::remove_dir(&tomb_dir);
        CrudError::new("IO_ERROR", format!("move '{clean_rel}' to sovereign trash failed: {e}"))
    })?;

    let kind_str = if is_dir { "dir" } else { "file" };
    let manifest_json = format!(
        "{{\n  \"tombstone_id\": \"{}\",\n  \"original_rel_path\": \"{}\",\n  \"kind\": \"{}\",\n  \"blake3_hash\": \"{}\",\n  \"byte_len\": {},\n  \"deleted_epoch_ms\": {},\n  \"actor_id\": \"{}\"\n}}\n",
        json_escape(&tombstone_id),
        json_escape(&clean_rel),
        kind_str,
        json_escape(&blake3_hash_hex),
        byte_len,
        deleted_epoch_ms,
        json_escape(actor_id),
    );
    if let Err(e) = atomic_write_synced(&tomb_dir.join("manifest.json"), manifest_json.as_bytes(), Some(0o600)) {
        // Roll back payload move if manifest persistence fails.
        let _ = fs::rename(&payload_dest, &abs_path);
        let _ = fs::remove_dir(&tomb_dir);
        return Err(CrudError::new("IO_ERROR", format!("write trash manifest failed: {e}")));
    }

    fsync_dir_strict(&tomb_dir)?;
    fsync_dir_strict(&trash_root)?;
    if let Some(orig_parent) = abs_path.parent()
        && orig_parent.starts_with(&canon_root)
    {
        fsync_dir_strict(orig_parent)?;
    }

    Ok(CrudDeleteResult {
        tombstone_id,
        original_rel_path: clean_rel,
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

fn parse_trash_manifest(tomb_dir: &Path) -> Result<TrashEntry, CrudError> {
    let manifest_path = tomb_dir.join("manifest.json");
    let text = fs::read_to_string(&manifest_path).map_err(|_| {
        CrudError::new(
            "NOT_FOUND",
            format!("NOT_FOUND: trash manifest missing in '{}'", tomb_dir.display()),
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
    let actor_id = extract_json_str(&text, "actor_id").unwrap_or_else(|| "local-operator".to_string());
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

pub fn crud_restore(workspace_root: &Path, tombstone_id: &str) -> Result<CrudRestoreResult, CrudError> {
    validate_tombstone_id(tombstone_id)?;
    let canon_root = fs::canonicalize(workspace_root)
        .map_err(|e| CrudError::policy(format!("POLICY_BLOCKED: invalid workspace root: {e}")))?;
    if !canon_root.is_dir() || is_unbounded_workspace_root(&canon_root) {
        return Err(CrudError::policy("POLICY_BLOCKED: unbounded workspace root"));
    }
    let _crud_lock = acquire_crud_flock(&canon_root)?;

    let trash_root = canon_root.join(".wright").join("trash");
    let tomb_dir = trash_root.join(tombstone_id);
    if !tomb_dir.is_dir() {
        return Err(CrudError::new(
            "NOT_FOUND",
            format!("NOT_FOUND: tombstone '{tombstone_id}' not found in Sovereign Trash"),
        ));
    }

    let entry = parse_trash_manifest(&tomb_dir)?;
    let is_dir = entry.kind == "dir";
    let (_, clean_rel, dest_abs) =
        validate_crud_target(&canon_root, &entry.original_rel_path, is_dir)?;

    let payload_path = tomb_dir.join("payload");
    if fs::symlink_metadata(&payload_path).is_err() {
        return Err(CrudError::new(
            "INTEGRITY_ERROR",
            format!("INTEGRITY_ERROR: tombstone payload missing for '{tombstone_id}'"),
        ));
    }
    let (actual_hash, _) = compute_payload_blake3(&payload_path)?;
    if actual_hash != entry.blake3_hash {
        return Err(CrudError::new(
            "INTEGRITY_ERROR",
            format!(
                "INTEGRITY_ERROR: BLAKE3 mismatch for '{tombstone_id}' (expected {}, got {})",
                entry.blake3_hash, actual_hash
            ),
        ));
    }

    if fs::symlink_metadata(&dest_abs).is_ok() {
        return Err(CrudError::new(
            "ALREADY_EXISTS",
            format!("ALREADY_EXISTS: cannot restore '{clean_rel}' because target already exists"),
        ));
    }

    if let Some(parent) = dest_abs.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| CrudError::new("IO_ERROR", format!("create parent dir for restore failed: {e}")))?;
    }
    fs::rename(&payload_path, &dest_abs)
        .map_err(|e| CrudError::new("IO_ERROR", format!("atomic restore rename failed: {e}")))?;
    if let Some(parent) = dest_abs.parent()
        && parent.starts_with(&canon_root)
    {
        fsync_dir_strict(parent)?;
    }

    let _ = fs::remove_file(tomb_dir.join("manifest.json"));
    let _ = fs::remove_dir(&tomb_dir);
    let _ = fsync_dir_strict(&trash_root);

    Ok(CrudRestoreResult {
        tombstone_id: entry.tombstone_id,
        restored_rel_path: clean_rel,
        kind: entry.kind,
        blake3_hash: actual_hash,
    })
}

pub fn crud_list_trash(workspace_root: &Path) -> Result<Vec<TrashEntry>, CrudError> {
    let canon_root = fs::canonicalize(workspace_root)
        .map_err(|e| CrudError::policy(format!("POLICY_BLOCKED: invalid workspace root: {e}")))?;
    if !canon_root.is_dir() || is_unbounded_workspace_root(&canon_root) {
        return Err(CrudError::policy("POLICY_BLOCKED: unbounded workspace root"));
    }
    let _crud_lock = acquire_crud_flock(&canon_root)?;
    let trash_root = canon_root.join(".wright").join("trash");
    if !trash_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    let rd = fs::read_dir(&trash_root)
        .map_err(|e| CrudError::new("IO_ERROR", format!("read trash dir failed: {e}")))?;
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir()
            && let Ok(te) = parse_trash_manifest(&p)
        {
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
