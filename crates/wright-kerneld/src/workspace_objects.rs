//! Unified local workspace object model (P0-1): notes, tasks, projects,
//! wiki links, backlinks, tags, comments, search, and integrity-checked export/import.
//!
//! Storage lives in `<workspace>/.wright/workspace_objects.db` (SQLite, WAL,
//! `synchronous=FULL`) and is explicitly provisioned by the operator through
//! `workspace_provision`; runtime RPCs fail closed until the store exists.
//!
//! Security invariants:
//! * The `.wright` dirfd is opened with `open_wright_dir_verified` (`O_NOFOLLOW`).
//! * The database file must be a regular user-owned file with mode `0600`;
//!   sidecar WAL/SHM/journal files are verified and tightened to `0600`.
//! * SQLite runs defensively (defensive mode, triggers disabled,
//!   `trusted_schema=OFF`, `cell_size_check=ON`) against an allowlisted schema,
//!   so a planted database cannot execute its own schema objects.
//! * Restore a store together with its sidecars: SQLite replays a pre-existing
//!   `-wal` and this store has no external anchor for that case.
//! * File links and export/import paths are confined to the workspace root and
//!   reject traversal, symlinks, and protected/secret components.
//! * Export writes a BLAKE3 integrity manifest; import verifies every listed
//!   file before applying a single transactional, conflict-checked merge.

use crate::creative_suite::{
    parse_json, timestamp_ms, verify_workspace_root, CreativeError, Json,
};
use crate::vcs::{blake3_hex, open_wright_dir_verified, VcsError};
use crate::workspace_scan::resolve_confined_existing_or_target;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

// ============================================================================
// Bounds and ABI constants
// ============================================================================

const DB_FILE: &str = "workspace_objects.db";
const SCHEMA_VERSION: u32 = 1;
const EXPORT_FORMAT: &str = "wright-workspace-objects-export";
const OBJECTS_FORMAT: &str = "wright-workspace-objects";
const OBJECTS_REL: &str = "data/objects.json";

const MAX_OBJECTS: usize = 10_000;
const MAX_TITLE_BYTES: usize = 256;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_PROPERTIES_BYTES: usize = 16 * 1024;
const MAX_JSON_DEPTH: usize = 32;
const MAX_TAGS_PER_OBJECT: usize = 32;
const MAX_TAG_BYTES: usize = 64;
const MAX_LINKS_PER_OBJECT: usize = 256;
const MAX_TARGET_BYTES: usize = 1024;
const MAX_OBJECT_TARGET_BYTES: usize = 256;
const MAX_URL_BYTES: usize = 2048;
const MAX_LABEL_BYTES: usize = 128;
const MAX_ASSIGNEE_BYTES: usize = 128;
const MAX_COMMENT_BYTES: usize = 8192;
const MAX_COMMENTS_PER_OBJECT: usize = 1000;
const MAX_ID_BYTES: usize = 64;
const MAX_LINE: u32 = 10_000_000;
const MAX_LIST_LIMIT: u32 = 500;
const MAX_SEARCH_LIMIT: u32 = 100;
const MAX_SEARCH_TERMS: usize = 8;
const MAX_TERM_BYTES: usize = 128;
const MAX_IMPORT_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_SINGLE_EXPORT_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_EXPORT_ATTACHMENT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_EXPORT_TOTAL_ATTACHMENT_BYTES: u64 = 32 * 1024 * 1024;
const MAX_EXPORT_ATTACHMENTS: usize = 64;
const MAX_IMPORT_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const MAX_IMPORT_FILES: usize = 20_000;
const MAX_IMPORT_LINKS_PER_OBJECT: usize = MAX_LINKS_PER_OBJECT;
const PRIVATE_DIR_MODE: u32 = 0o700;
const PRIVATE_FILE_MODE: u32 = 0o600;
const NOFOLLOW_FLAGS: i32 = libc::O_NOFOLLOW | libc::O_CLOEXEC;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS objects (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    status TEXT NOT NULL,
    priority INTEGER NOT NULL,
    due_date TEXT,
    project_id TEXT,
    assignee TEXT,
    properties_json TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    archived INTEGER NOT NULL,
    archived_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_objects_kind ON objects(kind);
CREATE INDEX IF NOT EXISTS idx_objects_status ON objects(status);
CREATE INDEX IF NOT EXISTS idx_objects_project ON objects(project_id);
CREATE INDEX IF NOT EXISTS idx_objects_updated ON objects(updated_ms DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_objects_title_lower ON objects(lower(title));
CREATE TABLE IF NOT EXISTS tags (
    object_id TEXT NOT NULL REFERENCES objects(id) ON DELETE CASCADE,
    tag TEXT NOT NULL,
    PRIMARY KEY (object_id, tag)
);
CREATE INDEX IF NOT EXISTS idx_tags_tag ON tags(tag);
CREATE TABLE IF NOT EXISTS links (
    src_id TEXT NOT NULL REFERENCES objects(id) ON DELETE CASCADE,
    dst_kind TEXT NOT NULL,
    dst_target TEXT NOT NULL,
    line INTEGER NOT NULL DEFAULT 0,
    label TEXT,
    origin TEXT NOT NULL,
    PRIMARY KEY (src_id, dst_kind, dst_target, line, origin)
);
CREATE INDEX IF NOT EXISTS idx_links_dst ON links(dst_kind, dst_target);
CREATE TABLE IF NOT EXISTS comments (
    comment_id TEXT PRIMARY KEY,
    object_id TEXT NOT NULL REFERENCES objects(id) ON DELETE CASCADE,
    author TEXT NOT NULL,
    body TEXT NOT NULL,
    created_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_comments_object ON comments(object_id, created_ms, comment_id);
"#;

// ============================================================================
// Errors and public data types
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceObjectError {
    pub code: &'static str,
    pub message: String,
}

impl WorkspaceObjectError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for WorkspaceObjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for WorkspaceObjectError {}

type ObjResult<T> = Result<T, WorkspaceObjectError>;

fn policy_err(e: String) -> WorkspaceObjectError {
    match e.strip_prefix("POLICY_BLOCKED: ") {
        Some(rest) => WorkspaceObjectError::new("POLICY_BLOCKED", rest.to_string()),
        None => WorkspaceObjectError::new("POLICY_BLOCKED", e),
    }
}

fn invalid(message: impl Into<String>) -> WorkspaceObjectError {
    WorkspaceObjectError::new("INVALID_ARGUMENT", message)
}

fn map_creative(e: CreativeError) -> WorkspaceObjectError {
    WorkspaceObjectError {
        code: e.code,
        message: e.message,
    }
}

fn map_vcs(e: VcsError) -> WorkspaceObjectError {
    match e {
        VcsError::NotInitialized(_) => WorkspaceObjectError::new(
            "NOT_PROVISIONED",
            "workspace .wright store is not provisioned",
        ),
        VcsError::Integrity(message) => WorkspaceObjectError::new("INTEGRITY_ERROR", message),
        other => WorkspaceObjectError::new("IO_ERROR", format!("open .wright: {other}")),
    }
}

fn db_err(context: &str, e: rusqlite::Error) -> WorkspaceObjectError {
    WorkspaceObjectError::new(
        "IO_ERROR",
        format!("workspace objects store {context}: {e}"),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectLink {
    pub src_id: String,
    pub dst_kind: String,
    pub dst_target: String,
    pub line: u32,
    pub label: Option<String>,
    pub origin: String,
    pub resolved: bool,
    pub resolved_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceObject {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub status: String,
    pub priority: u8,
    pub due_date: Option<String>,
    pub project_id: Option<String>,
    pub assignee: Option<String>,
    pub properties_json: String,
    pub tags: Vec<String>,
    pub links: Vec<ObjectLink>,
    pub created_ms: u64,
    pub updated_ms: u64,
    pub revision: u64,
    pub archived: bool,
    pub archived_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectComment {
    pub comment_id: String,
    pub object_id: String,
    pub author: String,
    pub body: String,
    pub created_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectSummary {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub status: String,
    pub priority: u8,
    pub due_date: Option<String>,
    pub project_id: Option<String>,
    pub assignee: Option<String>,
    pub tags: Vec<String>,
    pub archived: bool,
    pub created_ms: u64,
    pub updated_ms: u64,
    pub revision: u64,
    pub body_bytes: u64,
    pub link_count: u64,
    pub comment_count: u64,
    pub snippet: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListQuery {
    pub kind: Option<String>,
    pub status: Option<String>,
    pub tag: Option<String>,
    pub project_id: Option<String>,
    pub include_archived: bool,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectListPage {
    pub total: u64,
    pub objects: Vec<ObjectSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backlink {
    pub src_id: String,
    pub src_kind: String,
    pub src_title: String,
    pub dst_kind: String,
    pub dst_target: String,
    pub line: u32,
    pub label: Option<String>,
    pub origin: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BacklinksResult {
    pub object_id: String,
    pub title: String,
    pub incoming: Vec<Backlink>,
    pub outgoing: Vec<ObjectLink>,
    pub broken: Vec<ObjectLink>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceObjectsStatus {
    pub schema_version: u32,
    pub workspace_id: String,
    pub object_count: u64,
    pub active_count: u64,
    pub archived_count: u64,
    pub counts_by_kind: BTreeMap<String, u64>,
    pub tag_count: u64,
    pub link_count: u64,
    pub comment_count: u64,
    pub broken_link_count: u64,
    pub broken_links: Vec<ObjectLink>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateObjectInput {
    pub id: Option<String>,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub status: Option<String>,
    pub priority: Option<u8>,
    pub due_date: Option<String>,
    pub project_id: Option<String>,
    pub assignee: Option<String>,
    pub properties_json: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateObjectInput {
    pub id: String,
    pub title: Option<String>,
    pub body: Option<String>,
    pub status: Option<String>,
    pub priority: Option<u8>,
    pub due_date: Option<String>,
    pub project_id: Option<String>,
    pub assignee: Option<String>,
    pub properties_json: Option<String>,
    pub tags: Option<Vec<String>>,
    pub expected_revision: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportReport {
    pub export_dir: String,
    pub object_count: usize,
    pub markdown_files: usize,
    pub attachment_count: usize,
    pub link_count: usize,
    pub objects_blake3: String,
    pub manifest_blake3: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportReport {
    pub import_dir: String,
    pub source_objects: usize,
    pub imported_count: usize,
    pub overwritten_count: usize,
    pub skipped_count: usize,
    pub object_count: u64,
    pub tag_count: u64,
    pub link_count: u64,
    pub comment_count: u64,
    pub links_expected: usize,
    pub links_preserved: usize,
    pub link_preservation_pct: String,
    pub markdown_files_verified: usize,
    pub attachments_verified: usize,
}

// ============================================================================
// Safe store open / provisioning
// ============================================================================

fn current_uid() -> u32 {
    // SAFETY: geteuid is a thread-safe libc query with no pointers.
    unsafe { libc::geteuid() }
}

fn now_ms() -> ObjResult<u64> {
    timestamp_ms().map_err(map_creative)
}

fn u64_to_i64(v: u64, ctx: &str) -> ObjResult<i64> {
    i64::try_from(v).map_err(|_| invalid(format!("{ctx} exceeds i64 range")))
}

struct Store {
    root: PathBuf,
    wright_path: PathBuf,
    _wright_dir: File,
    conn: Connection,
}

fn verify_db_file_meta(md: &fs::Metadata, path: &Path) -> ObjResult<()> {
    if !md.file_type().is_file()
        || md.file_type().is_symlink()
        || md.uid() != current_uid()
        || md.nlink() != 1
        || md.mode() & 0o077 != 0
    {
        return Err(WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            format!("unsafe workspace objects db metadata: {}", path.display()),
        ));
    }
    Ok(())
}

/// Verifies sidecar files before SQLite opens the store: a hardlinked or
/// group/world-writable `-wal` can inject pages into the database during WAL
/// replay, before any post-open tightening happens.
fn verify_sidecars(wright_path: &Path) -> ObjResult<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let p = wright_path.join(format!("{DB_FILE}{suffix}"));
        match fs::symlink_metadata(&p) {
            Ok(md) => {
                if md.file_type().is_symlink()
                    || !md.is_file()
                    || md.uid() != current_uid()
                    || md.nlink() != 1
                    || md.mode() & 0o022 != 0
                {
                    return Err(WorkspaceObjectError::new(
                        "INTEGRITY_ERROR",
                        format!("unsafe workspace objects sidecar: {}", p.display()),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(WorkspaceObjectError::new(
                    "IO_ERROR",
                    format!("stat {}: {e}", p.display()),
                ))
            }
        }
    }
    Ok(())
}

fn tighten_sidecars(wright_path: &Path) -> ObjResult<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let p = wright_path.join(format!("{DB_FILE}{suffix}"));
        match fs::symlink_metadata(&p) {
            Ok(md) => {
                if md.file_type().is_symlink()
                    || !md.is_file()
                    || md.uid() != current_uid()
                    || md.nlink() != 1
                {
                    return Err(WorkspaceObjectError::new(
                        "INTEGRITY_ERROR",
                        format!("unsafe workspace objects sidecar: {}", p.display()),
                    ));
                }
                if md.mode() & 0o077 != 0 {
                    fs::set_permissions(&p, fs::Permissions::from_mode(PRIVATE_FILE_MODE)).map_err(
                        |e| {
                            WorkspaceObjectError::new(
                                "IO_ERROR",
                                format!("chmod {}: {e}", p.display()),
                            )
                        },
                    )?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(WorkspaceObjectError::new(
                    "IO_ERROR",
                    format!("stat {}: {e}", p.display()),
                ))
            }
        }
    }
    Ok(())
}

fn ensure_schema(conn: &Connection) -> ObjResult<()> {
    conn.execute_batch(SCHEMA_SQL)
        .map_err(|e| db_err("schema", e))?;
    let existing: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key='schema_version'", [], |r| {
            r.get(0)
        })
        .optional()
        .map_err(|e| db_err("read schema", e))?;
    match existing.as_deref() {
        Some(v) if v != SCHEMA_VERSION.to_string() => {
            return Err(WorkspaceObjectError::new(
                "INTEGRITY_ERROR",
                format!("unsupported workspace objects schema version '{v}'"),
            ))
        }
        Some(_) => {}
        None => {
            conn.execute(
                "INSERT INTO meta(key, value) VALUES('schema_version', ?1)",
                params![SCHEMA_VERSION.to_string()],
            )
            .map_err(|e| db_err("init schema", e))?;
        }
    }
    let ws_id: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key='workspace_id'", [], |r| {
            r.get(0)
        })
        .optional()
        .map_err(|e| db_err("read workspace_id", e))?;
    if ws_id.filter(|s| !s.is_empty()).is_none() {
        conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES('workspace_id', ?1)",
            params![random_hex_16()],
        )
        .map_err(|e| db_err("init workspace_id", e))?;
    }
    Ok(())
}

fn verify_schema(conn: &Connection) -> ObjResult<()> {
    let has_meta: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| db_err("inspect schema", e))?;
    let has_objects: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='objects'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| db_err("inspect schema", e))?;
    if has_meta.is_none() || has_objects.is_none() {
        return Err(WorkspaceObjectError::new(
            "NOT_PROVISIONED",
            "workspace objects store is not initialized; run workspace_provision first",
        ));
    }
    let version: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key='schema_version'", [], |r| {
            r.get(0)
        })
        .optional()
        .map_err(|e| db_err("read schema", e))?;
    match version.as_deref() {
        Some(v) if v == SCHEMA_VERSION.to_string() => {}
        Some(v) => {
            return Err(WorkspaceObjectError::new(
                "INTEGRITY_ERROR",
                format!("unsupported workspace objects schema version '{v}'"),
            ))
        }
        None => {
            return Err(WorkspaceObjectError::new(
                "INTEGRITY_ERROR",
                "workspace objects schema_version metadata is missing",
            ))
        }
    }
    let ws_id: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key='workspace_id'", [], |r| {
            r.get(0)
        })
        .optional()
        .map_err(|e| db_err("read workspace_id", e))?;
    if ws_id.filter(|s| !s.is_empty()).is_none() {
        return Err(WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            "workspace objects workspace_id metadata is missing",
        ));
    }
    Ok(())
}

const EXPECTED_SCHEMA_OBJECTS: &[&str] = &[
    "meta",
    "objects",
    "tags",
    "links",
    "comments",
    "idx_objects_kind",
    "idx_objects_status",
    "idx_objects_project",
    "idx_objects_updated",
    "idx_objects_title_lower",
    "idx_tags_tag",
    "idx_links_dst",
    "idx_comments_object",
];

/// Rejects any schema object that this engine did not create (views, triggers,
/// virtual tables, shadow tables) before a single statement executes against a
/// pre-existing database file.
fn verify_schema_objects(conn: &Connection) -> ObjResult<()> {
    let mut stmt = conn
        .prepare(
            "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name ASC",
        )
        .map_err(|e| db_err("inspect schema objects", e))?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| db_err("query schema objects", e))?;
    for row in rows {
        let (kind, name) = row.map_err(|e| db_err("read schema object", e))?;
        if !matches!(kind.as_str(), "table" | "index")
            || !EXPECTED_SCHEMA_OBJECTS.contains(&name.as_str())
        {
            return Err(WorkspaceObjectError::new(
                "INTEGRITY_ERROR",
                format!("unexpected schema object '{kind} {name}' in workspace objects store"),
            ));
        }
    }
    Ok(())
}

fn open_store(workspace_root: &Path, provision: bool) -> ObjResult<Store> {
    let root = verify_workspace_root(workspace_root).map_err(map_creative)?;
    let dir = open_wright_dir_verified(&root, provision).map_err(map_vcs)?;
    let dir_meta = dir.metadata().map_err(|e| {
        WorkspaceObjectError::new("IO_ERROR", format!("stat .wright directory: {e}"))
    })?;
    if !dir_meta.is_dir() || dir_meta.uid() != current_uid() || dir_meta.mode() & 0o022 != 0 {
        return Err(WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            "unsafe .wright directory: group/world writable or foreign owner",
        ));
    }
    let wright_path = root.join(".wright");
    let db_path = wright_path.join(DB_FILE);
    let db_via_fd = PathBuf::from(format!(
        "/proc/self/fd/{}/{}",
        dir.as_raw_fd(),
        DB_FILE
    ));
    verify_sidecars(&wright_path)?;
    let pre_meta = match fs::symlink_metadata(&db_via_fd) {
        Ok(md) => {
            verify_db_file_meta(&md, &db_path)?;
            md
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !provision {
                return Err(WorkspaceObjectError::new(
                    "NOT_PROVISIONED",
                    "workspace objects store is not provisioned; run workspace_provision first",
                ));
            }
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(PRIVATE_FILE_MODE)
                .custom_flags(NOFOLLOW_FLAGS)
                .open(&db_via_fd)
                .map_err(|e| {
                    WorkspaceObjectError::new(
                        "IO_ERROR",
                        format!("create workspace objects db: {e}"),
                    )
                })?;
            f.sync_all().map_err(|e| {
                WorkspaceObjectError::new("IO_ERROR", format!("sync workspace objects db: {e}"))
            })?;
            drop(f);
            let md = fs::symlink_metadata(&db_via_fd).map_err(|e| {
                WorkspaceObjectError::new(
                    "IO_ERROR",
                    format!("stat workspace objects db: {e}"),
                )
            })?;
            verify_db_file_meta(&md, &db_path)?;
            md
        }
        Err(e) => {
            return Err(WorkspaceObjectError::new(
                "IO_ERROR",
                format!("stat workspace objects db: {e}"),
            ))
        }
    };
    // NOTE: SQLITE_OPEN_NOFOLLOW cannot be combined with the /proc/self/fd
    // path because that path itself contains a magic symlink. The dirfd pins
    // the directory object, and the pre/post dev+ino comparison below rejects
    // a final-component swap that persists across the open.
    let conn = Connection::open_with_flags(
        &db_via_fd,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| db_err("open", e))?;
    let post_meta = fs::symlink_metadata(&db_via_fd).map_err(|e| {
        WorkspaceObjectError::new("IO_ERROR", format!("post-open stat workspace objects db: {e}"))
    })?;
    if pre_meta.dev() != post_meta.dev() || pre_meta.ino() != post_meta.ino() {
        return Err(WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            "workspace objects db changed while opening",
        ));
    }
    conn.busy_timeout(Duration::from_millis(5000))
        .map_err(|e| db_err("busy_timeout", e))?;
    conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(|e| db_err("defensive config", e))?;
    conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)
        .map_err(|e| db_err("trigger config", e))?;
    conn.execute_batch(
        "PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA cell_size_check=ON;",
    )
    .map_err(|e| db_err("pragma", e))?;
    verify_schema_objects(&conn)?;
    let _journal_mode: String = conn
        .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
        .map_err(|e| db_err("journal_mode", e))?;
    if provision {
        ensure_schema(&conn)?;
        let check: String = conn
            .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
            .map_err(|e| db_err("quick_check", e))?;
        if check != "ok" {
            return Err(WorkspaceObjectError::new(
                "INTEGRITY_ERROR",
                format!("workspace objects store failed quick_check: {check}"),
            ));
        }
    } else {
        verify_schema(&conn)?;
    }
    tighten_sidecars(&wright_path)?;
    Ok(Store {
        root,
        wright_path,
        _wright_dir: dir,
        conn,
    })
}

fn with_tx<T>(store: &Store, f: impl FnOnce(&Connection) -> ObjResult<T>) -> ObjResult<T> {
    // Acquire the write lock up front: a deferred transaction that upgrades
    // from read to write fails immediately with SQLITE_BUSY instead of
    // honoring busy_timeout.
    store
        .conn
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|e| db_err("begin", e))?;
    match f(&store.conn) {
        Ok(out) => {
            store
                .conn
                .execute_batch("COMMIT")
                .map_err(|e| db_err("commit", e))?;
            tighten_sidecars(&store.wright_path)?;
            Ok(out)
        }
        Err(e) => {
            let _ = store.conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// Explicit operator provisioning entrypoint; idempotent and fail-closed.
pub fn provision_workspace_objects_store(workspace_root: &Path) -> ObjResult<()> {
    let store = open_store(workspace_root, true)?;
    // Ensure WAL/SHM files exist and are private before returning.
    let _: (u64,) = store
        .conn
        .query_row("SELECT COUNT(*) FROM objects", [], |r| {
            Ok((r.get::<_, i64>(0)? as u64,))
        })
        .map_err(|e| db_err("count", e))?;
    tighten_sidecars(&store.wright_path)?;
    Ok(())
}

fn random_hex_16() -> String {
    let mut bytes = [0u8; 16];
    let filled = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok();
    if !filled {
        let seed = format!(
            "{}:{}:{}",
            std::process::id(),
            timestamp_ms().unwrap_or(0),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let h = blake3_hex(seed.as_bytes());
        bytes.copy_from_slice(&hex_decode_32(&h)[..16]);
    }
    encode_hex(&bytes)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_32(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        let hi = (bytes[i * 2] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16).unwrap_or(0) as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

fn meta_value(conn: &Connection, key: &str) -> ObjResult<Option<String>> {
    conn.query_row("SELECT value FROM meta WHERE key=?1", params![key], |r| {
        r.get(0)
    })
    .optional()
    .map_err(|e| db_err("read meta", e))
}

// ============================================================================
// Validation and canonicalization
// ============================================================================

fn validate_kind(kind: &str) -> ObjResult<()> {
    match kind {
        "note" | "task" | "project" => Ok(()),
        _ => Err(invalid("kind must be one of note|task|project")),
    }
}

fn default_status(kind: &str) -> &'static str {
    match kind {
        "note" => "active",
        "task" => "todo",
        "project" => "active",
        _ => "active",
    }
}

fn normalize_status(kind: &str, status: &str) -> ObjResult<String> {
    let status = status.trim();
    let allowed: &[&str] = match kind {
        "note" => &["active", "draft", "published"],
        "task" => &["todo", "in_progress", "blocked", "done", "cancelled"],
        "project" => &["active", "on_hold", "completed", "cancelled"],
        _ => &[],
    };
    if allowed.contains(&status) {
        Ok(status.to_string())
    } else {
        Err(invalid(format!(
            "invalid status '{status}' for kind '{kind}'"
        )))
    }
}

fn normalize_title(raw: &str) -> ObjResult<String> {
    let title = raw.trim();
    if title.is_empty()
        || title.len() > MAX_TITLE_BYTES
        || title.chars().any(char::is_control)
    {
        return Err(invalid(format!(
            "title must be 1..={MAX_TITLE_BYTES} bytes without control characters"
        )));
    }
    Ok(title.to_string())
}

fn validate_body(body: &str) -> ObjResult<()> {
    if body.len() > MAX_BODY_BYTES {
        return Err(WorkspaceObjectError::new(
            "LIMIT_EXCEEDED",
            format!("body exceeds {MAX_BODY_BYTES} bytes"),
        ));
    }
    if body.contains('\0') {
        return Err(invalid("body must not contain NUL bytes"));
    }
    Ok(())
}

fn validate_priority(priority: u8) -> ObjResult<()> {
    if priority > 5 {
        return Err(invalid("priority must be 0..=5"));
    }
    Ok(())
}

fn normalize_due_date(raw: &str) -> ObjResult<String> {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return Err(invalid("due_date must be YYYY-MM-DD"));
    }
    for (i, byte) in b.iter().enumerate() {
        if i == 4 || i == 7 {
            continue;
        }
        if !byte.is_ascii_digit() {
            return Err(invalid("due_date must be YYYY-MM-DD"));
        }
    }
    let year: u32 = s[0..4].parse().map_err(|_| invalid("invalid due_date year"))?;
    let month: u32 = s[5..7].parse().map_err(|_| invalid("invalid due_date month"))?;
    let day: u32 = s[8..10].parse().map_err(|_| invalid("invalid due_date day"))?;
    if year == 0 || !(1..=12).contains(&month) {
        return Err(invalid("due_date month/year out of range"));
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    };
    if day < 1 || day > max_day {
        return Err(invalid("due_date day out of range"));
    }
    Ok(s.to_string())
}

fn normalize_assignee(raw: &str) -> ObjResult<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_ASSIGNEE_BYTES || s.chars().any(char::is_control) {
        return Err(invalid(format!(
            "assignee must be 1..={MAX_ASSIGNEE_BYTES} bytes without control characters"
        )));
    }
    Ok(s.to_string())
}

fn validate_object_id(id: &str) -> ObjResult<()> {
    let bytes = id.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_ID_BYTES
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(invalid(format!(
            "object id must be 1..={MAX_ID_BYTES} chars matching [A-Za-z0-9][A-Za-z0-9_-]*"
        )));
    }
    Ok(())
}

fn normalize_tag(raw: &str) -> ObjResult<String> {
    let trimmed = raw.trim().trim_start_matches('#').to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed.len() > MAX_TAG_BYTES
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains("..")
        || trimmed.contains("//")
    {
        return Err(invalid(format!(
            "tag must be 1..={MAX_TAG_BYTES} chars of [a-z0-9._/:-]"
        )));
    }
    if !trimmed.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':')
    }) {
        return Err(invalid(format!(
            "tag '{raw}' contains unsupported characters"
        )));
    }
    Ok(trimmed)
}

fn normalize_tags(raw: &[String]) -> ObjResult<Vec<String>> {
    if raw.len() > MAX_TAGS_PER_OBJECT * 2 {
        return Err(WorkspaceObjectError::new(
            "LIMIT_EXCEEDED",
            format!("at most {MAX_TAGS_PER_OBJECT} tags per object"),
        ));
    }
    let mut set = BTreeSet::new();
    for tag in raw {
        set.insert(normalize_tag(tag)?);
        if set.len() > MAX_TAGS_PER_OBJECT {
            return Err(WorkspaceObjectError::new(
                "LIMIT_EXCEEDED",
                format!("at most {MAX_TAGS_PER_OBJECT} tags per object"),
            ));
        }
    }
    Ok(set.into_iter().collect())
}

fn canonical_json_string(value: &Json) -> ObjResult<String> {
    let mut out = String::new();
    write_canonical_json(value, 0, &mut out)?;
    Ok(out)
}

fn write_canonical_json(value: &Json, depth: usize, out: &mut String) -> ObjResult<()> {
    if depth > MAX_JSON_DEPTH {
        return Err(WorkspaceObjectError::new(
            "LIMIT_EXCEEDED",
            format!("JSON nesting exceeds depth {MAX_JSON_DEPTH}"),
        ));
    }
    if out.len() > MAX_PROPERTIES_BYTES {
        return Err(WorkspaceObjectError::new(
            "LIMIT_EXCEEDED",
            format!("canonical properties exceed {MAX_PROPERTIES_BYTES} bytes"),
        ));
    }
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Int(n) => out.push_str(&n.to_string()),
        Json::Uint(n) => out.push_str(&n.to_string()),
        Json::Float(f) => {
            if !f.is_finite() {
                return Err(invalid("JSON numbers must be finite"));
            }
            out.push_str(&Json::Float(*f).stringify());
        }
        Json::Str(s) => out.push_str(&Json::Str(s.clone()).stringify()),
        Json::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_json(item, depth + 1, out)?;
            }
            out.push(']');
        }
        Json::Object(fields) => {
            let mut sorted: Vec<&(String, Json)> = fields.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            for pair in sorted.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(invalid(format!(
                        "JSON object contains duplicate key '{}'",
                        pair[0].0
                    )));
                }
            }
            out.push('{');
            for (i, (key, val)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Json::Str(key.clone()).stringify());
                out.push(':');
                write_canonical_json(val, depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn canonical_properties(raw: &str) -> ObjResult<String> {
    if raw.len() > MAX_PROPERTIES_BYTES {
        return Err(WorkspaceObjectError::new(
            "LIMIT_EXCEEDED",
            format!("properties_json exceeds {MAX_PROPERTIES_BYTES} bytes"),
        ));
    }
    let parsed = parse_json(raw).map_err(map_creative)?;
    if !matches!(parsed, Json::Object(_)) {
        return Err(invalid("properties_json must be a JSON object"));
    }
    let canon = canonical_json_string(&parsed)?;
    if canon.len() > MAX_PROPERTIES_BYTES {
        return Err(WorkspaceObjectError::new(
            "LIMIT_EXCEEDED",
            format!("canonical properties exceed {MAX_PROPERTIES_BYTES} bytes"),
        ));
    }
    Ok(canon)
}

fn normalize_label(raw: &str) -> ObjResult<Option<String>> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(None);
    }
    if s.len() > MAX_LABEL_BYTES || s.chars().any(char::is_control) {
        return Err(invalid(format!(
            "link label must be 1..={MAX_LABEL_BYTES} bytes without control characters"
        )));
    }
    Ok(Some(s.to_string()))
}

fn rel_first_component_internal(rel: &str) -> bool {
    matches!(rel.split('/').next(), Some(".wright") | Some(".git"))
}

fn normalize_file_link_target(root: &Path, raw: &str) -> ObjResult<String> {
    let (rel, full) = resolve_confined_existing_or_target(root, raw)
        .map_err(policy_err)?;
    if rel.is_empty() || rel == "." || rel_first_component_internal(&rel) {
        return Err(WorkspaceObjectError::new(
            "POLICY_BLOCKED",
            format!("file link targets protected or empty path: {raw}"),
        ));
    }
    for comp in Path::new(&rel).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s == ".wright"
                    || s == ".git"
                    || crate::vcs::is_protected_workspace_component(&s)
                {
                    return Err(WorkspaceObjectError::new(
                        "POLICY_BLOCKED",
                        format!("file link targets protected path: {raw}"),
                    ));
                }
            }
            _ => {
                return Err(WorkspaceObjectError::new(
                    "POLICY_BLOCKED",
                    format!("unsafe file link path: {raw}"),
                ))
            }
        }
    }
    if let Ok(md) = fs::symlink_metadata(&full) {
        if md.file_type().is_symlink() {
            return Err(WorkspaceObjectError::new(
                "POLICY_BLOCKED",
                format!("file link target is a symlink: {raw}"),
            ));
        }
        if md.is_dir() {
            return Err(invalid(format!("file link target is a directory: {raw}")));
        }
        if !md.is_file() {
            return Err(WorkspaceObjectError::new(
                "POLICY_BLOCKED",
                format!("file link target is not a regular file: {raw}"),
            ));
        }
    }
    Ok(rel)
}

fn validate_link_fields(
    root: &Path,
    dst_kind: &str,
    dst_target: &str,
    line: u32,
    label: Option<&str>,
    origin: &str,
) -> ObjResult<(String, String, u32, Option<String>, String)> {
    if origin != "body" && origin != "explicit" {
        return Err(invalid("link origin must be body|explicit"));
    }
    if line > MAX_LINE {
        return Err(invalid(format!("link line must be 0..={MAX_LINE}")));
    }
    if dst_target.len() > MAX_TARGET_BYTES
        || dst_target.trim().is_empty()
        || dst_target
            .chars()
            .any(|c| c == '\0' || (c.is_control() && c != '\t'))
    {
        return Err(invalid("link target is empty, too long, or contains control characters"));
    }
    let raw_target = dst_target.trim();
    if raw_target.len() > MAX_TARGET_BYTES {
        return Err(invalid("link target exceeds length bound"));
    }
    let label_clean = match label {
        Some(l) => normalize_label(l)?,
        None => None,
    };
    let (kind, target) = match dst_kind {
        "object" => {
            if raw_target.len() > MAX_OBJECT_TARGET_BYTES {
                return Err(invalid(format!(
                    "object link target exceeds {MAX_OBJECT_TARGET_BYTES} bytes"
                )));
            }
            ("object".to_string(), raw_target.to_string())
        }
        "file" => (
            "file".to_string(),
            normalize_file_link_target(root, raw_target)?,
        ),
        "url" => {
            if raw_target.len() > MAX_URL_BYTES {
                return Err(invalid(format!("url exceeds {MAX_URL_BYTES} bytes")));
            }
            if !(raw_target.starts_with("https://") || raw_target.starts_with("http://")) {
                return Err(invalid("url link must start with http:// or https://"));
            }
            if raw_target.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(invalid("url link must not contain whitespace or control chars"));
            }
            let rest = raw_target
                .split_once("://")
                .map(|(_, r)| r)
                .unwrap_or("");
            let host = rest.split(['/', '?', '#']).next().unwrap_or("");
            if host.is_empty()
                || host == "."
                || host == ".."
                || !host.chars().any(|c| c.is_ascii_alphanumeric())
            {
                return Err(invalid("url link must include a valid host"));
            }
            ("url".to_string(), raw_target.to_string())
        }
        _ => return Err(invalid("dst_kind must be one of object|file|url")),
    };
    Ok((kind, target, line, label_clean, origin.to_string()))
}

// ============================================================================
// Wiki-link extraction and resolution
// ============================================================================

fn parse_wiki_links(body: &str) -> ObjResult<Vec<(String, Option<String>)>> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(pos) = body[cursor..].find("[[") {
        let open = cursor + pos;
        let start = open + 2;
        let Some(end_rel) = body[start..].find("]]") else {
            break;
        };
        let end = start + end_rel;
        let inner = &body[start..end];
        if !inner.contains('\n') && !inner.contains('\r') && inner.len() <= 400 {
            let (target_raw, label_raw) = match inner.split_once('|') {
                Some((t, l)) => (t, Some(l)),
                None => (inner, None),
            };
            let target = target_raw.trim();
            if !target.is_empty() {
                let label = label_raw
                    .map(|l| l.trim())
                    .filter(|l| !l.is_empty())
                    .map(|l| l.to_string());
                out.push((target.to_string(), label));
            }
        }
        if out.len() > MAX_LINKS_PER_OBJECT {
            return Err(WorkspaceObjectError::new(
                "LIMIT_EXCEEDED",
                format!("object exceeds {MAX_LINKS_PER_OBJECT} wiki links"),
            ));
        }
        cursor = end + 2;
    }
    Ok(out)
}

fn body_wiki_links(root: &Path, src_id: &str, body: &str) -> ObjResult<Vec<ObjectLink>> {
    let parsed = parse_wiki_links(body)?;
    let mut seen: BTreeSet<(String, String, u32, String)> = BTreeSet::new();
    let mut links = Vec::new();
    for (target, label) in parsed {
        let (dst_kind, dst_target, line, label_clean, origin) =
            validate_link_fields(root, "object", &target, 0, label.as_deref(), "body")?;
        let key = (dst_kind.clone(), dst_target.clone(), line, origin.clone());
        if seen.insert(key) {
            links.push(ObjectLink {
                src_id: src_id.to_string(),
                dst_kind,
                dst_target,
                line,
                label: label_clean,
                origin,
                resolved: false,
                resolved_id: None,
            });
        }
    }
    if links.len() > MAX_LINKS_PER_OBJECT {
        return Err(WorkspaceObjectError::new(
            "LIMIT_EXCEEDED",
            format!("object exceeds {MAX_LINKS_PER_OBJECT} links"),
        ));
    }
    Ok(links)
}

fn resolve_object_link(conn: &Connection, target: &str) -> ObjResult<Option<String>> {
    let by_id: Option<String> = conn
        .query_row("SELECT id FROM objects WHERE id=?1", params![target], |r| {
            r.get(0)
        })
        .optional()
        .map_err(|e| db_err("resolve link id", e))?;
    if by_id.is_some() {
        return Ok(by_id);
    }
    conn.query_row(
        "SELECT id FROM objects WHERE lower(title)=lower(?1) ORDER BY id ASC LIMIT 1",
        params![target],
        |r| r.get(0),
    )
    .optional()
    .map_err(|e| db_err("resolve link title", e))
}

fn file_link_resolves(root: &Path, target: &str) -> bool {
    match resolve_confined_existing_or_target(root, target) {
        Ok((rel, full)) => {
            if rel.is_empty() || rel_first_component_internal(&rel) {
                return false;
            }
            for comp in Path::new(&rel).components() {
                if let Component::Normal(seg) = comp {
                    let s = seg.to_string_lossy();
                    if s == ".wright"
                        || s == ".git"
                        || crate::vcs::is_protected_workspace_component(&s)
                    {
                        return false;
                    }
                }
            }
            fs::symlink_metadata(&full)
                .map(|md| md.file_type().is_file() && !md.file_type().is_symlink())
                .unwrap_or(false)
        }
        Err(_) => false,
    }
}

fn resolve_links(conn: &Connection, root: &Path, links: &mut [ObjectLink]) -> ObjResult<()> {
    for link in links {
        match link.dst_kind.as_str() {
            "object" => {
                let resolved = resolve_object_link(conn, &link.dst_target)?;
                link.resolved = resolved.is_some();
                link.resolved_id = resolved;
            }
            "file" => {
                link.resolved = file_link_resolves(root, &link.dst_target);
                link.resolved_id = None;
            }
            "url" => {
                link.resolved = true;
                link.resolved_id = None;
            }
            _ => {
                link.resolved = false;
                link.resolved_id = None;
            }
        }
    }
    Ok(())
}

// ============================================================================
// SQLite row helpers
// ============================================================================

const OBJECT_COLUMNS: &str = "id, kind, title, body, status, priority, due_date, project_id, assignee, properties_json, created_ms, updated_ms, revision, archived, archived_ms";

fn base_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WorkspaceObject> {
    let priority: i64 = row.get(5)?;
    let created_ms: i64 = row.get(10)?;
    let updated_ms: i64 = row.get(11)?;
    let revision: i64 = row.get(12)?;
    let archived: i64 = row.get(13)?;
    let archived_ms: Option<i64> = row.get(14)?;
    Ok(WorkspaceObject {
        id: row.get(0)?,
        kind: row.get(1)?,
        title: row.get(2)?,
        body: row.get(3)?,
        status: row.get(4)?,
        priority: priority.clamp(0, 255) as u8,
        due_date: row.get(6)?,
        project_id: row.get(7)?,
        assignee: row.get(8)?,
        properties_json: row.get(9)?,
        tags: Vec::new(),
        links: Vec::new(),
        created_ms: created_ms.max(0) as u64,
        updated_ms: updated_ms.max(0) as u64,
        revision: revision.max(0) as u64,
        archived: archived != 0,
        archived_ms: archived_ms.map(|v| v.max(0) as u64),
    })
}

fn load_object_base(conn: &Connection, id: &str) -> ObjResult<Option<WorkspaceObject>> {
    let sql = format!("SELECT {OBJECT_COLUMNS} FROM objects WHERE id=?1");
    conn.query_row(&sql, params![id], base_from_row)
        .optional()
        .map_err(|e| db_err("load object", e))
}

fn require_object_base(conn: &Connection, id: &str) -> ObjResult<WorkspaceObject> {
    validate_object_id(id)?;
    load_object_base(conn, id)?.ok_or_else(|| {
        WorkspaceObjectError::new("NOT_FOUND", format!("workspace object '{id}' not found"))
    })
}

fn load_tags(conn: &Connection, id: &str) -> ObjResult<Vec<String>> {
    let mut stmt = conn
        .prepare("SELECT tag FROM tags WHERE object_id=?1 ORDER BY tag ASC")
        .map_err(|e| db_err("prepare tags", e))?;
    let rows = stmt
        .query_map(params![id], |r| r.get::<_, String>(0))
        .map_err(|e| db_err("query tags", e))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| db_err("read tag", e))?);
    }
    Ok(out)
}

fn load_links_raw(conn: &Connection, src_id: &str) -> ObjResult<Vec<ObjectLink>> {
    let mut stmt = conn
        .prepare(
            "SELECT dst_kind, dst_target, line, label, origin FROM links \
             WHERE src_id=?1 ORDER BY dst_kind ASC, dst_target ASC, line ASC, origin ASC",
        )
        .map_err(|e| db_err("prepare links", e))?;
    let rows = stmt
        .query_map(params![src_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, String>(4)?,
            ))
        })
        .map_err(|e| db_err("query links", e))?;
    let mut out = Vec::new();
    for row in rows {
        let (dst_kind, dst_target, line, label, origin) =
            row.map_err(|e| db_err("read link", e))?;
        out.push(ObjectLink {
            src_id: src_id.to_string(),
            dst_kind,
            dst_target,
            line: line.clamp(0, i64::from(u32::MAX)) as u32,
            label,
            origin,
            resolved: false,
            resolved_id: None,
        });
    }
    Ok(out)
}

fn load_object(store: &Store, id: &str) -> ObjResult<WorkspaceObject> {
    let mut obj = require_object_base(&store.conn, id)?;
    obj.tags = load_tags(&store.conn, id)?;
    let mut links = load_links_raw(&store.conn, id)?;
    resolve_links(&store.conn, &store.root, &mut links)?;
    obj.links = links;
    Ok(obj)
}

fn insert_object_row(conn: &Connection, obj: &WorkspaceObject) -> ObjResult<()> {
    conn.execute(
        "INSERT INTO objects (id, kind, title, body, status, priority, due_date, project_id, assignee, properties_json, created_ms, updated_ms, revision, archived, archived_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            obj.id,
            obj.kind,
            obj.title,
            obj.body,
            obj.status,
            i64::from(obj.priority),
            obj.due_date,
            obj.project_id,
            obj.assignee,
            obj.properties_json,
            u64_to_i64(obj.created_ms, "created_ms")?,
            u64_to_i64(obj.updated_ms, "updated_ms")?,
            u64_to_i64(obj.revision, "revision")?,
            if obj.archived { 1i64 } else { 0i64 },
            match obj.archived_ms {
                Some(v) => Some(u64_to_i64(v, "archived_ms")?),
                None => None,
            },
        ],
    )
    .map_err(|e| db_err("insert object", e))?;
    Ok(())
}

fn update_object_row_fields(conn: &Connection, obj: &WorkspaceObject) -> ObjResult<()> {
    conn.execute(
        "UPDATE objects SET kind=?2, title=?3, body=?4, status=?5, priority=?6, due_date=?7, project_id=?8, assignee=?9, properties_json=?10, updated_ms=?11, revision=?12, archived=?13, archived_ms=?14 WHERE id=?1",
        params![
            obj.id,
            obj.kind,
            obj.title,
            obj.body,
            obj.status,
            i64::from(obj.priority),
            obj.due_date,
            obj.project_id,
            obj.assignee,
            obj.properties_json,
            u64_to_i64(obj.updated_ms, "updated_ms")?,
            u64_to_i64(obj.revision, "revision")?,
            if obj.archived { 1i64 } else { 0i64 },
            match obj.archived_ms {
                Some(v) => Some(u64_to_i64(v, "archived_ms")?),
                None => None,
            },
        ],
    )
    .map_err(|e| db_err("update object", e))?;
    Ok(())
}

fn replace_tags(conn: &Connection, object_id: &str, tags: &[String]) -> ObjResult<()> {
    conn.execute("DELETE FROM tags WHERE object_id=?1", params![object_id])
        .map_err(|e| db_err("clear tags", e))?;
    for tag in tags {
        conn.execute(
            "INSERT OR IGNORE INTO tags(object_id, tag) VALUES(?1, ?2)",
            params![object_id, tag],
        )
        .map_err(|e| db_err("insert tag", e))?;
    }
    Ok(())
}

fn insert_link_row(conn: &Connection, link: &ObjectLink) -> ObjResult<()> {
    conn.execute(
        "INSERT OR IGNORE INTO links(src_id, dst_kind, dst_target, line, label, origin) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            link.src_id,
            link.dst_kind,
            link.dst_target,
            i64::from(link.line),
            link.label,
            link.origin
        ],
    )
    .map_err(|e| db_err("insert link", e))?;
    Ok(())
}

fn link_exists(
    conn: &Connection,
    src_id: &str,
    dst_kind: &str,
    dst_target: &str,
    line: u32,
    origin: &str,
) -> ObjResult<bool> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM links WHERE src_id=?1 AND dst_kind=?2 AND dst_target=?3 AND line=?4 AND origin=?5",
            params![src_id, dst_kind, dst_target, i64::from(line), origin],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| db_err("check link", e))?;
    Ok(found.is_some())
}

fn count_links(conn: &Connection, src_id: &str) -> ObjResult<u64> {
    conn.query_row(
        "SELECT COUNT(*) FROM links WHERE src_id=?1",
        params![src_id],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n.max(0) as u64)
    .map_err(|e| db_err("count links", e))
}

fn validate_project_ref(
    conn: &Connection,
    kind: &str,
    own_id: &str,
    project_id: Option<&str>,
) -> ObjResult<()> {
    let Some(pid) = project_id else {
        return Ok(());
    };
    if kind == "project" {
        return Err(invalid("project objects cannot have a parent project_id"));
    }
    if pid == own_id {
        return Err(invalid("object cannot reference itself as project_id"));
    }
    let target_kind: Option<String> = conn
        .query_row("SELECT kind FROM objects WHERE id=?1", params![pid], |r| {
            r.get(0)
        })
        .optional()
        .map_err(|e| db_err("resolve project_id", e))?;
    match target_kind.as_deref() {
        Some("project") => Ok(()),
        Some(_) => Err(invalid(format!(
            "project_id '{pid}' does not reference a project object"
        ))),
        None => Err(invalid(format!(
            "project_id '{pid}' does not reference an existing object"
        ))),
    }
}

fn generate_object_id(conn: &Connection, kind: &str, title: &str, body: &str) -> ObjResult<String> {
    let prefix = match kind {
        "note" => "note",
        "task" => "task",
        "project" => "project",
        _ => "obj",
    };
    let now = now_ms()?;
    let pid = std::process::id();
    for attempt in 0..32u64 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let seed = format!("{prefix}|{title}|{body}|{now}|{pid}|{seq}|{attempt}");
        let hash = blake3_hex(seed.as_bytes());
        let id = format!("{prefix}_{}", &hash[..16]);
        let exists: Option<String> = conn
            .query_row("SELECT id FROM objects WHERE id=?1", params![id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| db_err("check id", e))?;
        if exists.is_none() {
            return Ok(id);
        }
    }
    Err(WorkspaceObjectError::new(
        "CONFLICT",
        "failed to allocate a unique object id",
    ))
}

fn validate_expected_revision(expected: Option<u64>, current: u64) -> ObjResult<()> {
    if let Some(rev) = expected.filter(|rev| *rev != current) {
        return Err(WorkspaceObjectError::new(
            "CONFLICT",
            format!("revision mismatch: expected {rev}, current is {current}"),
        ));
    }
    Ok(())
}

// ============================================================================
// Public CRUD and link/comment operations
// ============================================================================

pub fn create_object(
    workspace_root: &Path,
    input: CreateObjectInput,
) -> ObjResult<WorkspaceObject> {
    let store = open_store(workspace_root, false)?;
    validate_kind(&input.kind)?;
    let title = normalize_title(&input.title)?;
    validate_body(&input.body)?;
    let status = match input.status.as_deref() {
        Some(s) => normalize_status(&input.kind, s)?,
        None => default_status(&input.kind).to_string(),
    };
    let priority = input.priority.unwrap_or(0);
    validate_priority(priority)?;
    let due_date = match input.due_date.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(normalize_due_date(raw)?),
        _ => None,
    };
    let project_id = match input.project_id.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let pid = raw.trim();
            validate_object_id(pid)?;
            Some(pid.to_string())
        }
        _ => None,
    };
    if input.kind == "project" && project_id.is_some() {
        return Err(invalid("project objects cannot have a parent project_id"));
    }
    let assignee = match input.assignee.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(normalize_assignee(raw)?),
        _ => None,
    };
    let properties_json = canonical_properties(input.properties_json.as_deref().unwrap_or("{}"))?;
    let tags = normalize_tags(&input.tags)?;
    let requested_id = match input.id {
        Some(id) => {
            validate_object_id(&id)?;
            Some(id)
        }
        None => None,
    };
    let root = store.root.clone();
    let id = with_tx(&store, |tx| {
        let count: i64 = tx
            .query_row("SELECT COUNT(*) FROM objects", [], |r| r.get(0))
            .map_err(|e| db_err("count objects", e))?;
        if count < 0 || count as usize >= MAX_OBJECTS {
            return Err(WorkspaceObjectError::new(
                "LIMIT_EXCEEDED",
                format!("workspace object limit {MAX_OBJECTS} reached"),
            ));
        }
        let id = match &requested_id {
            Some(id) => {
                let exists: Option<i64> = tx
                    .query_row("SELECT 1 FROM objects WHERE id=?1", params![id], |r| {
                        r.get(0)
                    })
                    .optional()
                    .map_err(|e| db_err("check id", e))?;
                if exists.is_some() {
                    return Err(WorkspaceObjectError::new(
                        "CONFLICT",
                        format!("workspace object '{id}' already exists"),
                    ));
                }
                id.clone()
            }
            None => generate_object_id(tx, &input.kind, &title, &input.body)?,
        };
        validate_project_ref(tx, &input.kind, &id, project_id.as_deref())?;
        let now = now_ms()?;
        let links = body_wiki_links(&root, &id, &input.body)?;
        let obj = WorkspaceObject {
            id: id.clone(),
            kind: input.kind.clone(),
            title,
            body: input.body.clone(),
            status,
            priority,
            due_date,
            project_id,
            assignee,
            properties_json,
            tags,
            links,
            created_ms: now,
            updated_ms: now,
            revision: 1,
            archived: false,
            archived_ms: None,
        };
        insert_object_row(tx, &obj)?;
        replace_tags(tx, &id, &obj.tags)?;
        for link in &obj.links {
            insert_link_row(tx, link)?;
        }
        Ok(id)
    })?;
    load_object(&store, &id)
}

pub fn update_object(
    workspace_root: &Path,
    input: UpdateObjectInput,
) -> ObjResult<WorkspaceObject> {
    let store = open_store(workspace_root, false)?;
    validate_object_id(&input.id)?;
    let root = store.root.clone();
    let id = input.id.clone();
    with_tx(&store, |tx| {
        let existing = require_object_base(tx, &id)?;
        validate_expected_revision(input.expected_revision, existing.revision)?;
        let title = match input.title.as_deref() {
            Some(raw) => normalize_title(raw)?,
            None => existing.title.clone(),
        };
        let body = match input.body.as_deref() {
            Some(raw) => {
                validate_body(raw)?;
                raw.to_string()
            }
            None => existing.body.clone(),
        };
        let status = match input.status.as_deref() {
            Some(raw) => normalize_status(&existing.kind, raw)?,
            None => existing.status.clone(),
        };
        let priority = input.priority.unwrap_or(existing.priority);
        validate_priority(priority)?;
        let due_date = match input.due_date.as_deref() {
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(normalize_due_date(t)?)
                }
            }
            None => existing.due_date.clone(),
        };
        let project_id = match input.project_id.as_deref() {
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() {
                    None
                } else {
                    validate_object_id(t)?;
                    Some(t.to_string())
                }
            }
            None => existing.project_id.clone(),
        };
        validate_project_ref(tx, &existing.kind, &id, project_id.as_deref())?;
        let assignee = match input.assignee.as_deref() {
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(normalize_assignee(t)?)
                }
            }
            None => existing.assignee.clone(),
        };
        let properties_json = match input.properties_json.as_deref() {
            Some(raw) => canonical_properties(raw)?,
            None => existing.properties_json.clone(),
        };
        let tags = match &input.tags {
            Some(raw) => normalize_tags(raw)?,
            None => load_tags(tx, &id)?,
        };
        let body_changed = body != existing.body;
        let now = now_ms()?;
        let updated = WorkspaceObject {
            id: id.clone(),
            kind: existing.kind.clone(),
            title,
            body,
            status,
            priority,
            due_date,
            project_id,
            assignee,
            properties_json,
            tags,
            links: Vec::new(),
            created_ms: existing.created_ms,
            updated_ms: now,
            revision: existing.revision.saturating_add(1),
            archived: existing.archived,
            archived_ms: existing.archived_ms,
        };
        update_object_row_fields(tx, &updated)?;
        if input.tags.is_some() {
            replace_tags(tx, &id, &updated.tags)?;
        }
        if body_changed {
            tx.execute(
                "DELETE FROM links WHERE src_id=?1 AND origin='body'",
                params![id],
            )
            .map_err(|e| db_err("clear body links", e))?;
            let new_links = body_wiki_links(&root, &id, &updated.body)?;
            for link in &new_links {
                insert_link_row(tx, link)?;
            }
            let total_links = count_links(tx, &id)?;
            if total_links > MAX_LINKS_PER_OBJECT as u64 {
                return Err(WorkspaceObjectError::new(
                    "LIMIT_EXCEEDED",
                    format!("object exceeds {MAX_LINKS_PER_OBJECT} links"),
                ));
            }
        }
        Ok(())
    })?;
    load_object(&store, &id)
}

pub fn archive_object(
    workspace_root: &Path,
    id: &str,
    restore: bool,
) -> ObjResult<WorkspaceObject> {
    let store = open_store(workspace_root, false)?;
    validate_object_id(id)?;
    with_tx(&store, |tx| {
        let existing = require_object_base(tx, id)?;
        let target_archived = !restore;
        if existing.archived == target_archived {
            return Ok(());
        }
        let now = now_ms()?;
        let mut updated = existing;
        updated.archived = target_archived;
        updated.archived_ms = if target_archived { Some(now) } else { None };
        updated.updated_ms = now;
        updated.revision = updated.revision.saturating_add(1);
        update_object_row_fields(tx, &updated)?;
        Ok(())
    })?;
    load_object(&store, id)
}

pub fn add_link(
    workspace_root: &Path,
    src_id: &str,
    dst_kind: &str,
    dst_target: &str,
    line: Option<u32>,
    label: Option<&str>,
) -> ObjResult<WorkspaceObject> {
    let store = open_store(workspace_root, false)?;
    validate_object_id(src_id)?;
    let root = store.root.clone();
    let (kind, target, line, label_clean, origin) = validate_link_fields(
        &root,
        dst_kind,
        dst_target,
        line.unwrap_or(0),
        label,
        "explicit",
    )?;
    with_tx(&store, |tx| {
        let existing = require_object_base(tx, src_id)?;
        if link_exists(tx, src_id, &kind, &target, line, &origin)? {
            return Ok(());
        }
        let count = count_links(tx, src_id)?;
        if count >= MAX_LINKS_PER_OBJECT as u64 {
            return Err(WorkspaceObjectError::new(
                "LIMIT_EXCEEDED",
                format!("object exceeds {MAX_LINKS_PER_OBJECT} links"),
            ));
        }
        let now = now_ms()?;
        let link = ObjectLink {
            src_id: src_id.to_string(),
            dst_kind: kind,
            dst_target: target,
            line,
            label: label_clean,
            origin,
            resolved: false,
            resolved_id: None,
        };
        insert_link_row(tx, &link)?;
        let mut updated = existing;
        updated.updated_ms = now;
        updated.revision = updated.revision.saturating_add(1);
        update_object_row_fields(tx, &updated)?;
        Ok(())
    })?;
    load_object(&store, src_id)
}

pub fn backlinks(
    workspace_root: &Path,
    object_id: &str,
    include_archived: bool,
) -> ObjResult<BacklinksResult> {
    let store = open_store(workspace_root, false)?;
    let obj = require_object_base(&store.conn, object_id)?;
    let mut outgoing = load_links_raw(&store.conn, object_id)?;
    resolve_links(&store.conn, &store.root, &mut outgoing)?;
    let broken: Vec<ObjectLink> = outgoing
        .iter()
        .filter(|l| !l.resolved)
        .cloned()
        .collect();
    let mut stmt = store
        .conn
        .prepare(
            "SELECT l.src_id, o.kind, o.title, l.dst_kind, l.dst_target, l.line, l.label, l.origin \
             FROM links l JOIN objects o ON o.id = l.src_id \
             WHERE l.dst_kind='object' AND (l.dst_target=?1 OR lower(l.dst_target)=lower(?2)) \
               AND (?3 = 1 OR o.archived = 0) \
             ORDER BY l.src_id ASC, l.dst_target ASC, l.line ASC, l.origin ASC \
             LIMIT 1001",
        )
        .map_err(|e| db_err("prepare backlinks", e))?;
    let rows = stmt
        .query_map(params![obj.id, obj.title, if include_archived { 1i64 } else { 0i64 }], |r| {
            Ok(Backlink {
                src_id: r.get(0)?,
                src_kind: r.get(1)?,
                src_title: r.get(2)?,
                dst_kind: r.get(3)?,
                dst_target: r.get(4)?,
                line: r.get::<_, i64>(5)?.clamp(0, i64::from(u32::MAX)) as u32,
                label: r.get(6)?,
                origin: r.get(7)?,
            })
        })
        .map_err(|e| db_err("query backlinks", e))?;
    let mut incoming = Vec::new();
    let mut truncated = false;
    for row in rows {
        let link = row.map_err(|e| db_err("read backlink", e))?;
        if incoming.len() >= 1000 {
            truncated = true;
            break;
        }
        incoming.push(link);
    }
    Ok(BacklinksResult {
        object_id: obj.id,
        title: obj.title,
        incoming,
        outgoing,
        broken,
        truncated,
    })
}

pub fn add_comment(
    workspace_root: &Path,
    object_id: &str,
    author: &str,
    body: &str,
) -> ObjResult<ObjectComment> {
    let store = open_store(workspace_root, false)?;
    validate_object_id(object_id)?;
    let author_clean = author.trim();
    if author_clean.is_empty()
        || author_clean.len() > 128
        || author_clean.chars().any(char::is_control)
    {
        return Err(invalid("author must be 1..=128 bytes without control characters"));
    }
    if body.trim().is_empty()
        || body.len() > MAX_COMMENT_BYTES
        || body.contains('\0')
    {
        return Err(invalid(format!(
            "comment body must be non-empty and at most {MAX_COMMENT_BYTES} bytes"
        )));
    }
    let author = author_clean.to_string();
    let body = body.to_string();
    let comment = with_tx(&store, |tx| {
        require_object_base(tx, object_id)?;
        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM comments WHERE object_id=?1",
                params![object_id],
                |r| r.get(0),
            )
            .map_err(|e| db_err("count comments", e))?;
        if count < 0 || count as usize >= MAX_COMMENTS_PER_OBJECT {
            return Err(WorkspaceObjectError::new(
                "LIMIT_EXCEEDED",
                format!("object comment limit {MAX_COMMENTS_PER_OBJECT} reached"),
            ));
        }
        let now = now_ms()?;
        let mut comment_id = String::new();
        for attempt in 0..32u64 {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let seed = format!(
                "comment|{object_id}|{author}|{body}|{now}|{seq}|{attempt}"
            );
            let hash = blake3_hex(seed.as_bytes());
            let candidate = format!("c_{}", &hash[..16]);
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM comments WHERE comment_id=?1",
                    params![candidate],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| db_err("check comment id", e))?;
            if exists.is_none() {
                comment_id = candidate;
                break;
            }
        }
        if comment_id.is_empty() {
            return Err(WorkspaceObjectError::new(
                "CONFLICT",
                "failed to allocate a unique comment id",
            ));
        }
        tx.execute(
            "INSERT INTO comments(comment_id, object_id, author, body, created_ms) VALUES(?1, ?2, ?3, ?4, ?5)",
            params![
                comment_id,
                object_id,
                author,
                body,
                u64_to_i64(now, "created_ms")?
            ],
        )
        .map_err(|e| db_err("insert comment", e))?;
        Ok(ObjectComment {
            comment_id,
            object_id: object_id.to_string(),
            author: author.clone(),
            body: body.clone(),
            created_ms: now,
        })
    })?;
    Ok(comment)
}

fn load_comments(conn: &Connection, object_id: &str, limit: u32) -> ObjResult<Vec<ObjectComment>> {
    let mut stmt = conn
        .prepare(
            "SELECT comment_id, object_id, author, body, created_ms FROM comments \
             WHERE object_id=?1 ORDER BY created_ms ASC, comment_id ASC LIMIT ?2",
        )
        .map_err(|e| db_err("prepare comments", e))?;
    let rows = stmt
        .query_map(params![object_id, i64::from(limit)], |r| {
            let created_ms: i64 = r.get(4)?;
            Ok(ObjectComment {
                comment_id: r.get(0)?,
                object_id: r.get(1)?,
                author: r.get(2)?,
                body: r.get(3)?,
                created_ms: created_ms.max(0) as u64,
            })
        })
        .map_err(|e| db_err("query comments", e))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| db_err("read comment", e))?);
    }
    Ok(out)
}

pub fn list_comments(
    workspace_root: &Path,
    object_id: &str,
    limit: Option<u32>,
) -> ObjResult<Vec<ObjectComment>> {
    let store = open_store(workspace_root, false)?;
    require_object_base(&store.conn, object_id)?;
    let limit = limit.unwrap_or(200).clamp(1, 1000);
    load_comments(&store.conn, object_id, limit)
}

// ============================================================================
// Status, list, and unified search
// ============================================================================

fn parse_list_filters(query: &ListQuery) -> ObjResult<ListQuery> {
    let kind = match query.kind.as_deref().map(str::trim) {
        Some("") | None => None,
        Some(k) => {
            validate_kind(k)?;
            Some(k.to_string())
        }
    };
    let status = match query.status.as_deref().map(str::trim) {
        Some("") | None => None,
        Some(s) => {
            if s.len() > 32
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_')
            {
                return Err(invalid("status filter must be lowercase [a-z_]+"));
            }
            if let Some(k) = kind.as_deref() {
                normalize_status(k, s)?;
            }
            Some(s.to_string())
        }
    };
    let tag = match query.tag.as_deref().map(str::trim) {
        Some("") | None => None,
        Some(t) => Some(normalize_tag(t)?),
    };
    let project_id = match query.project_id.as_deref().map(str::trim) {
        Some("") | None => None,
        Some(p) => {
            validate_object_id(p)?;
            Some(p.to_string())
        }
    };
    Ok(ListQuery {
        kind,
        status,
        tag,
        project_id,
        include_archived: query.include_archived,
        limit: if query.limit == 0 {
            100
        } else {
            query.limit.min(MAX_LIST_LIMIT)
        },
        offset: query.offset,
    })
}

fn escape_like(term: &str) -> String {
    let mut out = String::with_capacity(term.len());
    for ch in term.chars() {
        if ch == '\\' || ch == '%' || ch == '_' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn build_filter_sql(
    filters: &ListQuery,
    search_terms: &[String],
) -> (String, Vec<rusqlite::types::Value>) {
    use rusqlite::types::Value;
    let mut clauses: Vec<String> = vec!["1=1".into()];
    let mut vals: Vec<Value> = Vec::new();
    if !filters.include_archived {
        clauses.push("o.archived = 0".into());
    }
    if let Some(kind) = &filters.kind {
        clauses.push("o.kind = ?".into());
        vals.push(Value::Text(kind.clone()));
    }
    if let Some(status) = &filters.status {
        clauses.push("o.status = ?".into());
        vals.push(Value::Text(status.clone()));
    }
    if let Some(tag) = &filters.tag {
        clauses.push(
            "EXISTS (SELECT 1 FROM tags t WHERE t.object_id = o.id AND t.tag = ?)".into(),
        );
        vals.push(Value::Text(tag.clone()));
    }
    if let Some(project_id) = &filters.project_id {
        clauses.push("o.project_id = ?".into());
        vals.push(Value::Text(project_id.clone()));
    }
    for term in search_terms {
        let pat = format!("%{}%", escape_like(&term.to_ascii_lowercase()));
        clauses.push(
            "(lower(o.title) LIKE ? ESCAPE '\\' OR lower(o.body) LIKE ? ESCAPE '\\' \
              OR lower(o.properties_json) LIKE ? ESCAPE '\\' \
              OR EXISTS (SELECT 1 FROM tags st WHERE st.object_id = o.id AND st.tag LIKE ? ESCAPE '\\'))"
                .into(),
        );
        for _ in 0..4 {
            vals.push(Value::Text(pat.clone()));
        }
    }
    (clauses.join(" AND "), vals)
}

const SUMMARY_SELECT: &str = "SELECT o.id, o.kind, o.title, o.status, o.priority, o.due_date, o.project_id, o.assignee, o.archived, o.created_ms, o.updated_ms, o.revision, length(CAST(o.body AS BLOB)), (SELECT COUNT(*) FROM links l WHERE l.src_id=o.id), (SELECT COUNT(*) FROM comments c WHERE c.object_id=o.id) FROM objects o";

fn summary_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ObjectSummary> {
    let priority: i64 = row.get(4)?;
    let archived: i64 = row.get(8)?;
    let created_ms: i64 = row.get(9)?;
    let updated_ms: i64 = row.get(10)?;
    let revision: i64 = row.get(11)?;
    let body_bytes: i64 = row.get(12)?;
    let link_count: i64 = row.get(13)?;
    let comment_count: i64 = row.get(14)?;
    Ok(ObjectSummary {
        id: row.get(0)?,
        kind: row.get(1)?,
        title: row.get(2)?,
        status: row.get(3)?,
        priority: priority.clamp(0, 255) as u8,
        due_date: row.get(5)?,
        project_id: row.get(6)?,
        assignee: row.get(7)?,
        tags: Vec::new(),
        archived: archived != 0,
        created_ms: created_ms.max(0) as u64,
        updated_ms: updated_ms.max(0) as u64,
        revision: revision.max(0) as u64,
        body_bytes: body_bytes.max(0) as u64,
        link_count: link_count.max(0) as u64,
        comment_count: comment_count.max(0) as u64,
        snippet: None,
    })
}

fn query_summaries(
    conn: &Connection,
    filters: &ListQuery,
    search_terms: &[String],
) -> ObjResult<ObjectListPage> {
    let (where_sql, vals) = build_filter_sql(filters, search_terms);
    let count_sql = format!("SELECT COUNT(*) FROM objects o WHERE {where_sql}");
    let total: i64 = conn
        .query_row(&count_sql, rusqlite::params_from_iter(vals.iter()), |r| {
            r.get(0)
        })
        .map_err(|e| db_err("count query", e))?;
    let sql = format!(
        "{SUMMARY_SELECT} WHERE {where_sql} ORDER BY o.updated_ms DESC, o.id ASC LIMIT ? OFFSET ?"
    );
    let mut page_vals = vals;
    page_vals.push(rusqlite::types::Value::Integer(i64::from(filters.limit)));
    page_vals.push(rusqlite::types::Value::Integer(i64::from(filters.offset)));
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| db_err("prepare list", e))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(page_vals.iter()), summary_from_row)
        .map_err(|e| db_err("query list", e))?;
    let mut objects = Vec::new();
    for row in rows {
        let mut summary = row.map_err(|e| db_err("read summary", e))?;
        summary.tags = load_tags(conn, &summary.id)?;
        objects.push(summary);
    }
    Ok(ObjectListPage {
        total: total.max(0) as u64,
        objects,
    })
}

pub fn list_objects(workspace_root: &Path, query: ListQuery) -> ObjResult<ObjectListPage> {
    let store = open_store(workspace_root, false)?;
    let filters = parse_list_filters(&query)?;
    query_summaries(&store.conn, &filters, &[])
}

pub fn get_object(workspace_root: &Path, id: &str) -> ObjResult<WorkspaceObject> {
    let store = open_store(workspace_root, false)?;
    load_object(&store, id)
}

fn make_snippet(body: &str, terms: &[String]) -> Option<String> {
    if body.trim().is_empty() {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    let pos = terms.iter().filter_map(|t| lower.find(t)).min();
    let start_raw = pos.map(|p| p.saturating_sub(60)).unwrap_or(0);
    let mut start = start_raw.min(body.len());
    while start > 0 && !body.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (start + 180).min(body.len());
    while end > start && !body.is_char_boundary(end) {
        end -= 1;
    }
    let mut snippet = body[start..end].replace(['\n', '\r'], " ");
    if start > 0 {
        snippet.insert_str(0, "...");
    }
    if end < body.len() {
        snippet.push_str("...");
    }
    Some(snippet)
}

pub fn search_objects(
    workspace_root: &Path,
    text: &str,
    query: ListQuery,
) -> ObjResult<ObjectListPage> {
    let store = open_store(workspace_root, false)?;
    let parsed = parse_list_filters(&query)?;
    let terms: Vec<String> = text
        .split_whitespace()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    if terms.len() > MAX_SEARCH_TERMS {
        return Err(invalid(format!(
            "search query supports at most {MAX_SEARCH_TERMS} terms"
        )));
    }
    for term in &terms {
        if term.len() > MAX_TERM_BYTES {
            return Err(invalid(format!(
                "search term exceeds {MAX_TERM_BYTES} bytes"
            )));
        }
    }
    let mut filters = parsed;
    if filters.limit > MAX_SEARCH_LIMIT {
        filters.limit = MAX_SEARCH_LIMIT;
    }
    let mut page = query_summaries(&store.conn, &filters, &terms)?;
    if !terms.is_empty() {
        let mut stmt = store
            .conn
            .prepare("SELECT body FROM objects WHERE id=?1")
            .map_err(|e| db_err("prepare snippet", e))?;
        for summary in &mut page.objects {
            let body: Option<String> = stmt
                .query_row(params![summary.id], |r| r.get(0))
                .optional()
                .map_err(|e| db_err("load snippet body", e))?;
            if let Some(body) = body {
                summary.snippet = make_snippet(&body, &terms);
            }
        }
    }
    Ok(page)
}

fn count_objects(conn: &Connection) -> ObjResult<u64> {
    conn.query_row("SELECT COUNT(*) FROM objects", [], |r| r.get::<_, i64>(0))
        .map(|n| n.max(0) as u64)
        .map_err(|e| db_err("count objects", e))
}

pub fn workspace_objects_status(workspace_root: &Path) -> ObjResult<WorkspaceObjectsStatus> {
    let store = open_store(workspace_root, false)?;
    let conn = &store.conn;
    let workspace_id = meta_value(conn, "workspace_id")?.unwrap_or_default();
    let object_count = count_objects(conn)?;
    let active_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM objects WHERE archived=0", [], |r| {
            r.get(0)
        })
        .map_err(|e| db_err("count active", e))?;
    let archived_count = object_count.saturating_sub(active_count.max(0) as u64);
    let mut counts_by_kind = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT kind, COUNT(*) FROM objects GROUP BY kind ORDER BY kind ASC")
            .map_err(|e| db_err("count kinds", e))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| db_err("query kinds", e))?;
        for row in rows {
            let (kind, count) = row.map_err(|e| db_err("read kind count", e))?;
            counts_by_kind.insert(kind, count.max(0) as u64);
        }
    }
    let scalar = |sql: &str| -> ObjResult<u64> {
        conn.query_row(sql, [], |r| r.get::<_, i64>(0))
            .map(|n| n.max(0) as u64)
            .map_err(|e| db_err("count", e))
    };
    let tag_count = scalar("SELECT COUNT(*) FROM tags")?;
    let link_count = scalar("SELECT COUNT(*) FROM links")?;
    let comment_count = scalar("SELECT COUNT(*) FROM comments")?;

    let mut broken_links: Vec<ObjectLink> = Vec::new();
    let mut broken_link_count: u64 = scalar(
        "SELECT COUNT(*) FROM links l WHERE l.dst_kind='object' \
         AND NOT EXISTS (SELECT 1 FROM objects o WHERE o.id = l.dst_target) \
         AND NOT EXISTS (SELECT 1 FROM objects o WHERE lower(o.title) = lower(l.dst_target))",
    )?;
    {
        let mut stmt = conn
            .prepare(
                "SELECT l.src_id, l.dst_kind, l.dst_target, l.line, l.label, l.origin \
                 FROM links l WHERE l.dst_kind='object' \
                 AND NOT EXISTS (SELECT 1 FROM objects o WHERE o.id = l.dst_target) \
                 AND NOT EXISTS (SELECT 1 FROM objects o WHERE lower(o.title) = lower(l.dst_target)) \
                 ORDER BY l.src_id ASC, l.dst_target ASC LIMIT 100",
            )
            .map_err(|e| db_err("prepare broken object links", e))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ObjectLink {
                    src_id: r.get(0)?,
                    dst_kind: r.get(1)?,
                    dst_target: r.get(2)?,
                    line: r.get::<_, i64>(3)?.clamp(0, i64::from(u32::MAX)) as u32,
                    label: r.get(4)?,
                    origin: r.get(5)?,
                    resolved: false,
                    resolved_id: None,
                })
            })
            .map_err(|e| db_err("query broken object links", e))?;
        for row in rows {
            broken_links.push(row.map_err(|e| db_err("read broken object link", e))?);
        }
    }
    {
        let mut stmt = conn
            .prepare("SELECT DISTINCT dst_target FROM links WHERE dst_kind='file' ORDER BY dst_target ASC")
            .map_err(|e| db_err("prepare file links", e))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| db_err("query file links", e))?;
        let mut one_link = conn
            .prepare(
                "SELECT src_id, line, label, origin FROM links WHERE dst_kind='file' AND dst_target=?1 \
                 ORDER BY src_id ASC, line ASC LIMIT 1",
            )
            .map_err(|e| db_err("prepare file link sample", e))?;
        let mut count_links = conn
            .prepare("SELECT COUNT(*) FROM links WHERE dst_kind='file' AND dst_target=?1")
            .map_err(|e| db_err("prepare file link count", e))?;
        for row in rows {
            let target = row.map_err(|e| db_err("read file link target", e))?;
            if file_link_resolves(&store.root, &target) {
                continue;
            }
            let occurrences: i64 = count_links
                .query_row(params![target], |r| r.get(0))
                .map_err(|e| db_err("count broken file link", e))?;
            broken_link_count = broken_link_count.saturating_add(occurrences.max(0) as u64);
            if broken_links.len() < 100 {
                let sample: Option<(String, i64, Option<String>, String)> = one_link
                    .query_row(params![target], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                    })
                    .optional()
                    .map_err(|e| db_err("sample file link", e))?;
                if let Some((src_id, line, label, origin)) = sample {
                    broken_links.push(ObjectLink {
                        src_id,
                        dst_kind: "file".into(),
                        dst_target: target,
                        line: line.clamp(0, i64::from(u32::MAX)) as u32,
                        label,
                        origin,
                        resolved: false,
                        resolved_id: None,
                    });
                }
            }
        }
    }

    Ok(WorkspaceObjectsStatus {
        schema_version: SCHEMA_VERSION,
        workspace_id,
        object_count,
        active_count: active_count.max(0) as u64,
        archived_count,
        counts_by_kind,
        tag_count,
        link_count,
        comment_count,
        broken_link_count,
        broken_links,
    })
}

// ============================================================================
// Safe file helpers and export/import
// ============================================================================

fn fsync_dir(dir: &Path) -> ObjResult<()> {
    let f = File::open(dir)
        .map_err(|e| WorkspaceObjectError::new("IO_ERROR", format!("open dir {}: {e}", dir.display())))?;
    f.sync_all()
        .map_err(|e| WorkspaceObjectError::new("IO_ERROR", format!("sync dir {}: {e}", dir.display())))?;
    Ok(())
}

fn safe_rel_components(rel: &str) -> ObjResult<Vec<String>> {
    if rel.is_empty() || rel.len() > 1024 || rel.starts_with('/') || rel.contains('\0') {
        return Err(WorkspaceObjectError::new(
            "POLICY_BLOCKED",
            format!("unsafe relative path: {rel}"),
        ));
    }
    let mut out = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(WorkspaceObjectError::new(
                "POLICY_BLOCKED",
                format!("unsafe relative path component in: {rel}"),
            ));
        }
        if seg.contains('\\') {
            return Err(WorkspaceObjectError::new(
                "POLICY_BLOCKED",
                format!("unsafe relative path separator in: {rel}"),
            ));
        }
        out.push(seg.to_string());
    }
    if matches!(out.first().map(String::as_str), Some(".wright") | Some(".git")) {
        return Err(WorkspaceObjectError::new(
            "POLICY_BLOCKED",
            format!("protected relative path rejected: {rel}"),
        ));
    }
    Ok(out)
}

fn ensure_private_child_dir(parent: &Path, name: &str) -> ObjResult<PathBuf> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(invalid(format!("invalid export child directory '{name}'")));
    }
    let path = parent.join(name);
    match fs::symlink_metadata(&path) {
        Ok(md) => {
            if !md.is_dir()
                || md.file_type().is_symlink()
                || md.uid() != current_uid()
                || md.mode() & 0o022 != 0
            {
                return Err(WorkspaceObjectError::new(
                    "INTEGRITY_ERROR",
                    format!("unsafe export directory: {}", path.display()),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(PRIVATE_DIR_MODE)
                .create(&path)
                .map_err(|e| {
                    WorkspaceObjectError::new(
                        "IO_ERROR",
                        format!("create export dir {}: {e}", path.display()),
                    )
                })?;
            fs::set_permissions(&path, fs::Permissions::from_mode(PRIVATE_DIR_MODE)).map_err(
                |e| {
                    WorkspaceObjectError::new(
                        "IO_ERROR",
                        format!("chmod export dir {}: {e}", path.display()),
                    )
                },
            )?;
        }
        Err(e) => {
            return Err(WorkspaceObjectError::new(
                "IO_ERROR",
                format!("stat export dir {}: {e}", path.display()),
            ))
        }
    }
    Ok(path)
}

fn ensure_export_parent_dirs(dest_root: &Path, rel_dir: &[String]) -> ObjResult<PathBuf> {
    let mut cur = dest_root.to_path_buf();
    for seg in rel_dir {
        cur = ensure_private_child_dir(&cur, seg)?;
    }
    Ok(cur)
}

fn write_export_file(
    dest_root: &Path,
    rel: &str,
    data: &[u8],
    overwrite: bool,
) -> ObjResult<()> {
    let comps = safe_rel_components(rel)?;
    let (file_name, dir_comps) = comps
        .split_last()
        .ok_or_else(|| invalid("export path must name a file"))?;
    let parent = ensure_export_parent_dirs(dest_root, dir_comps)?;
    let target = parent.join(file_name);
    match fs::symlink_metadata(&target) {
        Ok(md) => {
            if md.file_type().is_symlink() || !md.is_file() || md.uid() != current_uid() {
                return Err(WorkspaceObjectError::new(
                    "INTEGRITY_ERROR",
                    format!("unsafe existing export file: {}", target.display()),
                ));
            }
            if !overwrite {
                return Err(WorkspaceObjectError::new(
                    "CONFLICT",
                    format!(
                        "export file already exists (pass overwrite=true to replace): {rel}"
                    ),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(WorkspaceObjectError::new(
                "IO_ERROR",
                format!("stat export file: {e}"),
            ))
        }
    }
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(".tmp-{}-{seq}.tmp", std::process::id()));
    let write_result = (|| -> ObjResult<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PRIVATE_FILE_MODE)
            .custom_flags(NOFOLLOW_FLAGS)
            .open(&temp)
            .map_err(|e| {
                WorkspaceObjectError::new("IO_ERROR", format!("create export temp: {e}"))
            })?;
        f.write_all(data)
            .map_err(|e| WorkspaceObjectError::new("IO_ERROR", format!("write export temp: {e}")))?;
        f.sync_all()
            .map_err(|e| WorkspaceObjectError::new("IO_ERROR", format!("sync export temp: {e}")))?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&temp, &target) {
        let _ = fs::remove_file(&temp);
        return Err(WorkspaceObjectError::new(
            "IO_ERROR",
            format!("rename export file: {e}"),
        ));
    }
    fsync_dir(&parent)?;
    Ok(())
}

fn read_file_bounded_regular(
    path: &Path,
    limit: usize,
    exact_len: Option<u64>,
    require_owner: bool,
) -> ObjResult<Vec<u8>> {
    let md = fs::symlink_metadata(path).map_err(|e| {
        WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            format!("missing or inaccessible file {}: {e}", path.display()),
        )
    })?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err(WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            format!("unsafe non-regular file: {}", path.display()),
        ));
    }
    if require_owner && md.uid() != current_uid() {
        return Err(WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            format!("foreign-owned file rejected: {}", path.display()),
        ));
    }
    if md.mode() & 0o022 != 0 {
        return Err(WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            format!("group/world-writable file rejected: {}", path.display()),
        ));
    }
    if let Some(expected) = exact_len.filter(|expected| md.len() != *expected) {
        return Err(WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            format!("file size mismatch for {}: expected {expected}, got {}", path.display(), md.len()),
        ));
    }
    if md.len() > limit as u64 {
        return Err(WorkspaceObjectError::new(
            "LIMIT_EXCEEDED",
            format!("file exceeds {limit} bytes: {}", path.display()),
        ));
    }
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW_FLAGS)
        .open(path)
        .map_err(|e| {
            WorkspaceObjectError::new("IO_ERROR", format!("open {}: {e}", path.display()))
        })?;
    let fmd = f
        .metadata()
        .map_err(|e| WorkspaceObjectError::new("IO_ERROR", format!("fstat {}: {e}", path.display())))?;
    if fmd.dev() != md.dev() || fmd.ino() != md.ino() {
        return Err(WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            format!("file changed while opening: {}", path.display()),
        ));
    }
    let mut buf = Vec::with_capacity(md.len() as usize);
    let mut reader = std::io::Read::take(&mut f, (limit as u64) + 1);
    reader
        .read_to_end(&mut buf)
        .map_err(|e| WorkspaceObjectError::new("IO_ERROR", format!("read {}: {e}", path.display())))?;
    if buf.len() > limit {
        return Err(WorkspaceObjectError::new(
            "LIMIT_EXCEEDED",
            format!("file exceeds {limit} bytes: {}", path.display()),
        ));
    }
    if exact_len.is_some_and(|expected| buf.len() as u64 != expected) {
        return Err(WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            format!("file size changed during read: {}", path.display()),
        ));
    }
    Ok(buf)
}

fn prepare_export_directory(
    root: &Path,
    dest_dir: &str,
    overwrite: bool,
) -> ObjResult<(String, PathBuf)> {
    if dest_dir.trim().is_empty() || dest_dir.contains('\0') {
        return Err(invalid("dest_dir must be a non-empty relative path inside the workspace"));
    }
    let (rel, full) = resolve_confined_existing_or_target(root, dest_dir)
        .map_err(policy_err)?;
    let comps = safe_rel_components(&rel)?;
    let mut cur = root.to_path_buf();
    for seg in &comps {
        let next = cur.join(seg);
        match fs::symlink_metadata(&next) {
            Ok(md) => {
                if fd_is_safe_dir(&md) {
                    cur = next;
                } else {
                    return Err(WorkspaceObjectError::new(
                        "INTEGRITY_ERROR",
                        format!("unsafe export directory: {}", next.display()),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(PRIVATE_DIR_MODE)
                    .create(&next)
                    .map_err(|e| {
                        WorkspaceObjectError::new(
                            "IO_ERROR",
                            format!("create export directory {}: {e}", next.display()),
                        )
                    })?;
                fs::set_permissions(&next, fs::Permissions::from_mode(PRIVATE_DIR_MODE)).map_err(
                    |e| {
                        WorkspaceObjectError::new(
                            "IO_ERROR",
                            format!("chmod export directory {}: {e}", next.display()),
                        )
                    },
                )?;
                cur = next;
            }
            Err(e) => {
                return Err(WorkspaceObjectError::new(
                    "IO_ERROR",
                    format!("stat export directory {}: {e}", next.display()),
                ))
            }
        }
    }
    if full != cur {
        return Err(WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            "export directory resolution mismatch",
        ));
    }
    let md = fs::symlink_metadata(&cur).map_err(|e| {
        WorkspaceObjectError::new("IO_ERROR", format!("stat export directory: {e}"))
    })?;
    if !fd_is_safe_dir(&md) {
        return Err(WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            format!("unsafe export directory: {}", cur.display()),
        ));
    }
    let non_empty = fs::read_dir(&cur)
        .map_err(|e| WorkspaceObjectError::new("IO_ERROR", format!("read export dir: {e}")))?
        .next()
        .is_some();
    if non_empty && !overwrite {
        return Err(WorkspaceObjectError::new(
            "CONFLICT",
            format!("export destination '{rel}' is not empty; pass overwrite=true to replace files"),
        ));
    }
    Ok((rel, cur))
}

fn fd_is_safe_dir(md: &fs::Metadata) -> bool {
    md.is_dir()
        && !md.file_type().is_symlink()
        && md.uid() == current_uid()
        && md.mode() & 0o022 == 0
}

fn prepare_import_directory(root: &Path, src_dir: &str) -> ObjResult<(String, PathBuf)> {
    if src_dir.trim().is_empty() || src_dir.contains('\0') {
        return Err(invalid("src_dir must be a non-empty relative path inside the workspace"));
    }
    let (rel, full) = resolve_confined_existing_or_target(root, src_dir)
        .map_err(policy_err)?;
    let _ = safe_rel_components(&rel)?;
    let md = fs::symlink_metadata(&full).map_err(|e| {
        WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            format!("import directory unavailable: {e}"),
        )
    })?;
    if !fd_is_safe_dir(&md) {
        return Err(WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            format!("unsafe import directory: {}", full.display()),
        ));
    }
    Ok((rel, full))
}

fn read_export_relative(src_root: &Path, rel: &str, limit: usize) -> ObjResult<Vec<u8>> {
    let _ = safe_rel_components(rel)?;
    let (_, full) = resolve_confined_existing_or_target(src_root, rel)
        .map_err(policy_err)?;
    read_file_bounded_regular(&full, limit, None, true)
}

fn opt_str_json(value: Option<&str>) -> Json {
    match value {
        Some(s) => Json::Str(s.to_string()),
        None => Json::Null,
    }
}

fn opt_u64_json(value: Option<u64>) -> Json {
    match value {
        Some(v) => Json::Uint(v),
        None => Json::Null,
    }
}

fn object_to_export_json(
    obj: &WorkspaceObject,
    comments: &[ObjectComment],
) -> ObjResult<Json> {
    let properties = parse_json(&obj.properties_json).map_err(map_creative)?;
    let links = Json::Array(
        obj.links
            .iter()
            .map(|l| {
                Json::Object(vec![
                    ("dst_kind".into(), Json::Str(l.dst_kind.clone())),
                    ("dst_target".into(), Json::Str(l.dst_target.clone())),
                    ("line".into(), Json::Uint(u64::from(l.line))),
                    ("label".into(), opt_str_json(l.label.as_deref())),
                    ("origin".into(), Json::Str(l.origin.clone())),
                ])
            })
            .collect(),
    );
    let comment_json = Json::Array(
        comments
            .iter()
            .map(|c| {
                Json::Object(vec![
                    ("comment_id".into(), Json::Str(c.comment_id.clone())),
                    ("author".into(), Json::Str(c.author.clone())),
                    ("body".into(), Json::Str(c.body.clone())),
                    ("created_ms".into(), Json::Uint(c.created_ms)),
                ])
            })
            .collect(),
    );
    Ok(Json::Object(vec![
        ("id".into(), Json::Str(obj.id.clone())),
        ("kind".into(), Json::Str(obj.kind.clone())),
        ("title".into(), Json::Str(obj.title.clone())),
        ("body".into(), Json::Str(obj.body.clone())),
        ("status".into(), Json::Str(obj.status.clone())),
        ("priority".into(), Json::Uint(u64::from(obj.priority))),
        ("due_date".into(), opt_str_json(obj.due_date.as_deref())),
        ("project_id".into(), opt_str_json(obj.project_id.as_deref())),
        ("assignee".into(), opt_str_json(obj.assignee.as_deref())),
        ("properties".into(), properties),
        (
            "tags".into(),
            Json::Array(obj.tags.iter().cloned().map(Json::Str).collect()),
        ),
        ("links".into(), links),
        ("comments".into(), comment_json),
        ("created_ms".into(), Json::Uint(obj.created_ms)),
        ("updated_ms".into(), Json::Uint(obj.updated_ms)),
        ("revision".into(), Json::Uint(obj.revision)),
        ("archived".into(), Json::Bool(obj.archived)),
        ("archived_ms".into(), opt_u64_json(obj.archived_ms)),
    ]))
}

fn object_to_markdown(obj: &WorkspaceObject) -> ObjResult<String> {
    let props = parse_json(&obj.properties_json).map_err(map_creative)?;
    let tags_json = Json::Array(obj.tags.iter().cloned().map(Json::Str).collect()).stringify();
    let mut md = String::new();
    md.push_str("---\n");
    md.push_str(&format!("id: {}\n", obj.id));
    md.push_str(&format!("kind: {}\n", obj.kind));
    md.push_str(&format!(
        "title: {}\n",
        Json::Str(obj.title.clone()).stringify()
    ));
    md.push_str(&format!("status: {}\n", obj.status));
    md.push_str(&format!("priority: {}\n", obj.priority));
    md.push_str(&format!(
        "due_date: {}\n",
        opt_str_json(obj.due_date.as_deref()).stringify()
    ));
    md.push_str(&format!(
        "project_id: {}\n",
        opt_str_json(obj.project_id.as_deref()).stringify()
    ));
    md.push_str(&format!(
        "assignee: {}\n",
        opt_str_json(obj.assignee.as_deref()).stringify()
    ));
    md.push_str(&format!("tags: {tags_json}\n"));
    md.push_str(&format!("created_ms: {}\n", obj.created_ms));
    md.push_str(&format!("updated_ms: {}\n", obj.updated_ms));
    md.push_str(&format!("revision: {}\n", obj.revision));
    md.push_str(&format!("archived: {}\n", obj.archived));
    md.push_str(&format!(
        "archived_ms: {}\n",
        opt_u64_json(obj.archived_ms).stringify()
    ));
    md.push_str(&format!("properties: {}\n", props.stringify()));
    md.push_str("---\n\n");
    md.push_str(&obj.body);
    if !obj.body.ends_with('\n') {
        md.push('\n');
    }
    Ok(md)
}

fn sanitize_attachment_name(full: &Path) -> String {
    let base = full
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("attachment");
    let mut safe: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe.is_empty() || safe == "." || safe == ".." {
        safe = "attachment".into();
    }
    if safe.len() > 80 {
        safe.truncate(80);
    }
    safe
}

pub fn export_objects(
    workspace_root: &Path,
    dest_dir: &str,
    overwrite: bool,
) -> ObjResult<ExportReport> {
    let store = open_store(workspace_root, false)?;
    let (dest_rel, dest_root) = prepare_export_directory(&store.root, dest_dir, overwrite)?;

    // Reject an oversized corpus before materializing it. The exact serialized
    // size is still checked below; this pre-check bounds worst-case memory to
    // the configured export budget instead of the whole stored corpus.
    {
        let (object_rows, body_bytes, props_bytes, title_bytes, comment_rows, comment_bytes): (
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
        ) = store
            .conn
            .query_row(
                "SELECT (SELECT COUNT(*) FROM objects), \
                        (SELECT COALESCE(SUM(length(CAST(body AS BLOB))),0) FROM objects), \
                        (SELECT COALESCE(SUM(length(CAST(properties_json AS BLOB))),0) FROM objects), \
                        (SELECT COALESCE(SUM(length(title)),0) FROM objects), \
                        (SELECT COUNT(*) FROM comments), \
                        (SELECT COALESCE(SUM(length(CAST(body AS BLOB))),0) FROM comments)",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .map_err(|e| db_err("measure export corpus", e))?;
        let raw_total = body_bytes
            .saturating_add(props_bytes)
            .saturating_add(title_bytes)
            .saturating_add(comment_bytes)
            .saturating_add(object_rows.saturating_mul(512))
            .saturating_add(comment_rows.saturating_mul(128));
        if raw_total < 0 || raw_total as u64 > MAX_IMPORT_JSON_BYTES as u64 {
            return Err(WorkspaceObjectError::new(
                "LIMIT_EXCEEDED",
                format!(
                    "workspace corpus exceeds the {MAX_IMPORT_JSON_BYTES}-byte export budget; archive objects or reduce body size"
                ),
            ));
        }
    }

    // Hold one read transaction so the exported objects, links and comments are
    // a consistent snapshot even while another RPC writes.
    store
        .conn
        .execute_batch("BEGIN")
        .map_err(|e| db_err("begin export snapshot", e))?;
    let mut ids: Vec<String> = Vec::new();
    {
        let mut stmt = store
            .conn
            .prepare("SELECT id FROM objects ORDER BY id ASC")
            .map_err(|e| db_err("prepare export ids", e))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| db_err("query export ids", e))?;
        for row in rows {
            ids.push(row.map_err(|e| db_err("read export id", e))?);
        }
    }
    let mut objects: Vec<WorkspaceObject> = Vec::with_capacity(ids.len());
    let mut object_comments: Vec<Vec<ObjectComment>> = Vec::with_capacity(ids.len());
    let mut kind_counts: BTreeMap<String, u64> = BTreeMap::new();
    for id in &ids {
        let obj = load_object(&store, id)?;
        *kind_counts.entry(obj.kind.clone()).or_insert(0) += 1;
        let comments = load_comments(
            &store.conn,
            id,
            MAX_COMMENTS_PER_OBJECT as u32,
        )?;
        objects.push(obj);
        object_comments.push(comments);
    }
    store
        .conn
        .execute_batch("COMMIT")
        .map_err(|e| db_err("end export snapshot", e))?;
    let total_links: usize = objects.iter().map(|o| o.links.len()).sum();
    let mut objects_json_items = Vec::with_capacity(objects.len());
    let mut approx_json_bytes = 0usize;
    for (obj, comments) in objects.iter().zip(object_comments.iter()) {
        let item = object_to_export_json(obj, comments)?;
        approx_json_bytes = approx_json_bytes.saturating_add(item.stringify().len() + 1);
        if approx_json_bytes > MAX_IMPORT_JSON_BYTES {
            return Err(WorkspaceObjectError::new(
                "LIMIT_EXCEEDED",
                format!(
                    "export data/objects.json exceeds {MAX_IMPORT_JSON_BYTES} bytes; reduce objects or body size"
                ),
            ));
        }
        objects_json_items.push(item);
    }
    let objects_json = Json::Object(vec![
        ("format".into(), Json::Str(OBJECTS_FORMAT.into())),
        ("schema_version".into(), Json::Uint(u64::from(SCHEMA_VERSION))),
        ("objects".into(), Json::Array(objects_json_items)),
    ])
    .stringify();
    if objects_json.len() > MAX_IMPORT_JSON_BYTES {
        return Err(WorkspaceObjectError::new(
            "LIMIT_EXCEEDED",
            format!(
                "export data/objects.json exceeds {MAX_IMPORT_JSON_BYTES} bytes; reduce objects or body size"
            ),
        ));
    }

    // Copy linked workspace attachments that exist as safe regular files.
    let mut file_targets: BTreeSet<String> = BTreeSet::new();
    for obj in &objects {
        for link in &obj.links {
            if link.dst_kind == "file" {
                file_targets.insert(link.dst_target.clone());
            }
        }
    }
    struct AttachmentEntry {
        target: String,
        export_path: String,
        bytes: u64,
        blake3: String,
    }
    let mut attachments: Vec<AttachmentEntry> = Vec::new();
    let mut written_attachment_paths: BTreeSet<String> = BTreeSet::new();
    let mut total_attachment_bytes: u64 = 0;
    for target in file_targets {
        let Ok((rel, full)) = resolve_confined_existing_or_target(&store.root, &target) else {
            continue;
        };
        if rel.is_empty() || rel_first_component_internal(&rel) {
            continue;
        }
        let md = match fs::symlink_metadata(&full) {
            Ok(md) => md,
            Err(_) => continue,
        };
        if !md.is_file() || md.file_type().is_symlink() || md.uid() != current_uid() {
            continue;
        }
        if md.len() > MAX_EXPORT_ATTACHMENT_BYTES {
            return Err(WorkspaceObjectError::new(
                "LIMIT_EXCEEDED",
                format!(
                    "linked attachment '{}' exceeds {MAX_EXPORT_ATTACHMENT_BYTES} bytes",
                    target
                ),
            ));
        }
        if attachments.len() >= MAX_EXPORT_ATTACHMENTS {
            return Err(WorkspaceObjectError::new(
                "LIMIT_EXCEEDED",
                format!("at most {MAX_EXPORT_ATTACHMENTS} attachments may be exported"),
            ));
        }
        total_attachment_bytes = total_attachment_bytes.saturating_add(md.len());
        if total_attachment_bytes > MAX_EXPORT_TOTAL_ATTACHMENT_BYTES {
            return Err(WorkspaceObjectError::new(
                "LIMIT_EXCEEDED",
                format!(
                    "total attachment bytes exceed {MAX_EXPORT_TOTAL_ATTACHMENT_BYTES}"
                ),
            ));
        }
        let bytes = read_file_bounded_regular(
            &full,
            MAX_EXPORT_ATTACHMENT_BYTES as usize,
            Some(md.len()),
            true,
        )?;
        let hash = blake3_hex(&bytes);
        let export_path = format!(
            "attachments/{}_{}",
            &hash[..16],
            sanitize_attachment_name(&full)
        );
        if written_attachment_paths.insert(export_path.clone()) {
            write_export_file(&dest_root, &export_path, &bytes, overwrite)?;
        }
        attachments.push(AttachmentEntry {
            target,
            export_path,
            bytes: bytes.len() as u64,
            blake3: hash,
        });
    }

    let mut files: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for rel in &written_attachment_paths {
        // Hash was computed above; recompute from the paired attachment entry.
        if let Some(entry) = attachments.iter().find(|a| &a.export_path == rel) {
            files.insert(rel.clone(), (entry.bytes, entry.blake3.clone()));
        }
    }
    let objects_hash = blake3_hex(objects_json.as_bytes());
    write_export_file(&dest_root, OBJECTS_REL, objects_json.as_bytes(), overwrite)?;
    files.insert(
        OBJECTS_REL.to_string(),
        (objects_json.len() as u64, objects_hash.clone()),
    );

    let mut markdown_files = 0usize;
    for obj in &objects {
        let dir = match obj.kind.as_str() {
            "note" => "notes",
            "task" => "tasks",
            "project" => "projects",
            _ => continue,
        };
        let rel = format!("{dir}/{}.md", obj.id);
        let md = object_to_markdown(obj)?;
        write_export_file(&dest_root, &rel, md.as_bytes(), overwrite)?;
        files.insert(rel, (md.len() as u64, blake3_hex(md.as_bytes())));
        markdown_files += 1;
    }

    let exported_ms = now_ms()?;
    let files_json = Json::Array(
        files
            .iter()
            .map(|(path, (bytes, hash))| {
                Json::Object(vec![
                    ("path".into(), Json::Str(path.clone())),
                    ("bytes".into(), Json::Uint(*bytes)),
                    ("blake3".into(), Json::Str(hash.clone())),
                ])
            })
            .collect(),
    );
    let counts_json = Json::Object(
        kind_counts
            .iter()
            .map(|(k, v)| (k.clone(), Json::Uint(*v)))
            .collect(),
    );
    let attachments_json = Json::Array(
        attachments
            .iter()
            .map(|a| {
                Json::Object(vec![
                    ("target".into(), Json::Str(a.target.clone())),
                    ("export_path".into(), Json::Str(a.export_path.clone())),
                    ("bytes".into(), Json::Uint(a.bytes)),
                    ("blake3".into(), Json::Str(a.blake3.clone())),
                ])
            })
            .collect(),
    );
    let manifest = Json::Object(vec![
        ("format".into(), Json::Str(EXPORT_FORMAT.into())),
        ("schema_version".into(), Json::Uint(u64::from(SCHEMA_VERSION))),
        ("exported_ms".into(), Json::Uint(exported_ms)),
        (
            "source_workspace_id".into(),
            Json::Str(meta_value(&store.conn, "workspace_id")?.unwrap_or_default()),
        ),
        ("object_count".into(), Json::Uint(objects.len() as u64)),
        ("counts".into(), counts_json),
        ("link_count".into(), Json::Uint(total_links as u64)),
        ("attachment_count".into(), Json::Uint(attachments.len() as u64)),
        ("objects_file".into(), Json::Str(OBJECTS_REL.into())),
        ("markdown_files".into(), Json::Uint(markdown_files as u64)),
        ("attachments".into(), attachments_json),
        (
            "integrity".into(),
            Json::Object(vec![
                ("algorithm".into(), Json::Str("blake3".into())),
                ("files".into(), files_json),
            ]),
        ),
    ]);
    let manifest_text = manifest.stringify();
    let manifest_hash = blake3_hex(manifest_text.as_bytes());
    write_export_file(
        &dest_root,
        "manifest.json",
        manifest_text.as_bytes(),
        overwrite,
    )?;

    Ok(ExportReport {
        export_dir: dest_rel,
        object_count: objects.len(),
        markdown_files,
        attachment_count: attachments.len(),
        link_count: total_links,
        objects_blake3: objects_hash,
        manifest_blake3: manifest_hash,
    })
}

// ----------------------------------------------------------------------------
// Import
// ----------------------------------------------------------------------------

fn check_unique_keys(fields: &[(String, Json)], ctx: &str) -> ObjResult<()> {
    let mut seen = HashSet::new();
    for (k, _) in fields {
        if !seen.insert(k.as_str()) {
            return Err(invalid(format!("{ctx}: duplicate field '{k}'")));
        }
    }
    Ok(())
}

fn check_allowed_keys(fields: &[(String, Json)], allowed: &[&str], ctx: &str) -> ObjResult<()> {
    check_unique_keys(fields, ctx)?;
    for (k, _) in fields {
        if !allowed.contains(&k.as_str()) {
            return Err(invalid(format!("{ctx}: unknown field '{k}'")));
        }
    }
    Ok(())
}

fn as_json_object<'a>(value: &'a Json, ctx: &str) -> ObjResult<&'a [(String, Json)]> {
    match value {
        Json::Object(fields) => Ok(fields),
        _ => Err(invalid(format!("{ctx} must be a JSON object"))),
    }
}

fn as_json_array<'a>(value: &'a Json, ctx: &str) -> ObjResult<&'a [Json]> {
    match value {
        Json::Array(items) => Ok(items),
        _ => Err(invalid(format!("{ctx} must be a JSON array"))),
    }
}

fn req_field<'a>(
    fields: &'a [(String, Json)],
    key: &str,
    ctx: &str,
) -> ObjResult<&'a Json> {
    fields
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .ok_or_else(|| invalid(format!("{ctx}: missing field '{key}'")))
}

fn opt_field<'a>(fields: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn json_str<'a>(value: &'a Json, ctx: &str) -> ObjResult<&'a str> {
    match value {
        Json::Str(s) => Ok(s),
        _ => Err(invalid(format!("{ctx} must be a string"))),
    }
}

fn json_u64(value: &Json, ctx: &str) -> ObjResult<u64> {
    match value {
        Json::Uint(n) => Ok(*n),
        Json::Int(n) if *n >= 0 => Ok(*n as u64),
        _ => Err(invalid(format!("{ctx} must be a non-negative integer"))),
    }
}

fn json_bool(value: &Json, ctx: &str) -> ObjResult<bool> {
    match value {
        Json::Bool(b) => Ok(*b),
        _ => Err(invalid(format!("{ctx} must be a boolean"))),
    }
}

fn opt_str_field(
    fields: &[(String, Json)],
    key: &str,
    ctx: &str,
) -> ObjResult<Option<String>> {
    match opt_field(fields, key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(invalid(format!("{ctx}.{key} must be a string or null"))),
    }
}

fn opt_u64_field(
    fields: &[(String, Json)],
    key: &str,
    ctx: &str,
) -> ObjResult<Option<u64>> {
    match opt_field(fields, key) {
        None | Some(Json::Null) => Ok(None),
        Some(v) => Ok(Some(json_u64(v, &format!("{ctx}.{key}"))?)),
    }
}

fn opt_bool_field(
    fields: &[(String, Json)],
    key: &str,
    ctx: &str,
) -> ObjResult<Option<bool>> {
    match opt_field(fields, key) {
        None | Some(Json::Null) => Ok(None),
        Some(v) => Ok(Some(json_bool(v, &format!("{ctx}.{key}"))?)),
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_comment_for_import(
    value: &Json,
    object_id: &str,
    index: usize,
    now: u64,
) -> ObjResult<ObjectComment> {
    let ctx = format!("comments[{index}]");
    let fields = as_json_object(value, &ctx)?;
    check_allowed_keys(
        fields,
        &["comment_id", "author", "body", "created_ms"],
        &ctx,
    )?;
    let author_raw = json_str(req_field(fields, "author", &ctx)?, &format!("{ctx}.author"))?;
    let author = author_raw.trim();
    if author.is_empty() || author.len() > 128 || author.chars().any(char::is_control) {
        return Err(invalid(format!(
            "{ctx}.author must be 1..=128 bytes without control characters"
        )));
    }
    let body = json_str(req_field(fields, "body", &ctx)?, &format!("{ctx}.body"))?;
    if body.trim().is_empty() || body.len() > MAX_COMMENT_BYTES || body.contains('\0') {
        return Err(invalid(format!(
            "{ctx}.body must be non-empty and at most {MAX_COMMENT_BYTES} bytes"
        )));
    }
    let created_ms = opt_u64_field(fields, "created_ms", &ctx)?.unwrap_or(now);
    if created_ms == 0 {
        return Err(invalid(format!("{ctx}.created_ms must be positive")));
    }
    let comment_id = match opt_str_field(fields, "comment_id", &ctx)? {
        Some(id) => {
            validate_object_id(&id)?;
            id
        }
        None => {
            let seed = format!("comment-import|{object_id}|{index}|{author}|{body}|{created_ms}");
            format!("c_{}", &blake3_hex(seed.as_bytes())[..16])
        }
    };
    Ok(ObjectComment {
        comment_id,
        object_id: object_id.to_string(),
        author: author.to_string(),
        body: body.to_string(),
        created_ms,
    })
}

fn parse_import_object(
    value: &Json,
    index: usize,
    root: &Path,
    now: u64,
) -> ObjResult<(WorkspaceObject, Vec<ObjectComment>)> {
    let ctx = format!("objects[{index}]");
    let fields = as_json_object(value, &ctx)?;
    check_allowed_keys(
        fields,
        &[
            "id",
            "kind",
            "title",
            "body",
            "status",
            "priority",
            "due_date",
            "project_id",
            "assignee",
            "properties",
            "tags",
            "links",
            "comments",
            "created_ms",
            "updated_ms",
            "revision",
            "archived",
            "archived_ms",
        ],
        &ctx,
    )?;
    let id = json_str(req_field(fields, "id", &ctx)?, &format!("{ctx}.id"))?.to_string();
    validate_object_id(&id)?;
    let kind = json_str(req_field(fields, "kind", &ctx)?, &format!("{ctx}.kind"))?.to_string();
    validate_kind(&kind)?;
    let title = normalize_title(json_str(
        req_field(fields, "title", &ctx)?,
        &format!("{ctx}.title"),
    )?)?;
    let body = match opt_field(fields, "body") {
        None | Some(Json::Null) => String::new(),
        Some(v) => json_str(v, &format!("{ctx}.body"))?.to_string(),
    };
    validate_body(&body)?;
    let status = match opt_field(fields, "status") {
        None | Some(Json::Null) => default_status(&kind).to_string(),
        Some(v) => normalize_status(&kind, json_str(v, &format!("{ctx}.status"))?)?,
    };
    let priority = match opt_u64_field(fields, "priority", &ctx)? {
        Some(n) if n <= 5 => n as u8,
        Some(_) => return Err(invalid(format!("{ctx}.priority must be 0..=5"))),
        None => 0,
    };
    let due_date = match opt_str_field(fields, "due_date", &ctx)? {
        Some(raw) if raw.trim().is_empty() => None,
        Some(raw) => Some(normalize_due_date(&raw)?),
        None => None,
    };
    let project_id = match opt_str_field(fields, "project_id", &ctx)? {
        Some(raw) if raw.trim().is_empty() => None,
        Some(raw) => {
            let pid = raw.trim().to_string();
            validate_object_id(&pid)?;
            Some(pid)
        }
        None => None,
    };
    let assignee = match opt_str_field(fields, "assignee", &ctx)? {
        Some(raw) if raw.trim().is_empty() => None,
        Some(raw) => Some(normalize_assignee(&raw)?),
        None => None,
    };
    let properties_json = match opt_field(fields, "properties") {
        None | Some(Json::Null) => "{}".to_string(),
        Some(v) => {
            if !matches!(v, Json::Object(_)) {
                return Err(invalid(format!("{ctx}.properties must be a JSON object")));
            }
            let canon = canonical_json_string(v)?;
            if canon.len() > MAX_PROPERTIES_BYTES {
                return Err(WorkspaceObjectError::new(
                    "LIMIT_EXCEEDED",
                    format!("{ctx}.properties exceeds {MAX_PROPERTIES_BYTES} bytes"),
                ));
            }
            canon
        }
    };
    let raw_tags: Vec<String> = match opt_field(fields, "tags") {
        None | Some(Json::Null) => Vec::new(),
        Some(v) => {
            let items = as_json_array(v, &format!("{ctx}.tags"))?;
            let mut tags = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                tags.push(
                    json_str(item, &format!("{ctx}.tags[{i}]"))?.to_string(),
                );
            }
            tags
        }
    };
    let tags = normalize_tags(&raw_tags)?;

    let mut parsed_links: Vec<ObjectLink> = Vec::new();
    if let Some(v) = opt_field(fields, "links").filter(|v| !matches!(v, Json::Null)) {
        let items = as_json_array(v, &format!("{ctx}.links"))?;
            if items.len() > MAX_LINKS_PER_OBJECT * 2 {
                return Err(WorkspaceObjectError::new(
                    "LIMIT_EXCEEDED",
                    format!("{ctx}.links exceeds link bound"),
                ));
            }
            for (i, item) in items.iter().enumerate() {
                let lctx = format!("{ctx}.links[{i}]");
                let lf = as_json_object(item, &lctx)?;
                check_allowed_keys(
                    lf,
                    &["dst_kind", "dst_target", "line", "label", "origin"],
                    &lctx,
                )?;
                let dst_kind = json_str(
                    req_field(lf, "dst_kind", &lctx)?,
                    &format!("{lctx}.dst_kind"),
                )?;
                let dst_target = json_str(
                    req_field(lf, "dst_target", &lctx)?,
                    &format!("{lctx}.dst_target"),
                )?;
                let line = match opt_u64_field(lf, "line", &lctx)? {
                    Some(n) if n <= u64::from(MAX_LINE) => n as u32,
                    Some(_) => {
                        return Err(invalid(format!("{lctx}.line must be 0..={MAX_LINE}")))
                    }
                    None => 0,
                };
                let label = opt_str_field(lf, "label", &lctx)?;
                let origin = match opt_str_field(lf, "origin", &lctx)? {
                    Some(o) => o,
                    None => "explicit".to_string(),
                };
                let (kind_n, target_n, line_n, label_n, origin_n) = validate_link_fields(
                    root,
                    dst_kind,
                    dst_target,
                    line,
                    label.as_deref(),
                    &origin,
                )?;
                parsed_links.push(ObjectLink {
                    src_id: id.clone(),
                    dst_kind: kind_n,
                    dst_target: target_n,
                    line: line_n,
                    label: label_n,
                    origin: origin_n,
                    resolved: false,
                    resolved_id: None,
                });
            }
    }
    // Always derive wiki links from body and merge with explicit/imported links.
    let wiki = parse_wiki_links(&body)?;
    for (target, label) in wiki {
        let (kind_n, target_n, line_n, label_n, origin_n) =
            validate_link_fields(root, "object", &target, 0, label.as_deref(), "body")?;
        parsed_links.push(ObjectLink {
            src_id: id.clone(),
            dst_kind: kind_n,
            dst_target: target_n,
            line: line_n,
            label: label_n,
            origin: origin_n,
            resolved: false,
            resolved_id: None,
        });
    }
    let mut dedup_links: BTreeMap<(String, String, u32, String), ObjectLink> = BTreeMap::new();
    for link in parsed_links {
        let key = (
            link.dst_kind.clone(),
            link.dst_target.clone(),
            link.line,
            link.origin.clone(),
        );
        dedup_links.entry(key).or_insert(link);
    }
    if dedup_links.len() > MAX_IMPORT_LINKS_PER_OBJECT {
        return Err(WorkspaceObjectError::new(
            "LIMIT_EXCEEDED",
            format!("{ctx}: object exceeds {MAX_IMPORT_LINKS_PER_OBJECT} links"),
        ));
    }
    let links: Vec<ObjectLink> = dedup_links.into_values().collect();

    let mut comments = Vec::new();
    if let Some(v) = opt_field(fields, "comments").filter(|v| !matches!(v, Json::Null)) {
        let items = as_json_array(v, &format!("{ctx}.comments"))?;
            if items.len() > MAX_COMMENTS_PER_OBJECT {
                return Err(WorkspaceObjectError::new(
                    "LIMIT_EXCEEDED",
                    format!("{ctx}: comments exceed {MAX_COMMENTS_PER_OBJECT}"),
                ));
            }
            for (i, item) in items.iter().enumerate() {
                comments.push(parse_comment_for_import(item, &id, i, now)?);
            }
    }
    let created_ms = opt_u64_field(fields, "created_ms", &ctx)?.unwrap_or(now);
    if created_ms == 0 {
        return Err(invalid(format!("{ctx}.created_ms must be positive")));
    }
    let updated_ms = opt_u64_field(fields, "updated_ms", &ctx)?.unwrap_or(created_ms);
    if updated_ms == 0 {
        return Err(invalid(format!("{ctx}.updated_ms must be positive")));
    }
    let revision = opt_u64_field(fields, "revision", &ctx)?.unwrap_or(1);
    if revision == 0 {
        return Err(invalid(format!("{ctx}.revision must be >= 1")));
    }
    let archived = opt_bool_field(fields, "archived", &ctx)?.unwrap_or(false);
    let archived_ms = if archived {
        opt_u64_field(fields, "archived_ms", &ctx)?.or(Some(updated_ms))
    } else {
        None
    };
    Ok((
        WorkspaceObject {
            id,
            kind,
            title,
            body,
            status,
            priority,
            due_date,
            project_id,
            assignee,
            properties_json,
            tags,
            links,
            created_ms,
            updated_ms,
            revision,
            archived,
            archived_ms,
        },
        comments,
    ))
}

fn load_comments_for_compare(
    conn: &Connection,
    object_id: &str,
) -> ObjResult<Vec<ObjectComment>> {
    load_comments(conn, object_id, MAX_COMMENTS_PER_OBJECT as u32)
}

fn links_structurally_equal(a: &ObjectLink, b: &ObjectLink) -> bool {
    a.src_id == b.src_id
        && a.dst_kind == b.dst_kind
        && a.dst_target == b.dst_target
        && a.line == b.line
        && a.label == b.label
        && a.origin == b.origin
}

fn existing_object_equivalent(
    conn: &Connection,
    existing: &WorkspaceObject,
    source: &WorkspaceObject,
    source_comments: &[ObjectComment],
) -> ObjResult<bool> {
    if existing.id != source.id
        || existing.kind != source.kind
        || existing.title != source.title
        || existing.body != source.body
        || existing.status != source.status
        || existing.priority != source.priority
        || existing.due_date != source.due_date
        || existing.project_id != source.project_id
        || existing.assignee != source.assignee
        || existing.properties_json != source.properties_json
        || existing.created_ms != source.created_ms
        || existing.updated_ms != source.updated_ms
        || existing.revision != source.revision
        || existing.archived != source.archived
        || existing.archived_ms != source.archived_ms
    {
        return Ok(false);
    }
    let existing_tags = load_tags(conn, &existing.id)?;
    if existing_tags != source.tags {
        return Ok(false);
    }
    let existing_links = load_links_raw(conn, &existing.id)?;
    if existing_links.len() != source.links.len() {
        return Ok(false);
    }
    for (a, b) in existing_links.iter().zip(source.links.iter()) {
        if !links_structurally_equal(a, b) {
            return Ok(false);
        }
    }
    let existing_comments = load_comments_for_compare(conn, &existing.id)?;
    if existing_comments.len() != source_comments.len() {
        return Ok(false);
    }
    for (a, b) in existing_comments.iter().zip(source_comments.iter()) {
        if a.comment_id != b.comment_id
            || a.object_id != b.object_id
            || a.author != b.author
            || a.body != b.body
            || a.created_ms != b.created_ms
        {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn import_objects(
    workspace_root: &Path,
    src_dir: &str,
    overwrite: bool,
) -> ObjResult<ImportReport> {
    let store = open_store(workspace_root, false)?;
    let (src_rel, src_root) = prepare_import_directory(&store.root, src_dir)?;
    let manifest_path = src_root.join("manifest.json");
    let manifest_bytes =
        read_file_bounded_regular(&manifest_path, MAX_MANIFEST_BYTES, None, true)?;
    let manifest_text = std::str::from_utf8(&manifest_bytes)
        .map_err(|_| invalid("manifest.json is not valid UTF-8"))?;
    let manifest_json = parse_json(manifest_text).map_err(map_creative)?;
    let mf = as_json_object(&manifest_json, "manifest")?;
    check_unique_keys(mf, "manifest")?;
    let format = json_str(req_field(mf, "format", "manifest")?, "manifest.format")?;
    if format != EXPORT_FORMAT {
        return Err(invalid(format!("unsupported export format '{format}'")));
    }
    let schema_version = json_u64(
        req_field(mf, "schema_version", "manifest")?,
        "manifest.schema_version",
    )?;
    if schema_version != u64::from(SCHEMA_VERSION) {
        return Err(invalid(format!(
            "unsupported export schema_version {schema_version}"
        )));
    }
    let objects_file = json_str(
        req_field(mf, "objects_file", "manifest")?,
        "manifest.objects_file",
    )?;
    if objects_file != OBJECTS_REL {
        return Err(invalid(format!(
            "manifest.objects_file must be '{OBJECTS_REL}'"
        )));
    }
    let integrity = as_json_object(
        req_field(mf, "integrity", "manifest")?,
        "manifest.integrity",
    )?;
    check_unique_keys(integrity, "manifest.integrity")?;
    let algorithm = json_str(
        req_field(integrity, "algorithm", "manifest.integrity")?,
        "manifest.integrity.algorithm",
    )?;
    if algorithm != "blake3" {
        return Err(invalid(format!(
            "unsupported integrity algorithm '{algorithm}'"
        )));
    }
    let files_array = as_json_array(
        req_field(integrity, "files", "manifest.integrity")?,
        "manifest.integrity.files",
    )?;
    if files_array.is_empty() || files_array.len() > MAX_IMPORT_FILES {
        return Err(WorkspaceObjectError::new(
            "LIMIT_EXCEEDED",
            format!("manifest file count must be 1..={MAX_IMPORT_FILES}"),
        ));
    }
    struct ManifestFile {
        path: String,
        bytes: u64,
        blake3: String,
    }
    let mut manifest_files: Vec<ManifestFile> = Vec::with_capacity(files_array.len());
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();
    let mut declared_total: u64 = 0;
    for (i, item) in files_array.iter().enumerate() {
        let ctx = format!("manifest.integrity.files[{i}]");
        let fields = as_json_object(item, &ctx)?;
        check_allowed_keys(fields, &["path", "bytes", "blake3"], &ctx)?;
        let path = json_str(req_field(fields, "path", &ctx)?, &format!("{ctx}.path"))?
            .to_string();
        let _ = safe_rel_components(&path)?;
        if !seen_paths.insert(path.clone()) {
            return Err(invalid(format!("duplicate manifest file path '{path}'")));
        }
        let bytes = json_u64(req_field(fields, "bytes", &ctx)?, &format!("{ctx}.bytes"))?;
        if bytes > MAX_SINGLE_EXPORT_FILE_BYTES as u64 {
            return Err(WorkspaceObjectError::new(
                "LIMIT_EXCEEDED",
                format!("declared size for '{path}' exceeds bound"),
            ));
        }
        let hash = json_str(req_field(fields, "blake3", &ctx)?, &format!("{ctx}.blake3"))?
            .to_string();
        if !is_hex64(&hash) {
            return Err(invalid(format!("{ctx}.blake3 must be 64 lowercase hex chars")));
        }
        declared_total = declared_total
            .checked_add(bytes)
            .ok_or_else(|| invalid("manifest total file bytes overflow"))?;
        if declared_total > MAX_IMPORT_TOTAL_BYTES {
            return Err(WorkspaceObjectError::new(
                "LIMIT_EXCEEDED",
                format!("manifest total file bytes exceed {MAX_IMPORT_TOTAL_BYTES}"),
            ));
        }
        manifest_files.push(ManifestFile {
            path,
            bytes,
            blake3: hash,
        });
    }
    if !seen_paths.contains(OBJECTS_REL) {
        return Err(WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            format!("manifest integrity list is missing {OBJECTS_REL}"),
        ));
    }

    struct AttachmentManifest {
        export_path: String,
        bytes: u64,
        blake3: String,
    }
    let mut attachment_entries: Vec<AttachmentManifest> = Vec::new();
    if let Some(att_json) = opt_field(mf, "attachments").filter(|v| !matches!(v, Json::Null)) {
        let items = as_json_array(att_json, "manifest.attachments")?;
            if items.len() > MAX_EXPORT_ATTACHMENTS {
                return Err(WorkspaceObjectError::new(
                    "LIMIT_EXCEEDED",
                    format!("manifest attachments exceed {MAX_EXPORT_ATTACHMENTS}"),
                ));
            }
            for (i, item) in items.iter().enumerate() {
                let ctx = format!("manifest.attachments[{i}]");
                let fields = as_json_object(item, &ctx)?;
                check_allowed_keys(fields, &["target", "export_path", "bytes", "blake3"], &ctx)?;
                let target = json_str(req_field(fields, "target", &ctx)?, &format!("{ctx}.target"))?;
                if target.trim().is_empty() || target.len() > MAX_TARGET_BYTES {
                    return Err(invalid(format!("{ctx}.target is invalid")));
                }
                let export_path = json_str(
                    req_field(fields, "export_path", &ctx)?,
                    &format!("{ctx}.export_path"),
                )?
                .to_string();
                let _ = safe_rel_components(&export_path)?;
                let bytes = json_u64(req_field(fields, "bytes", &ctx)?, &format!("{ctx}.bytes"))?;
                if bytes > MAX_EXPORT_ATTACHMENT_BYTES {
                    return Err(WorkspaceObjectError::new(
                        "LIMIT_EXCEEDED",
                        format!("{ctx}.bytes exceeds attachment bound"),
                    ));
                }
                let hash = json_str(req_field(fields, "blake3", &ctx)?, &format!("{ctx}.blake3"))?
                    .to_string();
                if !is_hex64(&hash) {
                    return Err(invalid(format!("{ctx}.blake3 must be 64 lowercase hex chars")));
                }
                attachment_entries.push(AttachmentManifest {
                    export_path,
                    bytes,
                    blake3: hash,
                });
            }
    }

    // Verify every manifest-listed file's size and BLAKE3 digest before use.
    let mut verified: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut objects_bytes: Option<Vec<u8>> = None;
    let mut actual_total: u64 = 0;
    let mut markdown_files_verified = 0usize;
    for mf_file in &manifest_files {
        let bytes = read_export_relative(&src_root, &mf_file.path, MAX_SINGLE_EXPORT_FILE_BYTES)?;
        if bytes.len() as u64 != mf_file.bytes {
            return Err(WorkspaceObjectError::new(
                "INTEGRITY_ERROR",
                format!(
                    "size mismatch for {}: manifest {}, actual {}",
                    mf_file.path,
                    mf_file.bytes,
                    bytes.len()
                ),
            ));
        }
        let hash = blake3_hex(&bytes);
        if hash != mf_file.blake3 {
            return Err(WorkspaceObjectError::new(
                "INTEGRITY_ERROR",
                format!("BLAKE3 mismatch for {}: export is corrupt or tampered", mf_file.path),
            ));
        }
        actual_total = actual_total
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| invalid("import total bytes overflow"))?;
        if actual_total > MAX_IMPORT_TOTAL_BYTES {
            return Err(WorkspaceObjectError::new(
                "LIMIT_EXCEEDED",
                format!("import total file bytes exceed {MAX_IMPORT_TOTAL_BYTES}"),
            ));
        }
        if mf_file.path == OBJECTS_REL {
            if bytes.len() > MAX_IMPORT_JSON_BYTES {
                return Err(WorkspaceObjectError::new(
                    "LIMIT_EXCEEDED",
                    format!("{OBJECTS_REL} exceeds {MAX_IMPORT_JSON_BYTES} bytes"),
                ));
            }
            objects_bytes = Some(bytes);
        } else {
            if (mf_file.path.starts_with("notes/")
                || mf_file.path.starts_with("tasks/")
                || mf_file.path.starts_with("projects/"))
                && mf_file.path.ends_with(".md")
            {
                markdown_files_verified += 1;
            }
        }
        verified.insert(mf_file.path.clone(), (mf_file.bytes, mf_file.blake3.clone()));
    }
    let mut attachments_verified = 0usize;
    for att in &attachment_entries {
        match verified.get(&att.export_path) {
            Some((bytes, hash)) if *bytes == att.bytes && *hash == att.blake3 => {
                attachments_verified += 1;
            }
            _ => {
                return Err(WorkspaceObjectError::new(
                    "INTEGRITY_ERROR",
                    format!(
                        "attachment {} is not covered by a matching verified manifest file",
                        att.export_path
                    ),
                ))
            }
        }
    }
    let objects_bytes = objects_bytes.ok_or_else(|| {
        WorkspaceObjectError::new("INTEGRITY_ERROR", "objects file was not verified")
    })?;
    let objects_text = std::str::from_utf8(&objects_bytes)
        .map_err(|_| invalid("data/objects.json is not valid UTF-8"))?;
    let objects_json = parse_json(objects_text).map_err(map_creative)?;
    let of = as_json_object(&objects_json, "objects_file")?;
    check_unique_keys(of, "objects_file")?;
    let obj_format = json_str(req_field(of, "format", "objects_file")?, "objects_file.format")?;
    if obj_format != OBJECTS_FORMAT {
        return Err(invalid(format!("unsupported objects format '{obj_format}'")));
    }
    let obj_schema = json_u64(
        req_field(of, "schema_version", "objects_file")?,
        "objects_file.schema_version",
    )?;
    if obj_schema != u64::from(SCHEMA_VERSION) {
        return Err(invalid(format!(
            "unsupported objects schema_version {obj_schema}"
        )));
    }
    let items = as_json_array(
        req_field(of, "objects", "objects_file")?,
        "objects_file.objects",
    )?;
    if items.len() > MAX_OBJECTS {
        return Err(WorkspaceObjectError::new(
            "LIMIT_EXCEEDED",
            format!("import exceeds {MAX_OBJECTS} objects"),
        ));
    }
    if let Some(declared_count) = opt_u64_field(mf, "object_count", "manifest")?
        .filter(|n| *n != items.len() as u64)
    {
        return Err(WorkspaceObjectError::new(
            "INTEGRITY_ERROR",
            format!(
                "manifest object_count {declared_count} does not match objects array {}",
                items.len()
            ),
        ));
    }

    let now = now_ms()?;
    let mut parsed: Vec<(WorkspaceObject, Vec<ObjectComment>)> = Vec::with_capacity(items.len());
    let mut parsed_ids: HashSet<String> = HashSet::new();
    let mut comment_ids: HashSet<String> = HashSet::new();
    for (i, item) in items.iter().enumerate() {
        let (obj, comments) = parse_import_object(item, i, &store.root, now)?;
        if !parsed_ids.insert(obj.id.clone()) {
            return Err(invalid(format!("duplicate object id '{}' in import", obj.id)));
        }
        for c in &comments {
            if !comment_ids.insert(c.comment_id.clone()) {
                return Err(invalid(format!(
                    "duplicate comment_id '{}' in import",
                    c.comment_id
                )));
            }
        }
        parsed.push((obj, comments));
    }

    // Existing IDs and kinds for conflict checks and project reference validation.
    let mut existing_ids: HashSet<String> = HashSet::new();
    let mut final_kinds: HashMap<String, String> = HashMap::new();
    {
        let mut stmt = store
            .conn
            .prepare("SELECT id, kind FROM objects")
            .map_err(|e| db_err("prepare existing objects", e))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| db_err("query existing objects", e))?;
        for row in rows {
            let (id, kind) = row.map_err(|e| db_err("read existing object", e))?;
            existing_ids.insert(id.clone());
            final_kinds.insert(id, kind);
        }
    }
    let mut conflicts: Vec<String> = Vec::new();
    for (obj, _) in &parsed {
        if existing_ids.contains(&obj.id) {
            conflicts.push(obj.id.clone());
        }
    }
    if !conflicts.is_empty() && !overwrite {
        conflicts.sort();
        let sample: Vec<&str> = conflicts.iter().take(5).map(String::as_str).collect();
        return Err(WorkspaceObjectError::new(
            "CONFLICT",
            format!(
                "{} object id(s) already exist ({}); pass overwrite=true to replace them",
                conflicts.len(),
                sample.join(", ")
            ),
        ));
    }
    for (obj, _) in &parsed {
        final_kinds.insert(obj.id.clone(), obj.kind.clone());
    }
    for (obj, _) in &parsed {
        if let Some(pid) = obj.project_id.as_deref() {
            if obj.kind == "project" {
                return Err(invalid(format!(
                    "project '{}' cannot have a parent project_id",
                    obj.id
                )));
            }
            if pid == obj.id {
                return Err(invalid(format!(
                    "object '{}' cannot reference itself as project_id",
                    obj.id
                )));
            }
            match final_kinds.get(pid).map(String::as_str) {
                Some("project") => {}
                Some(_) => {
                    return Err(invalid(format!(
                        "object '{}' project_id '{}' does not reference a project",
                        obj.id, pid
                    )))
                }
                None => {
                    return Err(invalid(format!(
                        "object '{}' project_id '{}' does not reference an existing object",
                        obj.id, pid
                    )))
                }
            }
        }
    }

    let (imported_count, overwritten_count, skipped_count, links_expected, links_preserved) =
        with_tx(&store, |tx| {
            let mut imported = 0usize;
            let mut overwritten = 0usize;
            let mut skipped = 0usize;
            for (source, comments) in &parsed {
                let existing = load_object_base(tx, &source.id)?;
                match existing {
                    None => {
                        insert_object_row(tx, source)?;
                        replace_tags(tx, &source.id, &source.tags)?;
                        for link in &source.links {
                            insert_link_row(tx, link)?;
                        }
                        for c in comments {
                            tx.execute(
                                "INSERT INTO comments(comment_id, object_id, author, body, created_ms) VALUES(?1, ?2, ?3, ?4, ?5)",
                                params![
                                    c.comment_id,
                                    c.object_id,
                                    c.author,
                                    c.body,
                                    u64_to_i64(c.created_ms, "created_ms")?
                                ],
                            )
                            .map_err(|e| map_comment_insert_err(&c.comment_id, e))?;
                        }
                        imported += 1;
                    }
                    Some(mut existing) => {
                        if !overwrite {
                            return Err(WorkspaceObjectError::new(
                                "CONFLICT",
                                format!("object '{}' already exists", source.id),
                            ));
                        }
                        if existing_object_equivalent(tx, &existing, source, comments)? {
                            skipped += 1;
                            continue;
                        }
                        existing.kind = source.kind.clone();
                        existing.title = source.title.clone();
                        existing.body = source.body.clone();
                        existing.status = source.status.clone();
                        existing.priority = source.priority;
                        existing.due_date = source.due_date.clone();
                        existing.project_id = source.project_id.clone();
                        existing.assignee = source.assignee.clone();
                        existing.properties_json = source.properties_json.clone();
                        existing.tags = source.tags.clone();
                        existing.created_ms = source.created_ms;
                        existing.updated_ms = source.updated_ms;
                        existing.revision = source.revision;
                        existing.archived = source.archived;
                        existing.archived_ms = source.archived_ms;
                        update_object_row_fields(tx, &existing)?;
                        replace_tags(tx, &source.id, &source.tags)?;
                        tx.execute(
                            "DELETE FROM links WHERE src_id=?1",
                            params![source.id],
                        )
                        .map_err(|e| db_err("clear links", e))?;
                        for link in &source.links {
                            insert_link_row(tx, link)?;
                        }
                        tx.execute(
                            "DELETE FROM comments WHERE object_id=?1",
                            params![source.id],
                        )
                        .map_err(|e| db_err("clear comments", e))?;
                        for c in comments {
                            tx.execute(
                                "INSERT INTO comments(comment_id, object_id, author, body, created_ms) VALUES(?1, ?2, ?3, ?4, ?5)",
                                params![
                                    c.comment_id,
                                    c.object_id,
                                    c.author,
                                    c.body,
                                    u64_to_i64(c.created_ms, "created_ms")?
                                ],
                            )
                            .map_err(|e| map_comment_insert_err(&c.comment_id, e))?;
                        }
                        overwritten += 1;
                    }
                }
            }
            let mut expected = 0usize;
            let mut preserved = 0usize;
            let mut check_stmt = tx
                .prepare(
                    "SELECT 1 FROM links WHERE src_id=?1 AND dst_kind=?2 AND dst_target=?3 AND line=?4 AND origin=?5",
                )
                .map_err(|e| db_err("prepare link verification", e))?;
            for (source, _) in &parsed {
                for link in &source.links {
                    expected += 1;
                    let found: Option<i64> = check_stmt
                        .query_row(
                            params![
                                link.src_id,
                                link.dst_kind,
                                link.dst_target,
                                i64::from(link.line),
                                link.origin
                            ],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(|e| db_err("verify preserved link", e))?;
                    if found.is_some() {
                        preserved += 1;
                    }
                }
            }
            let final_count: i64 = tx
                .query_row("SELECT COUNT(*) FROM objects", [], |r| r.get(0))
                .map_err(|e| db_err("count objects after import", e))?;
            if final_count < 0 || final_count as usize > MAX_OBJECTS {
                return Err(WorkspaceObjectError::new(
                    "LIMIT_EXCEEDED",
                    format!(
                        "import would exceed the {MAX_OBJECTS}-object workspace limit ({final_count} objects)"
                    ),
                ));
            }
            let orphan: Option<String> = tx
                .query_row(
                    "SELECT o.id FROM objects o WHERE o.project_id IS NOT NULL \
                     AND NOT EXISTS (SELECT 1 FROM objects p WHERE p.id = o.project_id AND p.kind = 'project') \
                     ORDER BY o.id ASC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| db_err("verify project references after import", e))?;
            if let Some(id) = orphan {
                return Err(invalid(format!(
                    "object '{id}' would reference a project_id that is not a project after import"
                )));
            }
            Ok((imported, overwritten, skipped, expected, preserved))
        })?;

    let object_count = count_objects(&store.conn)?;
    let scalar = |sql: &str| -> ObjResult<u64> {
        store
            .conn
            .query_row(sql, [], |r| r.get::<_, i64>(0))
            .map(|n| n.max(0) as u64)
            .map_err(|e| db_err("count", e))
    };
    let pct = if links_expected == 0 {
        "100.00".to_string()
    } else {
        format!(
            "{:.2}",
            (links_preserved as f64 * 100.0) / (links_expected as f64)
        )
    };
    Ok(ImportReport {
        import_dir: src_rel,
        source_objects: parsed.len(),
        imported_count,
        overwritten_count,
        skipped_count,
        object_count,
        tag_count: scalar("SELECT COUNT(*) FROM tags")?,
        link_count: scalar("SELECT COUNT(*) FROM links")?,
        comment_count: scalar("SELECT COUNT(*) FROM comments")?,
        links_expected,
        links_preserved,
        link_preservation_pct: pct,
        markdown_files_verified,
        attachments_verified,
    })
}

fn map_comment_insert_err(comment_id: &str, e: rusqlite::Error) -> WorkspaceObjectError {
    let msg = e.to_string();
    if msg.contains("UNIQUE constraint failed") {
        WorkspaceObjectError::new(
            "CONFLICT",
            format!("comment_id '{comment_id}' conflicts with an existing comment"),
        )
    } else {
        db_err("insert comment", e)
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    static WS_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempWs(PathBuf);

    impl TempWs {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let seq = WS_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "wright_workspace_objects_{tag}_{}_{nanos}_{seq}",
                std::process::id()
            ));
            fs::DirBuilder::new()
                .mode(PRIVATE_DIR_MODE)
                .create(&dir)
                .expect("create temp workspace");
            Self(dir)
        }

        fn path(&self, rel: &str) -> PathBuf {
            self.0.join(rel)
        }

        fn write(&self, rel: &str, data: &[u8]) {
            let p = self.path(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(&p, data).expect("write fixture file");
        }

        fn write_str(&self, rel: &str, text: &str) {
            self.write(rel, text.as_bytes());
        }
    }

    impl Drop for TempWs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn assert_err<T: std::fmt::Debug>(res: ObjResult<T>, code: &str) -> WorkspaceObjectError {
        match res {
            Ok(value) => panic!("expected error {code}, got Ok({value:?})"),
            Err(err) => {
                assert_eq!(err.code, code, "unexpected error: {err}");
                err
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn create_fixture_object(
        ws: &TempWs,
        id: &str,
        kind: &str,
        title: &str,
        body: &str,
        status: Option<&str>,
        priority: Option<u8>,
        due_date: Option<&str>,
        project_id: Option<&str>,
        tags: &[&str],
        properties_json: Option<&str>,
    ) -> WorkspaceObject {
        create_object(
            &ws.0,
            CreateObjectInput {
                id: Some(id.to_string()),
                kind: kind.to_string(),
                title: title.to_string(),
                body: body.to_string(),
                status: status.map(str::to_string),
                priority,
                due_date: due_date.map(str::to_string),
                project_id: project_id.map(str::to_string),
                assignee: Some("M".to_string()),
                properties_json: properties_json.map(str::to_string),
                tags: tags.iter().map(|s| (*s).to_string()).collect(),
            },
        )
        .expect("create fixture object")
    }

    fn copy_private_tree(src: &Path, dst: &Path) -> usize {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).expect("create copy parent");
            fs::set_permissions(parent, fs::Permissions::from_mode(PRIVATE_DIR_MODE))
                .expect("chmod copy parent");
        }
        fs::DirBuilder::new()
            .mode(PRIVATE_DIR_MODE)
            .create(dst)
            .expect("create copy dest");
        fs::set_permissions(dst, fs::Permissions::from_mode(PRIVATE_DIR_MODE))
            .expect("chmod copy dest");
        let mut count = 0usize;
        for entry in fs::read_dir(src).expect("read src dir") {
            let entry = entry.expect("dir entry");
            let meta = entry.metadata().expect("entry metadata");
            let target = dst.join(entry.file_name());
            if meta.is_dir() {
                count += copy_private_tree(&entry.path(), &target);
            } else if meta.is_file() {
                fs::copy(entry.path(), &target).expect("copy file");
                fs::set_permissions(&target, fs::Permissions::from_mode(PRIVATE_FILE_MODE))
                    .expect("chmod copied file");
                count += 1;
            } else {
                panic!("unexpected fixture file type in {}", entry.path().display());
            }
        }
        count
    }

    #[test]
    fn fails_closed_until_provisioned_and_enforces_crud_validation() {
        let ws = TempWs::new("crud");
        ws.write_str("docs/readme.md", "hello workspace\n");
        assert_err(workspace_objects_status(&ws.0), "NOT_PROVISIONED");

        provision_workspace_objects_store(&ws.0).expect("provision");
        provision_workspace_objects_store(&ws.0).expect("provision idempotent");
        let status0 = workspace_objects_status(&ws.0).expect("status");
        assert_eq!(status0.schema_version, SCHEMA_VERSION);
        assert_eq!(status0.workspace_id.len(), 32);
        assert_eq!(status0.object_count, 0);

        let beta = create_fixture_object(
            &ws,
            "note_beta",
            "note",
            "Beta Page",
            "Beta body.",
            None,
            None,
            None,
            None,
            &["Reference"],
            None,
        );
        assert_eq!(beta.tags, vec!["reference".to_string()]);
        assert_eq!(beta.properties_json, "{}");

        let alpha = create_fixture_object(
            &ws,
            "note_alpha",
            "note",
            "Alpha Note",
            "Links to [[note_beta]] and [[Missing Page]].",
            None,
            Some(3),
            Some("2026-02-28"),
            None,
            &["Work", "#work", "urgent"],
            Some("{\"b\":2,\"a\":1}"),
        );
        assert_eq!(alpha.tags, vec!["urgent".to_string(), "work".to_string()]);
        assert_eq!(alpha.properties_json, "{\"a\":1,\"b\":2}");
        assert_eq!(alpha.links.len(), 2);
        let beta_link = alpha
            .links
            .iter()
            .find(|l| l.dst_target == "note_beta")
            .expect("beta link");
        assert!(beta_link.resolved);
        assert_eq!(beta_link.resolved_id.as_deref(), Some("note_beta"));
        assert_eq!(beta_link.origin, "body");
        let missing_link = alpha
            .links
            .iter()
            .find(|l| l.dst_target == "Missing Page")
            .expect("missing link");
        assert!(!missing_link.resolved);

        let alpha = add_link(
            &ws.0,
            "note_alpha",
            "file",
            "docs/readme.md",
            Some(12),
            Some("Readme"),
        )
        .expect("file link");
        assert_eq!(alpha.revision, 2);
        let alpha = add_link(
            &ws.0,
            "note_alpha",
            "url",
            "https://example.com/spec",
            None,
            None,
        )
        .expect("url link");
        assert!(alpha
            .links
            .iter()
            .any(|l| l.dst_kind == "url" && l.resolved));
        let alpha = add_link(&ws.0, "note_alpha", "object", "ghost", Some(5), None)
            .expect("explicit object link");
        assert_eq!(alpha.links.len(), 5);
        assert_err(
            add_link(&ws.0, "note_alpha", "file", "../outside", None, None),
            "POLICY_BLOCKED",
        );
        assert_err(
            add_link(&ws.0, "note_alpha", "file", ".wright/secret", None, None),
            "POLICY_BLOCKED",
        );
        assert_err(
            add_link(&ws.0, "note_alpha", "url", "ftp://example.com", None, None),
            "INVALID_ARGUMENT",
        );
        assert_err(
            add_link(&ws.0, "note_alpha", "badkind", "x", None, None),
            "INVALID_ARGUMENT",
        );

        let back = backlinks(&ws.0, "note_beta", false).expect("backlinks");
        assert_eq!(back.incoming.len(), 1);
        assert_eq!(back.incoming[0].src_id, "note_alpha");
        assert_eq!(back.incoming[0].origin, "body");
        assert_eq!(back.outgoing.len(), 0);

        let alpha_back = backlinks(&ws.0, "note_alpha", false).expect("backlinks alpha");
        assert_eq!(alpha_back.outgoing.len(), 5);
        assert_eq!(alpha_back.broken.len(), 2);

        assert_err(
            update_object(
                &ws.0,
                UpdateObjectInput {
                    id: "note_alpha".into(),
                    title: Some("Nope".into()),
                    body: None,
                    status: None,
                    priority: None,
                    due_date: None,
                    project_id: None,
                    assignee: None,
                    properties_json: None,
                    tags: None,
                    expected_revision: Some(99),
                },
            ),
            "CONFLICT",
        );
        let current_rev = load_object(&open_store(&ws.0, false).unwrap(), "note_alpha")
            .expect("load alpha")
            .revision;
        let alpha = update_object(
            &ws.0,
            UpdateObjectInput {
                id: "note_alpha".into(),
                title: Some("Alpha Renamed".into()),
                body: Some("Fresh body without wiki links.".into()),
                status: Some("draft".into()),
                priority: None,
                due_date: Some(String::new()),
                project_id: None,
                assignee: None,
                properties_json: None,
                tags: Some(vec!["Done".into(), "done".into()]),
                expected_revision: Some(current_rev),
            },
        )
        .expect("update alpha");
        assert_eq!(alpha.revision, current_rev + 1);
        assert_eq!(alpha.status, "draft");
        assert_eq!(alpha.due_date, None);
        assert_eq!(alpha.tags, vec!["done".to_string()]);
        assert_eq!(alpha.links.len(), 3);
        assert!(alpha.links.iter().all(|l| l.origin == "explicit"));

        let back_after = backlinks(&ws.0, "note_beta", false).expect("backlinks after");
        assert_eq!(back_after.incoming.len(), 0);

        let comment = add_comment(&ws.0, "note_alpha", "M", "Looks good").expect("comment");
        assert!(comment.comment_id.starts_with("c_"));
        let comments = list_comments(&ws.0, "note_alpha", None).expect("list comments");
        assert_eq!(comments.len(), 1);
        assert_eq!(comments[0].body, "Looks good");
        assert_err(add_comment(&ws.0, "note_alpha", "", "x"), "INVALID_ARGUMENT");
        assert_err(add_comment(&ws.0, "note_alpha", "M", "   "), "INVALID_ARGUMENT");

        let project = create_fixture_object(
            &ws,
            "project_one",
            "project",
            "Project One",
            "Project body.",
            None,
            None,
            None,
            None,
            &["Active"],
            None,
        );
        assert_eq!(project.status, "active");

        let task = create_fixture_object(
            &ws,
            "task_one",
            "task",
            "Ship P0",
            "Task body.",
            Some("in_progress"),
            Some(4),
            Some("2024-02-29"),
            Some("project_one"),
            &["Release"],
            Some("{\"estimate\":3}"),
        );
        assert_eq!(task.status, "in_progress");
        assert_eq!(task.tags, vec!["release".to_string()]);
        assert_eq!(task.project_id.as_deref(), Some("project_one"));

        assert_err(
            create_object(
                &ws.0,
                CreateObjectInput {
                    id: Some("bad_kind".into()),
                    kind: "epic".into(),
                    title: "Bad".into(),
                    body: String::new(),
                    status: None,
                    priority: None,
                    due_date: None,
                    project_id: None,
                    assignee: None,
                    properties_json: None,
                    tags: vec![],
                },
            ),
            "INVALID_ARGUMENT",
        );
        assert_err(
            create_object(
                &ws.0,
                CreateObjectInput {
                    id: Some("bad_status".into()),
                    kind: "note".into(),
                    title: "Bad".into(),
                    body: String::new(),
                    status: Some("todo".into()),
                    priority: None,
                    due_date: None,
                    project_id: None,
                    assignee: None,
                    properties_json: None,
                    tags: vec![],
                },
            ),
            "INVALID_ARGUMENT",
        );
        assert_err(
            create_object(
                &ws.0,
                CreateObjectInput {
                    id: Some("bad_date".into()),
                    kind: "task".into(),
                    title: "Bad".into(),
                    body: String::new(),
                    status: None,
                    priority: None,
                    due_date: Some("2025-02-29".into()),
                    project_id: None,
                    assignee: None,
                    properties_json: None,
                    tags: vec![],
                },
            ),
            "INVALID_ARGUMENT",
        );
        assert_err(
            create_object(
                &ws.0,
                CreateObjectInput {
                    id: Some("bad_priority".into()),
                    kind: "task".into(),
                    title: "Bad".into(),
                    body: String::new(),
                    status: None,
                    priority: Some(6),
                    due_date: None,
                    project_id: None,
                    assignee: None,
                    properties_json: None,
                    tags: vec![],
                },
            ),
            "INVALID_ARGUMENT",
        );
        assert_err(
            create_object(
                &ws.0,
                CreateObjectInput {
                    id: Some("bad_project_ref".into()),
                    kind: "task".into(),
                    title: "Bad".into(),
                    body: String::new(),
                    status: None,
                    priority: None,
                    due_date: None,
                    project_id: Some("note_beta".into()),
                    assignee: None,
                    properties_json: None,
                    tags: vec![],
                },
            ),
            "INVALID_ARGUMENT",
        );
        assert_err(
            create_object(
                &ws.0,
                CreateObjectInput {
                    id: Some("bad_project_parent".into()),
                    kind: "project".into(),
                    title: "Bad".into(),
                    body: String::new(),
                    status: None,
                    priority: None,
                    due_date: None,
                    project_id: Some("project_one".into()),
                    assignee: None,
                    properties_json: None,
                    tags: vec![],
                },
            ),
            "INVALID_ARGUMENT",
        );
        assert_err(
            create_object(
                &ws.0,
                CreateObjectInput {
                    id: Some("bad_title".into()),
                    kind: "note".into(),
                    title: "x".repeat(MAX_TITLE_BYTES + 1),
                    body: String::new(),
                    status: None,
                    priority: None,
                    due_date: None,
                    project_id: None,
                    assignee: None,
                    properties_json: None,
                    tags: vec![],
                },
            ),
            "INVALID_ARGUMENT",
        );
        assert_err(
            create_object(
                &ws.0,
                CreateObjectInput {
                    id: Some("bad_tag".into()),
                    kind: "note".into(),
                    title: "Bad".into(),
                    body: String::new(),
                    status: None,
                    priority: None,
                    due_date: None,
                    project_id: None,
                    assignee: None,
                    properties_json: None,
                    tags: vec!["bad tag!".into()],
                },
            ),
            "INVALID_ARGUMENT",
        );
        assert_err(
            create_object(
                &ws.0,
                CreateObjectInput {
                    id: Some("bad_props".into()),
                    kind: "note".into(),
                    title: "Bad".into(),
                    body: String::new(),
                    status: None,
                    priority: None,
                    due_date: None,
                    project_id: None,
                    assignee: None,
                    properties_json: Some("[1,2]".into()),
                    tags: vec![],
                },
            ),
            "INVALID_ARGUMENT",
        );
        assert_err(
            create_object(
                &ws.0,
                CreateObjectInput {
                    id: Some("-bad-id".into()),
                    kind: "note".into(),
                    title: "Bad".into(),
                    body: String::new(),
                    status: None,
                    priority: None,
                    due_date: None,
                    project_id: None,
                    assignee: None,
                    properties_json: None,
                    tags: vec![],
                },
            ),
            "INVALID_ARGUMENT",
        );
        assert_err(
            create_object(
                &ws.0,
                CreateObjectInput {
                    id: Some("note_beta".into()),
                    kind: "note".into(),
                    title: "Dup".into(),
                    body: String::new(),
                    status: None,
                    priority: None,
                    due_date: None,
                    project_id: None,
                    assignee: None,
                    properties_json: None,
                    tags: vec![],
                },
            ),
            "CONFLICT",
        );

        let archived = archive_object(&ws.0, "note_beta", false).expect("archive");
        assert!(archived.archived);
        assert!(archived.archived_ms.is_some());
        let page = list_objects(&ws.0, ListQuery::default()).expect("list default");
        assert_eq!(page.total, 3);
        assert!(page.objects.iter().all(|o| !o.archived));
        let page_all = list_objects(
            &ws.0,
            ListQuery {
                include_archived: true,
                ..ListQuery::default()
            },
        )
        .expect("list all");
        assert_eq!(page_all.total, 4);
        let restored = archive_object(&ws.0, "note_beta", true).expect("restore");
        assert!(!restored.archived);
        assert_eq!(restored.archived_ms, None);

        let tasks = list_objects(
            &ws.0,
            ListQuery {
                kind: Some("task".into()),
                status: Some("in_progress".into()),
                tag: Some("release".into()),
                project_id: Some("project_one".into()),
                include_archived: false,
                limit: 50,
                offset: 0,
            },
        )
        .expect("filtered list");
        assert_eq!(tasks.total, 1);
        assert_eq!(tasks.objects[0].id, "task_one");
        assert_err(
            list_objects(
                &ws.0,
                ListQuery {
                    status: Some("IN_PROGRESS".into()),
                    ..ListQuery::default()
                },
            ),
            "INVALID_ARGUMENT",
        );

        let hits = search_objects(&ws.0, "Renamed", ListQuery::default()).expect("search title");
        assert_eq!(hits.total, 1);
        assert_eq!(hits.objects[0].id, "note_alpha");
        assert!(hits.objects[0].snippet.is_some());
        let tag_hits =
            search_objects(&ws.0, "release", ListQuery::default()).expect("search tag");
        assert_eq!(tag_hits.total, 1);
        assert_eq!(tag_hits.objects[0].id, "task_one");

        let status = workspace_objects_status(&ws.0).expect("status final");
        assert_eq!(status.object_count, 4);
        assert_eq!(status.active_count, 4);
        assert_eq!(status.counts_by_kind.get("note"), Some(&2));
        assert_eq!(status.counts_by_kind.get("task"), Some(&1));
        assert_eq!(status.counts_by_kind.get("project"), Some(&1));
        assert_eq!(status.link_count, 3);
        assert_eq!(status.comment_count, 1);
        assert_eq!(status.broken_link_count, 1);
        assert_eq!(status.broken_links[0].dst_target, "ghost");
    }

    #[test]
    fn rejects_symlinked_store_and_policy_violations() {
        let ws = TempWs::new("symlink_db");
        fs::create_dir(ws.path(".wright")).expect("mkdir .wright");
        fs::set_permissions(ws.path(".wright"), fs::Permissions::from_mode(PRIVATE_DIR_MODE))
            .expect("chmod .wright");
        ws.write_str("outside.db", "not a database");
        symlink("../outside.db", ws.path(".wright/workspace_objects.db")).expect("symlink db");
        assert_err(provision_workspace_objects_store(&ws.0), "INTEGRITY_ERROR");
        assert_err(workspace_objects_status(&ws.0), "INTEGRITY_ERROR");

        let ws_replaced = TempWs::new("symlink_replaced");
        provision_workspace_objects_store(&ws_replaced.0).expect("provision");
        ws_replaced.write_str("outside.db", "not a database");
        fs::remove_file(ws_replaced.path(".wright/workspace_objects.db")).expect("remove db");
        symlink(
            "../outside.db",
            ws_replaced.path(".wright/workspace_objects.db"),
        )
        .expect("symlink replaced db");
        assert_err(workspace_objects_status(&ws_replaced.0), "INTEGRITY_ERROR");

        let ws_perm = TempWs::new("bad_perm");
        provision_workspace_objects_store(&ws_perm.0).expect("provision");
        fs::set_permissions(
            ws_perm.path(".wright/workspace_objects.db"),
            fs::Permissions::from_mode(0o644),
        )
        .expect("chmod db");
        assert_err(workspace_objects_status(&ws_perm.0), "INTEGRITY_ERROR");

        let ws_policy = TempWs::new("policy");
        ws_policy.write_str("docs/readme.md", "hello\n");
        provision_workspace_objects_store(&ws_policy.0).expect("provision");
        let note = create_fixture_object(
            &ws_policy,
            "note_policy",
            "note",
            "Policy",
            "Body",
            None,
            None,
            None,
            None,
            &[],
            None,
        );
        assert_eq!(note.id, "note_policy");
        symlink("docs/readme.md", ws_policy.path("link.md")).expect("symlink file");
        assert_err(
            add_link(&ws_policy.0, "note_policy", "file", "link.md", None, None),
            "POLICY_BLOCKED",
        );
        assert_err(
            export_objects(&ws_policy.0, "../escape", false),
            "POLICY_BLOCKED",
        );
        assert_err(
            export_objects(&ws_policy.0, "/etc/wright-export", false),
            "POLICY_BLOCKED",
        );
        assert_err(
            export_objects(&ws_policy.0, ".wright", false),
            "POLICY_BLOCKED",
        );
        assert_err(
            import_objects(&ws_policy.0, "../escape", false),
            "POLICY_BLOCKED",
        );
        assert_err(
            import_objects(&ws_policy.0, ".wright", false),
            "POLICY_BLOCKED",
        );
    }

    #[test]
    fn export_import_roundtrip_idempotency_conflict_and_tamper_detection() {
        let ws = TempWs::new("export_src");
        ws.write_str("docs/spec.txt", "spec-v1\n");
        provision_workspace_objects_store(&ws.0).expect("provision");

        create_fixture_object(
            &ws,
            "proj_1",
            "project",
            "Project One",
            "Project body",
            None,
            None,
            None,
            None,
            &["core"],
            None,
        );
        create_fixture_object(
            &ws,
            "note_1",
            "note",
            "Linked Note",
            "See [[task_1]] and [[note_missing]].",
            None,
            Some(2),
            None,
            None,
            &["docs"],
            Some("{\"topic\":\"p0\"}"),
        );
        create_fixture_object(
            &ws,
            "task_1",
            "task",
            "Task One",
            "Task body.",
            Some("in_progress"),
            Some(4),
            Some("2026-12-31"),
            Some("proj_1"),
            &["release"],
            Some("{\"estimate\":5}"),
        );
        create_fixture_object(
            &ws,
            "note_arch",
            "note",
            "Archived Note",
            "Archived body",
            Some("published"),
            None,
            None,
            None,
            &[],
            None,
        );
        add_link(
            &ws.0,
            "task_1",
            "file",
            "docs/spec.txt",
            Some(7),
            Some("Spec"),
        )
        .expect("file link");
        add_link(
            &ws.0,
            "task_1",
            "url",
            "https://example.com/spec",
            None,
            None,
        )
        .expect("url link");
        add_comment(&ws.0, "note_1", "M", "First comment").expect("comment 1");
        add_comment(&ws.0, "note_1", "M", "Second comment").expect("comment 2");
        archive_object(&ws.0, "note_arch", false).expect("archive");

        let report = export_objects(&ws.0, "exports/backup", false).expect("export");
        assert_eq!(report.export_dir, "exports/backup");
        assert_eq!(report.object_count, 4);
        assert_eq!(report.markdown_files, 4);
        assert_eq!(report.attachment_count, 1);
        assert_eq!(report.link_count, 4);
        assert_eq!(report.objects_blake3.len(), 64);
        assert_eq!(report.manifest_blake3.len(), 64);
        for rel in [
            "exports/backup/manifest.json",
            "exports/backup/data/objects.json",
            "exports/backup/notes/note_1.md",
            "exports/backup/notes/note_arch.md",
            "exports/backup/tasks/task_1.md",
            "exports/backup/projects/proj_1.md",
        ] {
            assert!(ws.path(rel).is_file(), "missing export file {rel}");
        }
        let attachments: Vec<_> = fs::read_dir(ws.path("exports/backup/attachments"))
            .expect("attachments dir")
            .collect();
        assert_eq!(attachments.len(), 1);
        let manifest_text =
            fs::read_to_string(ws.path("exports/backup/manifest.json")).expect("manifest");
        assert!(manifest_text.contains(EXPORT_FORMAT));
        assert_eq!(blake3_hex(manifest_text.as_bytes()), report.manifest_blake3);
        let objects_text =
            fs::read_to_string(ws.path("exports/backup/data/objects.json")).expect("objects json");
        assert_eq!(blake3_hex(objects_text.as_bytes()), report.objects_blake3);
        let parsed_manifest = parse_json(&manifest_text).expect("manifest json");
        let mf = as_json_object(&parsed_manifest, "manifest").expect("manifest object");
        let integrity = as_json_object(
            req_field(mf, "integrity", "manifest").expect("integrity"),
            "integrity",
        )
        .expect("integrity object");
        let files = as_json_array(
            req_field(integrity, "files", "integrity").expect("files"),
            "files",
        )
        .expect("files array");
        assert_eq!(files.len(), 1 + 4 + 1);
        let manifest_note = ws.path("exports/backup/notes/note_1.md");
        let note_md = fs::read_to_string(&manifest_note).expect("note markdown");
        assert!(note_md.contains("id: note_1"));
        assert!(note_md.contains("[[task_1]]"));

        assert_err(
            export_objects(&ws.0, "exports/backup", false),
            "CONFLICT",
        );
        export_objects(&ws.0, "exports/backup", true).expect("overwrite export");

        let ws_dst = TempWs::new("export_dst");
        ws_dst.write_str("docs/spec.txt", "spec-v1\n");
        provision_workspace_objects_store(&ws_dst.0).expect("provision dst");
        let copied = copy_private_tree(&ws.path("exports/backup"), &ws_dst.path("exports/backup"));
        assert_eq!(copied, 7);
        let imported = import_objects(&ws_dst.0, "exports/backup", false).expect("import");
        assert_eq!(imported.source_objects, 4);
        assert_eq!(imported.imported_count, 4);
        assert_eq!(imported.overwritten_count, 0);
        assert_eq!(imported.skipped_count, 0);
        assert_eq!(imported.object_count, 4);
        assert_eq!(imported.comment_count, 2);
        assert_eq!(imported.links_expected, 4);
        assert_eq!(imported.links_preserved, 4);
        assert_eq!(imported.link_preservation_pct, "100.00");
        assert_eq!(imported.markdown_files_verified, 4);
        assert_eq!(imported.attachments_verified, 1);

        let note = load_object(&open_store(&ws_dst.0, false).unwrap(), "note_1")
            .expect("load imported note");
        assert_eq!(note.title, "Linked Note");
        assert_eq!(note.revision, 1);
        assert_eq!(note.tags, vec!["docs".to_string()]);
        assert_eq!(note.links.len(), 2);
        assert!(note
            .links
            .iter()
            .any(|l| l.dst_target == "task_1" && l.resolved));
        let comments = list_comments(&ws_dst.0, "note_1", None).expect("comments");
        assert_eq!(comments.len(), 2);
        assert_eq!(comments[0].body, "First comment");
        let task = load_object(&open_store(&ws_dst.0, false).unwrap(), "task_1").expect("task");
        assert_eq!(task.project_id.as_deref(), Some("proj_1"));
        assert_eq!(task.links.len(), 2);
        assert!(task.links.iter().all(|l| l.resolved));
        let archived =
            load_object(&open_store(&ws_dst.0, false).unwrap(), "note_arch").expect("archived");
        assert!(archived.archived);
        assert!(archived.archived_ms.is_some());
        let back = backlinks(&ws_dst.0, "task_1", false).expect("backlinks");
        assert_eq!(back.incoming.len(), 1);
        assert_eq!(back.incoming[0].src_id, "note_1");

        assert_err(
            import_objects(&ws_dst.0, "exports/backup", false),
            "CONFLICT",
        );
        let again = import_objects(&ws_dst.0, "exports/backup", true).expect("idempotent import");
        assert_eq!(again.imported_count, 0);
        assert_eq!(again.overwritten_count, 0);
        assert_eq!(again.skipped_count, 4);
        assert_eq!(again.links_preserved, 4);

        // Tamper with a copied export (same-size byte flip) and verify fail-closed import.
        let ws_tamper = TempWs::new("tamper");
        provision_workspace_objects_store(&ws_tamper.0).expect("provision tamper");
        let copied = copy_private_tree(&ws.path("exports/backup"), &ws_tamper.path("imports/backup"));
        assert_eq!(copied, 7);
        let tampered_md = ws_tamper.path("imports/backup/notes/note_1.md");
        {
            use std::io::{Seek, SeekFrom};
            let mut f = OpenOptions::new()
                .write(true)
                .open(&tampered_md)
                .expect("open markdown");
            f.seek(SeekFrom::Start(0)).expect("seek");
            f.write_all(b"X").expect("flip byte");
            f.sync_all().expect("sync");
        }
        let err = assert_err(
            import_objects(&ws_tamper.0, "imports/backup", true),
            "INTEGRITY_ERROR",
        );
        assert!(err.message.contains("BLAKE3 mismatch"), "err: {err}");
        let status = workspace_objects_status(&ws_tamper.0).expect("tamper status");
        assert_eq!(status.object_count, 0);
        assert_eq!(status.link_count, 0);

        // Tamper with data/objects.json as well.
        let ws_tamper2 = TempWs::new("tamper2");
        provision_workspace_objects_store(&ws_tamper2.0).expect("provision tamper2");
        copy_private_tree(
            &ws.path("exports/backup"),
            &ws_tamper2.path("imports/backup"),
        );
        let objects_json_path = ws_tamper2.path("imports/backup/data/objects.json");
        let mut bytes = fs::read(&objects_json_path).expect("read objects json");
        bytes[5] = b'X';
        fs::write(&objects_json_path, &bytes).expect("write tampered objects");
        fs::set_permissions(
            &objects_json_path,
            fs::Permissions::from_mode(PRIVATE_FILE_MODE),
        )
        .expect("chmod tampered objects");
        assert_err(
            import_objects(&ws_tamper2.0, "imports/backup", true),
            "INTEGRITY_ERROR",
        );
    }

    #[test]
    fn import_comment_id_conflict_rolls_back_entire_transaction() {
        let ws_source = TempWs::new("rb_source");
        provision_workspace_objects_store(&ws_source.0).expect("provision source");
        create_fixture_object(
            &ws_source,
            "note_b",
            "note",
            "Source B",
            "Body B",
            None,
            None,
            None,
            None,
            &["imported"],
            None,
        );
        let source_comment =
            add_comment(&ws_source.0, "note_b", "M", "Source comment").expect("comment");
        export_objects(&ws_source.0, "exports/b", false).expect("export source");

        let ws_target = TempWs::new("rb_target");
        provision_workspace_objects_store(&ws_target.0).expect("provision target");
        create_fixture_object(
            &ws_target,
            "local_a",
            "note",
            "Local A",
            "Local body",
            None,
            None,
            None,
            None,
            &["local"],
            None,
        );
        {
            let store = open_store(&ws_target.0, false).expect("open target store");
            store
                .conn
                .execute(
                    "INSERT INTO comments(comment_id, object_id, author, body, created_ms) VALUES(?1, ?2, ?3, ?4, ?5)",
                    params![source_comment.comment_id, "local_a", "M", "pre-existing id", 1i64],
                )
                .expect("inject comment id collision");
        }
        copy_private_tree(
            &ws_source.path("exports/b"),
            &ws_target.path("imports/b"),
        );
        let err = assert_err(
            import_objects(&ws_target.0, "imports/b", true),
            "CONFLICT",
        );
        assert!(err.message.contains("comment_id"), "err: {err}");
        let status = workspace_objects_status(&ws_target.0).expect("status after rollback");
        assert_eq!(status.object_count, 1);
        assert_eq!(status.comment_count, 1);
        assert_eq!(status.counts_by_kind.get("note"), Some(&1));
        let store = open_store(&ws_target.0, false).expect("open target store");
        assert_eq!(count_objects(&store.conn).unwrap(), 1);
        assert_err(load_object(&store, "note_b"), "NOT_FOUND");
        let local = load_object(&store, "local_a").expect("local object intact");
        assert_eq!(local.tags, vec!["local".to_string()]);
    }

    #[test]
    fn thousand_object_fixture_roundtrip_preserves_all_links() {
        let ws = TempWs::new("thousand_src");
        ws.write_str("docs/shared.md", "shared attachment\n");
        provision_workspace_objects_store(&ws.0).expect("provision src");

        let mut ids: Vec<String> = Vec::with_capacity(1000);
        let mut kinds: Vec<&'static str> = Vec::with_capacity(1000);
        for i in 0..1000usize {
            let kind = match i % 10 {
                0 => "project",
                1..=3 => "note",
                _ => "task",
            };
            let prefix = kind;
            kinds.push(kind);
            ids.push(format!("{prefix}_{i:04}"));
        }
        let mut current_project = String::new();
        for i in 0..1000usize {
            let kind = kinds[i];
            let id = ids[i].clone();
            if kind == "project" {
                current_project = id.clone();
            }
            let next_id = ids[(i + 1) % 1000].clone();
            let body = format!("Objective {i:04} links to [[{next_id}]].");
            let project_id = if kind == "task" {
                Some(current_project.clone())
            } else {
                None
            };
            let due = if kind == "task" {
                Some("2026-12-31".to_string())
            } else {
                None
            };
            create_object(
                &ws.0,
                CreateObjectInput {
                    id: Some(id.clone()),
                    kind: kind.to_string(),
                    title: format!("Object {i:04}"),
                    body,
                    status: None,
                    priority: Some((i % 6) as u8),
                    due_date: due,
                    project_id,
                    assignee: Some("M".to_string()),
                    properties_json: Some(format!("{{\"index\":{i}}}")),
                    tags: vec![format!("bucket{}", i % 8), "fixture".to_string()],
                },
            )
            .expect("create fixture object");
            if i % 10 == 0 {
                add_link(&ws.0, &id, "file", "docs/shared.md", Some(1), Some("shared"))
                    .expect("explicit fixture link");
            }
        }
        let src_status = workspace_objects_status(&ws.0).expect("src status");
        assert_eq!(src_status.object_count, 1000);
        assert_eq!(src_status.link_count, 1100);
        assert_eq!(src_status.broken_link_count, 0);
        assert_eq!(src_status.counts_by_kind.get("project"), Some(&100));
        assert_eq!(src_status.counts_by_kind.get("note"), Some(&300));
        assert_eq!(src_status.counts_by_kind.get("task"), Some(&600));

        let exported = export_objects(&ws.0, "exports/thousand", false).expect("export 1000");
        assert_eq!(exported.object_count, 1000);
        assert_eq!(exported.markdown_files, 1000);
        assert_eq!(exported.attachment_count, 1);
        assert_eq!(exported.link_count, 1100);

        let ws_dst = TempWs::new("thousand_dst");
        ws_dst.write_str("docs/shared.md", "shared attachment\n");
        provision_workspace_objects_store(&ws_dst.0).expect("provision dst");
        copy_private_tree(&ws.path("exports/thousand"), &ws_dst.path("exports/thousand"));
        let imported = import_objects(&ws_dst.0, "exports/thousand", false).expect("import 1000");
        assert_eq!(imported.source_objects, 1000);
        assert_eq!(imported.imported_count, 1000);
        assert_eq!(imported.object_count, 1000);
        assert_eq!(imported.links_expected, 1100);
        assert_eq!(imported.links_preserved, 1100);
        let pct: f64 = imported
            .link_preservation_pct
            .parse()
            .expect("parse preservation pct");
        assert!(pct >= 99.0, "link preservation below 99%: {pct}");
        assert_eq!(imported.link_preservation_pct, "100.00");
        assert_eq!(imported.markdown_files_verified, 1000);
        assert_eq!(imported.attachments_verified, 1);

        let dst_status = workspace_objects_status(&ws_dst.0).expect("dst status");
        assert_eq!(dst_status.object_count, 1000);
        assert_eq!(dst_status.link_count, 1100);
        assert_eq!(dst_status.broken_link_count, 0);
        assert_eq!(dst_status.counts_by_kind.get("project"), Some(&100));
        assert_eq!(dst_status.counts_by_kind.get("note"), Some(&300));
        assert_eq!(dst_status.counts_by_kind.get("task"), Some(&600));

        let sample = load_object(&open_store(&ws_dst.0, false).unwrap(), "project_0000")
            .expect("load sample project");
        assert_eq!(sample.links.len(), 2);
        let wiki = sample
            .links
            .iter()
            .find(|l| l.dst_kind == "object")
            .expect("wiki link");
        assert_eq!(wiki.dst_target, "note_0001");
        assert!(wiki.resolved);
        assert_eq!(wiki.resolved_id.as_deref(), Some("note_0001"));
        let file = sample
            .links
            .iter()
            .find(|l| l.dst_kind == "file")
            .expect("file link");
        assert!(file.resolved);
        let back = backlinks(&ws_dst.0, "note_0001", false).expect("backlinks");
        assert_eq!(back.incoming.len(), 1);
        assert_eq!(back.incoming[0].src_id, "project_0000");
        assert_eq!(back.incoming[0].src_title, "Object 0000");
    }

    #[test]
    fn rejects_hostile_schema_hardlinked_sidecars_and_permissive_wright_dir() {
        let ws = TempWs::new("hostile_schema");
        fs::create_dir(ws.path(".wright")).expect("mkdir .wright");
        fs::set_permissions(
            ws.path(".wright"),
            fs::Permissions::from_mode(PRIVATE_DIR_MODE),
        )
        .expect("chmod .wright");
        {
            let conn = Connection::open(ws.path(".wright/workspace_objects.db"))
                .expect("open hostile db");
            conn.execute_batch(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 CREATE TABLE objects (id TEXT PRIMARY KEY);
                 CREATE TABLE amplification (n INTEGER);
                 CREATE TRIGGER meta_insert_amplify AFTER INSERT ON meta BEGIN
                   INSERT INTO amplification(n) VALUES (1);
                 END;",
            )
            .expect("craft hostile schema");
        }
        fs::set_permissions(
            ws.path(".wright/workspace_objects.db"),
            fs::Permissions::from_mode(PRIVATE_FILE_MODE),
        )
        .expect("chmod hostile db");
        let err = assert_err(provision_workspace_objects_store(&ws.0), "INTEGRITY_ERROR");
        assert!(err.message.contains("unexpected schema object"), "err: {err}");
        {
            let conn = Connection::open(ws.path(".wright/workspace_objects.db"))
                .expect("reopen hostile db");
            let amplified: i64 = conn
                .query_row("SELECT COUNT(*) FROM amplification", [], |r| r.get(0))
                .expect("count amplification");
            assert_eq!(amplified, 0, "hostile trigger must never execute");
        }

        let ws2 = TempWs::new("hardlink_sidecar");
        provision_workspace_objects_store(&ws2.0).expect("provision");
        ws2.write_str("victim.txt", "victim\n");
        fs::hard_link(
            ws2.path("victim.txt"),
            ws2.path(".wright/workspace_objects.db-wal"),
        )
        .expect("hardlink wal");
        assert_err(workspace_objects_status(&ws2.0), "INTEGRITY_ERROR");

        let ws3 = TempWs::new("wright_mode");
        fs::create_dir(ws3.path(".wright")).expect("mkdir .wright");
        fs::set_permissions(ws3.path(".wright"), fs::Permissions::from_mode(0o777))
            .expect("chmod .wright 0777");
        assert_err(provision_workspace_objects_store(&ws3.0), "INTEGRITY_ERROR");
    }
}
