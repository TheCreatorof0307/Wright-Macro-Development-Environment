use crate::CapabilityTier;
use rusqlite::{Connection, OpenFlags, params};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_SYNC_HASH_BYTES: u64 = 16 * 1024 * 1024;
pub const CAP_CACHE_VERSION: &str = "1.3.1-dedup";

#[derive(Debug)]
pub enum RegistryError {
    Io(std::io::Error),
    Sql(rusqlite::Error),
    PolicyDenied(String),
    NotFound(String),
    ExecTimeout(String),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "registry I/O error: {e}"),
            Self::Sql(e) => write!(f, "registry SQLite error: {e}"),
            Self::PolicyDenied(msg) => write!(f, "policy denied: {msg}"),
            Self::NotFound(name) => write!(f, "capability not found: {name}"),
            Self::ExecTimeout(name) => write!(f, "execution timed out: {name}"),
        }
    }
}

impl std::error::Error for RegistryError {}

impl From<std::io::Error> for RegistryError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rusqlite::Error> for RegistryError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sql(e)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityRecord {
    pub name: String,
    pub path: String,
    pub canonical_path: String,
    pub tier: CapabilityTier,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i64,
    pub sha256: Option<String>,
    pub shadowed: bool,
    pub source: String,
}

#[derive(Clone, Debug, Default)]
pub struct IndexStats {
    pub total_indexed: usize,
    pub unique_tools: usize,
    pub unique_inodes: usize,
    pub canonical_path_dirs: usize,
    pub duplicate_path_dirs_skipped: usize,
    pub raw_path_entries_skipped: usize,
    pub tier0_count: usize,
    pub tier1_count: usize,
    pub tier2_count: usize,
    pub tier3_count: usize,
    pub collision_names: usize,
    pub collision_entries: usize,
    pub bound_backends: usize,
    pub elapsed_ms: u128,
}

#[derive(Clone, Debug, Default)]
pub struct RegistrySummary {
    pub unique_tools: usize,
    pub unique_inodes: usize,
    pub canonical_path_dirs: usize,
    pub duplicate_path_dirs_skipped: usize,
    pub raw_path_entries_skipped: usize,
}

#[derive(Clone, Debug)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub sha256: String,
    pub tier: CapabilityTier,
}

pub fn classify_tier(name: &str) -> CapabilityTier {
    let lower = name.to_ascii_lowercase();

    const TIER3_EXACT: &[&str] = &[
        "rm", "rmdir", "shred", "wipe", "sudo", "su", "doas", "pkexec",
        "metasploit", "msfconsole", "msfvenom", "msfdb", "msfrpc", "msfrpcd",
        "afl-fuzz", "honggfuzz", "trinity", "sqlmap", "nikto", "aircrack-ng",
        "airodump-ng", "aireplay-ng", "wifite", "bettercap", "hydra", "ncrack",
        "john", "hashcat", "frida", "frida-trace", "ghidra", "angr",
        "sliver-server", "sliver-client", "empire", "mimikatz", "responder",
        "ettercap", "nmap", "masscan", "zmap",
    ];
    if TIER3_EXACT.contains(&lower.as_str())
        || lower.ends_with("2john")
        || lower.starts_with("afl-")
        || lower.starts_with("flood_")
        || lower.starts_with("fake_")
        || lower.starts_with("exploit")
    {
        return CapabilityTier::Tier3Quarantine;
    }

    const TIER0_EXACT: &[&str] = &[
        "rg", "fd", "ast-grep", "sg", "tokei", "cloc", "file", "ldd", "nm",
        "readelf", "objdump", "strings", "sqlite3", "ctags", "jq", "wc",
        "head", "tail", "stat", "realpath", "which", "dot",
    ];
    if TIER0_EXACT.contains(&lower.as_str()) {
        return CapabilityTier::Tier0Read;
    }

    const TIER1_EXACT: &[&str] = &[
        "cargo", "rustc", "rustfmt", "clippy-driver", "clang", "clang++",
        "gcc", "g++", "gfortran", "go", "cmake", "ninja", "make", "pytest",
        "mypy", "ruff", "shellcheck", "python3", "python", "node", "npm",
        "bun", "tsc", "dotnet", "julia", "pkg-config", "llvm-ar", "ar",
    ];
    if TIER1_EXACT.contains(&lower.as_str()) {
        return CapabilityTier::Tier1Build;
    }

    const TIER2_EXACT: &[&str] = &[
        "gdb", "lldb", "lldb-dap", "perf", "valgrind", "strace", "ltrace",
        "gdbgui", "rust-analyzer", "clangd", "fortls",
    ];
    if TIER2_EXACT.contains(&lower.as_str()) {
        return CapabilityTier::Tier2Debug;
    }

    CapabilityTier::Tier2Debug
}

pub fn sha256_file_hex(path: &Path) -> Result<String, RegistryError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn compute_confirm_token(secret: &[u8; 32], tool_name: &str, args: &[String]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(secret);
    hasher.update(b"\x00");
    hasher.update(tool_name.as_bytes());
    for arg in args {
        hasher.update(b"\x00");
        hasher.update(arg.as_bytes());
    }
    hex_encode(&hasher.finalize())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn init_schema(conn: &Connection) -> Result<(), RegistryError> {
    conn.busy_timeout(Duration::from_millis(3000))?;
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = FULL;
        CREATE TABLE IF NOT EXISTS capabilities (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            name           TEXT NOT NULL,
            path           TEXT NOT NULL UNIQUE,
            canonical_path TEXT NOT NULL,
            tier           INTEGER NOT NULL,
            dev            INTEGER NOT NULL,
            ino            INTEGER NOT NULL,
            size           INTEGER NOT NULL,
            mtime_ns       INTEGER NOT NULL,
            sha256         TEXT,
            shadowed       INTEGER NOT NULL DEFAULT 0,
            source         TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_cap_name ON capabilities(name);
        CREATE INDEX IF NOT EXISTS idx_cap_tier ON capabilities(tier);
        CREATE TABLE IF NOT EXISTS meta (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        ",
    )?;
    let qc: String = conn.query_row("PRAGMA quick_check;", [], |r| r.get(0))?;
    if !qc.eq_ignore_ascii_case("ok") {
        return Err(RegistryError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("registry SQLite quick_check failed: {qc}"),
        )));
    }
    Ok(())
}

/// Checks if `db_path` already exists, matches `CAP_CACHE_VERSION`, and was indexed within `max_age`.
pub fn is_index_fresh(db_path: &Path, max_age: Duration) -> Option<usize> {
    if !db_path.exists() {
        return None;
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let quick_check: String = conn.query_row("PRAGMA quick_check;", [], |r| r.get(0)).ok()?;
    if !quick_check.eq_ignore_ascii_case("ok") {
        return None;
    }
    let cache_ver: String = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'cache_version'",
            [],
            |r| r.get(0),
        )
        .ok()?;
    if cache_ver != CAP_CACHE_VERSION {
        return None;
    }
    let epoch_str: String = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'last_indexed_epoch'",
            [],
            |r| r.get(0),
        )
        .ok()?;
    let indexed_epoch: u64 = epoch_str.parse().ok()?;
    let now_epoch = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    if now_epoch.saturating_sub(indexed_epoch) > max_age.as_secs() {
        return None;
    }
    if let Ok(u_str) = conn.query_row::<String, _, _>(
        "SELECT value FROM meta WHERE key = 'unique_tools'",
        [],
        |r| r.get(0),
    ) && let Ok(u) = u_str.parse::<usize>()
        && u > 0
    {
        return Some(u);
    }
    let count: i64 = conn
        .query_row("SELECT COUNT(DISTINCT name) FROM capabilities", [], |r| r.get(0))
        .ok()?;
    if count > 0 {
        Some(count as usize)
    } else {
        None
    }
}

pub fn read_registry_summary_ro(db_path: &Path) -> Option<RegistrySummary> {
    if !db_path.exists() {
        return None;
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let read_meta = |key: &str| -> Option<usize> {
        conn.query_row::<String, _, _>("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .ok()
            .and_then(|v| v.parse().ok())
    };
    let unique_tools = read_meta("unique_tools").unwrap_or_else(|| {
        conn.query_row::<i64, _, _>(
            "SELECT COUNT(DISTINCT name) FROM capabilities WHERE source = 'path'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0)
        .max(0) as usize
    });
    Some(RegistrySummary {
        unique_tools,
        unique_inodes: read_meta("unique_inodes").unwrap_or(0),
        canonical_path_dirs: read_meta("canonical_path_dirs").unwrap_or(0),
        duplicate_path_dirs_skipped: read_meta("duplicate_path_dirs_skipped").unwrap_or(0),
        raw_path_entries_skipped: read_meta("raw_path_entries_skipped").unwrap_or(0),
    })
}

/// Probes `127.0.0.1:8792/api/bound/health` with a strict 300ms timeout (never touches honeypots).
fn probe_bound_health() -> Vec<(String, String)> {
    let addr: SocketAddr = "127.0.0.1:8792".parse().expect("valid loopback addr");
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(300)) else {
        return Vec::new();
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
    let req = b"GET /api/bound/health HTTP/1.0\r\nHost: 127.0.0.1:8792\r\nConnection: close\r\n\r\n";
    if stream.write_all(req).is_err() {
        return Vec::new();
    }
    let mut resp = Vec::new();
    if stream.read_to_end(&mut resp).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&resp);
    let Some(body_idx) = text.find("\r\n\r\n") else {
        return Vec::new();
    };
    let body = text[body_idx + 4..].trim();
    if !body.starts_with('{') || !body.ends_with('}') {
        return Vec::new();
    }
    let inner = &body[1..body.len() - 1];
    let mut backends = Vec::new();
    for pair in inner.split(',') {
        let mut parts = pair.splitn(2, ':');
        let (Some(raw_k), Some(raw_v)) = (parts.next(), parts.next()) else {
            continue;
        };
        let k = raw_k.trim().trim_matches('"').to_string();
        let v = raw_v.trim().trim_matches('"').to_string();
        if !k.is_empty() && v == "healthy" {
            backends.push((k, v));
        }
    }
    backends
}

type CachedHashKey = (String, u64, u64, u64, i64);

fn preload_cached_hashes(conn: &Connection) -> HashMap<CachedHashKey, String> {
    let mut map = HashMap::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT canonical_path, dev, ino, size, mtime_ns, sha256
         FROM capabilities WHERE sha256 IS NOT NULL",
    ) else {
        return map;
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)? as u64,
            r.get::<_, i64>(2)? as u64,
            r.get::<_, i64>(3)? as u64,
            r.get::<_, i64>(4)?,
            r.get::<_, String>(5)?,
        ))
    }) else {
        return map;
    };
    for row in rows.flatten() {
        map.insert((row.0, row.1, row.2, row.3, row.4), row.5);
    }
    map
}

/// Indexes all `$PATH` executables and healthy BOUND backends into `db_path` in one transaction.
pub fn index_capabilities(db_path: &Path, path_env: Option<&str>) -> Result<IndexStats, RegistryError> {
    let t0 = Instant::now();
    if let Some(parent) = db_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut conn = Connection::open(db_path)?;
    init_schema(&conn)?;
    let cached_hashes = preload_cached_hashes(&conn);

    let raw_path = match path_env {
        Some(p) => p.to_string(),
        None => std::env::var("PATH").unwrap_or_default(),
    };

    let mut seen_dirs = HashSet::new();
    let mut path_dirs: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut duplicate_path_dirs_skipped = 0usize;
    let mut raw_path_entries_skipped = 0usize;
    for dir in raw_path.split(':').filter(|s| !s.is_empty()) {
        let p = PathBuf::from(dir);
        let Ok(dir_canon) = fs::canonicalize(&p) else {
            continue;
        };
        if !dir_canon.is_dir() {
            continue;
        }
        if seen_dirs.insert(dir_canon.clone()) {
            path_dirs.push((dir_canon.clone(), dir_canon));
        } else {
            duplicate_path_dirs_skipped += 1;
            if let Ok(rd) = fs::read_dir(&p) {
                raw_path_entries_skipped += rd
                    .flatten()
                    .filter(|item| {
                        item.path()
                            .metadata()
                            .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
                    })
                    .count();
            }
        }
    }
    let canonical_path_dirs = path_dirs.len();

    struct RawEntry {
        name: String,
        path: PathBuf,
        canonical: String,
        dev: u64,
        ino: u64,
        size: u64,
        mtime_ns: i64,
        tier: CapabilityTier,
    }

    let mut entries = Vec::with_capacity(8500);
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::with_capacity(8500);
    let mut unique_inodes_set: HashSet<(u64, u64)> = HashSet::with_capacity(8000);
    let mut seen_paths = HashSet::with_capacity(8500);

    for (dir, dir_canon) in path_dirs {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for item in rd.flatten() {
            let Ok(ftype) = item.file_type() else {
                continue;
            };
            if ftype.is_dir() {
                continue;
            }
            let entry_path = item.path();
            let path_str = entry_path.to_string_lossy().into_owned();
            if !seen_paths.insert(path_str) {
                continue;
            }

            let is_symlink = ftype.is_symlink();
            let meta = if is_symlink {
                let Ok(m) = fs::metadata(&entry_path) else {
                    continue;
                };
                m
            } else {
                let Ok(m) = item.metadata() else {
                    continue;
                };
                m
            };

            if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
                continue;
            }
            let name_os = item.file_name();
            let name = name_os.to_string_lossy().into_owned();
            let canonical = if is_symlink {
                fs::canonicalize(&entry_path)
                    .unwrap_or_else(|_| dir_canon.join(&name_os))
                    .to_string_lossy()
                    .into_owned()
            } else {
                dir_canon.join(&name_os).to_string_lossy().into_owned()
            };

            let tier = classify_tier(&name);
            unique_inodes_set.insert((meta.dev(), meta.ino()));
            let idx = entries.len();
            by_name.entry(name.clone()).or_default().push(idx);
            entries.push(RawEntry {
                name,
                path: entry_path,
                canonical,
                dev: meta.dev(),
                ino: meta.ino(),
                size: meta.size(),
                mtime_ns: meta.mtime_nsec(),
                tier,
            });
        }
    }

    // Reuse cached hashes; on cold cache for collided basenames, cap sync SHA-256 at 16 MiB.
    let mut sha_by_idx: HashMap<usize, String> = HashMap::new();
    let mut shadowed_idx: HashSet<usize> = HashSet::new();
    let mut collision_names = 0usize;
    let mut collision_entries = 0usize;
    let mut inode_sha_cache: HashMap<(u64, u64), String> = HashMap::new();

    for idxs in by_name.values() {
        if idxs.len() > 1 {
            collision_names += 1;
            collision_entries += idxs.len();
            for &idx in idxs {
                shadowed_idx.insert(idx);
                let e = &entries[idx];
                let cache_key = (e.canonical.clone(), e.dev, e.ino, e.size, e.mtime_ns);
                if let Some(prev) = cached_hashes.get(&cache_key) {
                    sha_by_idx.insert(idx, prev.clone());
                    continue;
                }
                if e.size > MAX_SYNC_HASH_BYTES {
                    sha_by_idx.insert(idx, format!("deferred:{}:{}:{}", e.dev, e.ino, e.size));
                    continue;
                }
                let inode_key = (e.dev, e.ino);
                let digest = if let Some(cached) = inode_sha_cache.get(&inode_key) {
                    cached.clone()
                } else {
                    match sha256_file_hex(&e.path) {
                        Ok(h) => {
                            inode_sha_cache.insert(inode_key, h.clone());
                            h
                        }
                        Err(_) => continue,
                    }
                };
                sha_by_idx.insert(idx, digest);
            }
        }
    }

    let bound_backends = probe_bound_health();

    let unique_tools = by_name.len();
    let unique_inodes = unique_inodes_set.len();
    let mut stats = IndexStats {
        unique_tools,
        unique_inodes,
        canonical_path_dirs,
        duplicate_path_dirs_skipped,
        raw_path_entries_skipped,
        collision_names,
        collision_entries,
        bound_backends: bound_backends.len(),
        ..Default::default()
    };

    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute("DELETE FROM capabilities", [])?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO capabilities
             (name, path, canonical_path, tier, dev, ino, size, mtime_ns, sha256, shadowed, source)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )?;
        for (idx, e) in entries.iter().enumerate() {
            match e.tier {
                CapabilityTier::Tier0Read => stats.tier0_count += 1,
                CapabilityTier::Tier1Build => stats.tier1_count += 1,
                CapabilityTier::Tier2Debug => stats.tier2_count += 1,
                CapabilityTier::Tier3Quarantine => stats.tier3_count += 1,
            }
            let sha = sha_by_idx.get(&idx).map(String::as_str);
            let shadowed = i64::from(shadowed_idx.contains(&idx));
            stmt.execute(params![
                e.name,
                e.path.to_string_lossy().as_ref(),
                e.canonical,
                i64::from(e.tier as u8),
                e.dev as i64,
                e.ino as i64,
                e.size as i64,
                e.mtime_ns,
                sha,
                shadowed,
                "path",
            ])?;
            stats.total_indexed += 1;
        }
        for (backend, _status) in &bound_backends {
            let cap_name = format!("bound:{backend}");
            let ep = format!("http://127.0.0.1:8792/api/bound/{backend}");
            stmt.execute(params![
                cap_name,
                ep,
                ep,
                i64::from(CapabilityTier::Tier0Read as u8),
                0i64,
                0i64,
                0i64,
                0i64,
                Option::<&str>::None,
                0i64,
                "bound",
            ])?;
            stats.tier0_count += 1;
            stats.total_indexed += 1;
        }
    }
    stats.elapsed_ms = t0.elapsed().as_millis();
    let now_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    tx.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('last_index_ms', ?1)",
        params![stats.elapsed_ms.to_string()],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('last_indexed_epoch', ?1)",
        params![now_epoch.to_string()],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('cache_version', ?1)",
        params![CAP_CACHE_VERSION],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('unique_tools', ?1)",
        params![stats.unique_tools.to_string()],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('unique_inodes', ?1)",
        params![stats.unique_inodes.to_string()],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('canonical_path_dirs', ?1)",
        params![stats.canonical_path_dirs.to_string()],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('duplicate_path_dirs_skipped', ?1)",
        params![stats.duplicate_path_dirs_skipped.to_string()],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('raw_path_entries_skipped', ?1)",
        params![stats.raw_path_entries_skipped.to_string()],
    )?;
    tx.commit()?;

    Ok(stats)
}

/// Counts unique command names indexed from canonical `$PATH` directories.
pub fn count_capabilities_ro(db_path: &Path) -> Result<usize, RegistryError> {
    if let Some(summary) = read_registry_summary_ro(db_path)
        && summary.unique_tools > 0
    {
        return Ok(summary.unique_tools);
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let cnt: i64 = conn.query_row(
        "SELECT COUNT(DISTINCT name) FROM capabilities WHERE source = 'path'",
        [],
        |r| r.get(0),
    )?;
    Ok(cnt.max(0) as usize)
}

pub fn search_capabilities_ro(
    db_path: &Path,
    query: &str,
    max_tier: u8,
    limit: usize,
) -> Result<Vec<CapabilityRecord>, RegistryError> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let pat = format!("%{query}%");
    let exact = query.to_string();
    let prefix = format!("{query}%");
    let cap_limit = limit.clamp(1, 200) as i64;
    let mut stmt = conn.prepare(
        "SELECT name, path, canonical_path, tier, dev, ino, size, mtime_ns, sha256, shadowed, source
         FROM capabilities
         WHERE tier <= ?1 AND (name LIKE ?2 OR path LIKE ?2)
         ORDER BY
           CASE WHEN name = ?3 THEN 0 WHEN name LIKE ?4 THEN 1 ELSE 2 END,
           shadowed DESC,
           tier ASC,
           id ASC
         LIMIT ?5",
    )?;
    let rows = stmt.query_map(
        params![i64::from(max_tier), pat, exact, prefix, cap_limit],
        |row| {
            let t: i64 = row.get(3)?;
            let tier = match t {
                0 => CapabilityTier::Tier0Read,
                1 => CapabilityTier::Tier1Build,
                2 => CapabilityTier::Tier2Debug,
                _ => CapabilityTier::Tier3Quarantine,
            };
            Ok(CapabilityRecord {
                name: row.get(0)?,
                path: row.get(1)?,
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
        },
    )?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn resolve_executable(
    db_path: &Path,
    name_or_path: &str,
) -> Result<(String, PathBuf, CapabilityTier, Option<String>), RegistryError> {
    if name_or_path.contains('/') {
        let p = PathBuf::from(name_or_path);
        if !p.exists() {
            return Err(RegistryError::NotFound(name_or_path.to_string()));
        }
        let canon = fs::canonicalize(&p)?;
        let base = p
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| name_or_path.to_string());
        let tier = classify_tier(&base);
        let mut expected_sha: Option<String> = None;
        if db_path.exists()
            && let Ok(conn) = Connection::open_with_flags(
                db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            && let Ok(sha) = conn.query_row(
                "SELECT sha256 FROM capabilities WHERE canonical_path = ?1 AND sha256 != '' ORDER BY id ASC LIMIT 1",
                params![canon.to_string_lossy().as_ref()],
                |r| r.get::<_, String>(0),
            )
        {
            expected_sha = Some(sha);
        }
        return Ok((base, canon, tier, expected_sha));
    }

    let base_tier = classify_tier(name_or_path);
    if db_path.exists() {
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let res = conn.query_row(
            "SELECT path, canonical_path, tier, sha256 FROM capabilities WHERE name = ?1 AND source = 'path' ORDER BY id ASC LIMIT 1",
            params![name_or_path],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                ))
            },
        );
        if let Ok((_p, canon, t, db_sha)) = res {
            let tier = match t {
                0 => CapabilityTier::Tier0Read,
                1 => CapabilityTier::Tier1Build,
                2 => CapabilityTier::Tier2Debug,
                _ => CapabilityTier::Tier3Quarantine,
            };
            let expected_sha = if db_sha.is_empty() { None } else { Some(db_sha) };
            return Ok((name_or_path.to_string(), PathBuf::from(canon), tier, expected_sha));
        }
    }

    if let Ok(path_env) = std::env::var("PATH") {
        for dir in path_env.split(':').filter(|s| !s.is_empty()) {
            let cand = Path::new(dir).join(name_or_path);
            if let Ok(meta) = fs::metadata(&cand)
                && meta.is_file()
                && (meta.permissions().mode() & 0o111) != 0
            {
                let canon = fs::canonicalize(&cand).unwrap_or(cand);
                return Ok((name_or_path.to_string(), canon, base_tier, None));
            }
        }
    }
    Err(RegistryError::NotFound(name_or_path.to_string()))
}

fn validate_args_safety(base_name: &str, args: &[String]) -> Result<(), RegistryError> {
    if args.iter().any(|a| a == "-rf" || a == "-fr" || (a.starts_with('-') && a.contains('r') && a.contains('f')))
        && (base_name == "rm" || args.iter().any(|a| a == "rm"))
    {
        return Err(RegistryError::PolicyDenied(
            "rm -rf is strictly prohibited at the kernel boundary".to_string(),
        ));
    }
    if base_name == "sqlite3" {
        let touches_db = args
            .iter()
            .any(|a| a.contains(".db") || a.contains(".sqlite"));
        let has_ro = args
            .iter()
            .any(|a| a.contains("mode=ro") || a == "-readonly");
        if touches_db && !has_ro {
            return Err(RegistryError::PolicyDenied(
                "sqlite3 database access requires mode=ro or -readonly".to_string(),
            ));
        }
    }
    Ok(())
}

/// Executes a registered capability under Tier 0-3 enforcement, `-j 2` caps, and lazy SHA-256 verification.
pub fn exec_capability(
    db_path: &Path,
    name_or_path: &str,
    args: &[String],
    cwd: Option<&Path>,
    confirm_token: Option<&str>,
    confirm_secret: &[u8; 32],
    timeout: Duration,
) -> Result<ExecResult, RegistryError> {
    let pre_base = Path::new(name_or_path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| name_or_path.to_string());
    validate_args_safety(&pre_base, args)?;
    let pre_tier = classify_tier(&pre_base);
    if pre_tier == CapabilityTier::Tier3Quarantine {
        if pre_base == "rm" || pre_base == "sudo" || pre_base == "su" || pre_base == "doas" {
            return Err(RegistryError::PolicyDenied(format!(
                "Tier 3 quarantined destructive/privileged binary '{pre_base}' is hard-blocked"
            )));
        }
        let expected = compute_confirm_token(confirm_secret, name_or_path, args);
        let authorized = confirm_token
            .map(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes()))
            .unwrap_or(false);
        if !authorized {
            return Err(RegistryError::PolicyDenied(format!(
                "Tier 3 quarantined binary '{pre_base}' requires a valid interactive confirmation token"
            )));
        }
    }

    let (base_name, canon_path, tier, expected_sha) = resolve_executable(db_path, name_or_path)?;
    validate_args_safety(&base_name, args)?;

    let exec_meta = fs::metadata(&canon_path)?;
    if !exec_meta.is_file() || (exec_meta.permissions().mode() & 0o022) != 0 {
        return Err(RegistryError::PolicyDenied(format!(
            "executable '{}' must be a regular file not writable by group/other",
            canon_path.display()
        )));
    }

    if tier == CapabilityTier::Tier3Quarantine {
        if base_name == "rm" || base_name == "sudo" || base_name == "su" || base_name == "doas" {
            return Err(RegistryError::PolicyDenied(format!(
                "Tier 3 quarantined destructive/privileged binary '{base_name}' is hard-blocked"
            )));
        }
        let expected = compute_confirm_token(confirm_secret, name_or_path, args);
        let authorized = confirm_token
            .map(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes()))
            .unwrap_or(false);
        if !authorized {
            return Err(RegistryError::PolicyDenied(format!(
                "Tier 3 quarantined binary '{base_name}' requires a valid interactive confirmation token"
            )));
        }
    }

    let sha256 = sha256_file_hex(&canon_path)?;
    if let Some(ref db_sha) = expected_sha
        && !constant_time_eq(sha256.as_bytes(), db_sha.as_bytes())
    {
        return Err(RegistryError::PolicyDenied(format!(
            "binary SHA-256 mismatch for '{}': expected {}, actual {}",
            canon_path.display(),
            db_sha,
            sha256
        )));
    }

    let mut cmd = Command::new(&canon_path);
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/local/bin")
        .env("LC_ALL", "C")
        .env("CARGO_BUILD_JOBS", "2")
        .env("GOMAXPROCS", "2")
        .env("MAKEFLAGS", "-j2")
        .env("NO_PROXY", "*")
        .env("no_proxy", "*")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for k in [
        "HOME",
        "USER",
        "TMPDIR",
        "XDG_RUNTIME_DIR",
        "LD_LIBRARY_PATH",
        "VIRTUAL_ENV",
        "PYTHONPATH",
        "RUSTUP_HOME",
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
        "GOPATH",
        "GOCACHE",
        "GOMODCACHE",
    ] {
        if let Ok(v) = std::env::var(k) {
            cmd.env(k, v);
        }
    }

    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let mut child = cmd.spawn()?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RegistryError::ExecTimeout(base_name));
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    let mut out_buf = Vec::new();
    if let Some(ref mut p) = stdout_pipe {
        let _ = p.take(512 * 1024).read_to_end(&mut out_buf);
    }
    let mut err_buf = Vec::new();
    if let Some(ref mut p) = stderr_pipe {
        let _ = p.take(512 * 1024).read_to_end(&mut err_buf);
    }

    Ok(ExecResult {
        exit_code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out_buf).into_owned(),
        stderr: String::from_utf8_lossy(&err_buf).into_owned(),
        sha256,
        tier,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct M165Sandbox(PathBuf);

    impl M165Sandbox {
        fn new(tag: &str) -> Self {
            let ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = PathBuf::from(format!("/tmp/wright-m165-{tag}-{ns}"));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for M165Sandbox {
        fn drop(&mut self) {
            if self.0.to_string_lossy().starts_with("/tmp/wright-m165-") {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn test_m165_path_symlink_deduplication() {
        let sb = M165Sandbox::new("path_dedup");
        let real_bin = sb.0.join("real_bin");
        let alias_bin = sb.0.join("alias_bin");
        fs::create_dir_all(&real_bin).unwrap();
        for tool in ["alpha_tool", "beta_tool", "gamma_tool"] {
            let p = real_bin.join(tool);
            fs::write(&p, b"#!/bin/sh\necho ok\n").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        symlink(&real_bin, &alias_bin).unwrap();

        let path_env = format!(
            "{}:{}:{}",
            real_bin.display(),
            alias_bin.display(),
            real_bin.display()
        );
        let db_path = sb.0.join("caps.db");
        let stats = index_capabilities(&db_path, Some(&path_env)).unwrap();

        assert_eq!(stats.unique_tools, 3, "expected 3 unique tools, got {stats:?}");
        assert_eq!(stats.canonical_path_dirs, 1, "expected 1 canonical dir, got {stats:?}");
        assert_eq!(stats.duplicate_path_dirs_skipped, 2, "expected 2 duplicate dirs skipped, got {stats:?}");
        assert_eq!(stats.raw_path_entries_skipped, 6, "expected 6 duplicate entries skipped, got {stats:?}");
        assert_eq!(count_capabilities_ro(&db_path).unwrap(), 3);
        assert_eq!(is_index_fresh(&db_path, Duration::from_secs(300)), Some(3));

        // Legacy cache_version invalidation check
        let conn = Connection::open(&db_path).unwrap();
        conn.execute("UPDATE meta SET value = '1.3.0' WHERE key = 'cache_version'", []).unwrap();
        drop(conn);
        assert_eq!(is_index_fresh(&db_path, Duration::from_secs(300)), None);
    }
}
