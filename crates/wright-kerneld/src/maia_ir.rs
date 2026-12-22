//! Maia's workspace-local graph of symbols and cross-domain contracts.

use crate::vcs::blake3_hex;
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaiaError {
    pub code: &'static str,
    pub message: String,
}

impl fmt::Display for MaiaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for MaiaError {}

impl MaiaError {
    pub(crate) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub(crate) fn integrity(message: impl Into<String>) -> Self {
        Self::new("INTEGRITY_ERROR", message)
    }
}

impl From<std::io::Error> for MaiaError {
    fn from(e: std::io::Error) -> Self {
        Self::new("IO_ERROR", e.to_string())
    }
}

impl From<rusqlite::Error> for MaiaError {
    fn from(e: rusqlite::Error) -> Self {
        use rusqlite::ErrorCode::{DatabaseBusy, DatabaseLocked, DiskFull, SystemIoFailure};
        match e.sqlite_error_code() {
            Some(DatabaseBusy | DatabaseLocked | DiskFull | SystemIoFailure) => {
                Self::new("IO_ERROR", e.to_string())
            }
            _ => Self::integrity(e.to_string()),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MaiaArtifactKind {
    Rust,
    Cpp,
    C,
    Python,
    Fortran,
    Go,
    Schema,
    CadMesh,
    Config,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PhysicalUnit {
    pub symbol: String,
    pub m: i8,
    pub kg: i8,
    pub s: i8,
    pub a: i8,
    pub k: i8,
    pub rad: i8,
    pub scale_to_si: f64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PrecisionClass {
    FixedDecimal,
    QuadF128,
    Float64,
    Float32,
    Int64,
    Int32,
    UInt64,
    UInt32,
    Bool,
    Opaque,
}

impl PrecisionClass {
    pub fn precision_rank(self) -> u8 {
        match self {
            Self::FixedDecimal | Self::QuadF128 => 4,
            Self::Float64 | Self::Int64 | Self::UInt64 => 3,
            Self::Float32 | Self::Int32 | Self::UInt32 => 2,
            Self::Bool => 1,
            Self::Opaque => 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MaiaNode {
    pub node_id: String,
    pub workspace_rel: String,
    pub symbol: String,
    pub artifact_kind: MaiaArtifactKind,
    pub abi_type: String,
    pub unit: Option<PhysicalUnit>,
    pub precision: PrecisionClass,
    pub tolerance_abs: Option<f64>,
    pub metadata_blake3: String,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MaiaEdgeKind {
    Calls,
    FfiBinds,
    ConformsToSchema,
    DrivenByCad,
    SharesUnit,
    DependsOn,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaiaEdge {
    pub from_node: String,
    pub to_node: String,
    pub kind: MaiaEdgeKind,
    pub contract_note: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaiaViolation {
    pub code: String,
    pub severity: String,
    pub from_node: String,
    pub to_node: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaiaBlastRadius {
    pub root_node: String,
    pub max_hops: usize,
    pub impacted_nodes: Vec<(String, usize, String)>,
    pub violations: Vec<MaiaViolation>,
}

/// Cryptographic digest binding for one node's artifact bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaiaArtifactDigest {
    pub node_id: String,
    pub blake3: String,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ArtifactDigest {
    blake3: String,
    sha256: String,
}

impl ArtifactDigest {
    fn valid(&self) -> bool {
        is_lower_hex_64(&self.blake3) && is_lower_hex_64(&self.sha256)
    }
}

fn is_lower_hex_64(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// Wire names mirror the kernel's enum names. Only canonical spellings go to disk.
macro_rules! wire_names {
    ($ty:ident: $($variant:ident $(| $alias:literal)*),+ $(,)?) => {
        impl $ty {
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => stringify!($variant)),+ }
            }

            pub fn parse(s: &str) -> Option<Self> {
                let s = s.trim();
                $(if s.eq_ignore_ascii_case(stringify!($variant)) $(|| s.eq_ignore_ascii_case($alias))* {
                    return Some(Self::$variant);
                })+
                None
            }
        }
    };
}

wire_names!(MaiaArtifactKind: Rust | "rs", Cpp | "c++", C, Python | "py", Fortran, Go,
    Schema, CadMesh | "cad_mesh", Config);
wire_names!(MaiaEdgeKind: Calls, FfiBinds | "ffi_binds", ConformsToSchema | "conforms_to_schema",
    DrivenByCad | "driven_by_cad", SharesUnit | "shares_unit", DependsOn | "depends_on");
wire_names!(PrecisionClass: FixedDecimal | "fixed_decimal" | "Decimal", QuadF128 | "quad_f128" | "f128" | "REAL(16)",
    Float64 | "f64" | "double" | "REAL(8)", Float32 | "f32" | "float" | "REAL(4)",
    Int64 | "i64" | "int64_t", Int32 | "i32" | "int32_t",
    UInt64 | "u64" | "uint64_t", UInt32 | "u32" | "uint32_t", Bool, Opaque);

impl PhysicalUnit {
    pub fn parse(s: &str) -> Result<Self, MaiaError> {
        let symbol = match s.trim() {
            "" | "dimensionless" => "1",
            "µs" | "μs" => "us",
            "m/s²" => "m/s^2",
            other => other,
        };
        // Keep angle independent of scalar so that a missing angle conversion is observable.
        let ([m, kg, s, a, k, rad], scale_to_si) = match symbol {
            "1" => ([0, 0, 0, 0, 0, 0], 1.0),
            "m" => ([1, 0, 0, 0, 0, 0], 1.0),
            "mm" => ([1, 0, 0, 0, 0, 0], 1e-3),
            "cm" => ([1, 0, 0, 0, 0, 0], 1e-2),
            "km" => ([1, 0, 0, 0, 0, 0], 1e3),
            "kg" => ([0, 1, 0, 0, 0, 0], 1.0),
            "g" => ([0, 1, 0, 0, 0, 0], 1e-3),
            "s" => ([0, 0, 1, 0, 0, 0], 1.0),
            "ms" => ([0, 0, 1, 0, 0, 0], 1e-3),
            "us" => ([0, 0, 1, 0, 0, 0], 1e-6),
            "rad" => ([0, 0, 0, 0, 0, 1], 1.0),
            "deg" => ([0, 0, 0, 0, 0, 1], std::f64::consts::PI / 180.0),
            "m/s" => ([1, 0, -1, 0, 0, 0], 1.0),
            "m/s^2" => ([1, 0, -2, 0, 0, 0], 1.0),
            "N" => ([1, 1, -2, 0, 0, 0], 1.0),
            "Pa" => ([-1, 1, -2, 0, 0, 0], 1.0),
            "kPa" => ([-1, 1, -2, 0, 0, 0], 1e3),
            "MPa" => ([-1, 1, -2, 0, 0, 0], 1e6),
            "K" => ([0, 0, 0, 0, 1, 0], 1.0),
            "V" => ([2, 1, -3, -1, 0, 0], 1.0),
            "A" => ([0, 0, 0, 1, 0, 0], 1.0),
            "W" => ([2, 1, -3, 0, 0, 0], 1.0),
            "J" => ([2, 1, -2, 0, 0, 0], 1.0),
            "Hz" => ([0, 0, -1, 0, 0, 0], 1.0),
            _ => return Err(MaiaError::new("INVALID_UNIT", "unsupported physical unit")),
        };
        Ok(Self {
            symbol: symbol.into(),
            m,
            kg,
            s,
            a,
            k,
            rad,
            scale_to_si,
        })
    }

    pub fn same_dimensions(&self, other: &Self) -> bool {
        let dims = |u: &Self| [u.m, u.kg, u.s, u.a, u.k, u.rad];
        dims(self) == dims(other)
    }

    pub fn same_scale(&self, other: &Self) -> bool {
        self.same_dimensions(other) && self.scale_to_si == other.scale_to_si
    }
}

/// The two M25 stores share one verification and commit protocol. No mutable
/// connection is exposed until its complete, ordered snapshot has been verified.
pub(crate) mod sealed {
    use super::MaiaError as Error;
    use crate::vcs::load_or_create_machine_anchor_key;
    use crate::workspace_scan::is_unbounded_workspace_root;
    use rusqlite::{Connection, OpenFlags, TransactionBehavior, config::DbConfig};
    use std::fs::{self, File, Metadata, OpenOptions, Permissions};
    use std::io::{ErrorKind, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    const DB_BYTES: u64 = 32 * 1024 * 1024;
    const OPEN_FLAGS: i32 = libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    const INTENT: &[u8] = b"wright-m25-anchor-transition-v1";
    const PROVISION: &[u8] = b"wright-m25-provisioned-v1";
    const JOURNAL_SCHEMA: &[&str] = &[
        "CREATE TABLE events(seq INTEGER PRIMARY KEY,kind TEXT NOT NULL,fields BLOB NOT NULL,entry_mac TEXT NOT NULL) STRICT",
    ];
    static TEMP_ID: AtomicU64 = AtomicU64::new(0);

    #[cfg(test)]
    thread_local! {
        static FAIL_NEXT_COMMIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[cfg(test)]
    pub(crate) fn fail_next_commit() {
        FAIL_NEXT_COMMIT.with(|flag| flag.set(true));
    }

    #[cfg(test)]
    pub(crate) fn signer_for_test(
        root: &Path,
        name: &'static str,
    ) -> Result<Signer, Error> {
        Signer::new(root, name)
    }

    #[cfg(test)]
    fn take_commit_failure() -> bool {
        FAIL_NEXT_COMMIT.with(|flag| flag.replace(false))
    }

    unsafe extern "C" {
        fn wright_blake3_keyed_hash_parts(
            key: *const u8,
            parts: *const *const u8,
            lens: *const usize,
            count: usize,
            out: *mut u8,
            out_len: usize,
        );
    }

    pub(crate) fn frame(fields: &[&[u8]]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for field in fields {
            bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
            bytes.extend_from_slice(field);
        }
        bytes
    }

    pub(crate) fn matches_mac(actual: &str, expected: &str) -> bool {
        if actual.len() != 64 || expected.len() != 64 {
            return false;
        }
        let diff = actual
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |d, (a, b)| d | (a ^ b));
        std::hint::black_box(diff) == 0
    }

    pub(crate) struct Signer {
        root: PathBuf,
        name: &'static str,
        key: [u8; 32],
    }

    impl Signer {
        pub(super) fn new(ws_root: &Path, name: &'static str) -> Result<Self, Error> {
            let root = fs::canonicalize(ws_root)?;
            if !root.is_dir() || is_unbounded_workspace_root(&root) {
                return Err(Error::new(
                    "POLICY_BLOCKED",
                    "expected a bounded workspace directory",
                ));
            }
            let key = load_or_create_machine_anchor_key()
                .map_err(|_| Error::integrity("machine anchor key unavailable"))?;
            Ok(Self { root, name, key })
        }

        pub(crate) fn root(&self) -> &Path {
            &self.root
        }

        pub(crate) fn provision_mac(&self) -> String {
            self.mac(PROVISION, &[])
        }

        pub(crate) fn mac(&self, domain: &[u8], fields: &[&[u8]]) -> String {
            let prefix = frame(&[
                domain,
                self.name.as_bytes(),
                self.root.as_os_str().as_bytes(),
            ]);
            let payload = frame(fields);
            let parts = [prefix.as_ptr(), payload.as_ptr()];
            let lengths = [prefix.len(), payload.len()];
            let mut out = [0u8; 32];
            // SAFETY: build.rs's existing shim consumes the 32-byte key and both live
            // slices synchronously and writes exactly out.len() bytes.
            unsafe {
                wright_blake3_keyed_hash_parts(
                    self.key.as_ptr(),
                    parts.as_ptr(),
                    lengths.as_ptr(),
                    parts.len(),
                    out.as_mut_ptr(),
                    out.len(),
                );
            }
            let hex = b"0123456789abcdef";
            let mut encoded = String::with_capacity(64);
            for b in out {
                encoded.push(hex[(b >> 4) as usize] as char);
                encoded.push(hex[(b & 15) as usize] as char);
            }
            encoded
        }
    }

    pub(crate) trait Snapshot: Default {
        const NAME: &'static str;
        const SCHEMA: &'static [&'static str];
        fn load(db: &Connection, signer: &Signer) -> Result<Self, Error>;
        fn anchor(&self, signer: &Signer) -> String;
    }

    fn owned(meta: &Metadata) -> bool {
        // SAFETY: geteuid takes no arguments and has no failure mode.
        meta.uid() == unsafe { libc::geteuid() }
    }

    fn regular(meta: &Metadata, limit: u64) -> Result<(), Error> {
        if !meta.is_file()
            || !owned(meta)
            || meta.nlink() != 1
            || meta.mode() & 0o7777 != 0o600
            || meta.len() > limit
        {
            return Err(Error::integrity(
                "unsafe state file type, ownership, mode or size",
            ));
        }
        Ok(())
    }

    fn present(path: &Path, limit: u64) -> Result<bool, Error> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                regular(&meta, limit)?;
                Ok(true)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn check_inode(file: &File, path: &Path) -> Result<(), Error> {
        let a = file.metadata()?;
        let b =
            fs::symlink_metadata(path).map_err(|_| Error::integrity("state path disappeared"))?;
        if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
            return Err(Error::integrity("state path replaced during access"));
        }
        Ok(())
    }

    fn private_file(path: &Path, new: bool) -> Result<File, Error> {
        Ok(OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(new)
            .mode(0o600)
            .custom_flags(OPEN_FLAGS)
            .open(path)?)
    }

    fn verify_marker(signer: &Signer, path: &Path) -> Result<(), Error> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(OPEN_FLAGS)
            .open(path)
            .map_err(|_| Error::integrity("cannot open provisioning marker"))?;
        regular(&file.metadata()?, 64)?;
        let mut raw = Vec::with_capacity(65);
        file.take(65).read_to_end(&mut raw)?;
        let text = std::str::from_utf8(&raw)
            .map_err(|_| Error::integrity("invalid provisioning marker"))?;
        if !matches_mac(text, &signer.provision_mac()) {
            return Err(Error::integrity("invalid provisioning marker"));
        }
        Ok(())
    }

    // Pin the directory before looking up state. Use its descriptor for all
    // filesystem operations except SQLite, which itself rejects symlink paths.
    struct Guard {
        directory: File,
        dir_fd: PathBuf,
        lock: File,
        db_file: File,
        db_path: PathBuf,
        anchor_path: PathBuf,
    }

    impl Guard {
        fn open<S: Snapshot>(
            signer: &Signer,
            write: bool,
        ) -> Result<(Self, Connection), Error> {
            let path = signer.root.join(".wright");
            let directory = match OpenOptions::new()
                .read(true)
                .custom_flags(OPEN_FLAGS | libc::O_DIRECTORY)
                .open(&path)
            {
                Ok(file) => file,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(Error::integrity(
                        "uninitialized sealed store: explicit provisioning required",
                    ));
                }
                Err(_) => return Err(Error::integrity("unsafe .wright directory")),
            };
            let meta = directory.metadata()?;
            if !owned(&meta) {
                return Err(Error::integrity("foreign .wright directory"));
            }
            if meta.mode() & 0o7777 != 0o700 {
                directory.set_permissions(Permissions::from_mode(0o700))?;
            }
            let dir_fd = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
            let marker_path = dir_fd.join(format!("{}.initialized", S::NAME));
            if !present(&marker_path, 64)? {
                return Err(Error::integrity(
                    "uninitialized sealed store: explicit provisioning required",
                ));
            }
            verify_marker(signer, &marker_path)?;
            let lock_path = dir_fd.join(format!("{}.lock", S::NAME));
            let db_name = format!("{}.db", S::NAME);
            let db_local = dir_fd.join(&db_name);
            let anchor_path = dir_fd.join(format!("{}.anchor", S::NAME));
            if !present(&lock_path, 0)? {
                return Err(Error::integrity("missing sealed store lock"));
            }
            // Runtime reads and writes never create or truncate the lock file.
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(OPEN_FLAGS)
                .open(&lock_path)?;
            regular(&lock.metadata()?, 0)?;
            lock.lock()?; // std::fs::File::lock is flock(LOCK_EX) on Linux.
            check_inode(&lock, &lock_path)?;
            check_inode(&directory, &path)?;

            let exists = present(&db_local, DB_BYTES)?;
            let anchor_exists = present(&anchor_path, 192)?;
            if exists != anchor_exists {
                return Err(Error::integrity(
                    "database and external anchor must exist together",
                ));
            }
            for suffix in ["-wal", "-shm", "-journal"] {
                if present(&dir_fd.join(format!("{db_name}{suffix}")), DB_BYTES * 2)? && !exists {
                    return Err(Error::integrity("orphaned SQLite sidecar"));
                }
            }
            if !exists {
                return Err(Error::integrity(
                    "missing sealed store database and anchor: explicit provisioning or recovery required",
                ));
            }
            let db_file = private_file(&db_local, false)?;
            regular(&db_file.metadata()?, DB_BYTES)?;
            let db_path = path.join(db_name);
            let guard = Self {
                directory,
                dir_fd,
                lock,
                db_file,
                db_path,
                anchor_path,
            };
            guard.check_paths()?;
            let db = guard.open_connection(write, false)?;
            Ok((guard, db))
        }

        fn open_connection(
            &self,
            write: bool,
            fresh: bool,
        ) -> Result<Connection, Error> {
            // Never give SQLite CREATE or URI authority, even for an initial database.
            let flags = if write {
                OpenFlags::SQLITE_OPEN_READ_WRITE
            } else {
                OpenFlags::SQLITE_OPEN_READ_ONLY
            };
            let db = Connection::open_with_flags(
                &self.db_path,
                flags | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            self.check_paths()?;
            db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
            db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)?;
            // SAFETY: the connection is exclusively held here. Limit individual SQLite
            // values and rows (16 KiB accommodates FIPS 204 ML-DSA-65 signature + PEM rows)
            // before reading even the schema of a supplied database.
            unsafe {
                rusqlite::ffi::sqlite3_limit(db.handle(), rusqlite::ffi::SQLITE_LIMIT_LENGTH, 16384);
            }
            db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;
                              PRAGMA mmap_size=0; PRAGMA cache_size=-1024; PRAGMA temp_store=MEMORY;")?;
            let mode: String = db.query_row(
                if fresh {
                    "PRAGMA journal_mode=WAL"
                } else {
                    "PRAGMA journal_mode"
                },
                [],
                |r| r.get(0),
            )?;
            if mode != "wal" {
                return Err(Error::integrity("expected SQLite WAL"));
            }
            if write {
                db.execute_batch("PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=256;")?;
                let page: u64 = db.query_row("PRAGMA page_size", [], |r| r.get(0))?;
                if !(512..=65536).contains(&page) || !page.is_power_of_two() {
                    return Err(Error::integrity("invalid SQLite page size"));
                }
                db.pragma_update(None, "max_page_count", DB_BYTES / page)?;
            }
            Ok(db)
        }

        fn check_paths(&self) -> Result<(), Error> {
            let dir = self
                .db_path
                .parent()
                .ok_or_else(|| Error::integrity("invalid state path"))?;
            check_inode(&self.directory, dir)?;
            check_inode(&self.lock, &self.db_path.with_extension("lock"))?;
            regular(&self.db_file.metadata()?, DB_BYTES)?;
            check_inode(&self.db_file, &self.db_path)
        }

        fn publish(&self, text: &str) -> Result<(), Error> {
            self.publish_to(&self.anchor_path, text, 192)
        }

        fn publish_to(
            &self,
            destination: &Path,
            text: &str,
            limit: u64,
        ) -> Result<(), Error> {
            self.check_paths()?;
            let id = TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let temp = self
                .dir_fd
                .join(format!(".m25-{}-{id}.tmp", std::process::id()));
            let mut file = private_file(&temp, true)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            regular(&file.metadata()?, limit)?;
            check_inode(&file, &temp)?;
            fs::rename(temp, destination)?;
            self.directory.sync_all()?;
            Ok(())
        }

        fn verify<S: Snapshot>(
            &self,
            db: &Connection,
            signer: &Signer,
        ) -> Result<(S, String), Error> {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(OPEN_FLAGS)
                .open(&self.anchor_path)
                .map_err(|_| Error::integrity("cannot open external anchor"))?;
            regular(&file.metadata()?, 192)?;
            let mut raw = Vec::with_capacity(193);
            file.take(193).read_to_end(&mut raw)?;
            if !matches!(raw.len(), 64 | 192) || !raw.iter().all(u8::is_ascii_hexdigit) {
                return Err(Error::integrity("invalid anchor encoding or length"));
            }
            let text = std::str::from_utf8(&raw).map_err(|_| Error::integrity("invalid anchor"))?;
            // Explicit schema allowlist: a view or trigger must never get to define
            // the authenticated representation or rewrite a subsequent mutation.
            let mut schema = db.prepare("SELECT type,sql FROM sqlite_schema")?;
            let mut rows = schema.query([])?;
            let mut expected = S::SCHEMA.to_vec();
            while let Some(row) = rows.next()? {
                let sql: String = row.get(1)?;
                let index = expected
                    .iter()
                    .position(|ddl| *ddl == sql)
                    .ok_or_else(|| Error::integrity("unexpected database schema"))?;
                if row.get::<_, String>(0)? != "table" {
                    return Err(Error::integrity("unexpected schema object"));
                }
                expected.swap_remove(index);
            }
            if !expected.is_empty()
                || db.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))? != "ok"
            {
                return Err(Error::integrity("incomplete or corrupt database"));
            }
            let data = S::load(db, signer)?;
            let mac = data.anchor(signer);
            if text.len() == 192 {
                // A crash either side of COMMIT admits only the two exact signed
                // snapshots. Neither a third state nor an unauthenticated pair can pass.
                let (old, rest) = text.split_at(64);
                let (new, proof) = rest.split_at(64);
                let intent = signer.mac(INTENT, &[old.as_bytes(), new.as_bytes()]);
                if !matches_mac(proof, &intent)
                    || !(matches_mac(old, &mac) | matches_mac(new, &mac))
                {
                    return Err(Error::integrity("invalid anchor transition"));
                }
                self.publish(&mac)?;
            } else if !matches_mac(text, &mac) {
                return Err(Error::integrity(
                    "database differs from its external anchor",
                ));
            }
            self.check_paths()?;
            Ok((data, mac))
        }
    }

    fn verify_journal_store(
        guard: &Guard,
        db: &Connection,
        signer: &Signer,
    ) -> Result<(), Error> {
        let mut schema = db.prepare("SELECT type,sql FROM sqlite_schema")?;
        let mut rows = schema.query([])?;
        let mut expected = JOURNAL_SCHEMA.to_vec();
        while let Some(row) = rows.next()? {
            let sql: String = row.get(1)?;
            let index = expected
                .iter()
                .position(|ddl| *ddl == sql)
                .ok_or_else(|| Error::integrity("unexpected journal schema"))?;
            if row.get::<_, String>(0)? != "table" {
                return Err(Error::integrity("unexpected journal schema object"));
            }
            expected.swap_remove(index);
        }
        if !expected.is_empty()
            || db.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))? != "ok"
        {
            return Err(Error::integrity("incomplete or corrupt journal database"));
        }
        let mut head = String::new();
        let mut last_seq = 0u64;
        let mut events =
            db.prepare("SELECT seq,kind,fields,entry_mac FROM events ORDER BY seq")?;
        let mut rows = events.query([])?;
        while let Some(row) = rows.next()? {
            let seq: u64 = row.get(0)?;
            let kind: String = row.get(1)?;
            let data: Vec<u8> = row.get(2)?;
            let mac: String = row.get(3)?;
            if seq != last_seq + 1 || kind.is_empty() || kind.len() > 128 || data.len() > 6144 {
                return Err(Error::integrity("invalid journal event frame"));
            }
            let expected_mac = signer.mac(
                b"wright-journal-entry-v1",
                &[
                    head.as_bytes(),
                    &seq.to_be_bytes(),
                    kind.as_bytes(),
                    &data,
                ],
            );
            if !matches_mac(&mac, &expected_mac) {
                return Err(Error::integrity("journal entry MAC mismatch"));
            }
            head = mac;
            last_seq = seq;
        }
        let anchor = signer.mac(
            b"wright-journal-anchor-v1",
            &[&last_seq.to_be_bytes(), head.as_bytes()],
        );
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(OPEN_FLAGS)
            .open(&guard.anchor_path)
            .map_err(|_| Error::integrity("cannot open external anchor"))?;
        regular(&file.metadata()?, 192)?;
        let mut raw = Vec::with_capacity(193);
        file.take(193).read_to_end(&mut raw)?;
        if !matches!(raw.len(), 64 | 192) || !raw.iter().all(u8::is_ascii_hexdigit) {
            return Err(Error::integrity("invalid anchor encoding or length"));
        }
        let text = std::str::from_utf8(&raw).map_err(|_| Error::integrity("invalid anchor"))?;
        if text.len() == 192 {
            let (old, rest) = text.split_at(64);
            let (new, proof) = rest.split_at(64);
            let intent = signer.mac(INTENT, &[old.as_bytes(), new.as_bytes()]);
            if !matches_mac(proof, &intent)
                || !(matches_mac(old, &anchor) | matches_mac(new, &anchor))
            {
                return Err(Error::integrity("invalid anchor transition"));
            }
            guard.publish(&anchor)?;
        } else if !matches_mac(text, &anchor) {
            return Err(Error::integrity(
                "journal database differs from its external anchor",
            ));
        }
        guard.check_paths()?;
        Ok(())
    }

    fn provision_signed(
        signer: &Signer,
        schema: &'static [&'static str],
        default_anchor: &str,
        verifier: Option<&dyn Fn(&Guard, &Connection, &Signer) -> Result<(), Error>>,
    ) -> Result<(), Error> {
        let path = signer.root.join(".wright");
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => File::open(&signer.root)?.sync_all()?,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(OPEN_FLAGS | libc::O_DIRECTORY)
            .open(&path)
            .map_err(|_| Error::integrity("unsafe .wright directory"))?;
        let meta = directory.metadata()?;
        if !owned(&meta) {
            return Err(Error::integrity("foreign .wright directory"));
        }
        if meta.mode() & 0o7777 != 0o700 {
            directory.set_permissions(Permissions::from_mode(0o700))?;
        }
        let dir_fd = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        let lock_path = dir_fd.join(format!("{}.lock", signer.name));
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(OPEN_FLAGS)
            .open(&lock_path)?;
        regular(&lock.metadata()?, 0)?;
        lock.lock()?;
        check_inode(&lock, &lock_path)?;
        check_inode(&directory, &path)?;

        let marker_path = dir_fd.join(format!("{}.initialized", signer.name));
        let db_name = format!("{}.db", signer.name);
        let db_local = dir_fd.join(&db_name);
        let anchor_path = dir_fd.join(format!("{}.anchor", signer.name));
        let marker_present = present(&marker_path, 64)?;
        if marker_present {
            verify_marker(signer, &marker_path)?;
        }
        let exists = present(&db_local, DB_BYTES)?;
        if exists != present(&anchor_path, 192)? {
            return Err(Error::integrity(
                "database and external anchor must exist together",
            ));
        }
        if marker_present {
            if !exists {
                return Err(Error::integrity(
                    "provisioning marker present but store files are missing",
                ));
            }
            if let Some(verify) = verifier {
                let db_file = private_file(&db_local, false)?;
                regular(&db_file.metadata()?, DB_BYTES)?;
                let guard = Guard {
                    directory,
                    dir_fd,
                    lock,
                    db_file,
                    db_path: path.join(&db_name),
                    anchor_path,
                };
                guard.check_paths()?;
                let db = guard.open_connection(true, false)?;
                verify(&guard, &db, signer)?;
            }
            return Ok(());
        }
        if exists {
            let Some(verify) = verifier else {
                return Err(Error::integrity(
                    "existing store without provisioning marker requires typed recovery",
                ));
            };
            let db_file = private_file(&db_local, false)?;
            regular(&db_file.metadata()?, DB_BYTES)?;
            let guard = Guard {
                directory,
                dir_fd,
                lock,
                db_file,
                db_path: path.join(&db_name),
                anchor_path,
            };
            guard.check_paths()?;
            let db = guard.open_connection(true, false)?;
            verify(&guard, &db, signer)?;
            guard.publish_to(&marker_path, &signer.provision_mac(), 64)?;
            return Ok(());
        }
        let db_file = private_file(&db_local, true)?;
        let guard = Guard {
            directory,
            dir_fd,
            lock,
            db_file,
            db_path: path.join(&db_name),
            anchor_path,
        };
        guard.check_paths()?;
        let mut db = guard.open_connection(true, true)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for ddl in schema {
            tx.execute_batch(ddl)?;
        }
        tx.commit()?;
        guard.publish(default_anchor)?;
        guard.publish_to(&marker_path, &signer.provision_mac(), 64)?;
        Ok(())
    }

    pub(crate) fn provision<S: Snapshot>(root: &Path) -> Result<(), Error> {
        let signer = Signer::new(root, S::NAME)?;
        let default_anchor = S::default().anchor(&signer);
        let verifier = |guard: &Guard, db: &Connection, signer: &Signer| -> Result<(), Error> {
            guard.verify::<S>(db, signer)?;
            Ok(())
        };
        provision_signed(&signer, S::SCHEMA, &default_anchor, Some(&verifier))
    }

    pub(crate) fn provision_journal_named(
        root: &Path,
        name: &'static str,
    ) -> Result<(), Error> {
        let signer = Signer::new(root, name)?;
        let default_anchor = signer.mac(
            b"wright-journal-anchor-v1",
            &[&0u64.to_be_bytes(), b""],
        );
        let verifier = |guard: &Guard, db: &Connection, signer: &Signer| -> Result<(), Error> {
            verify_journal_store(guard, db, signer)
        };
        provision_signed(
            &signer,
            JOURNAL_SCHEMA,
            &default_anchor,
            Some(&verifier),
        )
    }

    pub(crate) fn read<S: Snapshot>(root: &Path) -> Result<(S, String), Error> {
        let signer = Signer::new(root, S::NAME)?;
        let (guard, mut db) = Guard::open::<S>(&signer, false)?;
        let tx = db.transaction()?;
        let verified = guard.verify(&tx, &signer)?;
        tx.commit()?;
        Ok(verified)
    }

    pub(crate) fn update<S: Snapshot, T>(
        root: &Path,
        mutate: impl FnOnce(&Connection, &Signer, &S) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let signer = Signer::new(root, S::NAME)?;
        let (guard, mut db) = Guard::open::<S>(&signer, true)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (before, old) = guard.verify::<S>(&tx, &signer)?;
        let result = mutate(&tx, &signer, &before)?;
        drop(before);
        #[cfg(test)]
        if take_commit_failure() {
            return Err(Error::new("IO_ERROR", "forced outer commit failure"));
        }
        let new = S::load(&tx, &signer)?.anchor(&signer);
        if old != new {
            let proof = signer.mac(INTENT, &[old.as_bytes(), new.as_bytes()]);
            guard.publish(&format!("{old}{new}{proof}"))?;
        }
        tx.commit()?;
        if old != new {
            // The durable transition anchor already authenticates only the old
            // and new snapshots. If normalizing it fails after COMMIT, the
            // transaction is still committed and the next verified open retries
            // normalization; reporting failure here would invite a duplicate retry.
            let _ = guard.publish(&new);
        }
        Ok(result)
    }

    #[cfg(test)]
    pub(crate) fn scratch() -> PathBuf {
        // Keep sealed-journal test scratch dirs in the system temp directory
        // (tmpfs / local scratch). The previous machine-specific offload path
        // put every fsync'd Journal::update on a slow external HDD, stretching
        // the ring-bound test from seconds to many minutes and hardcoding a
        // PolyARCH-only path into shipped test code.
        let base = std::env::temp_dir();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("test clock")
            .as_nanos();
        let serial = TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!(
            "wright-m25-{}-{stamp}-{serial}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("private test workspace");
        // Every scratch workspace uses the isolated test machine anchor key,
        // never the real HOME key store.
        crate::vcs::ensure_test_machine_anchor_key();
        dir
    }
}

const MAX_NODES: usize = 4096;
const MAX_EDGES: usize = 8192;
const MAX_ID: usize = 128;

fn valid_text(s: &str, max: usize) -> bool {
    s.len() <= max && !s.trim().is_empty() && !s.chars().any(char::is_control)
}

fn validate_path(rel: &str) -> Result<(), MaiaError> {
    if !valid_text(rel, 1024)
        || rel.contains('\\')
        || rel.as_bytes().get(1) == Some(&b':')
        || rel.split('/').count() > 64
    {
        return Err(MaiaError::new(
            "POLICY_BLOCKED",
            "invalid workspace-relative path",
        ));
    }
    for part in rel.split('/') {
        let name = part.to_ascii_lowercase();
        if part.len() > 255
            || matches!(
                name.as_str(),
                "" | "."
                    | ".."
                    | ".git"
                    | ".wright"
                    | ".ssh"
                    | ".gnupg"
                    | ".aws"
                    | ".kube"
                    | ".docker"
                    | ".config"
                    | ".gemini"
                    | ".cargo"
                    | ".local"
                    | ".env"
                    | ".secrets"
                    | ".netrc"
                    | ".npmrc"
                    | ".pypirc"
                    | ".git-credentials"
                    | "auth.json"
                    | "id_rsa"
                    | "id_ed25519"
            )
            || name.starts_with(".env.")
            || name.starts_with(".secrets.")
            || [".key", ".pem", ".p12", ".pfx"]
                .iter()
                .any(|suffix| name.ends_with(suffix))
        {
            return Err(MaiaError::new(
                "POLICY_BLOCKED",
                "protected or noncanonical artifact path",
            ));
        }
    }
    Ok(())
}

// Symbols may describe planned artifacts. Inspect existing ancestors without
// following links or opening the artifact; a nonexistent suffix is legitimate.
fn check_ancestors(root: &Path, rel: &str) -> Result<(), MaiaError> {
    let mut path = root.to_owned();
    for component in rel.split('/') {
        path.push(component);
        match path.symlink_metadata() {
            Ok(m) if m.is_symlink() || !(m.is_dir() || m.is_file()) => {
                return Err(MaiaError::new(
                    "POLICY_BLOCKED",
                    "unsafe artifact path component",
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

const MAX_ARTIFACT_BYTES: u64 = 1024 * 1024;

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn read_artifact_bytes(root: &Path, rel: &str) -> Result<Vec<u8>, MaiaError> {
    validate_path(rel)?;
    check_ancestors(root, rel)?;
    let path = root.join(rel);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(MaiaError::new(
                "UNHASHED_ARTIFACT",
                format!("artifact bytes missing: cannot bind cryptographic digest ({rel})"),
            ));
        }
        Err(e) => {
            return Err(MaiaError::new(
                "UNHASHED_ARTIFACT",
                format!("artifact bytes unreadable: cannot bind cryptographic digest ({rel}: {e})"),
            ));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(MaiaError::new(
            "POLICY_BLOCKED",
            "artifact path is a symlink",
        ));
    }
    if !meta.is_file() {
        return Err(MaiaError::new(
            "UNHASHED_ARTIFACT",
            format!("artifact bytes missing: not a regular file ({rel})"),
        ));
    }
    if meta.len() > MAX_ARTIFACT_BYTES {
        return Err(MaiaError::new(
            "ARTIFACT_TOO_LARGE",
            format!(
                "artifact {rel} is {} bytes, the limit is {MAX_ARTIFACT_BYTES}",
                meta.len()
            ),
        ));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| {
            MaiaError::new(
                "UNHASHED_ARTIFACT",
                format!("artifact bytes unreadable: cannot bind cryptographic digest ({rel}: {e})"),
            )
        })?;
    let opened = file.metadata().map_err(|e| {
        MaiaError::new(
            "UNHASHED_ARTIFACT",
            format!("artifact bytes unreadable: cannot bind cryptographic digest ({rel}: {e})"),
        )
    })?;
    if !opened.is_file() {
        return Err(MaiaError::new(
            "UNHASHED_ARTIFACT",
            format!("artifact bytes missing: not a regular file ({rel})"),
        ));
    }
    if opened.len() > MAX_ARTIFACT_BYTES {
        return Err(MaiaError::new(
            "ARTIFACT_TOO_LARGE",
            format!(
                "artifact {rel} is {} bytes, the limit is {MAX_ARTIFACT_BYTES}",
                opened.len()
            ),
        ));
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    let mut limited = file.take(MAX_ARTIFACT_BYTES + 1);
    limited.read_to_end(&mut bytes).map_err(|e| {
        MaiaError::new(
            "UNHASHED_ARTIFACT",
            format!("artifact bytes unreadable: cannot bind cryptographic digest ({rel}: {e})"),
        )
    })?;
    if bytes.len() as u64 > MAX_ARTIFACT_BYTES {
        return Err(MaiaError::new(
            "ARTIFACT_TOO_LARGE",
            format!("artifact {rel} exceeds the {MAX_ARTIFACT_BYTES}-byte limit"),
        ));
    }
    Ok(bytes)
}

fn artifact_digest(root: &Path, rel: &str) -> Result<ArtifactDigest, MaiaError> {
    let bytes = read_artifact_bytes(root, rel)?;
    Ok(ArtifactDigest {
        blake3: blake3_hex(&bytes),
        sha256: sha256_hex(&bytes),
    })
}

impl MaiaNode {
    fn validate(&self) -> Result<(), MaiaError> {
        validate_path(&self.workspace_rel)?;
        if !valid_text(&self.node_id, MAX_ID)
            || !valid_text(&self.symbol, 256)
            || self.abi_type.len() > 256
            || self.abi_type.chars().any(char::is_control)
            || self
                .tolerance_abs
                .is_some_and(|n| !n.is_finite() || n < 0.0)
        {
            return Err(MaiaError::new(
                "INVALID_NODE",
                "invalid identifier, symbol, ABI or tolerance",
            ));
        }
        if let Some(unit) = &self.unit
            && (unit.symbol.len() > 32 || &PhysicalUnit::parse(&unit.symbol)? != unit)
        {
            return Err(MaiaError::new(
                "INVALID_UNIT",
                "noncanonical unit dimensions or scale",
            ));
        }
        Ok(())
    }

    fn metadata_hash(&self, bytecode_blake3: &str, bytecode_sha256: &str) -> String {
        let unit = self.unit.as_ref().map_or("", |u| u.symbol.as_str());
        let tolerance = self.tolerance_abs.map(f64::to_be_bytes);
        blake3_hex(&sealed::frame(&[
            b"wright-maia-node-v2",
            self.node_id.as_bytes(),
            self.workspace_rel.as_bytes(),
            self.symbol.as_bytes(),
            self.artifact_kind.as_str().as_bytes(),
            self.abi_type.as_bytes(),
            unit.as_bytes(),
            self.precision.as_str().as_bytes(),
            tolerance.as_ref().map_or(&[][..], |bytes| &bytes[..]),
            bytecode_blake3.as_bytes(),
            bytecode_sha256.as_bytes(),
        ]))
    }
}

impl MaiaEdge {
    fn valid(&self) -> bool {
        valid_text(&self.from_node, MAX_ID)
            && valid_text(&self.to_node, MAX_ID)
            && self.contract_note.len() <= 1024
            && !self.contract_note.contains('\0')
    }
}

#[derive(Default)]
struct Graph {
    nodes: Vec<MaiaNode>,
    edges: Vec<MaiaEdge>,
    digests: BTreeMap<String, ArtifactDigest>,
}

impl Graph {
    fn contains(&self, id: &str) -> bool {
        self.nodes
            .binary_search_by(|n| n.node_id.as_str().cmp(id))
            .is_ok()
    }

    // A changed contract can affect either endpoint (e.g. caller and callee).
    // Walk both directions, but always check precision in the declared direction.
    fn radius(&self, root: &str, max_hops: usize) -> Result<MaiaBlastRadius, MaiaError> {
        let max_hops = max_hops.clamp(1, 16);
        if !self.contains(root) {
            return Err(MaiaError::new(
                "NODE_NOT_FOUND",
                "unknown blast-radius root",
            ));
        }
        let mut adjacent: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
        for edge in &self.edges {
            let (a, b) = (edge.from_node.as_str(), edge.to_node.as_str());
            adjacent.entry(a).or_default().push((b, edge.kind.as_str()));
            adjacent.entry(b).or_default().push((a, edge.kind.as_str()));
        }
        let mut visited = BTreeSet::from([root]);
        let mut queue = VecDeque::from([(root, 0usize)]);
        let mut impacted_nodes = Vec::new();
        while let Some((id, depth)) = queue.pop_front() {
            if depth >= max_hops {
                continue;
            }
            for &(next, via) in adjacent.get(id).into_iter().flatten() {
                if visited.insert(next) {
                    impacted_nodes.push((next.to_owned(), depth + 1, via.to_owned()));
                    queue.push_back((next, depth + 1));
                }
            }
        }
        impacted_nodes.sort_unstable_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        Ok(MaiaBlastRadius {
            root_node: root.to_owned(),
            max_hops,
            impacted_nodes,
            violations: self.violations(Some(&visited))?,
        })
    }

    fn violations(&self, scope: Option<&BTreeSet<&str>>) -> Result<Vec<MaiaViolation>, MaiaError> {
        let nodes: BTreeMap<_, _> = self.nodes.iter().map(|n| (n.node_id.as_str(), n)).collect();
        let mut out = Vec::new();
        for edge in &self.edges {
            let (a, b) = (edge.from_node.as_str(), edge.to_node.as_str());
            if scope.is_some_and(|ids| !ids.contains(a) || !ids.contains(b)) {
                continue;
            }
            let (Some(&src), Some(&dst)) = (nodes.get(a), nodes.get(b)) else {
                return Err(MaiaError::integrity("dangling Maia edge"));
            };
            let mut report = |code: &str, detail: String| {
                out.push(MaiaViolation {
                    code: code.into(),
                    severity: "ERROR".into(),
                    from_node: a.into(),
                    to_node: b.into(),
                    detail: format!("{}: {detail}", edge.kind.as_str()),
                });
            };
            match (&src.unit, &dst.unit) {
                (Some(x), Some(y)) if !x.same_dimensions(y) => {
                    report(
                        "UNIT_DIMENSION_MISMATCH",
                        format!("{} and {} have different dimensions", x.symbol, y.symbol),
                    );
                }
                (Some(x), Some(y)) if !x.same_scale(y) => {
                    report(
                        "UNIT_SCALE_MISMATCH",
                        format!("{} to {} requires conversion", x.symbol, y.symbol),
                    );
                }
                (None, _) | (_, None) if edge.kind == MaiaEdgeKind::SharesUnit => {
                    report("UNIT_MISSING", "shared-unit contract lacks a unit".into());
                }
                _ => {}
            }
            if narrows(src.precision, dst.precision) {
                report(
                    "PRECISION_NARROWING",
                    format!("{} to {}", src.precision.as_str(), dst.precision.as_str()),
                );
            }
            if edge.kind == MaiaEdgeKind::FfiBinds
                && (src.abi_type.trim().is_empty()
                    || dst.abi_type.trim().is_empty()
                    || abi_shape(&src.abi_type) != abi_shape(&dst.abi_type))
            {
                report(
                    "ABI_MISMATCH",
                    format!("incompatible ABI: {:?} vs {:?}", src.abi_type, dst.abi_type),
                );
            }
            if edge.kind == MaiaEdgeKind::DrivenByCad
                || src.artifact_kind == MaiaArtifactKind::CadMesh
                || dst.artifact_kind == MaiaArtifactKind::CadMesh
            {
                for (model, target) in [(src, dst), (dst, src)] {
                    let Some(tolerance) = model.tolerance_abs else {
                        continue;
                    };
                    // There is no coordinate extent in v1 of the IR. Check the
                    // representable spacing at one target unit, not an arbitrary epsilon.
                    let spacing = match target.precision {
                        PrecisionClass::Float32 => f64::from(f32::EPSILON),
                        PrecisionClass::Float64 => f64::EPSILON,
                        _ => continue,
                    };
                    let scale = match (&model.unit, &target.unit) {
                        (Some(x), Some(y)) if x.same_dimensions(y) => x.scale_to_si / y.scale_to_si,
                        _ => 1.0,
                    };
                    if tolerance * scale < spacing {
                        report(
                            "CAD_TOLERANCE_UNREPRESENTABLE",
                            format!(
                                "{} tolerance {tolerance:e} is finer than {} spacing {spacing:e} at unit magnitude",
                                model.node_id,
                                target.precision.as_str(),
                            ),
                        );
                    }
                }
            }
        }
        Ok(out)
    }
}

fn narrows(src: PrecisionClass, dst: PrecisionClass) -> bool {
    use PrecisionClass::*;
    match (src, dst) {
        (Opaque | Bool, _) | (_, Opaque) => false,
        (FixedDecimal, QuadF128) | (QuadF128, FixedDecimal) => true,
        (Int64 | UInt64, Float64) | (Int32 | UInt32, Float32) => true,
        (Float64 | Float32, Int64 | Int32 | UInt64 | UInt32) => true,
        (Int64 | Int32, UInt64 | UInt32) => true,
        (UInt64, Int64) | (UInt32, Int32) => true,
        _ => src.precision_rank() > dst.precision_rank(),
    }
}

// Canonicalize only known scalar aliases and a single pointer layer. Complex
// layouts require the same declaration; never strip qualifiers or namespaces.
fn abi_shape(input: &str) -> (Option<bool>, &str) {
    let name = input.trim();
    let (is_const, base) = if let Some(t) = name.strip_prefix("*const ") {
        (Some(true), t.trim())
    } else if let Some(t) = name.strip_prefix("*mut ") {
        (Some(false), t.trim())
    } else if let Some(t) = name.strip_suffix('*') {
        let t = t.trim();
        match t
            .strip_prefix("const ")
            .or_else(|| t.strip_suffix(" const"))
        {
            Some(t) if !t.contains('*') => (Some(true), t.trim()),
            _ => (Some(false), t),
        }
    } else {
        (None, name)
    };
    let scalar = match base {
        "float" | "c_float" | "REAL(4)" => "f32",
        "double" | "c_double" | "REAL(8)" => "f64",
        "__float128" | "REAL(16)" => "f128",
        "int32_t" | "c_int" | "int" => "i32",
        "uint32_t" | "c_uint" | "unsigned int" => "u32",
        "int64_t" | "c_longlong" | "long long" => "i64",
        "uint64_t" | "c_ulonglong" | "unsigned long long" => "u64",
        "_Bool" => "bool",
        _ => base,
    };
    (is_const, scalar)
}

impl sealed::Snapshot for Graph {
    const NAME: &'static str = "maia_ir";
    const SCHEMA: &'static [&'static str] = &[
        "CREATE TABLE maia_nodes(
            node_id TEXT PRIMARY KEY, workspace_rel TEXT NOT NULL, symbol TEXT NOT NULL,
            artifact_kind TEXT NOT NULL, abi_type TEXT NOT NULL, unit TEXT,
            precision TEXT NOT NULL, tolerance_abs REAL, metadata_blake3 TEXT NOT NULL,
            bytecode_blake3 TEXT NOT NULL, bytecode_sha256 TEXT NOT NULL
        ) STRICT, WITHOUT ROWID",
        "CREATE TABLE maia_edges(
            from_node TEXT NOT NULL REFERENCES maia_nodes(node_id),
            to_node TEXT NOT NULL REFERENCES maia_nodes(node_id),
            kind TEXT NOT NULL, contract_note TEXT NOT NULL, PRIMARY KEY(from_node,to_node,kind)
        ) STRICT, WITHOUT ROWID",
    ];

    fn load(db: &Connection, signer: &sealed::Signer) -> Result<Self, MaiaError> {
        let corrupt = || MaiaError::integrity("invalid Maia node or edge");
        let mut graph = Self::default();
        let mut nodes = db.prepare(
            "SELECT node_id, workspace_rel, symbol, artifact_kind, abi_type, unit, precision,
                    tolerance_abs, metadata_blake3, bytecode_blake3, bytecode_sha256
             FROM maia_nodes ORDER BY node_id LIMIT ?1",
        )?;
        let mut rows = nodes.query([MAX_NODES + 1])?;
        while let Some(row) = rows.next()? {
            if graph.nodes.len() >= MAX_NODES {
                return Err(MaiaError::integrity("Maia node limit exceeded"));
            }
            let kind: String = row.get(3)?;
            let unit: Option<String> = row.get(5)?;
            let precision: String = row.get(6)?;
            let node = MaiaNode {
                node_id: row.get(0)?,
                workspace_rel: row.get(1)?,
                symbol: row.get(2)?,
                artifact_kind: MaiaArtifactKind::parse(&kind).ok_or_else(corrupt)?,
                abi_type: row.get(4)?,
                unit: unit
                    .as_deref()
                    .map(PhysicalUnit::parse)
                    .transpose()
                    .map_err(|_| corrupt())?,
                precision: PrecisionClass::parse(&precision).ok_or_else(corrupt)?,
                tolerance_abs: row.get(7)?,
                metadata_blake3: row.get(8)?,
            };
            let stored = ArtifactDigest {
                blake3: row.get(9)?,
                sha256: row.get(10)?,
            };
            if node.artifact_kind.as_str() != kind
                || node.precision.as_str() != precision
                || node.unit.as_ref().map(|u| &u.symbol) != unit.as_ref()
                || node.validate().is_err()
                || !stored.valid()
            {
                return Err(corrupt());
            }
            let recomputed = artifact_digest(signer.root(), &node.workspace_rel).map_err(|e| {
                MaiaError::integrity(format!(
                    "artifact digest verification failed for node {}: {}",
                    node.node_id, e.message
                ))
            })?;
            if stored != recomputed {
                return Err(MaiaError::integrity(format!(
                    "artifact digest mismatch for node {}",
                    node.node_id
                )));
            }
            if node.metadata_blake3 != node.metadata_hash(&stored.blake3, &stored.sha256) {
                return Err(corrupt());
            }
            graph.digests.insert(node.node_id.clone(), stored);
            graph.nodes.push(node);
        }
        let mut edges = db.prepare(
            "SELECT from_node, to_node, kind, contract_note FROM maia_edges
             ORDER BY from_node, to_node, kind LIMIT ?1",
        )?;
        let mut rows = edges.query([MAX_EDGES + 1])?;
        while let Some(row) = rows.next()? {
            if graph.edges.len() >= MAX_EDGES {
                return Err(MaiaError::integrity("Maia edge limit exceeded"));
            }
            let kind: String = row.get(2)?;
            let edge = MaiaEdge {
                from_node: row.get(0)?,
                to_node: row.get(1)?,
                kind: MaiaEdgeKind::parse(&kind).ok_or_else(corrupt)?,
                contract_note: row.get(3)?,
            };
            if edge.kind.as_str() != kind
                || !edge.valid()
                || !graph.contains(&edge.from_node)
                || !graph.contains(&edge.to_node)
            {
                return Err(corrupt());
            }
            graph.edges.push(edge);
        }
        Ok(graph)
    }

    fn anchor(&self, signer: &sealed::Signer) -> String {
        // Node digests have already been recomputed over all fields on load.
        let mut records = Vec::with_capacity(self.nodes.len() * 72 + self.edges.len() * 40);
        for node in &self.nodes {
            let digest = self.digests.get(&node.node_id);
            let blake3 = digest.map_or("", |d| d.blake3.as_str());
            let sha256 = digest.map_or("", |d| d.sha256.as_str());
            records.extend_from_slice(&sealed::frame(&[
                b"wright-maia-node-anchor-v2",
                node.metadata_blake3.as_bytes(),
                blake3.as_bytes(),
                sha256.as_bytes(),
            ]));
        }
        for edge in &self.edges {
            let fields = sealed::frame(&[
                b"wright-maia-edge-v1",
                edge.from_node.as_bytes(),
                edge.to_node.as_bytes(),
                edge.kind.as_str().as_bytes(),
                edge.contract_note.as_bytes(),
            ]);
            records.extend_from_slice(&sealed::frame(&[&crate::vcs::blake3_hash_parts(&[
                &fields,
            ])]));
        }
        signer.mac(
            b"wright-maia-graph-v2",
            &[
                &(self.nodes.len() as u64).to_be_bytes(),
                &(self.edges.len() as u64).to_be_bytes(),
                &records,
            ],
        )
    }
}

#[derive(Default)]
pub struct MaiaIrManager;

impl MaiaIrManager {
    pub fn new() -> Self {
        Self
    }

    pub fn register_node(&self, ws_root: &Path, mut node: MaiaNode) -> Result<MaiaNode, MaiaError> {
        if node.node_id.is_empty() {
            if node.workspace_rel.len() > 1024 || node.symbol.len() > 256 {
                return Err(MaiaError::new(
                    "INVALID_NODE",
                    "oversized artifact identity",
                ));
            }
            node.node_id = blake3_hex(&sealed::frame(&[
                b"wright-maia-symbol-id-v1",
                node.workspace_rel.as_bytes(),
                node.symbol.as_bytes(),
                node.artifact_kind.as_str().as_bytes(),
            ]));
        }
        node.validate()?;
        // SQLite canonicalizes negative zero; hash the representation that will be read back.
        if node.tolerance_abs == Some(0.0) {
            node.tolerance_abs = Some(0.0);
        }
        sealed::update::<Graph, _>(ws_root, |db, signer, graph| {
            check_ancestors(signer.root(), &node.workspace_rel)?;
            if graph.nodes.len() >= MAX_NODES && !graph.contains(&node.node_id) {
                return Err(MaiaError::new("LIMIT_EXCEEDED", "Maia node limit reached"));
            }
            let digest = artifact_digest(signer.root(), &node.workspace_rel)?;
            node.metadata_blake3 = node.metadata_hash(&digest.blake3, &digest.sha256);
            db.execute(
                "INSERT INTO maia_nodes(node_id, workspace_rel, symbol, artifact_kind, abi_type,
                 unit, precision, tolerance_abs, metadata_blake3, bytecode_blake3, bytecode_sha256)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
                 ON CONFLICT(node_id) DO UPDATE SET workspace_rel=excluded.workspace_rel,
                 symbol=excluded.symbol, artifact_kind=excluded.artifact_kind, abi_type=excluded.abi_type,
                 unit=excluded.unit, precision=excluded.precision, tolerance_abs=excluded.tolerance_abs,
                 metadata_blake3=excluded.metadata_blake3,
                 bytecode_blake3=excluded.bytecode_blake3, bytecode_sha256=excluded.bytecode_sha256",
                params![node.node_id, node.workspace_rel, node.symbol, node.artifact_kind.as_str(),
                    node.abi_type, node.unit.as_ref().map(|u| u.symbol.as_str()),
                    node.precision.as_str(), node.tolerance_abs, node.metadata_blake3,
                    digest.blake3, digest.sha256],
            )?;
            Ok(node)
        })
    }

    pub fn register_edge(&self, ws_root: &Path, edge: MaiaEdge) -> Result<MaiaEdge, MaiaError> {
        if !edge.valid() {
            return Err(MaiaError::new(
                "INVALID_EDGE",
                "invalid edge endpoint or note",
            ));
        }
        sealed::update::<Graph, _>(ws_root, |db, _, graph| {
            if !graph.contains(&edge.from_node) || !graph.contains(&edge.to_node) {
                return Err(MaiaError::new(
                    "NODE_NOT_FOUND",
                    "both endpoints must be registered",
                ));
            }
            if graph.edges.len() >= MAX_EDGES
                && !graph.edges.iter().any(|e| {
                    e.from_node == edge.from_node
                        && e.to_node == edge.to_node
                        && e.kind == edge.kind
                })
            {
                return Err(MaiaError::new("LIMIT_EXCEEDED", "Maia edge limit reached"));
            }
            db.execute(
                "INSERT INTO maia_edges(from_node, to_node, kind, contract_note) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(from_node, to_node, kind) DO UPDATE SET contract_note=excluded.contract_note",
                params![edge.from_node, edge.to_node, edge.kind.as_str(), edge.contract_note],
            )?;
            Ok(edge)
        })
    }

    pub fn list_graph(
        &self,
        ws_root: &Path,
    ) -> Result<(Vec<MaiaNode>, Vec<MaiaEdge>, String), MaiaError> {
        let (graph, anchor) = sealed::read::<Graph>(ws_root)?;
        Ok((graph.nodes, graph.edges, anchor))
    }

    pub fn verify_artifact_digests(
        &self,
        ws_root: &Path,
    ) -> Result<Vec<MaiaArtifactDigest>, MaiaError> {
        let (graph, _) = sealed::read::<Graph>(ws_root)?;
        let mut out = Vec::with_capacity(graph.nodes.len());
        for node in &graph.nodes {
            let digest = graph.digests.get(&node.node_id).ok_or_else(|| {
                MaiaError::integrity(format!("missing artifact digest for node {}", node.node_id))
            })?;
            if !digest.valid() {
                return Err(MaiaError::integrity(format!(
                    "invalid artifact digest encoding for node {}",
                    node.node_id
                )));
            }
            out.push(MaiaArtifactDigest {
                node_id: node.node_id.clone(),
                blake3: digest.blake3.clone(),
                sha256: digest.sha256.clone(),
            });
        }
        Ok(out)
    }

    pub fn verify_cross_domain(&self, ws_root: &Path) -> Result<Vec<MaiaViolation>, MaiaError> {
        let (graph, _) = sealed::read::<Graph>(ws_root)?;
        graph.violations(None)
    }

    pub fn blast_radius(
        &self,
        ws_root: &Path,
        root_node: &str,
        max_hops: usize,
    ) -> Result<MaiaBlastRadius, MaiaError> {
        let (graph, _) = sealed::read::<Graph>(ws_root)?;
        graph.radius(root_node, max_hops)
    }

    pub fn propose_repair_hint(&self, violation: &MaiaViolation) -> String {
        let hint = match violation.code.as_str() {
            "UNIT_DIMENSION_MISMATCH" => "align physical dimensions before exchanging values",
            "UNIT_SCALE_MISMATCH" => {
                "convert explicitly by source.scale_to_si / target.scale_to_si"
            }
            "UNIT_MISSING" => "declare the physical units at both ends of the contract",
            "PRECISION_NARROWING" => {
                "preserve the source precision and numeric representation at the target"
            }
            "ABI_MISMATCH" => "align ABI widths, signedness, indirection and pointer constness",
            "CAD_TOLERANCE_UNREPRESENTABLE" => {
                "increase target precision and verify spacing at the model extent; retain the CAD tolerance"
            }
            _ => "review the two declarations and their contract before applying a change",
        };
        format!("{} -> {}: {hint}", violation.from_node, violation.to_node)
    }
}

/// Explicitly provision the sealed Maia IR store in `<workspace>/.wright`.
/// Runtime reads and writes reject an uninitialized or missing store.
///
/// v2 digest binding: every node's artifact bytes are hashed with BLAKE3 and
/// SHA-256 and bound into the node metadata hash and keyed graph anchor.
/// Pre-v2 stores have no digest columns and fail closed with INTEGRITY_ERROR;
/// they require explicit re-provisioning and re-registration.
pub fn initialize_maia_ir_store(ws_root: &Path) -> Result<(), MaiaError> {
    sealed::provision::<Graph>(ws_root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sealed::scratch;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn node(id: &str) -> MaiaNode {
        MaiaNode {
            node_id: id.into(),
            workspace_rel: format!("src/{id}.rs"),
            symbol: id.into(),
            artifact_kind: MaiaArtifactKind::Rust,
            abi_type: "f64".into(),
            unit: None,
            precision: PrecisionClass::Float64,
            tolerance_abs: None,
            metadata_blake3: String::new(),
        }
    }

    fn edge(a: &str, b: &str) -> MaiaEdge {
        MaiaEdge {
            from_node: a.into(),
            to_node: b.into(),
            kind: MaiaEdgeKind::FfiBinds,
            contract_note: "model boundary".into(),
        }
    }

    fn write_artifact(root: &Path, rel: &str, bytes: &[u8]) -> TestResult {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, bytes)?;
        Ok(())
    }

    #[test]
    fn unit_dimensions_scales_and_wire_names() -> TestResult {
        let unit = PhysicalUnit::parse;
        for (base, scaled, scale) in [
            ("m", "mm", 1e-3),
            ("m", "cm", 1e-2),
            ("m", "km", 1e3),
            ("kg", "g", 1e-3),
            ("s", "ms", 1e-3),
            ("s", "us", 1e-6),
            ("Pa", "kPa", 1e3),
            ("Pa", "MPa", 1e6),
            ("rad", "deg", std::f64::consts::PI / 180.0),
        ] {
            let (a, b) = (unit(base)?, unit(scaled)?);
            assert!(a.same_dimensions(&b));
            assert!(!a.same_scale(&b));
            assert_eq!(b.scale_to_si, scale);
        }
        let mut dimensions = BTreeSet::new();
        for s in [
            "dimensionless",
            "m",
            "kg",
            "s",
            "rad",
            "m/s",
            "m/s^2",
            "N",
            "Pa",
            "K",
            "V",
            "A",
            "W",
            "J",
            "Hz",
        ] {
            let u = unit(s)?;
            assert!(dimensions.insert([u.m, u.kg, u.s, u.a, u.k, u.rad]), "{s}");
        }
        assert_eq!((unit("V")?.a, unit("Pa")?.m, unit("Hz")?.s), (-1, -1, -1));
        assert!(unit("1")?.same_scale(&unit("")?));
        assert!(unit("mpa").is_err());
        assert_eq!(
            MaiaArtifactKind::parse("cad_mesh"),
            Some(MaiaArtifactKind::CadMesh)
        );
        assert_eq!(
            MaiaEdgeKind::parse("ffi_binds"),
            Some(MaiaEdgeKind::FfiBinds)
        );
        assert_eq!(
            PrecisionClass::parse("REAL(16)"),
            Some(PrecisionClass::QuadF128)
        );
        assert_eq!(PrecisionClass::parse("u64"), Some(PrecisionClass::UInt64));
        assert_eq!(PrecisionClass::parse("unknown"), None);
        Ok(())
    }

    #[test]
    fn cross_domain_contracts_and_safe_conversions() -> TestResult {
        use PrecisionClass::*;
        let mut graph = Graph {
            nodes: vec![node("a"), node("b")],
            edges: vec![edge("a", "b")],
            digests: BTreeMap::new(),
        };
        let codes = |g: &Graph| -> Result<Vec<String>, MaiaError> {
            Ok(g.violations(None)?.into_iter().map(|v| v.code).collect())
        };
        graph.nodes[0].abi_type = "*const f64".into();
        graph.nodes[1].abi_type = "const double *".into();
        assert!(codes(&graph)?.is_empty());
        graph.nodes[1].abi_type = "double *".into();
        assert_eq!(codes(&graph)?, ["ABI_MISMATCH"]);
        graph.nodes[1].abi_type = "*const f64".into();
        for (src, dst) in [
            (QuadF128, Float64),
            (FixedDecimal, Float64),
            (Float64, Float32),
            (Int64, Int32),
            (UInt64, UInt32),
        ] {
            graph.nodes[0].precision = src;
            graph.nodes[1].precision = dst;
            assert_eq!(codes(&graph)?, ["PRECISION_NARROWING"]);
        }
        graph.nodes[0].precision = Float32;
        graph.nodes[1].precision = Float64;
        assert!(codes(&graph)?.is_empty());
        for (src, dst, expected) in [
            ("mm", "m", "UNIT_SCALE_MISMATCH"),
            ("deg", "rad", "UNIT_SCALE_MISMATCH"),
            ("m", "s", "UNIT_DIMENSION_MISMATCH"),
        ] {
            graph.nodes[0].unit = Some(PhysicalUnit::parse(src)?);
            graph.nodes[1].unit = Some(PhysicalUnit::parse(dst)?);
            assert_eq!(codes(&graph)?, [expected]);
        }
        graph.nodes[0].unit = None;
        graph.nodes[1].unit = None;
        graph.edges[0].kind = MaiaEdgeKind::DrivenByCad;
        graph.nodes[1].artifact_kind = MaiaArtifactKind::CadMesh;
        graph.nodes[1].tolerance_abs = Some(1e-9);
        assert_eq!(codes(&graph)?, ["CAD_TOLERANCE_UNREPRESENTABLE"]);
        let violation = &graph.violations(None)?[0];
        assert!(
            MaiaIrManager::new()
                .propose_repair_hint(violation)
                .contains("increase target precision")
        );
        graph.nodes[0].precision = Float64;
        assert!(codes(&graph)?.is_empty());
        Ok(())
    }

    #[test]
    fn bounded_cycle_and_scoped_violations() -> TestResult {
        let mut graph = Graph::default();
        for i in 0..20 {
            graph.nodes.push(node(&format!("{i:02}")));
            if i > 0 {
                graph
                    .edges
                    .push(edge(&format!("{:02}", i - 1), &format!("{i:02}")));
            }
        }
        graph.nodes[18].abi_type = "u32".into();
        graph.edges.push(edge("02", "00"));
        graph.edges.push(edge("00", "00"));
        let short = graph.radius("00", 0)?;
        assert_eq!(short.max_hops, 1);
        assert_eq!(short.impacted_nodes.len(), 2);
        let far = graph.radius("00", usize::MAX)?;
        assert_eq!(far.max_hops, 16);
        assert_eq!(far.impacted_nodes.len(), 17);
        assert_eq!(far.impacted_nodes[16], ("17".into(), 16, "FfiBinds".into()));
        assert!(far.violations.is_empty());
        assert_eq!(graph.radius("18", 1)?.violations.len(), 2);
        assert_eq!(
            graph.radius("missing", 1).expect_err("unknown root").code,
            "NODE_NOT_FOUND"
        );
        Ok(())
    }

    #[test]
    fn graph_roundtrip_rehash_and_atomic_rejection() -> TestResult {
        let root = scratch();
        initialize_maia_ir_store(&root)?;
        let manager = MaiaIrManager::new();
        write_artifact(&root, "src/a.rs", b"fn a() {}")?;
        write_artifact(&root, "src/b.rs", b"fn b() {}")?;
        let mut src = node("a");
        src.unit = Some(PhysicalUnit::parse("mm")?);
        src.tolerance_abs = Some(1e-9);
        src.metadata_blake3 = "untrusted".into();
        let a = manager.register_node(&root, src)?;
        assert_eq!(a.metadata_blake3.len(), 64);
        let previous = manager.list_graph(&root)?;
        assert_eq!(
            manager
                .register_edge(&root, edge("a", "b"))
                .expect_err("dangling")
                .code,
            "NODE_NOT_FOUND"
        );
        assert_eq!(manager.list_graph(&root)?, previous);
        let mut b = node("b");
        b.unit = Some(PhysicalUnit::parse("m")?);
        let b = manager.register_node(&root, b)?;
        let e = manager.register_edge(&root, edge("a", "b"))?;
        let (nodes, edges, mac) = MaiaIrManager::new().list_graph(&root)?;
        assert_eq!(nodes, [a.clone(), b]);
        assert_eq!(edges, [e]);
        assert_eq!(
            mac,
            fs::read_to_string(root.join(".wright/maia_ir.anchor"))?
        );
        assert_ne!(mac, previous.2);
        let report = manager.blast_radius(&root, "a", 1)?;
        assert_eq!(report.violations, manager.verify_cross_domain(&root)?);
        assert_eq!(report.violations[0].code, "UNIT_SCALE_MISMATCH");
        let mut fixed = a.clone();
        fixed.unit = Some(PhysicalUnit::parse("m")?);
        assert_ne!(
            manager.register_node(&root, fixed)?.metadata_blake3,
            a.metadata_blake3
        );
        assert!(manager.verify_cross_domain(&root)?.is_empty());
        assert_eq!(manager.list_graph(&root)?.1.len(), 1);
        Ok(())
    }

    #[test]
    fn rehashed_node_and_edge_edits_fail_closed() -> TestResult {
        let manager = MaiaIrManager::new();
        for alter_node in [true, false] {
            let root = scratch();
            initialize_maia_ir_store(&root)?;
            write_artifact(&root, "src/a.rs", b"fn a() {}")?;
            write_artifact(&root, "src/b.rs", b"fn b() {}")?;
            let mut a = manager.register_node(&root, node("a"))?;
            manager.register_node(&root, node("b"))?;
            manager.register_edge(&root, edge("a", "b"))?;
            let original = manager.list_graph(&root)?.2;
            let db = Connection::open(root.join(".wright/maia_ir.db"))?;
            if alter_node {
                // Recompute the public digest as well: only the keyed anchor can reject this.
                a.abi_type = "u64".into();
                let digest = manager
                    .verify_artifact_digests(&root)?
                    .into_iter()
                    .find(|d| d.node_id == "a")
                    .expect("node a digest");
                let rehashed = a.metadata_hash(&digest.blake3, &digest.sha256);
                db.execute(
                    "UPDATE maia_nodes SET abi_type='u64', metadata_blake3=?1 WHERE node_id='a'",
                    [rehashed],
                )?;
            } else {
                db.execute("UPDATE maia_edges SET contract_note='changed'", [])?;
            }
            drop(db);
            assert_eq!(
                manager.list_graph(&root).expect_err("modified state").code,
                "INTEGRITY_ERROR"
            );
            assert_eq!(
                manager
                    .register_node(&root, node("c"))
                    .expect_err("laundering")
                    .code,
                "INTEGRITY_ERROR"
            );
            assert_eq!(
                fs::read_to_string(root.join(".wright/maia_ir.anchor"))?,
                original
            );
        }
        Ok(())
    }

    #[test]
    fn missing_database_or_anchor_never_reinitializes() -> TestResult {
        let manager = MaiaIrManager::new();
        for file in ["maia_ir.db", "maia_ir.anchor"] {
            let root = scratch();
            initialize_maia_ir_store(&root)?;
            write_artifact(&root, "src/a.rs", b"fn a() {}")?;
            manager.register_node(&root, node("a"))?;
            let path = root.join(".wright").join(file);
            fs::rename(&path, root.join("held"))?;
            assert_eq!(
                manager
                    .verify_cross_domain(&root)
                    .expect_err("missing half")
                    .code,
                "INTEGRITY_ERROR"
            );
            assert_eq!(
                manager
                    .register_node(&root, node("b"))
                    .expect_err("recreation")
                    .code,
                "INTEGRITY_ERROR"
            );
            assert!(!path.exists());
        }
        Ok(())
    }

    #[test]
    fn private_files_and_path_confinement() -> TestResult {
        let root = scratch();
        let manager = MaiaIrManager::new();
        let mut bad = node("bad");
        for path in [
            "../escape",
            "/outside",
            ".wright/maia_ir.db",
            "x/.env",
            "a/../b",
        ] {
            bad.workspace_rel = path.into();
            assert_eq!(
                manager
                    .register_node(&root, bad.clone())
                    .expect_err("invalid path")
                    .code,
                "POLICY_BLOCKED"
            );
        }
        assert_eq!(
            manager
                .list_graph(Path::new("/"))
                .expect_err("unbounded root")
                .code,
            "POLICY_BLOCKED"
        );
        bad = node("bad");
        bad.tolerance_abs = Some(f64::NAN);
        assert!(manager.register_node(&root, bad.clone()).is_err());
        bad.tolerance_abs = None;
        let mut forged = PhysicalUnit::parse("m")?;
        forged.scale_to_si = 1000.0;
        bad.unit = Some(forged);
        assert_eq!(
            manager
                .register_node(&root, bad)
                .expect_err("forged scale")
                .code,
            "INVALID_UNIT"
        );
        assert!(!root.join(".wright").exists());
        initialize_maia_ir_store(&root)?;
        write_artifact(&root, "src/a.rs", b"fn a() {}")?;
        manager.register_node(&root, node("a"))?;
        let dir = root.join(".wright");
        assert_eq!(dir.metadata()?.permissions().mode() & 0o777, 0o700);
        for name in [
            "maia_ir.db",
            "maia_ir.anchor",
            "maia_ir.lock",
            "maia_ir.initialized",
        ] {
            assert_eq!(
                dir.join(name).metadata()?.permissions().mode() & 0o777,
                0o600
            );
        }
        let db = Connection::open(dir.join("maia_ir.db"))?;
        assert_eq!(
            db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))?,
            "wal"
        );
        drop(db);
        let outside = scratch();
        symlink(&outside, root.join("link"))?;
        let mut symlinked = node("b");
        symlinked.workspace_rel = "link/b.rs".into();
        assert_eq!(
            manager
                .register_node(&root, symlinked)
                .expect_err("symlink")
                .code,
            "POLICY_BLOCKED"
        );
        let other = scratch();
        symlink(&outside, other.join(".wright"))?;
        assert_eq!(
            manager
                .register_node(&other, node("b"))
                .expect_err("directory link")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(fs::read_dir(outside)?.count(), 0);
        Ok(())
    }

    #[test]
    fn signed_commit_intents_and_mac_domains() -> TestResult {
        let root = scratch();
        initialize_maia_ir_store(&root)?;
        let manager = MaiaIrManager::new();
        write_artifact(&root, "src/a.rs", b"fn a() {}")?;
        let before = manager.list_graph(&root)?.2;
        manager.register_node(&root, node("a"))?;
        let after = manager.list_graph(&root)?.2;
        let signer = sealed::Signer::new(&root, "maia_ir")?;
        assert_ne!(
            signer.mac(b"a", &[b"b", b"cd"]),
            signer.mac(b"a", &[b"bc", b"d"])
        );
        assert_ne!(signer.mac(b"a", &[b"b"]), signer.mac(b"ab", &[]));
        let path = root.join(".wright/maia_ir.anchor");
        for (old, new) in [(&before, &after), (&after, &before)] {
            let proof = signer.mac(
                b"wright-m25-anchor-transition-v1",
                &[old.as_bytes(), new.as_bytes()],
            );
            fs::write(&path, format!("{old}{new}{proof}"))?;
            assert_eq!(manager.list_graph(&root)?.2, after);
            assert_eq!(fs::read_to_string(&path)?, after);
        }
        fs::write(&path, format!("{before}{after}{after}"))?;
        assert_eq!(
            manager.list_graph(&root).expect_err("forged intent").code,
            "INTEGRITY_ERROR"
        );
        Ok(())
    }

    #[test]
    fn schema_and_state_file_guards() -> TestResult {
        let manager = MaiaIrManager::new();
        let root = scratch();
        initialize_maia_ir_store(&root)?;
        write_artifact(&root, "src/a.rs", b"fn a() {}")?;
        manager.register_node(&root, node("a"))?;
        let dir = root.join(".wright");
        for name in ["maia_ir.lock", "maia_ir.anchor", "maia_ir.db"] {
            let path = dir.join(name);
            let real = dir.join("held");
            fs::rename(&path, &real)?;
            symlink(&real, &path)?;
            assert_eq!(
                manager.list_graph(&root).expect_err("linked state").code,
                "INTEGRITY_ERROR"
            );
            fs::rename(&path, dir.join(format!("held-{name}")))?;
            fs::rename(&real, &path)?;
        }
        let path = dir.join("maia_ir.anchor");
        let original = fs::read(&path)?;
        fs::write(&path, [b'f'; 193])?;
        assert_eq!(
            manager
                .list_graph(&root)
                .expect_err("oversized anchor")
                .code,
            "INTEGRITY_ERROR"
        );
        fs::write(&path, original)?;
        let db = Connection::open(dir.join("maia_ir.db"))?;
        db.execute_batch("CREATE VIEW extra AS SELECT * FROM maia_nodes")?;
        drop(db);
        assert_eq!(
            manager
                .register_node(&root, node("b"))
                .expect_err("altered schema")
                .code,
            "INTEGRITY_ERROR"
        );
        Ok(())
    }

    #[test]
    fn test_wave5_lane5c_artifact_digest_binding_proof() -> TestResult {
        let manager = MaiaIrManager::new();
        let root = scratch();
        initialize_maia_ir_store(&root)?;
        let program = crate::maia_compiler::compile_maia_source(
            "let x = 7\nlet y = 5\nlet z = (x + y) * 2\nemit z\nhalt",
        )
        .expect("compile Maia bytecode");
        write_artifact(&root, "artifacts/demo.bytecode", &program.bytecode)?;
        let mut demo = node("maia::demo");
        demo.workspace_rel = "artifacts/demo.bytecode".into();
        demo.symbol = "maia::demo".into();
        let first = manager.register_node(&root, demo.clone())?;
        assert_eq!(first.metadata_blake3.len(), 64);
        let digests = manager.verify_artifact_digests(&root)?;
        assert_eq!(digests.len(), 1);
        assert_eq!(digests[0].node_id, "maia::demo");
        assert_eq!(digests[0].blake3, program.bytecode_blake3);
        assert!(is_lower_hex_64(&digests[0].sha256));
        {
            let db = Connection::open(root.join(".wright/maia_ir.db"))?;
            let row: (String, String, String) = db.query_row(
                "SELECT bytecode_blake3, bytecode_sha256, metadata_blake3
                 FROM maia_nodes WHERE node_id='maia::demo'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            assert_eq!(row.0, digests[0].blake3);
            assert_eq!(row.1, digests[0].sha256);
            assert_eq!(row.2, first.metadata_blake3);
            assert_eq!(row.2, first.metadata_hash(&row.0, &row.1));
        }

        // A digest change with identical metadata changes metadata_blake3.
        let root_b = scratch();
        initialize_maia_ir_store(&root_b)?;
        let mut changed_bytes = program.bytecode.clone();
        changed_bytes.push(0x5a);
        write_artifact(&root_b, "artifacts/demo.bytecode", &changed_bytes)?;
        let second = manager.register_node(&root_b, demo.clone())?;
        assert_ne!(second.metadata_blake3, first.metadata_blake3);
        let second_digests = manager.verify_artifact_digests(&root_b)?;
        assert_eq!(second_digests[0].blake3, blake3_hex(&changed_bytes));
        assert_eq!(second_digests[0].sha256, sha256_hex(&changed_bytes));

        // Tampering the bytecode file after registration fails every read/write closed.
        let mut tampered = program.bytecode.clone();
        tampered[0] ^= 0xff;
        write_artifact(&root, "artifacts/demo.bytecode", &tampered)?;
        assert_eq!(
            manager.list_graph(&root).expect_err("tampered list").code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            manager
                .verify_cross_domain(&root)
                .expect_err("tampered verify")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            manager
                .blast_radius(&root, "maia::demo", 1)
                .expect_err("tampered blast radius")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            manager
                .register_edge(&root, edge("maia::demo", "maia::demo"))
                .expect_err("tampered edge write")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            manager
                .verify_artifact_digests(&root)
                .expect_err("tampered digest proof")
                .code,
            "INTEGRITY_ERROR"
        );

        // Missing artifact, final-component symlink and oversized artifacts fail closed.
        let missing_root = scratch();
        initialize_maia_ir_store(&missing_root)?;
        let mut missing = node("missing");
        missing.workspace_rel = "artifacts/missing.bin".into();
        assert_eq!(
            manager
                .register_node(&missing_root, missing)
                .expect_err("missing artifact")
                .code,
            "UNHASHED_ARTIFACT"
        );

        let link_root = scratch();
        initialize_maia_ir_store(&link_root)?;
        write_artifact(&link_root, "artifacts/real.bin", b"real artifact")?;
        symlink(
            link_root.join("artifacts/real.bin"),
            link_root.join("artifacts/link.bin"),
        )?;
        let mut linked = node("linked");
        linked.workspace_rel = "artifacts/link.bin".into();
        assert_eq!(
            manager
                .register_node(&link_root, linked)
                .expect_err("symlink artifact")
                .code,
            "POLICY_BLOCKED"
        );

        let big_root = scratch();
        initialize_maia_ir_store(&big_root)?;
        write_artifact(
            &big_root,
            "artifacts/big.bin",
            &vec![0u8; (MAX_ARTIFACT_BYTES + 1) as usize],
        )?;
        let mut big = node("big");
        big.workspace_rel = "artifacts/big.bin".into();
        assert_eq!(
            manager
                .register_node(&big_root, big)
                .expect_err("oversized artifact")
                .code,
            "ARTIFACT_TOO_LARGE"
        );

        // Empty artifact bytes still bind a valid cryptographic digest.
        let empty_root = scratch();
        initialize_maia_ir_store(&empty_root)?;
        write_artifact(&empty_root, "artifacts/empty.bin", b"")?;
        let mut empty = node("empty");
        empty.workspace_rel = "artifacts/empty.bin".into();
        let registered = manager.register_node(&empty_root, empty)?;
        assert_eq!(registered.metadata_blake3.len(), 64);
        let empty_digests = manager.verify_artifact_digests(&empty_root)?;
        assert_eq!(empty_digests[0].blake3, blake3_hex(b""));
        assert_eq!(empty_digests[0].sha256, sha256_hex(b""));
        Ok(())
    }

    #[test]
    fn test_wave5_lane5c_failbefore_artifact_digest_binding() -> TestResult {
        let manager = MaiaIrManager::new();
        let root = scratch();
        initialize_maia_ir_store(&root)?;
        fs::create_dir_all(root.join("src"))?;
        fs::write(root.join("src/a.rs"), b"fn a() {}")?;
        manager.register_node(&root, node("a"))?;
        fs::write(root.join("src/a.rs"), b"fn a() { tampered(); }")?;
        assert_eq!(
            manager
                .list_graph(&root)
                .expect_err("tampered artifact must fail closed")
                .code,
            "INTEGRITY_ERROR"
        );

        let missing_root = scratch();
        initialize_maia_ir_store(&missing_root)?;
        assert_eq!(
            manager
                .register_node(&missing_root, node("missing"))
                .expect_err("artifact bytes are required")
                .code,
            "UNHASHED_ARTIFACT"
        );
        Ok(())
    }

    #[test]
    fn uninitialized_and_missing_all_files_fail_closed() -> TestResult {
        let manager = MaiaIrManager::new();
        let root = scratch();
        assert_eq!(
            manager
                .list_graph(&root)
                .expect_err("uninitialized read")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            manager
                .register_node(&root, node("a"))
                .expect_err("uninitialized write")
                .code,
            "INTEGRITY_ERROR"
        );
        assert!(!root.join(".wright").exists());

        let root = scratch();
        initialize_maia_ir_store(&root)?;
        write_artifact(&root, "src/a.rs", b"fn a() {}")?;
        manager.register_node(&root, node("a"))?;
        let dir = root.join(".wright");
        let held_dir = scratch();
        fs::rename(&dir, held_dir.join(".wright"))?;
        assert_eq!(
            manager
                .list_graph(&root)
                .expect_err("deleted .wright")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            manager
                .register_node(&root, node("b"))
                .expect_err("no genesis after deleted .wright")
                .code,
            "INTEGRITY_ERROR"
        );
        assert!(!dir.exists());
        fs::rename(held_dir.join(".wright"), &dir)?;

        let held_files = scratch();
        let mut moved = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            fs::rename(dir.join(&name), held_files.join(&name))?;
            moved.push(name);
        }
        assert!(!moved.is_empty());
        assert_eq!(
            manager
                .list_graph(&root)
                .expect_err("all runtime files missing")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            manager
                .register_node(&root, node("b"))
                .expect_err("no recreation with empty .wright")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(fs::read_dir(&dir)?.count(), 0);
        for name in &moved {
            fs::rename(held_files.join(name), dir.join(name))?;
        }
        assert_eq!(manager.list_graph(&root)?.0.len(), 1);

        let held_marker = scratch();
        let marker = dir.join("maia_ir.initialized");
        fs::rename(&marker, held_marker.join("marker"))?;
        assert_eq!(
            manager
                .list_graph(&root)
                .expect_err("missing provisioning marker")
                .code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            manager
                .register_node(&root, node("b"))
                .expect_err("no marker recreation")
                .code,
            "INTEGRITY_ERROR"
        );
        assert!(!marker.exists());
        // Explicit provisioning is the only path that restores the marker, and
        // it verifies the existing authenticated store before doing so.
        initialize_maia_ir_store(&root)?;
        assert_eq!(manager.list_graph(&root)?.0.len(), 1);
        Ok(())
    }
}
