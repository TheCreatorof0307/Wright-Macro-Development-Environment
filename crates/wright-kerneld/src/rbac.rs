//! Cryptographic actor identity, capability-tier RBAC (RdeTier) & keyed
//! BLAKE3-MAC hash-chained audit ledger (M21 v2.1.0 + Security Hardening).
//!
//! Zero external crates: BLAKE3 via existing `crate::vcs::blake3_hash_parts` /
//! `crate::vcs::blake3_hex` (`wright_blake3_hash` FFI). Unpredictable entropy
//! from `/dev/urandom`.
//!
//! Security posture:
//! - Strictly deny-by-default: missing, empty, unknown, or revoked `session_token`
//!   is ALWAYS rejected with `POLICY_BLOCKED`.
//! - Local UI/CLI authenticates via the daemon's `0600` bootstrap operator token
//!   written alongside the `0600` Unix socket.
//! - Unlisted/unknown RPC methods fail closed (`POLICY_BLOCKED`).
//! - Session minting (`rde_session_open`) requires caller authority >= requested
//!   tier, and only an authenticated `HumanOperator` (`Tier3Commit`) may mint
//!   `HumanOperator`, `VerifierNode`, or `Tier2+` sessions.

use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags, params};

use crate::vcs::{blake3_hash_parts, blake3_hex, load_or_create_machine_anchor_key};

pub const AUDIT_RING_CAPACITY: usize = 4096;
pub const POLICY_BLOCKED: &str = "POLICY_BLOCKED";
const AUDIT_MAC_DOMAIN: &[u8] = b"wright-audit-mac-v2";
const SESSION_SIG_DOMAIN: &[u8] = b"wright-actor-sig-v2";
const AUDIT_WITNESS_SCHEMA: &str = "wright-audit-witness-v1";
const AUDIT_WITNESS_MAC_DOMAIN: &[u8] = b"wright-audit-witness-mac-v1";
const MAX_AUDIT_LINE_BYTES: usize = 1024 * 1024;
const PRINCIPALS_SCHEMA_VERSION: &str = "2";
const PRINCIPALS_ANCHOR_SCHEMA: &str = "wright-principals-anchor-v1";
const PRINCIPALS_ANCHOR_MAC_DOMAIN: &[u8] = b"wright-principals-anchor-mac-v1";
const PRINCIPALS_ROW_MAC_DOMAIN: &[u8] = b"wright-principals-row-mac-v1";
const PRINCIPALS_EXTERNAL_WITNESS_SCHEMA: &str = "wright-principals-external-witness-v1";
const PRINCIPALS_EXTERNAL_WITNESS_MAC_DOMAIN: &[u8] = b"wright-principals-external-witness-mac-v1";
const AUDIT_EXTERNAL_WITNESS_SCHEMA: &str = "wright-audit-external-witness-v1";
const AUDIT_EXTERNAL_WITNESS_MAC_DOMAIN: &[u8] = b"wright-audit-external-witness-mac-v1";
const PRINCIPAL_ID_MAX_BYTES: usize = 128;
const PRINCIPAL_ACTOR_ID_MAX_BYTES: usize = 256;
const EXTERNAL_WITNESS_MAX_BYTES: usize = 1024;
static ATOMIC_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
static TEST_RBAC_STATE_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Deterministic test-only helper: installs the isolated VCS machine anchor key override and
/// a process-private RBAC external state directory under the OS temp dir (never `HOME`,
/// `XDG_DATA_HOME`, or `XDG_STATE_HOME`). Safe to call repeatedly.
#[cfg(test)]
pub(crate) fn ensure_test_rbac_state_dir() {
    let _ = crate::vcs::ensure_test_machine_anchor_key();
    let _ = TEST_RBAC_STATE_DIR.get_or_init(|| {
        static TEST_RBAC_STATE_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = TEST_RBAC_STATE_SEQ.fetch_add(1, Ordering::Relaxed);
        let raw_tid = format!("{:?}", std::thread::current().id());
        let tid: String = raw_tid
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        std::env::temp_dir().join(format!(
            "wright-sde-rbac-state-{}-{tid}-{seq}",
            std::process::id()
        ))
    });
}

fn rbac_state_dir() -> PathBuf {
    #[cfg(test)]
    if let Some(path) = TEST_RBAC_STATE_DIR.get() {
        return path.clone();
    }
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("wright-sde").join("rbac-state");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home)
            .join(".local/state/wright-sde/rbac-state");
    }
    // SAFETY: `geteuid` is always safe.
    let uid = unsafe { libc::geteuid() };
    std::env::temp_dir()
        .join(format!("wright-sde-state-{uid}"))
        .join("rbac-state")
}

fn open_rbac_state_dir(create: bool) -> std::io::Result<File> {
    let raw = rbac_state_dir();
    let abs = if raw.is_absolute() {
        raw
    } else {
        std::env::current_dir()?.join(raw)
    };
    let dir = match if create {
        crate::vcs::ensure_dir_path_nofollow(&abs, 0o700)
    } else {
        crate::vcs::open_dir_path_nofollow(&abs)
    } {
        Ok(dir) => dir,
        Err(crate::vcs::VcsError::Io(err)) => return Err(err),
        Err(err) => {
            return Err(io_perm(format!(
                "unsafe or missing RBAC external state directory: {err}"
            )));
        }
    };
    if create {
        dir.set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|err| {
                std::io::Error::new(
                    err.kind(),
                    format!("cannot set RBAC state directory mode 0700: {err}"),
                )
            })?;
        let _ = dir.sync_all();
    }
    let meta = dir.metadata()?;
    // SAFETY: `geteuid` is always safe.
    let euid = unsafe { libc::geteuid() };
    if !meta.is_dir() || meta.uid() != euid || (meta.mode() & 0o077) != 0 {
        return Err(io_perm(
            "RBAC external state directory must be owner-owned with no group/other bits",
        ));
    }
    Ok(dir)
}

fn external_state_file_name(kind: &str, bind: &[u8]) -> String {
    let h = blake3_hex(&blake3_hash_parts(&[
        b"wright-rbac-external-state-name-v1",
        kind.as_bytes(),
        bind,
    ]));
    format!("{kind}-{h}")
}

fn external_witness_name(kind: &str, bind: &[u8]) -> String {
    format!("{}.witness", external_state_file_name(kind, bind))
}

fn state_lock_name(kind: &str, bind: &[u8]) -> String {
    format!("{}.lock", external_state_file_name(kind, bind))
}

fn ensure_external_witness_absent(
    state_dir: &File,
    kind: &str,
    bind: &[u8],
) -> std::io::Result<()> {
    let name = external_witness_name(kind, bind);
    match openat_child(state_dir, &name, libc::O_RDONLY | libc::O_NONBLOCK, 0) {
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!(
                "external state witness '{name}' already exists; refusing to reset monotonic state"
            ),
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

struct ExclusiveStateLock {
    file: File,
}

impl Drop for ExclusiveStateLock {
    fn drop(&mut self) {
        // SAFETY: `self.file` owns a valid open descriptor.
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn acquire_state_exclusive_lock(
    state_dir: &File,
    name: &str,
) -> std::io::Result<ExclusiveStateLock> {
    let file = openat_child(
        state_dir,
        name,
        libc::O_RDWR | libc::O_CREAT | libc::O_NONBLOCK,
        0o600,
    )?;
    verify_regular_owned_and_set_0600(&file, true)?;
    loop {
        // SAFETY: `file` owns a valid open descriptor; flock blocks until exclusive lock.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
    Ok(ExclusiveStateLock { file })
}

fn valid_strict_identifier(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RdeTier {
    Tier0Observe = 0,
    Tier1Propose = 1,
    Tier2Execute = 2,
    Tier3Commit = 3,
}

impl RdeTier {
    pub fn level(self) -> u8 { self as u8 }
    pub fn from_level(level: u8) -> Option<Self> {
        match level {
            0 => Some(RdeTier::Tier0Observe),
            1 => Some(RdeTier::Tier1Propose),
            2 => Some(RdeTier::Tier2Execute),
            3 => Some(RdeTier::Tier3Commit),
            _ => None,
        }
    }
    pub fn at_least(self, required: RdeTier) -> bool { self.level() >= required.level() }
    pub fn as_str(self) -> &'static str {
        match self {
            RdeTier::Tier0Observe => "Tier0Observe",
            RdeTier::Tier1Propose => "Tier1Propose",
            RdeTier::Tier2Execute => "Tier2Execute",
            RdeTier::Tier3Commit => "Tier3Commit",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ActorRole {
    HumanOperator,
    NmiWorker,
    VerifierNode,
    ReadOnlyObserver,
}

impl ActorRole {
    pub fn max_tier(self) -> RdeTier {
        match self {
            ActorRole::HumanOperator => RdeTier::Tier3Commit,
            ActorRole::VerifierNode => RdeTier::Tier2Execute,
            ActorRole::NmiWorker => RdeTier::Tier1Propose,
            ActorRole::ReadOnlyObserver => RdeTier::Tier0Observe,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            ActorRole::HumanOperator => "HumanOperator",
            ActorRole::NmiWorker => "NmiWorker",
            ActorRole::VerifierNode => "VerifierNode",
            ActorRole::ReadOnlyObserver => "ReadOnlyObserver",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "HumanOperator" => Some(ActorRole::HumanOperator),
            "NmiWorker" => Some(ActorRole::NmiWorker),
            "VerifierNode" => Some(ActorRole::VerifierNode),
            "ReadOnlyObserver" => Some(ActorRole::ReadOnlyObserver),
            _ => None,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AuditDecision { Allow, PolicyBlocked, Revoked }

impl AuditDecision {
    pub fn as_str(self) -> &'static str {
        match self { AuditDecision::Allow => "ALLOW", AuditDecision::PolicyBlocked => POLICY_BLOCKED, AuditDecision::Revoked => "REVOKED" }
    }
}

#[derive(Clone, Debug)]
pub struct ActorSession {
    pub session_id: String,
    pub session_token: String,
    pub actor_id: String,
    pub role: ActorRole,
    pub tier: RdeTier,
    pub label: String,
    pub revoked: bool,
    pub shm_slot: Option<u16>,
    pub created_epoch_ms: u64,
    /// Per-session 256-bit cryptographic signing secret bound to this actor/role/tier.
    pub signing_key: [u8; 32],
    /// Public BLAKE3 fingerprint of `signing_key` (safe to expose in telemetry/quorum logs).
    pub key_fingerprint: String,
    /// Root authority lineage: delegated sessions minted via `open_session_authorized`
    /// inherit their caller's `root_authority_id` so one bearer cannot self-mint multiple
    /// independent quorum signers.
    pub root_authority_id: String,
}

#[derive(Clone, Debug)]
pub struct VerifiedActor {
    pub session_id: String,
    pub actor_id: String,
    pub role: ActorRole,
    pub tier: RdeTier,
    pub key_fingerprint: String,
    pub root_authority_id: String,
}

/// Ring 0 verified identity of a live authenticated session, consumable by the Ring 1
/// anomaly sentinel. Every field is read from the session table, never from a bus or
/// request string, so Ring 1 can key containment on non-spoofable identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSessionIdentity {
    pub session_id: String,
    pub actor_id: String,
    pub role: ActorRole,
    pub tier: RdeTier,
    pub root_authority_id: String,
}

#[derive(Clone, Debug)]
pub struct EnrolledPrincipal {
    pub principal_id: String,
    pub actor_id: String,
    pub role: ActorRole,
    pub tier: RdeTier,
    pub key_fingerprint: String,
    pub revoked: bool,
    pub created_epoch_ms: u64,
}

#[derive(Clone)]
struct EnrolledPrincipalSecret {
    info: EnrolledPrincipal,
    token_hash: String,
    signing_key: [u8; 32],
}

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..ab.len() {
        diff |= ab[i] ^ bb[i];
    }
    diff == 0
}

fn is_canonical_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_canonical_u64(raw: &str) -> Result<u64, String> {
    let v: u64 = raw
        .parse()
        .map_err(|_| "invalid decimal integer".to_string())?;
    if v.to_string() != raw {
        return Err("non-canonical decimal integer".to_string());
    }
    Ok(v)
}

fn io_invalid(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.into())
}

fn io_perm(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg.into())
}

fn verify_parent_dir(dir: &File, label: &str) -> std::io::Result<()> {
    let meta = dir.metadata()?;
    // SAFETY: geteuid takes no arguments and has no failure mode.
    let euid = unsafe { libc::geteuid() };
    if !meta.is_dir() || meta.uid() != euid {
        return Err(io_perm(format!("{label} must be an owned directory")));
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(io_perm(format!(
            "{label} must not be group/world writable"
        )));
    }
    Ok(())
}

/// Opens the parent directory component-by-component without following any
/// symlink (or creating it unless explicitly provisioning), verifies ownership
/// and write safety, and returns the dirfd, leaf name, canonical path binding
/// bytes, and canonical path.
fn open_verified_parent_and_name(
    path: &Path,
    allow_create_parent: bool,
) -> std::io::Result<(File, String, Vec<u8>, PathBuf)> {
    let raw_parent = path
        .parent()
        .ok_or_else(|| io_invalid("path has no parent directory"))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io_invalid("path must have a UTF-8 file name"))?;
    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains('/')
        || file_name.contains('\0')
    {
        return Err(io_invalid("invalid path file name"));
    }
    if file_name.len() > 180 {
        return Err(io_invalid("path file name is too long"));
    }
    let abs_parent = if raw_parent.is_absolute() {
        raw_parent.to_path_buf()
    } else {
        std::env::current_dir()?.join(raw_parent)
    };
    let existed = fs::symlink_metadata(&abs_parent).is_ok();
    let dir = if allow_create_parent && !existed {
        crate::vcs::ensure_dir_path_nofollow(&abs_parent, 0o700)
            .map_err(|e| io_invalid(format!("unsafe/missing parent directory: {e}")))?
    } else {
        crate::vcs::open_dir_path_nofollow(&abs_parent)
            .map_err(|e| io_invalid(format!("unsafe/missing parent directory: {e}")))?
    };
    verify_parent_dir(&dir, "state parent directory")?;
    if !existed {
        dir.set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|e| {
                std::io::Error::new(
                    e.kind(),
                    format!("cannot chmod newly created parent directory 0700: {e}"),
                )
            })?;
        let meta = dir.metadata()?;
        if meta.mode() & 0o7777 != 0o700 {
            return Err(io_perm("newly created parent directory mode is not 0700"));
        }
    }
    let canon_parent = fs::canonicalize(&abs_parent)?;
    let cmeta = fs::symlink_metadata(&canon_parent)?;
    let dmeta = dir.metadata()?;
    if !cmeta.is_dir()
        || cmeta.file_type().is_symlink()
        || (cmeta.dev(), cmeta.ino()) != (dmeta.dev(), dmeta.ino())
    {
        return Err(std::io::Error::other(
            "parent directory identity changed during verification",
        ));
    }
    let canon_path = canon_parent.join(file_name);
    let bind_bytes = canon_path.as_os_str().as_bytes().to_vec();
    Ok((dir, file_name.to_string(), bind_bytes, canon_path))
}

fn openat_child(parent: &File, name: &str, flags: i32, mode: u32) -> std::io::Result<File> {
    let c = CString::new(name).map_err(|_| io_invalid("NUL in child name"))?;
    // SAFETY: `parent` is a valid open directory fd, `c` is a valid C string,
    // and `openat` returns either a new owned descriptor or -1.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is freshly returned and exclusively owned here.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn acquire_exclusive_audit_lock(file: &File) -> std::io::Result<()> {
    // SAFETY: `file` owns a valid open descriptor; flock does not close it.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock
            || err.raw_os_error() == Some(libc::EWOULDBLOCK)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "audit journal is locked by another process (exclusive flock held)",
            ));
        }
        return Err(err);
    }
    Ok(())
}

fn verify_regular_owned_and_set_0600(file: &File, allow_chmod: bool) -> std::io::Result<fs::Metadata> {
    let meta = file.metadata()?;
    // SAFETY: geteuid takes no arguments and has no failure mode.
    let euid = unsafe { libc::geteuid() };
    if !meta.is_file() || meta.uid() != euid || meta.nlink() != 1 {
        return Err(io_perm(
            "file failed regular-file/owner/nlink verification",
        ));
    }
    if allow_chmod {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                std::io::Error::new(e.kind(), format!("cannot set file mode 0600: {e}"))
            })?;
        let after = file.metadata()?;
        if after.mode() & 0o7777 != 0o600 {
            return Err(io_perm("file mode is not 0600 after chmod"));
        }
        Ok(after)
    } else {
        if meta.mode() & 0o7777 != 0o600 {
            return Err(io_perm("file mode must be 0600"));
        }
        Ok(meta)
    }
}

fn read_verified_file_at(
    parent: &File,
    name: &str,
    max_bytes: usize,
    require_exact_0600: bool,
) -> std::io::Result<Vec<u8>> {
    let file = openat_child(parent, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
    let meta = if require_exact_0600 {
        verify_regular_owned_and_set_0600(&file, false)?
    } else {
        verify_regular_owned_and_set_0600(&file, true)?
    };
    if meta.len() > max_bytes as u64 {
        return Err(io_invalid("file exceeds maximum allowed size"));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    let mut limited = (&file).take(meta.len().saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if buf.len() as u64 != meta.len() {
        return Err(std::io::Error::other("file length changed during read"));
    }
    Ok(buf)
}

fn unlinkat_name(parent: &File, name: &str) {
    if let Ok(c) = CString::new(name) {
        // SAFETY: `parent` is a valid directory fd and `c` a valid C string.
        let _ = unsafe { libc::unlinkat(parent.as_raw_fd(), c.as_ptr(), 0) };
    }
}

fn renameat_name(parent: &File, from: &str, to: &str) -> std::io::Result<()> {
    let c_from = CString::new(from).map_err(|_| io_invalid("NUL in rename source"))?;
    let c_to = CString::new(to).map_err(|_| io_invalid("NUL in rename target"))?;
    // SAFETY: both names are valid C strings and `parent` is a valid dirfd.
    let rc = unsafe {
        libc::renameat(
            parent.as_raw_fd(),
            c_from.as_ptr(),
            parent.as_raw_fd(),
            c_to.as_ptr(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Atomically replaces `target_name` inside the already-verified parent dirfd:
/// create a fresh 0600 temp with O_EXCL|O_NOFOLLOW, fsync it, then renameat and
/// fsync the directory. On any failure the temp is unlinked and the old target
/// is left untouched.
fn atomic_write_atomic_child(
    parent: &File,
    target_name: &str,
    data: &[u8],
) -> std::io::Result<()> {
    if target_name.is_empty() || target_name.contains('/') || target_name.contains('\0') {
        return Err(io_invalid("invalid atomic target name"));
    }
    let tag_hash = blake3_hex(&blake3_hash_parts(&[target_name.as_bytes()]));
    let tag = &tag_hash[..12];
    for _ in 0..32 {
        let seq = ATOMIC_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = format!(".wright-atomic-{}-{seq}-{tag}", std::process::id());
        let mut file = match openat_child(
            parent,
            &tmp,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        ) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let pre = match verify_regular_owned_and_set_0600(&file, true) {
            Ok(_) => match file.write_all(data) {
                Ok(()) => file.sync_all(),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        drop(file);
        let res = match pre {
            Ok(()) => renameat_name(parent, &tmp, target_name).and_then(|_| parent.sync_all()),
            Err(e) => Err(e),
        };
        if let Err(e) = res {
            unlinkat_name(parent, &tmp);
            return Err(e);
        }
        return Ok(());
    }
    Err(std::io::Error::other(
        "could not allocate atomic temporary file",
    ))
}

struct AuditWitness {
    seq: u64,
    head: String,
    bytes: u64,
}

fn audit_witness_mac(
    key: &[u8; 32],
    bind: &[u8],
    seq: u64,
    head: &str,
    bytes: u64,
) -> String {
    let seq_b = seq.to_be_bytes();
    let bytes_b = bytes.to_be_bytes();
    blake3_hex(&blake3_hash_parts(&[
        AUDIT_WITNESS_MAC_DOMAIN,
        key,
        bind,
        &seq_b,
        head.as_bytes(),
        &bytes_b,
    ]))
}

fn encode_audit_witness(
    key: &[u8; 32],
    bind: &[u8],
    seq: u64,
    head: &str,
    bytes: u64,
) -> String {
    let mac = audit_witness_mac(key, bind, seq, head, bytes);
    format!("{AUDIT_WITNESS_SCHEMA}|{seq}|{head}|{bytes}|{mac}\n")
}

fn parse_audit_witness(
    raw: &[u8],
    key: &[u8; 32],
    bind: &[u8],
) -> std::io::Result<AuditWitness> {
    let text = std::str::from_utf8(raw).map_err(|_| io_invalid("audit witness is not UTF-8"))?;
    let line = text
        .strip_suffix('\n')
        .ok_or_else(|| io_invalid("audit witness missing newline"))?;
    if line.contains('\n') || line.contains('\r') {
        return Err(io_invalid("audit witness has trailing data"));
    }
    let parts: Vec<&str> = line.split('|').collect();
    if parts.len() != 5 || parts[0] != AUDIT_WITNESS_SCHEMA {
        return Err(io_invalid("audit witness has invalid format"));
    }
    let seq = parse_canonical_u64(parts[1]).map_err(|e| io_invalid(e))?;
    if !is_canonical_hex_64(parts[2]) {
        return Err(io_invalid("audit witness head is invalid"));
    }
    let bytes = parse_canonical_u64(parts[3]).map_err(|e| io_invalid(e))?;
    if !is_canonical_hex_64(parts[4]) {
        return Err(io_invalid("audit witness mac is invalid"));
    }
    let expect = audit_witness_mac(key, bind, seq, parts[2], bytes);
    if !ct_eq_hex(&expect, parts[4]) {
        return Err(io_invalid(
            "audit witness MAC mismatch (tamper or wrong trust root/path)",
        ));
    }
    if encode_audit_witness(key, bind, seq, parts[2], bytes).as_bytes() != raw {
        return Err(io_invalid("audit witness is not canonical"));
    }
    Ok(AuditWitness {
        seq,
        head: parts[2].to_string(),
        bytes,
    })
}

#[derive(Clone, Debug)]
struct PrincipalsAnchor {
    store_id: String,
    row_count: u64,
    head: String,
    epoch: u64,
}

#[derive(Clone, Debug)]
struct PrincipalRow {
    principal_id: String,
    actor_id: String,
    role_s: String,
    tier_i: i64,
    token_hash: String,
    signing_key_hex: String,
    key_fingerprint: String,
    revoked_i: i64,
    created_ms: i64,
    row_mac: String,
}

struct OpenedPrincipalsDb {
    conn: Connection,
    parent_dir: File,
    bind_bytes: Vec<u8>,
    anchor_name: String,
}

fn principals_anchor_mac(
    key: &[u8; 32],
    bind: &[u8],
    anchor: &PrincipalsAnchor,
) -> String {
    let rc = anchor.row_count.to_be_bytes();
    let ep = anchor.epoch.to_be_bytes();
    blake3_hex(&blake3_hash_parts(&[
        PRINCIPALS_ANCHOR_MAC_DOMAIN,
        key,
        bind,
        anchor.store_id.as_bytes(),
        &rc,
        anchor.head.as_bytes(),
        &ep,
    ]))
}

fn encode_principals_anchor(key: &[u8; 32], bind: &[u8], anchor: &PrincipalsAnchor) -> String {
    let mac = principals_anchor_mac(key, bind, anchor);
    format!(
        "{PRINCIPALS_ANCHOR_SCHEMA}|{}|{}|{}|{}|{mac}\n",
        anchor.store_id, anchor.row_count, anchor.head, anchor.epoch
    )
}

fn parse_principals_anchor(
    raw: &[u8],
    key: &[u8; 32],
    bind: &[u8],
) -> Result<PrincipalsAnchor, String> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| "principals anchor is not valid UTF-8".to_string())?;
    let line = text
        .strip_suffix('\n')
        .ok_or_else(|| "principals anchor missing newline".to_string())?;
    if line.contains('\n') || line.contains('\r') {
        return Err("principals anchor has trailing data".to_string());
    }
    let parts: Vec<&str> = line.split('|').collect();
    if parts.len() != 6 || parts[0] != PRINCIPALS_ANCHOR_SCHEMA {
        return Err("principals anchor has invalid format".to_string());
    }
    if !is_canonical_hex_64(parts[1]) {
        return Err("principals anchor store_id is invalid".to_string());
    }
    let row_count = parse_canonical_u64(parts[2])?;
    if !is_canonical_hex_64(parts[3]) {
        return Err("principals anchor head is invalid".to_string());
    }
    let epoch = parse_canonical_u64(parts[4])?;
    if epoch == 0 {
        return Err("principals anchor epoch must be >= 1".to_string());
    }
    if !is_canonical_hex_64(parts[5]) {
        return Err("principals anchor mac is invalid".to_string());
    }
    let anchor = PrincipalsAnchor {
        store_id: parts[1].to_string(),
        row_count,
        head: parts[3].to_string(),
        epoch,
    };
    let expect = principals_anchor_mac(key, bind, &anchor);
    if !ct_eq_hex(&expect, parts[5]) {
        return Err("principals anchor MAC mismatch (tamper or wrong trust root/path)".to_string());
    }
    if encode_principals_anchor(key, bind, &anchor).as_bytes() != raw {
        return Err("principals anchor is not canonical".to_string());
    }
    Ok(anchor)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PrincipalsExternalWitness {
    store_id: String,
    row_count: u64,
    head: String,
    epoch: u64,
}

fn principals_external_witness_mac(
    key: &[u8; 32],
    bind: &[u8],
    witness: &PrincipalsExternalWitness,
) -> String {
    let rc = witness.row_count.to_be_bytes();
    let ep = witness.epoch.to_be_bytes();
    blake3_hex(&blake3_hash_parts(&[
        PRINCIPALS_EXTERNAL_WITNESS_MAC_DOMAIN,
        key,
        bind,
        witness.store_id.as_bytes(),
        &rc,
        witness.head.as_bytes(),
        &ep,
    ]))
}

fn encode_principals_external_witness(
    key: &[u8; 32],
    bind: &[u8],
    witness: &PrincipalsExternalWitness,
) -> String {
    let mac = principals_external_witness_mac(key, bind, witness);
    format!(
        "{PRINCIPALS_EXTERNAL_WITNESS_SCHEMA}|{}|{}|{}|{}|{mac}\n",
        witness.store_id, witness.row_count, witness.head, witness.epoch
    )
}

fn parse_principals_external_witness(
    raw: &[u8],
    key: &[u8; 32],
    bind: &[u8],
) -> Result<PrincipalsExternalWitness, String> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| "principals external witness is not valid UTF-8".to_string())?;
    let line = text
        .strip_suffix('\n')
        .ok_or_else(|| "principals external witness missing newline".to_string())?;
    if line.contains('\n') || line.contains('\r') {
        return Err("principals external witness has trailing data".to_string());
    }
    let parts: Vec<&str> = line.split('|').collect();
    if parts.len() != 6 || parts[0] != PRINCIPALS_EXTERNAL_WITNESS_SCHEMA {
        return Err("principals external witness has invalid format".to_string());
    }
    if !is_canonical_hex_64(parts[1]) {
        return Err("principals external witness store_id is invalid".to_string());
    }
    let row_count = parse_canonical_u64(parts[2])?;
    if !is_canonical_hex_64(parts[3]) {
        return Err("principals external witness head is invalid".to_string());
    }
    let epoch = parse_canonical_u64(parts[4])?;
    if epoch == 0 {
        return Err("principals external witness epoch must be >= 1".to_string());
    }
    if !is_canonical_hex_64(parts[5]) {
        return Err("principals external witness mac is invalid".to_string());
    }
    let witness = PrincipalsExternalWitness {
        store_id: parts[1].to_string(),
        row_count,
        head: parts[3].to_string(),
        epoch,
    };
    let expect = principals_external_witness_mac(key, bind, &witness);
    if !ct_eq_hex(&expect, parts[5]) {
        return Err("principals external witness MAC mismatch (tamper or wrong key/path)".to_string());
    }
    if encode_principals_external_witness(key, bind, &witness).as_bytes() != raw {
        return Err("principals external witness is not canonical".to_string());
    }
    Ok(witness)
}

fn read_principals_external_witness(
    state_dir: &File,
    key: &[u8; 32],
    bind: &[u8],
) -> Result<PrincipalsExternalWitness, String> {
    let name = external_witness_name("principals", bind);
    let raw = read_verified_file_at(state_dir, &name, EXTERNAL_WITNESS_MAX_BYTES, true).map_err(
        |e| format!("principals external state witness '{name}' missing or tampered: {e}"),
    )?;
    parse_principals_external_witness(&raw, key, bind)
}

fn write_principals_external_witness(
    state_dir: &File,
    key: &[u8; 32],
    bind: &[u8],
    witness: &PrincipalsExternalWitness,
) -> std::io::Result<()> {
    let name = external_witness_name("principals", bind);
    let raw = encode_principals_external_witness(key, bind, witness);
    atomic_write_atomic_child(state_dir, &name, raw.as_bytes())
}

fn ensure_principals_external_witness_matches(
    state_dir: &File,
    key: &[u8; 32],
    bind: &[u8],
    anchor: &PrincipalsAnchor,
) -> Result<(), String> {
    let ext = read_principals_external_witness(state_dir, key, bind)?;
    if ext.store_id != anchor.store_id
        || ext.row_count != anchor.row_count
        || ext.head != anchor.head
        || ext.epoch != anchor.epoch
    {
        if ext.epoch > anchor.epoch {
            return Err(format!(
                "principals external state witness detects rollback (workspace epoch {} < external epoch {})",
                anchor.epoch, ext.epoch
            ));
        }
        return Err(
            "principals external state witness mismatch (tamper, stale external state, or rollback)"
                .to_string(),
        );
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AuditExternalWitness {
    seq: u64,
    head: String,
    bytes: u64,
}

fn audit_external_witness_mac(
    key: &[u8; 32],
    bind: &[u8],
    witness: &AuditExternalWitness,
) -> String {
    let seq_b = witness.seq.to_be_bytes();
    let bytes_b = witness.bytes.to_be_bytes();
    blake3_hex(&blake3_hash_parts(&[
        AUDIT_EXTERNAL_WITNESS_MAC_DOMAIN,
        key,
        bind,
        &seq_b,
        witness.head.as_bytes(),
        &bytes_b,
    ]))
}

fn encode_audit_external_witness(
    key: &[u8; 32],
    bind: &[u8],
    witness: &AuditExternalWitness,
) -> String {
    let mac = audit_external_witness_mac(key, bind, witness);
    format!(
        "{AUDIT_EXTERNAL_WITNESS_SCHEMA}|{}|{}|{}|{mac}\n",
        witness.seq, witness.head, witness.bytes
    )
}

fn parse_audit_external_witness(
    raw: &[u8],
    key: &[u8; 32],
    bind: &[u8],
) -> std::io::Result<AuditExternalWitness> {
    let text =
        std::str::from_utf8(raw).map_err(|_| io_invalid("audit external witness is not UTF-8"))?;
    let line = text
        .strip_suffix('\n')
        .ok_or_else(|| io_invalid("audit external witness missing newline"))?;
    if line.contains('\n') || line.contains('\r') {
        return Err(io_invalid("audit external witness has trailing data"));
    }
    let parts: Vec<&str> = line.split('|').collect();
    if parts.len() != 5 || parts[0] != AUDIT_EXTERNAL_WITNESS_SCHEMA {
        return Err(io_invalid("audit external witness has invalid format"));
    }
    let seq = parse_canonical_u64(parts[1]).map_err(|e| io_invalid(e))?;
    if !is_canonical_hex_64(parts[2]) {
        return Err(io_invalid("audit external witness head is invalid"));
    }
    let bytes = parse_canonical_u64(parts[3]).map_err(|e| io_invalid(e))?;
    if !is_canonical_hex_64(parts[4]) {
        return Err(io_invalid("audit external witness mac is invalid"));
    }
    let witness = AuditExternalWitness {
        seq,
        head: parts[2].to_string(),
        bytes,
    };
    let expect = audit_external_witness_mac(key, bind, &witness);
    if !ct_eq_hex(&expect, parts[4]) {
        return Err(io_invalid(
            "audit external witness MAC mismatch (tamper or wrong key/path)",
        ));
    }
    if encode_audit_external_witness(key, bind, &witness).as_bytes() != raw {
        return Err(io_invalid("audit external witness is not canonical"));
    }
    Ok(witness)
}

fn read_audit_external_witness(
    state_dir: &File,
    key: &[u8; 32],
    bind: &[u8],
) -> std::io::Result<AuditExternalWitness> {
    let name = external_witness_name("audit", bind);
    let raw = read_verified_file_at(state_dir, &name, EXTERNAL_WITNESS_MAX_BYTES, true).map_err(
        |e| {
            std::io::Error::new(
                e.kind(),
                format!("audit external state witness '{name}' missing or tampered: {e}"),
            )
        },
    )?;
    parse_audit_external_witness(&raw, key, bind)
}

fn write_audit_external_witness(
    state_dir: &File,
    name: &str,
    key: &[u8; 32],
    bind: &[u8],
    witness: &AuditExternalWitness,
) -> std::io::Result<()> {
    let raw = encode_audit_external_witness(key, bind, witness);
    atomic_write_atomic_child(state_dir, name, raw.as_bytes())
}

fn ensure_audit_external_witness_matches(
    external: &AuditExternalWitness,
    witness: &AuditWitness,
) -> std::io::Result<()> {
    if external.seq != witness.seq || external.head != witness.head || external.bytes != witness.bytes
    {
        if external.seq > witness.seq {
            return Err(io_invalid(format!(
                "audit journal rollback detected by external monotonic state witness (workspace seq {} < external seq {})",
                witness.seq, external.seq
            )));
        }
        return Err(io_invalid(
            "audit journal does not match external monotonic state witness (tamper, stale external state, or rollback)",
        ));
    }
    Ok(())
}

fn principals_genesis_mac(key: &[u8; 32], bind: &[u8], store_id: &str) -> String {
    blake3_hex(&blake3_hash_parts(&[
        PRINCIPALS_ROW_MAC_DOMAIN,
        b"genesis",
        key,
        bind,
        store_id.as_bytes(),
    ]))
}

fn principals_row_mac(
    key: &[u8; 32],
    bind: &[u8],
    store_id: &str,
    prev_mac: &str,
    row: &PrincipalRow,
) -> String {
    let tier_b = row.tier_i.to_be_bytes();
    let revoked_b = row.revoked_i.to_be_bytes();
    let created_b = row.created_ms.to_be_bytes();
    blake3_hex(&blake3_hash_parts(&[
        PRINCIPALS_ROW_MAC_DOMAIN,
        b"row",
        key,
        bind,
        store_id.as_bytes(),
        prev_mac.as_bytes(),
        row.principal_id.as_bytes(),
        row.actor_id.as_bytes(),
        row.role_s.as_bytes(),
        &tier_b,
        row.token_hash.as_bytes(),
        row.signing_key_hex.as_bytes(),
        row.key_fingerprint.as_bytes(),
        &revoked_b,
        &created_b,
    ]))
}

fn validate_principal_row(row: &PrincipalRow) -> Result<(ActorRole, RdeTier), String> {
    if !valid_strict_identifier(&row.principal_id, PRINCIPAL_ID_MAX_BYTES)
        || !valid_strict_identifier(&row.actor_id, PRINCIPAL_ACTOR_ID_MAX_BYTES)
    {
        return Err("corrupt principal identity field".to_string());
    }
    if !is_canonical_hex_64(&row.token_hash)
        || !is_canonical_hex_64(&row.signing_key_hex)
        || !is_canonical_hex_64(&row.key_fingerprint)
        || !is_canonical_hex_64(&row.row_mac)
    {
        return Err("corrupt principal hash/key encoding".to_string());
    }
    if row.revoked_i != 0 && row.revoked_i != 1 {
        return Err("corrupt principal revoked flag".to_string());
    }
    if row.created_ms < 0 {
        return Err("corrupt principal created timestamp".to_string());
    }
    let signing_key = hex_decode_32(&row.signing_key_hex)
        .ok_or_else(|| "corrupt principal signing key".to_string())?;
    let expect_fp = blake3_hex(&blake3_hash_parts(&[b"wright-key-fp-v2", &signing_key]));
    if expect_fp != row.key_fingerprint {
        return Err("principal signing key fingerprint mismatch".to_string());
    }
    let role = ActorRole::parse(&row.role_s)
        .ok_or_else(|| "corrupt principal role".to_string())?;
    let tier = u8::try_from(row.tier_i)
        .ok()
        .and_then(RdeTier::from_level)
        .ok_or_else(|| "corrupt principal tier".to_string())?;
    let max = role.max_tier();
    if tier.level() > max.level() {
        return Err(format!(
            "principal tier {} exceeds role {} ceiling {}",
            tier.as_str(),
            role.as_str(),
            max.as_str()
        ));
    }
    Ok((role, tier))
}

fn load_principals_rows(conn: &Connection) -> Result<Vec<PrincipalRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT principal_id, actor_id, role, tier, token_hash, signing_key_hex, key_fingerprint, revoked, created_epoch_ms, row_mac
             FROM enrolled_principals ORDER BY principal_id",
        )
        .map_err(|e| format!("cannot read principals integrity schema: {e}"))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| format!("cannot query principals: {e}"))?;
    let mut out = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|e| format!("corrupt principals row: {e}"))?
    {
        let col_str = |idx: usize, label: &str| -> Result<String, String> {
            row.get::<_, String>(idx)
                .map_err(|_| format!("invalid {label} column"))
        };
        let principal_id = col_str(0, "principal_id")?;
        let actor_id = col_str(1, "actor_id")?;
        let role_s = col_str(2, "role")?;
        let tier_i: i64 = row.get(3).map_err(|_| "invalid tier column".to_string())?;
        let token_hash = col_str(4, "token_hash")?;
        let signing_key_hex = col_str(5, "signing_key_hex")?;
        let key_fingerprint = col_str(6, "key_fingerprint")?;
        let revoked_i: i64 = row.get(7).map_err(|_| "invalid revoked column".to_string())?;
        let created_ms: i64 = row.get(8).map_err(|_| "invalid created column".to_string())?;
        let row_mac = col_str(9, "row_mac")?;
        out.push(PrincipalRow {
            principal_id,
            actor_id,
            role_s,
            tier_i,
            token_hash,
            signing_key_hex,
            key_fingerprint,
            revoked_i,
            created_ms,
            row_mac,
        });
    }
    Ok(out)
}

fn verify_principals_rows(
    rows: &[PrincipalRow],
    key: &[u8; 32],
    bind: &[u8],
    store_id: &str,
    anchor: &PrincipalsAnchor,
) -> Result<HashMap<String, EnrolledPrincipalSecret>, String> {
    let mut prev = principals_genesis_mac(key, bind, store_id);
    let mut loaded = HashMap::with_capacity(rows.len());
    for row in rows {
        let (role, tier) = validate_principal_row(row)?;
        let expect = principals_row_mac(key, bind, store_id, &prev, row);
        if !ct_eq_hex(&expect, &row.row_mac) {
            return Err(format!(
                "principals row MAC mismatch for '{}' (offline tamper)",
                row.principal_id
            ));
        }
        let signing_key = hex_decode_32(&row.signing_key_hex)
            .ok_or_else(|| "corrupt principal signing key".to_string())?;
        let info = EnrolledPrincipal {
            principal_id: row.principal_id.clone(),
            actor_id: row.actor_id.clone(),
            role,
            tier,
            key_fingerprint: row.key_fingerprint.clone(),
            revoked: row.revoked_i != 0,
            created_epoch_ms: row.created_ms as u64,
        };
        if loaded
            .insert(
                row.principal_id.clone(),
                EnrolledPrincipalSecret {
                    info,
                    token_hash: row.token_hash.clone(),
                    signing_key,
                },
            )
            .is_some()
        {
            return Err("duplicate principal_id in principals registry".to_string());
        }
        prev = expect;
    }
    if rows.len() as u64 != anchor.row_count || prev != anchor.head {
        return Err(
            "principals registry does not match anchored row count/head (truncation or rollback)".to_string(),
        );
    }
    Ok(loaded)
}

fn rewrite_principals_row_macs(
    conn: &Connection,
    key: &[u8; 32],
    bind: &[u8],
    store_id: &str,
    rows: &mut [PrincipalRow],
) -> Result<(u64, String), String> {
    let mut prev = principals_genesis_mac(key, bind, store_id);
    for row in rows.iter_mut() {
        let mac = principals_row_mac(key, bind, store_id, &prev, row);
        if row.row_mac != mac {
            conn.execute(
                "UPDATE enrolled_principals SET row_mac = ?1 WHERE principal_id = ?2",
                params![mac, row.principal_id],
            )
            .map_err(|e| format!("cannot update principals row MAC: {e}"))?;
            row.row_mac = mac.clone();
        }
        prev = mac;
    }
    Ok((rows.len() as u64, prev))
}

fn read_bounded_audit_line(reader: &mut BufReader<&File>) -> std::io::Result<Option<String>> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(io_invalid("unterminated final audit journal line"));
        }
        let (chunk_len, done) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };
        if buf.len().saturating_add(chunk_len) > MAX_AUDIT_LINE_BYTES {
            return Err(io_invalid("audit journal line exceeds maximum bounded size"));
        }
        buf.extend_from_slice(&available[..chunk_len]);
        reader.consume(chunk_len);
        if done {
            let line = String::from_utf8(buf).map_err(|_| io_invalid("audit journal line is not valid UTF-8"))?;
            return Ok(Some(line));
        }
    }
}

fn parse_jsonl_u64_field(line: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<u64>().ok()
}

fn parse_jsonl_str_field(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = line.find(&needle)? + needle.len();
    let bytes = line.as_bytes();
    let mut i = start;
    let mut out = String::new();
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'"' {
            return Some(out);
        }
        if ch == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if i + 4 >= bytes.len() {
                        return None;
                    }
                    let hex = std::str::from_utf8(&bytes[i + 1..i + 5]).ok()?;
                    let code = u32::from_str_radix(hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                    i += 4;
                }
                other => out.push(other as char),
            }
            i += 1;
        } else {
            let c = line.get(i..)?.chars().next()?;
            out.push(c);
            i += c.len_utf8();
        }
    }
    None
}

#[derive(Clone, Debug)]
pub struct AuditEvent {
    pub seq: u64,
    pub epoch_ms: u64,
    pub prev_hash: String,
    pub session_id: String,
    pub actor_id: String,
    pub role: ActorRole,
    pub tier: RdeTier,
    pub method: String,
    pub decision: AuditDecision,
    pub detail: String,
    pub entry_hash: String,
}

impl AuditEvent {
    fn json_line(&self) -> String {
        format!(
            "{{\"seq\":{},\"epoch_ms\":{},\"prev_hash\":\"{}\",\"session_id\":\"{}\",\"actor_id\":\"{}\",\"role\":\"{}\",\"tier\":{},\"method\":\"{}\",\"decision\":\"{}\",\"detail\":\"{}\",\"entry_hash\":\"{}\"}}\n",
            self.seq, self.epoch_ms, self.prev_hash, json_escape_str(&self.session_id),
            json_escape_str(&self.actor_id), self.role.as_str(), self.tier.level(),
            json_escape_str(&self.method), self.decision.as_str(), json_escape_str(&self.detail),
            self.entry_hash,
        )
    }

    fn from_journal(line: &str) -> Option<Self> {
        let text = |key| parse_jsonl_str_field(line, key);
        let number = |key| parse_jsonl_u64_field(line, key);
        let event = Self {
            seq: number("seq")?,
            epoch_ms: number("epoch_ms")?,
            prev_hash: text("prev_hash")?,
            session_id: text("session_id")?,
            actor_id: text("actor_id")?,
            role: ActorRole::parse(&text("role")?)?,
            tier: RdeTier::from_level(u8::try_from(number("tier")?).ok()?)?,
            method: text("method")?,
            decision: match text("decision")?.as_str() {
                "ALLOW" => AuditDecision::Allow,
                "POLICY_BLOCKED" => AuditDecision::PolicyBlocked,
                "REVOKED" => AuditDecision::Revoked,
                _ => return None,
            },
            detail: text("detail")?,
            entry_hash: text("entry_hash")?,
        };
        // Reject duplicate fields, missing terminators and noncanonical encodings.
        (event.json_line() == line).then_some(event)
    }
}

/// One consistent retained window. Persistence describes this window, not an
/// external timestamp, off-host backup, or a guarantee against whole-file rollback.
pub struct AuditSnapshot {
    pub records: u64,
    pub head: String,
    pub anchor: String,
    pub retained: usize,
    pub verified: bool,
    pub persisted: bool,
}

#[derive(Clone, Debug)]
pub struct PolicyBlocked {
    pub session_id: String,
    pub actor_id: String,
    pub tier: RdeTier,
    pub method: String,
    pub required_tier: RdeTier,
    pub detail: String,
}

impl std::fmt::Display for PolicyBlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{POLICY_BLOCKED}: actor '{}' ({}) denied '{}' (requires {})", self.actor_id, self.tier.as_str(), self.method, self.required_tier.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RbacError {
    OverPrivileged { requested: RdeTier, max: RdeTier },
    CallerUnauthorized(String),
    InvalidRole,
    InvalidTier,
    InvalidActorId,
    UnknownMethod,
    SessionRevoked,
    InvalidToken,
    NotFound,
    Entropy,
    PrincipalRegistryUnavailable(String),
    IntegrityError(String),
    AuditPersistenceFailed(String),
}

impl std::fmt::Display for RbacError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RbacError::OverPrivileged { requested, max } => write!(f, "{POLICY_BLOCKED}: requested {} exceeds role max {}", requested.as_str(), max.as_str()),
            RbacError::CallerUnauthorized(msg) => write!(f, "{POLICY_BLOCKED}: {msg}"),
            RbacError::InvalidRole => write!(f, "invalid actor role"),
            RbacError::InvalidTier => write!(f, "invalid RdeTier"),
            RbacError::InvalidActorId => write!(f, "invalid actor identifier"),
            RbacError::UnknownMethod => write!(f, "{POLICY_BLOCKED}: unknown RPC method"),
            RbacError::SessionRevoked => write!(f, "{POLICY_BLOCKED}: invalid or revoked session token"),
            RbacError::InvalidToken => write!(f, "{POLICY_BLOCKED}: invalid or revoked session token"),
            RbacError::NotFound => write!(f, "session not found"),
            RbacError::Entropy => write!(f, "failed reading /dev/urandom"),
            RbacError::PrincipalRegistryUnavailable(reason) => {
                write!(f, "{POLICY_BLOCKED}: principal registry unavailable: {reason}")
            }
            RbacError::IntegrityError(reason) => write!(f, "INTEGRITY_ERROR: {reason}"),
            RbacError::AuditPersistenceFailed(reason) => {
                write!(f, "{POLICY_BLOCKED}: audit journal persistence failed: {reason}")
            }
        }
    }
}

impl std::error::Error for RbacError {}

fn epoch_ms() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }

fn read_urandom32() -> Result<[u8; 32], RbacError> {
    let mut buf = [0u8; 32];
    let mut f = File::open("/dev/urandom").map_err(|_| RbacError::Entropy)?;
    f.read_exact(&mut buf).map_err(|_| RbacError::Entropy)?;
    Ok(buf)
}

/// Exhaustive fail-closed mapping of every dispatched RPC method to its minimum `RdeTier`.
/// Any unlisted or unknown method returns `None` and is rejected with `POLICY_BLOCKED`.
pub fn required_tier_strict(method: &str) -> Option<RdeTier> {
    match method {
        // Tier 3: state-mutating approvals, VCS commits/restores/imports, workspace switching,
        // binary capability execution, sovereign CRUD, CD rollback, session revocation,
        // agent attachment, ECC scrub, Ring 1 test panic, and Quorum commit.
        "apply_patch"
        | "apply_verified_transaction"
        | "apply_pipeline_bundle"
        | "pipeline_apply_all"
        | "pipeline_apply_bundle"
        | "pipeline_discard_bundle"
        | "set_workspace_root"
        | "exec_capability"
        | "vcs_init"
        | "vcs_commit"
        | "vcs_restore"
        | "vcs_merge"
        | "vcs_git_export"
        | "vcs_git_import"
        | "git_stage_file"
        | "git_unstage_file"
        | "git_stage_hunk"
        | "git_unstage_hunk"
        | "git_discard_file"
        | "git_commit_verified"
        | "git_checkout_branch"
        | "rde_session_revoke"
        | "crud_create"
        | "crud_update"
        | "crud_rename"
        | "crud_delete"
        | "crud_restore"
        | "cicd_rollback"
        | "ring1_inject_test_panic"
        | "quorum_commit"
        | "quorum_abort_committing"
        | "rde_principal_enroll"
        | "rde_principal_list"
        | "rde_principal_revoke"
        | "vcs_reanchor"
        | "workspace_provision"
        | "workspace_objects_import"
        | "ecc_scrub"
        | "watch_workspace"
        | "watch_path"
        | "attach_agent"
        | "detach_agent"
        | "modality_switch"
        | "super_system_seal_handoff"
        | "mde_policy_kill_switch"
        | "mde_federation_suspend_org"
        | "mde_federation_enroll_org"
        | "mde_policy_register_rule"
        | "ring1_kill_respawn_test"
        | "sync_set_state"
        | "sync_register_peer"
        | "artifact_review"
        | "artifact_delete"
        | "compliance_evidence_pack"
        | "policy_matrix_set_override"
        | "policy_matrix_remove_override"
        | "scheduled_task_upsert"
        | "scheduled_task_set_enabled"
        | "oss_target_register"
        | "oss_target_remove"
        | "oss_fleet_deploy_qemu"
        | "oss_kinematic_adapt_firmware"
        | "maia_deploy_baremetal"
        | "oss_bound_invoke_local"
        | "agent_provider_set_credential"
        | "agent_provider_clear_credential"
        | "agent_provider_get_credential"
        | "effort_set_profile" => Some(RdeTier::Tier3Commit),

        // Tier 2: bounded execution, debugger control, surface lifecycle, synthesis plugins,
        // CI execution, SwarmPipeline DAG orchestration, workload lease changes, extension
        // execution, and subordinate session minting.
        "workload_allocate"
        | "workload_release"
        | "extension_run"
        | "job_spawn"
        | "shell_spawn"
        | "pipeline_start"
        | "pipeline_step"
        | "pipeline_pause"
        | "pipeline_kill"
        | "debug_launch"
        | "debug_set_breakpoint"
        | "debug_remove_breakpoint"
        | "debug_command"
        | "debug_stop"
        | "job_write"
        | "job_resize"
        | "job_cancel"
        | "job_interrupt"
        | "surface_open"
        | "surface_commit"
        | "surface_bind_resource"
        | "surface_close"
        | "surface_kill"
        | "cicd_run_start"
        | "cicd_cancel"
        | "cicd_kill"
        | "swarm_pipeline_run"
        | "swarm_pipeline_cancel"
        | "mega_swarm_create"
        | "mega_swarm_delegate"
        | "mega_swarm_claim"
        | "mega_swarm_complete"
        | "mega_swarm_cancel"
        | "run_synthesis_plugin"
        | "synthesize_transform"
        | "synthesize_ffi_shim"
        | "enforce_types"
        | "rde_session_open"
        | "rs_km_stripe"
        | "rs_km_recover"
        | "flight_checkpoint_save"
        | "flight_failover_resume"
        | "sync_ingest_delta"
        | "sync_mesh_tls_exchange"
        | "mde_policy_evaluate"
        | "scheduled_task_record_run"
        | "oss_sys_throttle_pid"
        | "oss_sys_cgroup_probe"
        | "agent_vault_unlock"
        | "agent_vault_lock"
        | "creative_media_ingest"
        | "creative_media_derive"
        | "creative_project_create"
        | "creative_project_save"
        | "creative_project_apply"
        | "creative_project_render"
        | "creative_image_effect"
        | "creative_audio_process"
        | "cad_doc_create"
        | "cad_doc_save"
        | "cad_doc_apply"
        | "cad_doc_export"
        | "workspace_object_create"
        | "workspace_object_update"
        | "workspace_object_archive"
        | "workspace_object_link"
        | "workspace_object_comment_add"
        | "workspace_objects_export"
        | "oss_konektika_report_outcome" => Some(RdeTier::Tier2Execute),

        // Tier 1: propose into quarantine, ephemeral buffer edits / swarm overlays,
        // premise verification, and quorum proposals/attestations.
        // (Binding quorum APPROVE & vcs_overlay_merge_nway apply=true enforce higher tiers dynamically.)
        "workspace_replace_quarantine"
        | "agent_propose"
        | "submit_agent_proposal"
        | "validate_premise"
        | "validate_premise_ast"
        | "verify_and_attest"
        | "edit_buffer_delta"
        | "vcs_snapshot"
        | "vcs_overlay_open"
        | "vcs_overlay_put"
        | "vcs_overlay_discard"
        | "vcs_overlay_merge_nway"
        | "quorum_propose"
        | "quorum_attest"
        | "maia_ir_register_node"
        | "maia_ir_register_edge"
        | "ring1_neuro_symbolic_analyze"
        | "sync_queue_delta"
        | "flight_record_event"
        | "mde_twin_upsert_node"
        | "mde_twin_upsert_corridor"
        | "mde_federation_propose"
        | "mde_federation_attest"
        | "pq_sign_audit_checkpoint"
        | "artifact_upsert"
        | "oss_nls_execute"
        | "oss_workspace_evolve"
        | "oss_operator_observe"
        | "oss_workspace_revert_evolution"
        | "oss_kinematic_rebalance"
        | "oss_konektika_feed_workspace" => Some(RdeTier::Tier1Propose),

        // Tier 0: strictly read-only inspection, ping, SHM negotiation, self-session close
        // (ownership or Tier 3 enforced in handler), event bus polling, telemetry, and listings.
        "ping"
        | "effort_status"
        | "workload_status"
        | "workload_ledger"
        | "extension_list"
        | "negotiate_shm"
        | "agent_providers_list"
        | "agent_vault_status"
        | "rde_principal_auth"
        | "rde_session_close"
        | "rde_list_sessions"
        | "rde_shm_slots"
        | "rde_audit_log"
        | "list_shell_profiles"
        | "open_buffer"
        | "query_proximity"
        | "search_capabilities"
        | "artifact_get"
        | "artifact_list"
        | "artifact_verify"
        | "compliance_status"
        | "policy_matrix_resolve"
        | "policy_matrix_posture"
        | "tools_inventory_search"
        | "scheduled_task_list"
        | "scheduled_task_due"
        | "workspace_customizations_discover"
        | "oss_target_list"
        | "oss_telemetry_bridge_snapshot"
        | "oss_ecosystem_snapshot"
        | "oss_live_fabric_snapshot"
        | "oss_nls_live_synthesize"
        | "oss_sys_telemetry_snapshot"
        | "oss_konektika_native_health"
        | "oss_konektika_native_ask"
        | "oss_konektika_sse_sample"
        | "oss_konektika_telemetry_snapshot"
        | "oss_tensa_immune_snapshot"
        | "oss_compute_mesh_snapshot"
        | "oss_compute_mesh_plan_job"
        | "oss_workflow_synthesize"
        | "oss_workflow_builtins"
        | "oss_saasdex_snapshot"
        | "oss_saasdex_trial_check"
        | "oss_nls_v2_route"
        | "oss_audit_source_path"
        | "oss_audit_verify_chain"
        | "oss_metrics_openmetrics"
        | "maia_compile_verify"
        | "oss_nls_compile"
        | "oss_operator_model_snapshot"
        | "oss_kinematic_ledger_list"
        | "oss_sentinel_snapshot"
        | "vcs_diff"
        | "vcs_log"
        | "index_workspace_graph"
        | "reindex_cancel"
        | "query_nhop_proximity"
        | "find_references"
        | "job_read"
        | "job_subscribe_wake"
        | "job_diagnostics"
        | "job_list"
        | "probe_system"
        | "probe_job"
        | "probe_airgap"
        | "pipeline_status"
        | "pipeline_bundle"
        | "agent_status"
        | "intel_complete"
        | "intel_hover"
        | "intel_definition"
        | "intel_diagnostics"
        | "intel_quick_fixes"
        | "lsp_status"
        | "debug_inspect"
        | "git_status"
        | "git_diff_hunks"
        | "git_branches"
        | "git_log_graph"
        | "git_blame"
        | "workspace_search"
        | "surface_list"
        | "crud_read"
        | "crud_list_trash"
        | "cicd_load_spec"
        | "cicd_run_status"
        | "cicd_list_runs"
        | "cicd_list_releases"
        | "cicd_verify_release"
        | "pq_posture_status"
        | "pq_verify_receipt"
        | "bus_subscribe_wake"
        | "bus_unsubscribe"
        | "bus_poll_events"
        | "bus_publish_editor_focus"
        | "rde_resource_leases"
        | "rde_ring1_status"
        | "rde_optimizer_plan"
        | "vcs_overlay_list"
        | "quorum_list"
        | "quorum_get"
        | "swarm_pipeline_status"
        | "swarm_pipeline_list"
        | "mega_swarm_status"
        | "mega_swarm_list"
        | "maia_ir_verify"
        | "maia_ir_blast_radius"
        | "maia_ir_list"
        | "modality_list"
        | "modality_status"
        | "modality_history"
        | "ring1_probe_seccomp"
        | "rs_km_idle_check"
        | "sync_status"
        | "sync_list_deltas"
        | "flight_replay_run"
        | "flight_list_runs"
        | "super_system_verify_handoff"
        | "super_system_list"
        | "mde_twin_list"
        | "mde_twin_simulate"
        | "mde_federation_list"
        | "mde_policy_status"
        | "mde_policy_list"
        | "frontier_status"
        | "creative_status"
        | "creative_media_list"
        | "workspace_objects_status"
        | "workspace_object_get"
        | "workspace_object_list"
        | "workspace_objects_search"
        | "workspace_object_backlinks"
        | "workspace_object_comment_list"
        | "creative_project_list"
        | "creative_project_load"
        | "creative_render_list"
        | "creative_render_verify"
        | "cad_status"
        | "cad_doc_list"
        | "cad_doc_load"
        | "cad_doc_measure" => Some(RdeTier::Tier0Observe),

        #[cfg(test)]
        "__test_panic" | "__test_heavy_block" => Some(RdeTier::Tier3Commit),

        // Fail closed on any unknown/unregistered RPC method.
        _ => None,
    }
}

/// Legacy helper returning `Tier3Commit` (fail-closed ceiling) if a method is unknown.
pub fn required_tier(method: &str) -> RdeTier {
    required_tier_strict(method).unwrap_or(RdeTier::Tier3Commit)
}

/// The daemon's root authority session. It is seeded at construction and is the
/// operator's recovery path; it must never be revocable through the RPC surface.
pub const ROOT_SESSION_ID: &str = "bootstrap-operator";

/// Append-only audit journal handle.
///
/// The file is opened once and reused. Writing through a persistent handle keeps
/// the journal faithful to the in-memory chain without paying `open`/`close` for
/// every audited action.
struct AuditSink {
    file: std::fs::File,
    parent_dir: std::fs::File,
    path: PathBuf,
    witness_name: String,
    bind_bytes: Vec<u8>,
    bytes: u64,
    seq: u64,
    head: String,
    state_dir: std::fs::File,
    external_witness_name: String,
}

impl AuditSink {
    fn append_record(
        &mut self,
        line: &[u8],
        seq: u64,
        head: &str,
        mac_key: &[u8; 32],
    ) -> std::io::Result<()> {
        let orig_len = self.bytes;
        let prior_seq = self.seq;
        let prior_head = self.head.clone();
        let fd_meta = self.file.metadata()?;
        if !fd_meta.is_file() || fd_meta.len() != orig_len {
            return Err(io_invalid(
                "audit journal length changed externally; refusing append",
            ));
        }
        let expected_end = orig_len
            .checked_add(line.len() as u64)
            .ok_or_else(|| io_invalid("audit journal length overflow"))?;
        let mut written = 0usize;
        while written < line.len() {
            match self.file.write_at(&line[written..], orig_len + written as u64) {
                Ok(0) => {
                    let _ = self.file.set_len(orig_len);
                    let _ = self.file.sync_all();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "audit journal write returned zero bytes",
                    ));
                }
                Ok(n) => written += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    // Roll back any partial append so a failed record cannot poison the tail
                    // formatting permanently; the broker is poisoned by the caller regardless.
                    let _ = self.file.set_len(orig_len);
                    let _ = self.file.sync_all();
                    return Err(e);
                }
            }
        }
        if let Err(e) = self.file.sync_all() {
            let _ = self.file.set_len(orig_len);
            let _ = self.file.sync_all();
            return Err(e);
        }
        let witness = encode_audit_witness(mac_key, &self.bind_bytes, seq, head, expected_end);
        if let Err(e) = atomic_write_atomic_child(
            &self.parent_dir,
            &self.witness_name,
            witness.as_bytes(),
        ) {
            // Journal bytes were appended but the durable head witness could not be
            // advanced; roll the journal back so on-disk and witness state agree, then fail.
            let _ = self.file.set_len(orig_len);
            let _ = self.file.sync_all();
            return Err(e);
        }
        let external = AuditExternalWitness {
            seq,
            head: head.to_string(),
            bytes: expected_end,
        };
        if let Err(e) = write_audit_external_witness(
            &self.state_dir,
            &self.external_witness_name,
            mac_key,
            &self.bind_bytes,
            &external,
        ) {
            // External monotonic witness could not be advanced; roll back journal bytes and
            // restore the workspace witness so no un-witnessed event remains tail-visible.
            let _ = self.file.set_len(orig_len);
            let _ = self.file.sync_all();
            let prior_witness = encode_audit_witness(
                mac_key,
                &self.bind_bytes,
                prior_seq,
                &prior_head,
                orig_len,
            );
            let _ = atomic_write_atomic_child(
                &self.parent_dir,
                &self.witness_name,
                prior_witness.as_bytes(),
            );
            return Err(e);
        }
        self.bytes = expected_end;
        self.seq = seq;
        self.head = head.to_string();
        Ok(())
    }
}

pub struct RbacBroker {
    sessions: Mutex<HashMap<String, ActorSession>>,
    token_index: Mutex<HashMap<String, String>>, // session_token -> session_id
    enrolled_principals: Mutex<HashMap<String, EnrolledPrincipalSecret>>, // principal_id -> secret
    principals_db_path: Mutex<Option<PathBuf>>,
    principals_registry_error: Mutex<Option<RbacError>>,
    /// Last verified principals anchor (path, epoch, head) for the live process so an
    /// offline rollback of principals.db plus its anchor file is rejected on re-hydration.
    principals_anchor_state: Mutex<Option<(PathBuf, u64, String)>>,
    /// Serializes principal enrollment, re-hydration, authentication, and revocation so
    /// a concurrent `rde_principal_auth` cannot mint a session for a simultaneously revoked principal.
    principal_lifecycle_lock: Mutex<()>,
    /// Explicit fail-closed startup state: if the machine trust-root key or boot entropy
    /// cannot be loaded, the broker is poisoned and every authority operation denies.
    init_error: Mutex<Option<String>>,
    /// Explicit fail-closed runtime state: set if durable audit append/witness persistence
    /// fails. Once poisoned, privileged operations deny until restart/recovery.
    audit_poisoned: Mutex<Option<String>>,
    audit: Mutex<VecDeque<AuditEvent>>,
    audit_mac_key: [u8; 32],
    audit_sink: Mutex<Option<AuditSink>>,
    #[cfg(test)]
    inject_audit_efbig: std::sync::atomic::AtomicBool,
    bootstrap_token: String,
    seq: AtomicU64,
    evicted_seq: AtomicU64,
    evicted_anchor_hash: Mutex<String>,
    nonce: AtomicU64,
    prev_hash: Mutex<String>,
    policy_blocked_total: AtomicU64,
    lock_poison_recoveries: AtomicU64,
}

impl Default for RbacBroker { fn default() -> Self { Self::new() } }

impl RbacBroker {
    /// Explicit fallible constructor: loads the machine anchor trust root and boot
    /// entropy, returning a structured error instead of silently falling back to an
    /// ephemeral random audit MAC key. Callers that can handle startup failure should
    /// prefer this and quarantine/refuse to serve on error.
    pub fn try_new() -> Result<Self, RbacError> {
        let audit_mac_key = load_or_create_machine_anchor_key().map_err(|e| {
            RbacError::IntegrityError(format!("machine anchor key unavailable: {e}"))
        })?;
        let boot_entropy = read_urandom32()?;
        let boot_sign_key = read_urandom32()?;
        let boot_token = blake3_hex(&blake3_hash_parts(&[
            b"wright-bootstrap-operator-v2",
            &boot_entropy,
            &audit_mac_key,
        ]));
        let boot_fp = blake3_hex(&blake3_hash_parts(&[b"wright-key-fp-v2", &boot_sign_key]));
        let boot_session = ActorSession {
            session_id: ROOT_SESSION_ID.to_string(),
            session_token: boot_token.clone(),
            actor_id: "local-operator".to_string(),
            role: ActorRole::HumanOperator,
            tier: RdeTier::Tier3Commit,
            label: "daemon-bootstrap-operator".to_string(),
            revoked: false,
            shm_slot: None,
            created_epoch_ms: epoch_ms(),
            signing_key: boot_sign_key,
            key_fingerprint: boot_fp,
            root_authority_id: ROOT_SESSION_ID.to_string(),
        };
        let mut sessions = HashMap::new();
        let mut token_index = HashMap::new();
        sessions.insert(boot_session.session_id.clone(), boot_session);
        token_index.insert(boot_token.clone(), ROOT_SESSION_ID.to_string());
        Ok(Self {
            sessions: Mutex::new(sessions),
            token_index: Mutex::new(token_index),
            enrolled_principals: Mutex::new(HashMap::new()),
            principals_db_path: Mutex::new(None),
            principals_registry_error: Mutex::new(None),
            principals_anchor_state: Mutex::new(None),
            principal_lifecycle_lock: Mutex::new(()),
            init_error: Mutex::new(None),
            audit_poisoned: Mutex::new(None),
            audit: Mutex::new(VecDeque::new()),
            audit_mac_key,
            audit_sink: Mutex::new(None),
            #[cfg(test)]
            inject_audit_efbig: std::sync::atomic::AtomicBool::new(false),
            bootstrap_token: boot_token,
            seq: AtomicU64::new(0),
            evicted_seq: AtomicU64::new(0),
            evicted_anchor_hash: Mutex::new("0".repeat(64)),
            nonce: AtomicU64::new(0),
            prev_hash: Mutex::new("0".repeat(64)),
            policy_blocked_total: AtomicU64::new(0),
            lock_poison_recoveries: AtomicU64::new(0),
        })
    }

    /// Backwards-compatible infallible constructor. On trust-root/entropy failure it
    /// returns an explicitly poisoned fail-closed broker (no ephemeral MAC key fallback,
    /// no bootstrap authority) rather than silently generating a throwaway key.
    pub fn new() -> Self {
        match Self::try_new() {
            Ok(broker) => broker,
            Err(e) => Self::failed_closed(e.to_string()),
        }
    }

    #[cfg(test)]
    fn failed_closed_for_test(reason: &str) -> Self {
        Self::failed_closed(reason.to_string())
    }

    fn failed_closed(reason: String) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            token_index: Mutex::new(HashMap::new()),
            enrolled_principals: Mutex::new(HashMap::new()),
            principals_db_path: Mutex::new(None),
            principals_registry_error: Mutex::new(Some(RbacError::IntegrityError(reason.clone()))),
            principals_anchor_state: Mutex::new(None),
            principal_lifecycle_lock: Mutex::new(()),
            init_error: Mutex::new(Some(reason)),
            audit_poisoned: Mutex::new(Some("broker failed closed at startup".to_string())),
            audit: Mutex::new(VecDeque::new()),
            audit_mac_key: [0u8; 32],
            audit_sink: Mutex::new(None),
            #[cfg(test)]
            inject_audit_efbig: std::sync::atomic::AtomicBool::new(false),
            bootstrap_token: String::new(),
            seq: AtomicU64::new(0),
            evicted_seq: AtomicU64::new(0),
            evicted_anchor_hash: Mutex::new("0".repeat(64)),
            nonce: AtomicU64::new(0),
            prev_hash: Mutex::new("0".repeat(64)),
            policy_blocked_total: AtomicU64::new(0),
            lock_poison_recoveries: AtomicU64::new(0),
        }
    }

    /// Structured startup integrity error, if this broker failed closed.
    pub fn init_error(&self) -> Option<String> {
        self.lock_or_recover(&self.init_error).clone()
    }

    /// Structured audit persistence failure, if the durable sink has been poisoned.
    pub fn audit_persistence_error(&self) -> Option<String> {
        self.lock_or_recover(&self.audit_poisoned).clone()
    }

    fn ensure_initialized(&self) -> Result<(), RbacError> {
        if let Some(reason) = self.init_error() {
            return Err(RbacError::IntegrityError(format!(
                "RBAC broker failed closed at startup: {reason}"
            )));
        }
        Ok(())
    }

    fn fail_closed_detail(&self) -> Option<String> {
        if let Some(reason) = self.init_error() {
            return Some(format!(
                "RBAC broker failed closed at startup: {reason}"
            ));
        }
        if let Some(reason) = self.audit_persistence_error() {
            return Some(format!(
                "audit journal persistence poisoned; privileged handling fails closed: {reason}"
            ));
        }
        None
    }

    /// Cryptographic bootstrap `HumanOperator` (`Tier3Commit`) token minted at daemon startup.
    /// Written to `<sock_path>.token` with `0600` permissions for the local UI/CLI.
    pub fn bootstrap_operator_token(&self) -> String {
        if self.init_error().is_some() {
            return String::new();
        }
        self.bootstrap_token.clone()
    }

    /// Attach and hydrate the `0600` persistent enrolled-principal registry (used for
    /// independent M-of-N quorum signers provisioned out-of-band via
    /// `wright-kerneld enroll-principal`). Fails closed when the database, integrity
    /// schema, anchored row chain, or anchor witness is missing or tampered; runtime
    /// attachment never creates a missing registry.
    pub fn attach_principals_db(&self, path: &Path) -> Result<usize, RbacError> {
        let _pl_guard = self.lock_or_recover(&self.principal_lifecycle_lock);
        self.attach_principals_db_locked(path, false)
    }

    /// Explicit provisioning entrypoint (CLI `enroll-principal` only): creates a new
    /// anchored principals database with its integrity schema and anchor witness when
    /// the target does not exist. Existing databases are still fully verified and
    /// unsigned legacy stores fail closed rather than being silently blessed.
    pub fn attach_principals_db_for_provisioning(&self, path: &Path) -> Result<usize, RbacError> {
        let _pl_guard = self.lock_or_recover(&self.principal_lifecycle_lock);
        self.attach_principals_db_locked(path, true)
    }

    fn set_principals_registry_error(&self, err: Option<RbacError>) {
        *self.lock_or_recover(&self.principals_registry_error) = err;
    }

    fn principals_unavailable_error(&self) -> Option<RbacError> {
        self.lock_or_recover(&self.principals_registry_error).clone()
    }

    fn principal_registry_err(reason: impl Into<String>) -> RbacError {
        RbacError::PrincipalRegistryUnavailable(reason.into())
    }

    fn open_principals_db_handle(
        &self,
        path: &Path,
        allow_create: bool,
    ) -> Result<(OpenedPrincipalsDb, bool), RbacError> {
        let (parent, name, bind_bytes, _canon_path) =
            open_verified_parent_and_name(path, allow_create).map_err(|e| {
                Self::principal_registry_err(format!(
                    "unsafe or missing principals database parent directory: {e}"
                ))
            })?;
        let mut created = false;
        let file = match openat_child(&parent, &name, libc::O_RDWR | libc::O_NONBLOCK, 0) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && allow_create => {
                let f = openat_child(
                    &parent,
                    &name,
                    libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
                    0o600,
                )
                .map_err(|e| {
                    Self::principal_registry_err(format!(
                        "cannot create principals database: {e}"
                    ))
                })?;
                created = true;
                f
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Self::principal_registry_err(format!(
                    "principals database missing: {} (explicit provisioning required)",
                    path.display()
                )));
            }
            Err(e) => {
                return Err(Self::principal_registry_err(format!(
                    "cannot open principals database: {e}"
                )));
            }
        };
        let meta = verify_regular_owned_and_set_0600(&file, true).map_err(|e| {
            Self::principal_registry_err(format!(
                "principals database failed regular-file/owner/mode verification: {e}"
            ))
        })?;
        let pre_ids = (meta.dev(), meta.ino());
        let flags = if created {
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
        } else {
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW
        };
        let conn = Connection::open_with_flags(path, flags).map_err(|e| {
            Self::principal_registry_err(format!("cannot open principals database: {e}"))
        })?;
        let after = fs::symlink_metadata(path).map_err(|_| {
            Self::principal_registry_err("principals database vanished during open")
        })?;
        // SAFETY: geteuid takes no arguments and has no failure mode.
        let euid = unsafe { libc::geteuid() };
        if after.file_type().is_symlink()
            || !after.is_file()
            || after.nlink() != 1
            || after.uid() != euid
            || (after.dev(), after.ino()) != pre_ids
            || after.mode() & 0o7777 != 0o600
        {
            return Err(Self::principal_registry_err(
                "principals database path failed post-open identity/owner/nlink/mode verification",
            ));
        }
        drop(file);
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")
            .map_err(|e| {
                Self::principal_registry_err(format!(
                    "cannot configure principals database journal: {e}"
                ))
            })?;
        let anchor_name = format!("{name}.anchor");
        Ok((
            OpenedPrincipalsDb {
                conn,
                parent_dir: parent,
                bind_bytes,
                anchor_name,
            },
            created,
        ))
    }

    fn verify_principals_handle(
        &self,
        handle: &OpenedPrincipalsDb,
    ) -> Result<(String, PrincipalsAnchor, HashMap<String, EnrolledPrincipalSecret>), RbacError> {
        let schema_version: String = handle
            .conn
            .query_row(
                "SELECT value FROM principals_meta WHERE key = ?1",
                params!["schema_version"],
                |r| r.get(0),
            )
            .map_err(|e| {
                Self::principal_registry_err(format!(
                    "principals integrity schema missing or incompatible (explicit provisioning required): {e}"
                ))
            })?;
        if schema_version != PRINCIPALS_SCHEMA_VERSION {
            return Err(Self::principal_registry_err(format!(
                "unsupported principals schema version '{schema_version}'"
            )));
        }
        let store_id: String = handle
            .conn
            .query_row(
                "SELECT value FROM principals_meta WHERE key = ?1",
                params!["store_id"],
                |r| r.get(0),
            )
            .map_err(|e| {
                Self::principal_registry_err(format!("principals store_id missing: {e}"))
            })?;
        if !is_canonical_hex_64(&store_id) {
            return Err(Self::principal_registry_err(
                "principals store_id is invalid",
            ));
        }
        let anchor_raw =
            read_verified_file_at(&handle.parent_dir, &handle.anchor_name, 1024, true).map_err(
                |e| {
                    Self::principal_registry_err(format!(
                        "principals anchor '{}' missing or tampered: {e}",
                        handle.anchor_name
                    ))
                },
            )?;
        let anchor = parse_principals_anchor(&anchor_raw, &self.audit_mac_key, &handle.bind_bytes)
            .map_err(|e| Self::principal_registry_err(e))?;
        if anchor.store_id != store_id {
            return Err(Self::principal_registry_err(
                "principals anchor store_id does not match database (tamper or rollback)",
            ));
        }
        let rows = load_principals_rows(&handle.conn)
            .map_err(|e| Self::principal_registry_err(e))?;
        let loaded = verify_principals_rows(
            &rows,
            &self.audit_mac_key,
            &handle.bind_bytes,
            &store_id,
            &anchor,
        )
        .map_err(|e| Self::principal_registry_err(e))?;
        Ok((store_id, anchor, loaded))
    }

    fn attach_principals_db_locked(&self, path: &Path, allow_create: bool) -> Result<usize, RbacError> {
        let result = self.attach_principals_db_inner(path, allow_create);
        if result.is_err() {
            // Remember the expected path even when explicit provisioning is still
            // missing, so a later out-of-band enrollment can be hydrated without
            // a process restart. Runtime attach never creates the database.
            let mut slot = self.lock_or_recover(&self.principals_db_path);
            if slot.is_none() {
                *slot = Some(path.to_path_buf());
            }
        }
        self.set_principals_registry_error(result.as_ref().err().cloned());
        result
    }

    fn attach_principals_db_inner(&self, path: &Path, allow_create: bool) -> Result<usize, RbacError> {
        self.ensure_initialized()?;
        let (handle, created) = self.open_principals_db_handle(path, allow_create)?;
        let state_dir = open_rbac_state_dir(allow_create).map_err(|e| {
            Self::principal_registry_err(format!(
                "principals external state directory unavailable (explicit provisioning required): {e}"
            ))
        })?;
        let _state_lock = acquire_state_exclusive_lock(
            &state_dir,
            &state_lock_name("principals", &handle.bind_bytes),
        )
        .map_err(|e| {
            Self::principal_registry_err(format!(
                "cannot acquire cross-process principals state lock: {e}"
            ))
        })?;
        if created {
            ensure_external_witness_absent(&state_dir, "principals", &handle.bind_bytes)
                .map_err(|e| {
                    Self::principal_registry_err(format!(
                        "cannot provision principals over existing external state witness: {e}"
                    ))
                })?;
            handle
                .conn
                .execute_batch(
                    "BEGIN IMMEDIATE;
                     CREATE TABLE enrolled_principals (
                         principal_id TEXT PRIMARY KEY,
                         actor_id TEXT NOT NULL,
                         role TEXT NOT NULL,
                         tier INTEGER NOT NULL,
                         token_hash TEXT NOT NULL UNIQUE,
                         signing_key_hex TEXT NOT NULL,
                         key_fingerprint TEXT NOT NULL,
                         revoked INTEGER NOT NULL DEFAULT 0,
                         created_epoch_ms INTEGER NOT NULL,
                         row_mac TEXT NOT NULL
                     );
                     CREATE TABLE principals_meta (
                         key TEXT PRIMARY KEY,
                         value TEXT NOT NULL
                     );
                     COMMIT;",
                )
                .map_err(|e| {
                    Self::principal_registry_err(format!(
                        "cannot initialize anchored principals schema: {e}"
                    ))
                })?;
            let store_id = hex_encode_32(&read_urandom32()?);
            handle
                .conn
                .execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| {
                    Self::principal_registry_err(format!("cannot start principals provisioning: {e}"))
                })?;
            let prov_res = (|| -> Result<(), RbacError> {
                handle
                    .conn
                    .execute(
                        "INSERT INTO principals_meta (key, value) VALUES ('schema_version', ?1), ('store_id', ?2)",
                        params![PRINCIPALS_SCHEMA_VERSION, store_id],
                    )
                    .map_err(|e| {
                        Self::principal_registry_err(format!(
                            "cannot write principals integrity metadata: {e}"
                        ))
                    })?;
                handle.conn.execute_batch("COMMIT").map_err(|e| {
                    Self::principal_registry_err(format!(
                        "cannot commit principals provisioning: {e}"
                    ))
                })?;
                let head = principals_genesis_mac(&self.audit_mac_key, &handle.bind_bytes, &store_id);
                let anchor = PrincipalsAnchor {
                    store_id: store_id.clone(),
                    row_count: 0,
                    head: head.clone(),
                    epoch: 1,
                };
                let raw = encode_principals_anchor(&self.audit_mac_key, &handle.bind_bytes, &anchor);
                atomic_write_atomic_child(&handle.parent_dir, &handle.anchor_name, raw.as_bytes())
                    .map_err(|e| {
                        Self::principal_registry_err(format!(
                            "cannot persist principals anchor: {e}"
                        ))
                    })?;
                let external = PrincipalsExternalWitness {
                    store_id: anchor.store_id.clone(),
                    row_count: anchor.row_count,
                    head: anchor.head.clone(),
                    epoch: anchor.epoch,
                };
                write_principals_external_witness(
                    &state_dir,
                    &self.audit_mac_key,
                    &handle.bind_bytes,
                    &external,
                )
                .map_err(|e| {
                    Self::principal_registry_err(format!(
                        "cannot persist principals external state witness: {e}"
                    ))
                })?;
                *self.lock_or_recover(&self.enrolled_principals) = HashMap::new();
                *self.lock_or_recover(&self.principals_db_path) = Some(path.to_path_buf());
                *self.lock_or_recover(&self.principals_anchor_state) =
                    Some((path.to_path_buf(), anchor.epoch, anchor.head.clone()));
                Ok(())
            })();
            if let Err(e) = prov_res {
                let _ = handle.conn.execute_batch("ROLLBACK");
                return Err(e);
            }
            return Ok(0);
        }
        let (_store_id, anchor, loaded) = self.verify_principals_handle(&handle)?;
        ensure_principals_external_witness_matches(
            &state_dir,
            &self.audit_mac_key,
            &handle.bind_bytes,
            &anchor,
        )
        .map_err(|e| Self::principal_registry_err(e))?;
        {
            let mut state = self.lock_or_recover(&self.principals_anchor_state);
            if let Some((prev_path, prev_epoch, prev_head)) = state.as_ref()
                && prev_path == path
                && (anchor.epoch < *prev_epoch
                    || (anchor.epoch == *prev_epoch && anchor.head != *prev_head))
            {
                return Err(Self::principal_registry_err(
                    "principals anchor rollback detected while process was live",
                ));
            }
            *state = Some((path.to_path_buf(), anchor.epoch, anchor.head.clone()));
        }
        let count = loaded.len();
        *self.lock_or_recover(&self.enrolled_principals) = loaded;
        *self.lock_or_recover(&self.principals_db_path) = Some(path.to_path_buf());
        Ok(count)
    }

    fn ensure_principals_ready_locked(&self) -> Result<PathBuf, RbacError> {
        self.ensure_initialized()?;
        let maybe_db = self.lock_or_recover(&self.principals_db_path).clone();
        let Some(path) = maybe_db else {
            if let Some(err) = self.principals_unavailable_error() {
                return Err(err);
            }
            return Err(Self::principal_registry_err(
                "principals database not attached; explicit provisioning required",
            ));
        };
        // Re-attach on every authentication/revocation transition so an
        // out-of-band CLI enrollment or revocation is hydrated and verified.
        // allow_create=false keeps runtime fail-closed on a missing database.
        self.attach_principals_db_locked(&path, false)?;
        Ok(path)
    }

    /// Out-of-band principal enrollment (CLI admin / test provisioning).
    /// Produces a unique independent `principal_id` (`root_authority_id`), a persistent 256-bit
    /// signing key, and a one-time bearer `principal_secret` (only its BLAKE3 hash is stored).
    pub fn enroll_principal(
        &self,
        actor_id: &str,
        role_str: &str,
        tier_level: u8,
    ) -> Result<(EnrolledPrincipal, String), RbacError> {
        let _pl_guard = self.lock_or_recover(&self.principal_lifecycle_lock);
        self.ensure_initialized()?;
        if !valid_strict_identifier(actor_id, PRINCIPAL_ACTOR_ID_MAX_BYTES) {
            return Err(RbacError::InvalidActorId);
        }
        let db_path = self.ensure_principals_ready_locked()?;
        let role = ActorRole::parse(role_str).ok_or(RbacError::InvalidRole)?;
        let requested = RdeTier::from_level(tier_level).ok_or(RbacError::InvalidTier)?;
        let max = role.max_tier();
        if requested.level() > max.level() {
            return Err(RbacError::OverPrivileged { requested, max });
        }
        let id_ent = read_urandom32()?;
        let secret_ent = read_urandom32()?;
        let signing_key = read_urandom32()?;
        let principal_id = format!("prn_{}", &blake3_hex(&id_ent)[..16]);
        let principal_secret = blake3_hex(&blake3_hash_parts(&[
            b"wright-principal-secret-v2",
            &secret_ent,
            principal_id.as_bytes(),
        ]));
        let token_hash = blake3_hex(&blake3_hash_parts(&[
            b"wright-principal-token-hash-v2",
            principal_secret.as_bytes(),
        ]));
        let key_fingerprint = blake3_hex(&blake3_hash_parts(&[b"wright-key-fp-v2", &signing_key]));
        let created_epoch_ms = epoch_ms();
        let info = EnrolledPrincipal {
            principal_id: principal_id.clone(),
            actor_id: actor_id.to_string(),
            role,
            tier: requested,
            key_fingerprint: key_fingerprint.clone(),
            revoked: false,
            created_epoch_ms,
        };
        let (handle, created) = self.open_principals_db_handle(&db_path, false)?;
        if created {
            return Err(Self::principal_registry_err(
                "unexpected creation of missing principals database during runtime enrollment",
            ));
        }
        let state_dir = open_rbac_state_dir(false).map_err(|e| {
            Self::principal_registry_err(format!(
                "principals external state directory unavailable: {e}"
            ))
        })?;
        let _state_lock = acquire_state_exclusive_lock(
            &state_dir,
            &state_lock_name("principals", &handle.bind_bytes),
        )
        .map_err(|e| {
            Self::principal_registry_err(format!(
                "cannot acquire cross-process principals state lock: {e}"
            ))
        })?;
        let (store_id, anchor, _loaded) = self.verify_principals_handle(&handle)?;
        ensure_principals_external_witness_matches(
            &state_dir,
            &self.audit_mac_key,
            &handle.bind_bytes,
            &anchor,
        )
        .map_err(|e| Self::principal_registry_err(e))?;
        handle.conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| {
            Self::principal_registry_err(format!("cannot start principal enrollment transaction: {e}"))
        })?;
        let write_res = (|| -> Result<(), RbacError> {
            handle
                .conn
                .execute(
                    "INSERT INTO enrolled_principals
                     (principal_id, actor_id, role, tier, token_hash, signing_key_hex, key_fingerprint, revoked, created_epoch_ms, row_mac)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,0,?8,'')",
                    params![
                        principal_id,
                        actor_id,
                        role.as_str(),
                        i64::from(requested.level()),
                        token_hash,
                        hex_encode_32(&signing_key),
                        key_fingerprint,
                        created_epoch_ms as i64,
                    ],
                )
                .map_err(|e| Self::principal_registry_err(format!("cannot persist principal enrollment: {e}")))?;
            let mut rows = load_principals_rows(&handle.conn)
                .map_err(|e| Self::principal_registry_err(e))?;
            let (row_count, head) = rewrite_principals_row_macs(
                &handle.conn,
                &self.audit_mac_key,
                &handle.bind_bytes,
                &store_id,
                &mut rows,
            )
            .map_err(|e| Self::principal_registry_err(e))?;
            handle.conn.execute_batch("COMMIT").map_err(|e| {
                Self::principal_registry_err(format!("cannot commit principal enrollment: {e}"))
            })?;
            let epoch = anchor.epoch.checked_add(1).ok_or_else(|| {
                Self::principal_registry_err("principals anchor epoch overflow")
            })?;
            let new_anchor = PrincipalsAnchor {
                store_id,
                row_count,
                head,
                epoch,
            };
            let raw = encode_principals_anchor(&self.audit_mac_key, &handle.bind_bytes, &new_anchor);
            atomic_write_atomic_child(&handle.parent_dir, &handle.anchor_name, raw.as_bytes())
                .map_err(|e| {
                    Self::principal_registry_err(format!(
                        "cannot persist principals anchor: {e}"
                    ))
                })?;
            let external = PrincipalsExternalWitness {
                store_id: new_anchor.store_id.clone(),
                row_count: new_anchor.row_count,
                head: new_anchor.head.clone(),
                epoch: new_anchor.epoch,
            };
            write_principals_external_witness(
                &state_dir,
                &self.audit_mac_key,
                &handle.bind_bytes,
                &external,
            )
            .map_err(|e| {
                Self::principal_registry_err(format!(
                    "cannot persist principals external state witness: {e}"
                ))
            })?;
            *self.lock_or_recover(&self.principals_anchor_state) = Some((
                db_path.clone(),
                new_anchor.epoch,
                new_anchor.head.clone(),
            ));
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = handle.conn.execute_batch("ROLLBACK");
            self.set_principals_registry_error(Some(e.clone()));
            return Err(e);
        }
        self.lock_or_recover(&self.enrolled_principals).insert(
            principal_id,
            EnrolledPrincipalSecret {
                info: info.clone(),
                token_hash,
                signing_key,
            },
        );
        Ok((info, principal_secret))
    }

    /// Returns the safe public infos of every enrolled principal (including revoked ones,
    /// flagged via `revoked`), sorted by creation time then principal id. Secret material
    /// (`token_hash`, `signing_key`) is never included: only the `EnrolledPrincipal` view
    /// is cloned out. When a principals DB is attached the registry is first re-hydrated
    /// from disk (mirroring `authenticate_principal`) so principals enrolled out-of-band
    /// via the CLI while the daemon is live are visible; an unavailable/tampered registry
    /// fails closed to an empty listing rather than exposing stale in-memory credentials.
    pub fn list_principals(&self) -> Vec<EnrolledPrincipal> {
        let _pl_guard = self.lock_or_recover(&self.principal_lifecycle_lock);
        if self.ensure_principals_ready_locked().is_err() {
            return Vec::new();
        }
        let mut out: Vec<EnrolledPrincipal> = self
            .lock_or_recover(&self.enrolled_principals)
            .values()
            .map(|s| s.info.clone())
            .collect();
        out.sort_by(|a, b| {
            a.created_epoch_ms
                .cmp(&b.created_epoch_ms)
                .then_with(|| a.principal_id.cmp(&b.principal_id))
        });
        out
    }

    /// Authenticates an out-of-band enrolled principal using its bearer `principal_secret` and
    /// opens an active session bound to that principal's independent `root_authority_id` and
    /// persistent cryptographic signing key (enabling production M-of-N quorum across restarts).
    pub fn authenticate_principal(
        &self,
        principal_secret: &str,
        label: &str,
    ) -> Result<ActorSession, RbacError> {
        if principal_secret.is_empty() {
            return Err(RbacError::InvalidToken);
        }
        self.ensure_initialized()?;
        if let Some(reason) = self.audit_persistence_error() {
            return Err(RbacError::AuditPersistenceFailed(reason));
        }
        // Hold principal_lifecycle_lock across DB sync, credential check, and session minting
        // so concurrent `revoke_principal` cannot race session creation (eliminates TOCTOU).
        let _pl_guard = self.lock_or_recover(&self.principal_lifecycle_lock);
        let _ = self.ensure_principals_ready_locked()?;
        let target_hash = blake3_hex(&blake3_hash_parts(&[
            b"wright-principal-token-hash-v2",
            principal_secret.as_bytes(),
        ]));
        let matched = {
            let guard = self.lock_or_recover(&self.enrolled_principals);
            guard
                .values()
                .find(|p| !p.info.revoked && ct_eq_hex(&p.token_hash, &target_hash))
                .cloned()
        };
        let Some(p) = matched else {
            let _ = self.record(
                "",
                "unauthenticated",
                ActorRole::ReadOnlyObserver,
                RdeTier::Tier0Observe,
                "rde_principal_auth",
                AuditDecision::PolicyBlocked,
                "invalid or revoked principal_secret",
            );
            return Err(RbacError::InvalidToken);
        };
        // Defense in depth: enforce the role-tier ceiling again at mint time, never
        // trusting a hydrated or in-memory row alone.
        let max = p.info.role.max_tier();
        if p.info.tier.level() > max.level() {
            let _ = self.record(
                "",
                &p.info.actor_id,
                p.info.role,
                p.info.tier,
                "rde_principal_auth",
                AuditDecision::PolicyBlocked,
                "principal tier exceeds role ceiling",
            );
            return Err(RbacError::OverPrivileged {
                requested: p.info.tier,
                max,
            });
        }
        self.mint_session_with_key(
            &p.info.actor_id,
            p.info.role,
            p.info.tier,
            label,
            false,
            p.info.principal_id,
            p.signing_key,
        )
    }

    /// Permanently revokes an enrolled principal in `principals.db` AND immediately terminates
    /// every active session sharing `root_authority_id == principal_id`.
    /// Returns the number of live sessions terminated.
    pub fn revoke_principal(&self, principal_id: &str, reason: &str) -> Result<usize, RbacError> {
        Ok(self.revoke_principal_detailed(principal_id, reason)?.len())
    }

    /// Detailed variant returning `(session_id, shm_slot)` for every revoked live session so
    /// the daemon can tear down leased SHM slot listeners atomically.
    pub fn revoke_principal_detailed(
        &self,
        principal_id: &str,
        reason: &str,
    ) -> Result<Vec<(String, Option<u16>)>, RbacError> {
        let _pl_guard = self.lock_or_recover(&self.principal_lifecycle_lock);
        let db_path = self.ensure_principals_ready_locked()?;
        let mut found = false;
        let (handle, created) = self.open_principals_db_handle(&db_path, false)?;
        if created {
            return Err(Self::principal_registry_err(
                "unexpected creation of missing principals database during revocation",
            ));
        }
        let state_dir = open_rbac_state_dir(false).map_err(|e| {
            Self::principal_registry_err(format!(
                "principals external state directory unavailable: {e}"
            ))
        })?;
        let _state_lock = acquire_state_exclusive_lock(
            &state_dir,
            &state_lock_name("principals", &handle.bind_bytes),
        )
        .map_err(|e| {
            Self::principal_registry_err(format!(
                "cannot acquire cross-process principals state lock: {e}"
            ))
        })?;
        let (store_id, anchor, _loaded) = self.verify_principals_handle(&handle)?;
        ensure_principals_external_witness_matches(
            &state_dir,
            &self.audit_mac_key,
            &handle.bind_bytes,
            &anchor,
        )
        .map_err(|e| Self::principal_registry_err(e))?;
        handle.conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| {
            Self::principal_registry_err(format!("cannot start principal revocation transaction: {e}"))
        })?;
        let revoke_res = (|| -> Result<usize, RbacError> {
            let changed = handle
                .conn
                .execute(
                    "UPDATE enrolled_principals SET revoked = 1 WHERE principal_id = ?1",
                    params![principal_id],
                )
                .map_err(|e| Self::principal_registry_err(format!("cannot persist principal revocation: {e}")))?;
            let mut rows = load_principals_rows(&handle.conn)
                .map_err(|e| Self::principal_registry_err(e))?;
            let (row_count, head) = rewrite_principals_row_macs(
                &handle.conn,
                &self.audit_mac_key,
                &handle.bind_bytes,
                &store_id,
                &mut rows,
            )
            .map_err(|e| Self::principal_registry_err(e))?;
            handle.conn.execute_batch("COMMIT").map_err(|e| {
                Self::principal_registry_err(format!("cannot commit principal revocation: {e}"))
            })?;
            let epoch = anchor.epoch.checked_add(1).ok_or_else(|| {
                Self::principal_registry_err("principals anchor epoch overflow")
            })?;
            let new_anchor = PrincipalsAnchor {
                store_id,
                row_count,
                head,
                epoch,
            };
            let raw = encode_principals_anchor(&self.audit_mac_key, &handle.bind_bytes, &new_anchor);
            atomic_write_atomic_child(&handle.parent_dir, &handle.anchor_name, raw.as_bytes())
                .map_err(|e| {
                    Self::principal_registry_err(format!(
                        "cannot persist principals anchor: {e}"
                    ))
                })?;
            let external = PrincipalsExternalWitness {
                store_id: new_anchor.store_id.clone(),
                row_count: new_anchor.row_count,
                head: new_anchor.head.clone(),
                epoch: new_anchor.epoch,
            };
            write_principals_external_witness(
                &state_dir,
                &self.audit_mac_key,
                &handle.bind_bytes,
                &external,
            )
            .map_err(|e| {
                Self::principal_registry_err(format!(
                    "cannot persist principals external state witness: {e}"
                ))
            })?;
            *self.lock_or_recover(&self.principals_anchor_state) = Some((
                db_path.clone(),
                new_anchor.epoch,
                new_anchor.head.clone(),
            ));
            Ok(changed)
        })();
        match revoke_res {
            Ok(changed) => {
                if changed > 0 {
                    found = true;
                }
            }
            Err(e) => {
                let _ = handle.conn.execute_batch("ROLLBACK");
                self.set_principals_registry_error(Some(e.clone()));
                return Err(e);
            }
        }
        {
            let mut principals = self.lock_or_recover(&self.enrolled_principals);
            if let Some(p) = principals.get_mut(principal_id) {
                p.info.revoked = true;
                found = true;
            }
        }
        if !found {
            return Err(RbacError::NotFound);
        }
        // Immediately revoke all live sessions bound to this principal's root authority.
        let mut revoked_tokens: Vec<(String, String, String, ActorRole, RdeTier, Option<u16>)> = Vec::new();
        {
            let mut sessions = self.lock_or_recover(&self.sessions);
            for s in sessions.values_mut() {
                if !s.revoked && s.root_authority_id == principal_id {
                    s.revoked = true;
                    revoked_tokens.push((
                        s.session_id.clone(),
                        s.session_token.clone(),
                        s.actor_id.clone(),
                        s.role,
                        s.tier,
                        s.shm_slot,
                    ));
                }
            }
        }
        if !revoked_tokens.is_empty() {
            let mut idx = self.lock_or_recover(&self.token_index);
            for (_, tok, _, _, _, _) in &revoked_tokens {
                idx.remove(tok);
            }
        }
        let mut out = Vec::with_capacity(revoked_tokens.len());
        for (sid, _, aid, role, tier, slot) in &revoked_tokens {
            let _ = self.record(
                sid,
                aid,
                *role,
                *tier,
                "rde_principal_revoke",
                AuditDecision::Revoked,
                reason,
            );
            out.push((sid.clone(), *slot));
        }
        let _ = self.record(
            principal_id,
            principal_id,
            ActorRole::HumanOperator,
            RdeTier::Tier3Commit,
            "rde_principal_revoke",
            AuditDecision::Revoked,
            reason,
        );
        Ok(out)
    }

    /// Explicit one-time provisioning of a new empty audit journal plus its keyed
    /// head/sequence witness. Never overwrites an existing journal/witness and never
    /// runs implicitly from runtime attach.
    pub fn provision_audit_log_path(&self, path: &Path) -> std::io::Result<()> {
        self.ensure_initialized()
            .map_err(|e| io_perm(format!("cannot provision audit log: {e}")))?;
        let (parent, name, bind_bytes, _canon_path) = open_verified_parent_and_name(path, true)?;
        let file = openat_child(
            &parent,
            &name,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
            0o600,
        )
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "audit log already exists; refusing to overwrite",
                )
            } else {
                e
            }
        })?;
        acquire_exclusive_audit_lock(&file)?;
        let state_dir = open_rbac_state_dir(true)?;
        let res = (|| -> std::io::Result<()> {
            verify_regular_owned_and_set_0600(&file, true)?;
            ensure_external_witness_absent(&state_dir, "audit", &bind_bytes)?;
            let head = "0".repeat(64);
            let witness = encode_audit_witness(&self.audit_mac_key, &bind_bytes, 0, &head, 0);
            let witness_name = format!("{name}.anchor");
            atomic_write_atomic_child(&parent, &witness_name, witness.as_bytes())?;
            let external = AuditExternalWitness {
                seq: 0,
                head: head.clone(),
                bytes: 0,
            };
            write_audit_external_witness(
                &state_dir,
                &external_witness_name("audit", &bind_bytes),
                &self.audit_mac_key,
                &bind_bytes,
                &external,
            )?;
            file.sync_all()?;
            Ok(())
        })();
        if res.is_err() {
            drop(file);
            unlinkat_name(&parent, &name);
        }
        res
    }

    /// Explicit one-time migration of an existing legacy audit JSONL journal that
    /// predates its head/sequence witness files. Replays and authenticates every
    /// event exactly like attach, refuses if either witness already exists, and
    /// writes both witnesses atomically. Never creates the journal and never runs
    /// implicitly from runtime attach.
    pub fn migrate_legacy_audit_log_path(&self, path: &Path) -> std::io::Result<()> {
        self.ensure_initialized()
            .map_err(|e| io_perm(format!("cannot migrate legacy audit log: {e}")))?;
        let (parent, name, bind_bytes, _canon_path) = open_verified_parent_and_name(path, false)?;
        let file = openat_child(&parent, &name, libc::O_RDWR | libc::O_NONBLOCK, 0).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "legacy audit journal missing (migration never creates it): {}",
                        path.display()
                    ),
                )
            } else {
                e
            }
        })?;
        acquire_exclusive_audit_lock(&file)?;
        let meta = verify_regular_owned_and_set_0600(&file, true)?;
        let invalid = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid legacy audit journal chain",
            )
        };
        let mut reader = BufReader::new(&file);
        let mut seq = 0u64;
        let mut head = "0".repeat(64);
        while let Some(line) = read_bounded_audit_line(&mut reader)? {
            let ev = AuditEvent::from_journal(&line).ok_or_else(invalid)?;
            seq = seq.checked_add(1).ok_or_else(invalid)?;
            if !self.valid_link(&ev, seq, &head) {
                return Err(invalid());
            }
            head.clone_from(&ev.entry_hash);
        }
        let bytes = meta.len();
        if file.metadata()?.len() != bytes {
            return Err(std::io::Error::other(
                "legacy audit journal length changed during migration",
            ));
        }
        let witness_name = format!("{name}.anchor");
        match openat_child(&parent, &witness_name, libc::O_RDONLY | libc::O_NONBLOCK, 0) {
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "audit head witness '{witness_name}' already exists; refusing to overwrite or reset"
                    ),
                ));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let state_dir = open_rbac_state_dir(true)?;
        ensure_external_witness_absent(&state_dir, "audit", &bind_bytes)?;
        let witness = encode_audit_witness(&self.audit_mac_key, &bind_bytes, seq, &head, bytes);
        let mut local_written = false;
        let mut external_written = false;
        let external_name = external_witness_name("audit", &bind_bytes);
        let res = (|| -> std::io::Result<()> {
            if let Err(e) = atomic_write_atomic_child(&parent, &witness_name, witness.as_bytes()) {
                unlinkat_name(&parent, &witness_name);
                return Err(e);
            }
            local_written = true;
            let external = AuditExternalWitness {
                seq,
                head: head.clone(),
                bytes,
            };
            if let Err(e) = write_audit_external_witness(
                &state_dir,
                &external_name,
                &self.audit_mac_key,
                &bind_bytes,
                &external,
            ) {
                return Err(e);
            }
            external_written = true;
            file.sync_all()
        })();
        if let Err(e) = res {
            if external_written {
                unlinkat_name(&state_dir, &external_name);
            }
            if local_written {
                unlinkat_name(&parent, &witness_name);
            }
            return Err(e);
        }
        Ok(())
    }

    /// Attach a `0600` append-only JSONL audit sink so audit entries survive ring eviction
    /// and resume sequence/hash chaining cleanly across daemon restarts.
    /// Fails closed when the journal is missing (never auto-creates), holds an exclusive
    /// non-blocking flock for the sink lifetime, replays the whole bounded chain, and
    /// requires the anchored monotonic head/sequence/byte-length witness to match.
    pub fn attach_audit_log_path(&self, path: &Path) -> std::io::Result<()> {
        self.ensure_initialized()
            .map_err(|e| io_perm(format!("cannot attach audit log: {e}")))?;
        let (parent, name, bind_bytes, _canon_path) = open_verified_parent_and_name(path, false)?;
        let file = openat_child(&parent, &name, libc::O_RDWR | libc::O_NONBLOCK, 0).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "audit journal missing (explicit provisioning required): {}",
                        path.display()
                    ),
                )
            } else {
                e
            }
        })?;
        // Held for the full sink lifetime because the fd moves into AuditSink.
        acquire_exclusive_audit_lock(&file)?;
        let meta = verify_regular_owned_and_set_0600(&file, true)?;
        // Replay before publishing any state. A valid final line alone cannot
        // prove continuity through a missing or edited middle record.
        let invalid = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid audit journal chain",
            )
        };
        let mut reader = BufReader::new(&file);
        let mut window = VecDeque::new();
        let mut seq = 0u64;
        let mut head = "0".repeat(64);
        while let Some(line) = read_bounded_audit_line(&mut reader)? {
            let ev = AuditEvent::from_journal(&line).ok_or_else(invalid)?;
            seq = seq.checked_add(1).ok_or_else(invalid)?;
            if !self.valid_link(&ev, seq, &head) {
                return Err(invalid());
            }
            head.clone_from(&ev.entry_hash);
            if window.len() == AUDIT_RING_CAPACITY {
                window.pop_front();
            }
            window.push_back(ev);
        }
        let witness_name = format!("{name}.anchor");
        let witness_raw = read_verified_file_at(&parent, &witness_name, 1024, true).map_err(
            |e| {
                std::io::Error::new(
                    e.kind(),
                    format!(
                        "audit head witness '{}' missing or tampered: {e}",
                        witness_name
                    ),
                )
            },
        )?;
        let witness = parse_audit_witness(&witness_raw, &self.audit_mac_key, &bind_bytes)?;
        if witness.seq != seq || witness.head != head || witness.bytes != meta.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "audit journal does not match anchored head/sequence/byte witness (tail truncation, deletion, or rollback)",
            ));
        }
        let state_dir = open_rbac_state_dir(false).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("audit external state directory unavailable: {e}"),
            )
        })?;
        let external_witness_name = external_witness_name("audit", &bind_bytes);
        let external_witness = read_audit_external_witness(
            &state_dir,
            &self.audit_mac_key,
            &bind_bytes,
        )?;
        ensure_audit_external_witness_matches(&external_witness, &witness)?;
        let mut ring = self.lock_or_recover(&self.audit);
        if self.seq() != 0 || file.metadata()?.len() != meta.len() {
            return Err(std::io::Error::other("audit state changed during attachment"));
        }
        if let Some(reason) = self.audit_persistence_error() {
            return Err(io_perm(format!("audit broker poisoned: {reason}")));
        }
        // Keep the same lock order as record(): ring -> prev_hash -> audit_sink.
        let mut prev = self.lock_or_recover(&self.prev_hash);
        let mut sink_slot = self.lock_or_recover(&self.audit_sink);
        if sink_slot.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "audit sink is already attached to this broker",
            ));
        }
        if let Some(first) = window.front() {
            self.evicted_seq.store(first.seq - 1, Ordering::Release);
            self.lock_or_recover(&self.evicted_anchor_hash).clone_from(&first.prev_hash);
        }
        *ring = window;
        *prev = head;
        self.seq.store(seq, Ordering::Release);
        *sink_slot = Some(AuditSink {
            file,
            parent_dir: parent,
            path: path.to_owned(),
            witness_name,
            bind_bytes,
            bytes: meta.len(),
            seq: witness.seq,
            head: witness.head.clone(),
            state_dir,
            external_witness_name,
        });
        Ok(())
    }

    fn lock_or_recover<'a, T>(&self, m: &'a Mutex<T>) -> std::sync::MutexGuard<'a, T> {
        m.lock().unwrap_or_else(|e| {
            self.lock_poison_recoveries.fetch_add(1, Ordering::Relaxed);
            e.into_inner()
        })
    }

    fn compute_entry_hash(
        mac_key: &[u8; 32],
        prev_hash: &str,
        seq: u64,
        session_id: &str,
        actor_id: &str,
        role: ActorRole,
        tier: RdeTier,
        method: &str,
        decision: AuditDecision,
        detail: &str,
        epoch_ms: u64,
    ) -> String {
        let seq_b = seq.to_be_bytes();
        let tier_b = [tier.level()];
        let epoch_b = epoch_ms.to_be_bytes();
        let parts: [&[u8]; 12] = [
            AUDIT_MAC_DOMAIN,
            mac_key,
            prev_hash.as_bytes(),
            &seq_b,
            session_id.as_bytes(),
            actor_id.as_bytes(),
            role.as_str().as_bytes(),
            &tier_b,
            method.as_bytes(),
            decision.as_str().as_bytes(),
            detail.as_bytes(),
            &epoch_b,
        ];
        blake3_hex(&blake3_hash_parts(&parts))
    }

    fn record(
        &self,
        session_id: &str,
        actor_id: &str,
        role: ActorRole,
        tier: RdeTier,
        method: &str,
        decision: AuditDecision,
        detail: &str,
    ) -> Result<(), RbacError> {
        // Sequence allocation, chain-link computation, durable append + witness
        // advance, and in-memory publication all occur under the same locks so
        // concurrent callers cannot invert order or publish a failed record.
        let mut ring = self.lock_or_recover(&self.audit);
        let mut prev = self.lock_or_recover(&self.prev_hash);
        if let Some(reason) = self.audit_persistence_error() {
            return Err(RbacError::AuditPersistenceFailed(reason));
        }
        #[cfg(test)]
        if self.inject_audit_efbig.swap(false, Ordering::SeqCst) {
            let msg = "simulated EFBIG during audit journal append".to_string();
            *self.lock_or_recover(&self.audit_poisoned) = Some(msg.clone());
            return Err(RbacError::AuditPersistenceFailed(msg));
        }
        let current_seq = self.seq.load(Ordering::Acquire);
        let Some(seq) = current_seq.checked_add(1) else {
            let msg = "audit sequence overflow".to_string();
            *self.lock_or_recover(&self.audit_poisoned) = Some(msg.clone());
            return Err(RbacError::AuditPersistenceFailed(msg));
        };
        let epoch_ms = epoch_ms();
        let prev_hash = prev.clone();
        let entry_hash = Self::compute_entry_hash(
            &self.audit_mac_key,
            &prev_hash, seq, session_id, actor_id, role, tier, method, decision, detail, epoch_ms,
        );
        let ev = AuditEvent {
            seq,
            epoch_ms,
            prev_hash,
            session_id: session_id.to_string(),
            actor_id: actor_id.to_string(),
            role,
            tier,
            method: method.to_string(),
            decision,
            detail: detail.to_string(),
            entry_hash: entry_hash.clone(),
        };
        let mut sink = self.lock_or_recover(&self.audit_sink);
        if let Some(s) = sink.as_mut() {
            let line = ev.json_line();
            if let Err(e) = s.append_record(line.as_bytes(), seq, &entry_hash, &self.audit_mac_key) {
                // Fail closed: poison the broker and stop reporting a healthy sink.
                *sink = None;
                let msg = format!("audit journal write/witness failed: {e}");
                *self.lock_or_recover(&self.audit_poisoned) = Some(msg.clone());
                return Err(RbacError::AuditPersistenceFailed(msg));
            }
        }
        drop(sink);
        *prev = entry_hash;
        self.seq.store(seq, Ordering::Release);
        if decision == AuditDecision::PolicyBlocked { self.policy_blocked_total.fetch_add(1, Ordering::AcqRel); }
        if ring.len() >= AUDIT_RING_CAPACITY
            && let Some(evicted) = ring.pop_front()
        {
            *self.lock_or_recover(&self.evicted_anchor_hash) = evicted.entry_hash;
            self.evicted_seq.store(evicted.seq, Ordering::Release);
        }
        ring.push_back(ev);
        Ok(())
    }

    /// Strict caller-authorized `rde_session_open`:
    /// - Caller MUST present an active, non-revoked `session_token`.
    /// - `ReadOnlyObserver` (Tier 0) and `NmiWorker` (Tier 1) cannot mint sessions.
    /// - Only `HumanOperator` (`Tier3Commit`) may mint `HumanOperator`, `VerifierNode`,
    ///   or any session with `requested_tier >= Tier2Execute`.
    /// - `VerifierNode` (`Tier2Execute`) may only delegate subordinate `Tier0`/`Tier1` sessions.
    pub fn open_session_authorized(
        &self,
        caller_token: Option<&str>,
        actor_id: &str,
        role_str: &str,
        requested_tier_raw: u64,
        label: &str,
        request_shm: bool,
    ) -> Result<ActorSession, RbacError> {
        self.ensure_initialized()?;
        if let Some(reason) = self.audit_persistence_error() {
            return Err(RbacError::AuditPersistenceFailed(reason));
        }
        let Some(caller) = self.resolve_verified_actor(caller_token) else {
            let detail = "rde_session_open requires a valid authenticated caller session_token".to_string();
            // Attribute the denial to the unauthenticated caller, never to a request-supplied actor_id.
            let _ = self.record("", "unauthenticated", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, "rde_session_open", AuditDecision::PolicyBlocked, &detail);
            return Err(RbacError::CallerUnauthorized(detail));
        };
        if !caller.tier.at_least(RdeTier::Tier2Execute) {
            let detail = format!(
                "caller '{}' ({}) lacks authority to mint sessions (requires Tier2Execute+)",
                caller.actor_id,
                caller.tier.as_str()
            );
            let _ = self.record(&caller.session_id, &caller.actor_id, caller.role, caller.tier, "rde_session_open", AuditDecision::PolicyBlocked, &detail);
            return Err(RbacError::CallerUnauthorized(detail));
        }
        let role = ActorRole::parse(role_str).ok_or(RbacError::InvalidRole)?;
        let Ok(level_u8) = u8::try_from(requested_tier_raw) else {
            let _ = self.record(&caller.session_id, &caller.actor_id, caller.role, caller.tier, "rde_session_open", AuditDecision::PolicyBlocked,
                &format!("invalid requested_tier {requested_tier_raw} (must be 0..=3)"));
            return Err(RbacError::InvalidTier);
        };
        let Some(requested) = RdeTier::from_level(level_u8) else {
            let _ = self.record(&caller.session_id, &caller.actor_id, caller.role, caller.tier, "rde_session_open", AuditDecision::PolicyBlocked,
                &format!("invalid requested_tier {level_u8} (must be 0..=3)"));
            return Err(RbacError::InvalidTier);
        };
        let max = role.max_tier();
        if requested.level() > max.level() {
            // Attribute the denial to the authenticated caller: `actor_id`/`role`/`requested`
            // are request-controlled and must never label a PolicyBlocked audit event.
            let _ = self.record(&caller.session_id, &caller.actor_id, caller.role, caller.tier, "rde_session_open", AuditDecision::PolicyBlocked,
                &format!("requested {} exceeds role max {}", requested.as_str(), max.as_str()));
            return Err(RbacError::OverPrivileged { requested, max });
        }
        let privileged_target = role == ActorRole::HumanOperator
            || role == ActorRole::VerifierNode
            || requested.level() >= RdeTier::Tier2Execute.level();
        if privileged_target && (caller.role != ActorRole::HumanOperator || !caller.tier.at_least(RdeTier::Tier3Commit)) {
            let detail = format!(
                "caller '{}' ({}/{}) cannot mint privileged session role={} tier={}",
                caller.actor_id,
                caller.role.as_str(),
                caller.tier.as_str(),
                role.as_str(),
                requested.as_str()
            );
            let _ = self.record(&caller.session_id, &caller.actor_id, caller.role, caller.tier, "rde_session_open", AuditDecision::PolicyBlocked, &detail);
            return Err(RbacError::CallerUnauthorized(detail));
        }
        if requested.level() > caller.tier.level() {
            let detail = format!(
                "caller '{}' ({}) cannot mint session above own tier ({})",
                caller.actor_id,
                caller.tier.as_str(),
                requested.as_str()
            );
            let _ = self.record(&caller.session_id, &caller.actor_id, caller.role, caller.tier, "rde_session_open", AuditDecision::PolicyBlocked, &detail);
            return Err(RbacError::CallerUnauthorized(detail));
        }
        self.mint_session_internal(
            actor_id,
            role,
            requested,
            label,
            request_shm,
            Some(caller.root_authority_id),
        )
    }

    /// Strict u64 tier parser entrypoint for internal/daemon-privileged callers (tests / daemon bootstrap).
    pub fn open_session_u64(&self, actor_id: &str, role_str: &str, requested_tier_raw: u64, label: &str, request_shm: bool) -> Result<ActorSession, RbacError> {
        let Ok(level_u8) = u8::try_from(requested_tier_raw) else {
            let _ = self.record("", actor_id, ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, "rde_session_open", AuditDecision::PolicyBlocked,
                &format!("invalid requested_tier {requested_tier_raw} (must be 0..=3)"));
            return Err(RbacError::InvalidTier);
        };
        self.open_session(actor_id, role_str, level_u8, label, request_shm)
    }

    /// Record a malformed `requested_tier` denial against the *authenticated caller* resolved
    /// from `session_token`; a request-supplied `actor_id` is never trusted for attribution.
    pub fn record_invalid_tier_request(&self, session_token: Option<&str>, detail: &str) {
        let (sid, actor, role, tier) = self.resolve_actor(session_token);
        let _ = self.record(&sid, &actor, role, tier, "rde_session_open", AuditDecision::PolicyBlocked, detail);
    }

    /// Internal/broker-privileged session creation (enforces role max tier).
    /// External RPC handlers MUST call `open_session_authorized`.
    pub fn open_session(&self, actor_id: &str, role_str: &str, requested_tier_level: u8, label: &str, request_shm: bool) -> Result<ActorSession, RbacError> {
        self.ensure_initialized()?;
        if let Some(reason) = self.audit_persistence_error() {
            return Err(RbacError::AuditPersistenceFailed(reason));
        }
        let role = ActorRole::parse(role_str).ok_or(RbacError::InvalidRole)?;
        let Some(requested) = RdeTier::from_level(requested_tier_level) else {
            let _ = self.record("", actor_id, role, RdeTier::Tier0Observe, "rde_session_open", AuditDecision::PolicyBlocked,
                &format!("invalid requested_tier {requested_tier_level} (must be 0..=3)"));
            return Err(RbacError::InvalidTier);
        };
        let max = role.max_tier();
        if requested.level() > max.level() {
            let _ = self.record("", actor_id, role, requested, "rde_session_open", AuditDecision::PolicyBlocked,
                &format!("requested {} exceeds role max {}", requested.as_str(), max.as_str()));
            return Err(RbacError::OverPrivileged { requested, max });
        }
        self.mint_session_internal(actor_id, role, requested, label, request_shm, None)
    }

    fn mint_session_internal(
        &self,
        actor_id: &str,
        role: ActorRole,
        tier: RdeTier,
        label: &str,
        request_shm: bool,
        inherited_root_authority: Option<String>,
    ) -> Result<ActorSession, RbacError> {
        let signing_key = read_urandom32()?;
        let entropy = read_urandom32()?;
        let nonce = self.nonce.fetch_add(1, Ordering::AcqRel) + 1;
        let epoch = epoch_ms();
        let nonce_b = nonce.to_be_bytes();
        let epoch_b = epoch.to_be_bytes();
        let session_key_parts: [&[u8]; 5] = [&entropy, &nonce_b, actor_id.as_bytes(), &epoch_b, label.as_bytes()];
        let session_key = blake3_hash_parts(&session_key_parts);
        let session_id = blake3_hex(&session_key).chars().take(32).collect::<String>();
        let root_authority_id = inherited_root_authority.unwrap_or_else(|| session_id.clone());
        self.mint_session_with_key_and_id(
            session_id,
            &session_key,
            &entropy,
            nonce,
            epoch,
            actor_id,
            role,
            tier,
            label,
            request_shm,
            root_authority_id,
            signing_key,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn mint_session_with_key(
        &self,
        actor_id: &str,
        role: ActorRole,
        tier: RdeTier,
        label: &str,
        request_shm: bool,
        root_authority_id: String,
        signing_key: [u8; 32],
    ) -> Result<ActorSession, RbacError> {
        let entropy = read_urandom32()?;
        let nonce = self.nonce.fetch_add(1, Ordering::AcqRel) + 1;
        let epoch = epoch_ms();
        let nonce_b = nonce.to_be_bytes();
        let epoch_b = epoch.to_be_bytes();
        let session_key_parts: [&[u8]; 5] = [&entropy, &nonce_b, actor_id.as_bytes(), &epoch_b, label.as_bytes()];
        let session_key = blake3_hash_parts(&session_key_parts);
        let session_id = blake3_hex(&session_key).chars().take(32).collect::<String>();
        self.mint_session_with_key_and_id(
            session_id,
            &session_key,
            &entropy,
            nonce,
            epoch,
            actor_id,
            role,
            tier,
            label,
            request_shm,
            root_authority_id,
            signing_key,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn mint_session_with_key_and_id(
        &self,
        session_id: String,
        session_key: &[u8; 32],
        entropy: &[u8; 32],
        nonce: u64,
        epoch: u64,
        actor_id: &str,
        role: ActorRole,
        tier: RdeTier,
        label: &str,
        request_shm: bool,
        root_authority_id: String,
        signing_key: [u8; 32],
    ) -> Result<ActorSession, RbacError> {
        // Enforce the role-tier ceiling at the single mint choke point.
        let max = role.max_tier();
        if tier.level() > max.level() {
            return Err(RbacError::OverPrivileged {
                requested: tier,
                max,
            });
        }
        let key_fingerprint = blake3_hex(&blake3_hash_parts(&[b"wright-key-fp-v2", &signing_key]));
        let nonce_b = nonce.to_be_bytes();
        let token_parts: [&[u8]; 4] = [session_key, entropy, b"wright-rde-v2.4.0", &nonce_b];
        let session_token = blake3_hex(&blake3_hash_parts(&token_parts));
        let session = ActorSession {
            session_id: session_id.clone(),
            session_token: session_token.clone(),
            actor_id: actor_id.to_string(),
            role,
            tier,
            label: label.to_string(),
            revoked: false,
            shm_slot: None,
            created_epoch_ms: epoch,
            signing_key,
            key_fingerprint,
            root_authority_id,
        };
        self.lock_or_recover(&self.sessions).insert(session_id.clone(), session.clone());
        self.lock_or_recover(&self.token_index).insert(session_token.clone(), session_id.clone());
        if let Err(e) = self.record(&session_id, actor_id, role, tier, "rde_session_open", AuditDecision::Allow, if request_shm { "shm requested" } else { "" }) {
            // Durable audit failure: withdraw the just-minted session and fail closed.
            self.lock_or_recover(&self.sessions).remove(&session_id);
            self.lock_or_recover(&self.token_index).remove(&session_token);
            return Err(e);
        }
        Ok(session)
    }

    /// Sign an arbitrary domain-separated payload using the active session's per-session cryptographic key.
    pub fn sign_for_session(
        &self,
        session_token: Option<&str>,
        domain: &[u8],
        payload: &[u8],
    ) -> Option<(VerifiedActor, String)> {
        if self.fail_closed_detail().is_some() {
            return None;
        }
        let tok = session_token.filter(|t| !t.is_empty())?;
        let sid = self.lock_or_recover(&self.token_index).get(tok).cloned()?;
        let sessions = self.lock_or_recover(&self.sessions);
        let s = sessions.get(&sid)?;
        if s.revoked {
            return None;
        }
        let tier_b = [s.tier.level()];
        let sig = blake3_hex(&blake3_hash_parts(&[
            SESSION_SIG_DOMAIN,
            domain,
            &s.signing_key,
            s.session_id.as_bytes(),
            s.actor_id.as_bytes(),
            s.role.as_str().as_bytes(),
            &tier_b,
            payload,
        ]));
        Some((
            VerifiedActor {
                session_id: s.session_id.clone(),
                actor_id: s.actor_id.clone(),
                role: s.role,
                tier: s.tier,
                key_fingerprint: s.key_fingerprint.clone(),
                root_authority_id: s.root_authority_id.clone(),
            },
            sig,
        ))
    }

    /// Verify a signature produced by `sign_for_session` against the recorded session's key,
    /// falling back to persisted enrolled principal keys so enrolled-principal quorum proposals
    /// remain cryptographically verifiable and committable across daemon restarts.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_session_signature(
        &self,
        session_id: &str,
        actor_id: &str,
        role: ActorRole,
        tier: RdeTier,
        domain: &[u8],
        payload: &[u8],
        sig_hex: &str,
    ) -> bool {
        self.verify_session_signature_with_authority(
            session_id,
            None,
            None,
            actor_id,
            role,
            tier,
            domain,
            payload,
            sig_hex,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_session_signature_with_authority(
        &self,
        session_id: &str,
        root_authority_id: Option<&str>,
        key_fingerprint: Option<&str>,
        actor_id: &str,
        role: ActorRole,
        tier: RdeTier,
        domain: &[u8],
        payload: &[u8],
        sig_hex: &str,
    ) -> bool {
        if self.fail_closed_detail().is_some() {
            return false;
        }
        let signing_key_opt: Option<[u8; 32]> = {
            let sessions = self.lock_or_recover(&self.sessions);
            if let Some(s) = sessions.get(session_id) {
                if s.revoked
                    || s.actor_id != actor_id
                    || s.role != role
                    || s.tier != tier
                    || tier.level() > role.max_tier().level()
                {
                    return false;
                }
                if let Some(fp) = key_fingerprint
                    && !fp.is_empty()
                    && s.key_fingerprint != fp
                {
                    return false;
                }
                Some(s.signing_key)
            } else {
                None
            }
        }
        .or_else(|| {
            let pid = root_authority_id.filter(|s| !s.is_empty())?;
            let principals = self.lock_or_recover(&self.enrolled_principals);
            let p = principals.get(pid)?;
            if p.info.revoked
                || p.info.actor_id != actor_id
                || p.info.role != role
                || tier.level() > p.info.tier.level()
                || p.info.tier.level() > p.info.role.max_tier().level()
                || tier.level() > role.max_tier().level()
            {
                return None;
            }
            if let Some(fp) = key_fingerprint
                && !fp.is_empty()
                && p.info.key_fingerprint != fp
            {
                return None;
            }
            Some(p.signing_key)
        });
        let Some(signing_key) = signing_key_opt else {
            return false;
        };
        let tier_b = [tier.level()];
        let expect = blake3_hex(&blake3_hash_parts(&[
            SESSION_SIG_DOMAIN,
            domain,
            &signing_key,
            session_id.as_bytes(),
            actor_id.as_bytes(),
            role.as_str().as_bytes(),
            &tier_b,
            payload,
        ]));
        ct_eq_hex(&expect, sig_hex)
    }

    /// `rde_session_close` enforcing caller ownership (session's own token) or `Tier3Commit` authority.
    /// Strictly deny-by-default: missing/empty `caller_token` is rejected.
    pub fn close_session_authorized(&self, session_id: &str, caller_token: Option<&str>) -> Result<(bool, Option<u16>), PolicyBlocked> {
        if let Some(reason) = self.fail_closed_detail() {
            return Err(PolicyBlocked {
                session_id: String::new(),
                actor_id: "unauthenticated".into(),
                tier: RdeTier::Tier0Observe,
                method: "rde_session_close".into(),
                required_tier: RdeTier::Tier3Commit,
                detail: reason,
            });
        }
        let Some(tok) = caller_token.filter(|t| !t.is_empty()) else {
            let pb = PolicyBlocked {
                session_id: String::new(),
                actor_id: "unauthenticated".into(),
                tier: RdeTier::Tier0Observe,
                method: "rde_session_close".into(),
                required_tier: RdeTier::Tier0Observe,
                detail: "missing session_token (deny-by-default)".into(),
            };
            let _ = self.record("", "unauthenticated", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, "rde_session_close", AuditDecision::PolicyBlocked, &pb.detail);
            return Err(pb);
        };
        let caller_sid = self.lock_or_recover(&self.token_index).get(tok).cloned();
        let Some(csid) = caller_sid else {
            let pb = PolicyBlocked {
                session_id: String::new(),
                actor_id: "unknown".into(),
                tier: RdeTier::Tier0Observe,
                method: "rde_session_close".into(),
                required_tier: RdeTier::Tier3Commit,
                detail: "invalid caller session token".into(),
            };
            let _ = self.record("", "unknown", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, "rde_session_close", AuditDecision::PolicyBlocked, &pb.detail);
            return Err(pb);
        };
        let sessions = self.lock_or_recover(&self.sessions);
        let Some(caller) = sessions.get(&csid) else {
            drop(sessions);
            let pb = PolicyBlocked {
                session_id: String::new(),
                actor_id: "unknown".into(),
                tier: RdeTier::Tier0Observe,
                method: "rde_session_close".into(),
                required_tier: RdeTier::Tier3Commit,
                detail: "caller session missing".into(),
            };
            let _ = self.record(&csid, "unknown", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, "rde_session_close", AuditDecision::PolicyBlocked, &pb.detail);
            return Err(pb);
        };
        if caller.revoked {
            let pb = PolicyBlocked {
                session_id: String::new(),
                actor_id: caller.actor_id.clone(),
                tier: caller.tier,
                method: "rde_session_close".into(),
                required_tier: RdeTier::Tier3Commit,
                detail: "revoked caller session".into(),
            };
            let role = caller.role;
            drop(sessions);
            let _ = self.record(&csid, &pb.actor_id, role, pb.tier, "rde_session_close", AuditDecision::PolicyBlocked, &pb.detail);
            return Err(pb);
        }
        if csid != session_id && !caller.tier.at_least(RdeTier::Tier3Commit) {
            let actor = caller.actor_id.clone();
            let role = caller.role;
            let tier = caller.tier;
            drop(sessions);
            let detail = format!("actor '{actor}' ({}) cannot close another actor's session", tier.as_str());
            let _ = self.record(&csid, &actor, role, tier, "rde_session_close", AuditDecision::PolicyBlocked, &detail);
            return Err(PolicyBlocked {
                session_id: csid,
                actor_id: actor,
                tier,
                method: "rde_session_close".into(),
                required_tier: RdeTier::Tier3Commit,
                detail,
            });
        }
        drop(sessions);
        Ok(self.close_session_internal(session_id))
    }

    /// Internal kernel teardown helper (called only after surface close/kill has already passed RBAC).
    pub fn close_session_for_teardown(&self, session_id: &str) -> (bool, Option<u16>) {
        self.close_session_internal(session_id)
    }

    fn close_session_internal(&self, session_id: &str) -> (bool, Option<u16>) {
        let mut sessions = self.lock_or_recover(&self.sessions);
        if let Some(s) = sessions.get_mut(session_id) {
            if s.revoked {
                return (false, None);
            }
            s.revoked = true;
            let slot = s.shm_slot;
            let token = s.session_token.clone();
            let actor = s.actor_id.clone(); let role = s.role; let tier = s.tier;
            drop(sessions);
            self.lock_or_recover(&self.token_index).remove(&token);
            let _ = self.record(session_id, &actor, role, tier, "rde_session_close", AuditDecision::Revoked, "");
            (true, slot)
        } else { (false, None) }
    }

    /// Legacy/internal close helper.
    pub fn close_session(&self, session_id: &str) -> bool {
        self.close_session_internal(session_id).0
    }

    /// `rde_session_revoke`. Returns `(session_found_and_revoked, shm_slot_if_any)` so non-SHM sessions report `revoked=true`.
    pub fn revoke_session(&self, session_id: &str) -> (bool, Option<u16>) {
        // The root authority is the daemon's only recovery identity. Revoking it
        // would leave every Tier-3 RPC locked out until a restart, so the guard
        // lives here rather than in any single caller.
        if session_id == ROOT_SESSION_ID {
            return (false, None);
        }
        let mut sessions = self.lock_or_recover(&self.sessions);
        if let Some(s) = sessions.get_mut(session_id) {
            if s.revoked {
                return (false, None);
            }
            s.revoked = true;
            let slot = s.shm_slot;
            let token = s.session_token.clone();
            let actor = s.actor_id.clone(); let role = s.role; let tier = s.tier;
            drop(sessions);
            self.lock_or_recover(&self.token_index).remove(&token);
            let _ = self.record(session_id, &actor, role, tier, "rde_session_revoke", AuditDecision::Revoked, "");
            (true, slot)
        } else { (false, None) }
    }

    /// Ring 1 anomaly containment hook (session-keyed, Wave C H12):
    /// Deterministically revokes strictly the single verified `session_id` if and only if
    /// it is an active non-human Tier 0/1 session, NEVER touching `HumanOperator`, Tier 2/3,
    /// or any sibling session sharing the same `actor_id` string.
    pub fn contain_nonhuman_session(&self, session_id: &str, reason: &str) -> Option<(String, Option<u16>)> {
        if session_id.is_empty() {
            return None;
        }
        let target = {
            let mut sessions = self.lock_or_recover(&self.sessions);
            let s = sessions.get_mut(session_id)?;
            if s.revoked
                || s.role == ActorRole::HumanOperator
                || s.tier.level() > RdeTier::Tier1Propose.level()
            {
                return None;
            }
            s.revoked = true;
            (
                s.session_id.clone(),
                s.actor_id.clone(),
                s.session_token.clone(),
                s.role,
                s.tier,
                s.shm_slot,
            )
        };
        let (sid, actor_id, tok, role, tier, slot) = target;
        self.lock_or_recover(&self.token_index).remove(&tok);
        let _ = self.record(
            &sid,
            &actor_id,
            role,
            tier,
            "ring1_anomaly_contain",
            AuditDecision::Revoked,
            reason,
        );
        Some((sid, slot))
    }

    /// Legacy name-keyed containment hook retained for the compatibility `Ring1Core::start`
    /// constructor (which fails closed and never signals containment). The authenticated
    /// Ring 1 sentinel routes through `contain_nonhuman_session`.
    pub fn contain_nonhuman_actor(&self, actor_id: &str, reason: &str) -> Vec<(String, Option<u16>)> {
        let mut to_revoke: Vec<(String, String, ActorRole, RdeTier, Option<u16>)> = Vec::new();
        {
            let mut sessions = self.lock_or_recover(&self.sessions);
            for s in sessions.values_mut() {
                if !s.revoked
                    && s.actor_id == actor_id
                    && s.role != ActorRole::HumanOperator
                    && s.tier.level() <= RdeTier::Tier1Propose.level()
                {
                    s.revoked = true;
                    to_revoke.push((
                        s.session_id.clone(),
                        s.session_token.clone(),
                        s.role,
                        s.tier,
                        s.shm_slot,
                    ));
                }
            }
        }
        let mut out = Vec::with_capacity(to_revoke.len());
        if !to_revoke.is_empty() {
            let mut idx = self.lock_or_recover(&self.token_index);
            for (_, tok, _, _, _) in &to_revoke {
                idx.remove(tok);
            }
            drop(idx);
            for (sid, _, role, tier, slot) in to_revoke {
                let _ = self.record(
                    &sid,
                    actor_id,
                    role,
                    tier,
                    "ring1_anomaly_contain",
                    AuditDecision::Revoked,
                    reason,
                );
                out.push((sid, slot));
            }
        }
        out
    }

    /// SwarmPipeline runaway/poisoned worker containment hook (M24 v2.4.0):
    /// Revokes ALL active non-human sessions belonging to `actor_id` (ReadOnlyObserver,
    /// NmiWorker, VerifierNode) while strictly preserving `HumanOperator` immunity.
    pub fn revoke_nonhuman_sessions_for_actor(
        &self,
        actor_id: &str,
        reason: &str,
    ) -> Vec<(String, Option<u16>)> {
        let mut to_revoke: Vec<(String, String, ActorRole, RdeTier, Option<u16>)> = Vec::new();
        {
            let mut sessions = self.lock_or_recover(&self.sessions);
            for s in sessions.values_mut() {
                if !s.revoked
                    && s.actor_id == actor_id
                    && s.role != ActorRole::HumanOperator
                {
                    s.revoked = true;
                    to_revoke.push((
                        s.session_id.clone(),
                        s.session_token.clone(),
                        s.role,
                        s.tier,
                        s.shm_slot,
                    ));
                }
            }
        }
        let mut out = Vec::with_capacity(to_revoke.len());
        if !to_revoke.is_empty() {
            let mut idx = self.lock_or_recover(&self.token_index);
            for (_, tok, _, _, _) in &to_revoke {
                idx.remove(tok);
            }
            drop(idx);
            for (sid, _, role, tier, slot) in to_revoke {
                let _ = self.record(
                    &sid,
                    actor_id,
                    role,
                    tier,
                    "swarm_worker_contain",
                    AuditDecision::Revoked,
                    reason,
                );
                out.push((sid, slot));
            }
        }
        out
    }

    pub fn set_shm_slot(&self, session_id: &str, slot: Option<u16>) {
        if let Some(s) = self.lock_or_recover(&self.sessions).get_mut(session_id) { s.shm_slot = slot; }
    }

    pub fn session_id_for_token(&self, token: &str) -> Option<String> {
        self.lock_or_recover(&self.token_index).get(token).cloned()
    }

    pub fn lock_poison_recoveries(&self) -> u64 {
        self.lock_poison_recoveries.load(Ordering::Relaxed)
    }

    /// Validate `session_token` strictly (deny-by-default) and fail closed on unknown methods.
    pub fn check(&self, session_token: Option<&str>, method: &str) -> Result<RdeTier, PolicyBlocked> {
        if let Some(reason) = self.fail_closed_detail() {
            return Err(PolicyBlocked {
                session_id: String::new(),
                actor_id: "broker-failed-closed".into(),
                tier: RdeTier::Tier0Observe,
                method: method.into(),
                required_tier: required_tier_strict(method).unwrap_or(RdeTier::Tier3Commit),
                detail: reason,
            });
        }
        let Some(required) = required_tier_strict(method) else {
            let (sid, actor, role, tier) = self.resolve_actor(session_token);
            let detail = format!("unknown RPC method '{method}' denied (fail-closed)");
            let _ = self.record(&sid, &actor, role, tier, method, AuditDecision::PolicyBlocked, &detail);
            return Err(PolicyBlocked {
                session_id: sid,
                actor_id: actor,
                tier,
                method: method.into(),
                required_tier: RdeTier::Tier3Commit,
                detail,
            });
        };
        let Some(token) = session_token.filter(|t| !t.is_empty()) else {
            let detail = "missing session_token (deny-by-default)".to_string();
            let _ = self.record("", "unauthenticated", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, method, AuditDecision::PolicyBlocked, &detail);
            return Err(PolicyBlocked {
                session_id: String::new(),
                actor_id: "unauthenticated".into(),
                tier: RdeTier::Tier0Observe,
                method: method.into(),
                required_tier: required,
                detail,
            });
        };
        let sid = {
            let idx = self.lock_or_recover(&self.token_index);
            idx.get(token).cloned()
        };
        let Some(sid) = sid else {
            let _ = self.record("", "unknown", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, method, AuditDecision::PolicyBlocked, "invalid or revoked session token");
            return Err(PolicyBlocked { session_id: String::new(), actor_id: "unknown".into(), tier: RdeTier::Tier0Observe, method: method.into(), required_tier: required, detail: "invalid or revoked session token".into() });
        };
        let sessions = self.lock_or_recover(&self.sessions);
        let Some(s) = sessions.get(&sid) else {
            drop(sessions);
            let _ = self.record(&sid, "unknown", ActorRole::ReadOnlyObserver, RdeTier::Tier0Observe, method, AuditDecision::PolicyBlocked, "invalid or revoked session token");
            return Err(PolicyBlocked { session_id: String::new(), actor_id: "unknown".into(), tier: RdeTier::Tier0Observe, method: method.into(), required_tier: required, detail: "invalid or revoked session token".into() });
        };
        if s.revoked {
            let actor = s.actor_id.clone(); let role = s.role; let tier = s.tier;
            drop(sessions);
            let _ = self.record(&sid, &actor, role, tier, method, AuditDecision::PolicyBlocked, "invalid or revoked session token");
            return Err(PolicyBlocked { session_id: String::new(), actor_id: actor, tier, method: method.into(), required_tier: required, detail: "invalid or revoked session token".into() });
        }
        if !s.tier.at_least(required)
            || s.tier.level() > s.role.max_tier().level()
        {
            let actor = s.actor_id.clone(); let role = s.role; let tier = s.tier;
            drop(sessions);
            let _ = self.record(&sid, &actor, role, tier, method, AuditDecision::PolicyBlocked, &format!("actor '{actor}' ({}) denied '{method}' (requires {})", tier.as_str(), required.as_str()));
            return Err(PolicyBlocked { session_id: sid, actor_id: actor, tier, method: method.into(), required_tier: required, detail: format!("actor denied '{method}' (requires {})", required.as_str()) });
        }
        let tier = s.tier;
        if method == "ping" || method == "validate_premise" {
            return Ok(tier);
        }
        let actor = s.actor_id.clone();
        let role = s.role;
        drop(sessions);
        if let Err(e) = self.record(&sid, &actor, role, tier, method, AuditDecision::Allow, "") {
            return Err(PolicyBlocked {
                session_id: sid,
                actor_id: actor,
                tier,
                method: method.into(),
                required_tier: required,
                detail: format!("audit persistence failure: {e}"),
            });
        }
        Ok(tier)
    }

    /// Resolve a verified, non-revoked session actor (strictly `None` for missing/invalid/revoked tokens).
    pub fn resolve_verified_actor(&self, session_token: Option<&str>) -> Option<VerifiedActor> {
        if self.fail_closed_detail().is_some() {
            return None;
        }
        let token = session_token.filter(|t| !t.is_empty())?;
        let sid = self.lock_or_recover(&self.token_index).get(token).cloned()?;
        let sessions = self.lock_or_recover(&self.sessions);
        let s = sessions.get(&sid)?;
        if s.revoked || s.tier.level() > s.role.max_tier().level() {
            return None;
        }
        Some(VerifiedActor {
            session_id: sid,
            actor_id: s.actor_id.clone(),
            role: s.role,
            tier: s.tier,
            key_fingerprint: s.key_fingerprint.clone(),
            root_authority_id: s.root_authority_id.clone(),
        })
    }

    /// Resolve a session id to its live, non-revoked verified identity (Ring 0 authority).
    /// This is the only identity source the Ring 1 anomaly sentinel may key on.
    pub fn resolve_verified_session_identity(
        &self,
        session_id: &str,
    ) -> Option<VerifiedSessionIdentity> {
        if session_id.is_empty() || self.fail_closed_detail().is_some() {
            return None;
        }
        let sessions = self.lock_or_recover(&self.sessions);
        let s = sessions.get(session_id)?;
        if s.revoked || s.tier.level() > s.role.max_tier().level() {
            return None;
        }
        Some(VerifiedSessionIdentity {
            session_id: s.session_id.clone(),
            actor_id: s.actor_id.clone(),
            role: s.role,
            tier: s.tier,
            root_authority_id: s.root_authority_id.clone(),
        })
    }

    /// Resolve an actor name to its unique live session id, failing closed on
    /// unauthenticated/unknown/ambiguous names. Used for bus telemetry attribution only;
    /// authorization decisions always carry an explicit verified session id.
    pub fn unique_live_session_id_for_actor(&self, actor_id: &str) -> Option<String> {
        if actor_id.is_empty()
            || actor_id == "unauthenticated"
            || actor_id == "unknown"
            || self.fail_closed_detail().is_some()
        {
            return None;
        }
        let sessions = self.lock_or_recover(&self.sessions);
        let mut matches = sessions
            .values()
            .filter(|s| !s.revoked && s.actor_id == actor_id);
        let first = matches.next()?;
        if matches.next().is_some() {
            return None; // ambiguous identity: fail closed
        }
        Some(first.session_id.clone())
    }

    /// Look up the root authority lineage of a recorded session (for quorum independence).
    pub fn session_root_authority(&self, session_id: &str) -> Option<String> {
        let sessions = self.lock_or_recover(&self.sessions);
        sessions.get(session_id).map(|s| s.root_authority_id.clone())
    }

    /// Resolve caller identity `(session_id, actor_id, role, tier)` for audit and ownership checks.
    /// Deny-by-default: missing/invalid/revoked tokens NEVER escalate to `HumanOperator`/`Tier3Commit`.
    pub fn resolve_actor(&self, session_token: Option<&str>) -> (String, String, ActorRole, RdeTier) {
        if self.fail_closed_detail().is_some() {
            return (
                String::new(),
                "unauthenticated".to_string(),
                ActorRole::ReadOnlyObserver,
                RdeTier::Tier0Observe,
            );
        }
        let Some(token) = session_token.filter(|t| !t.is_empty()) else {
            return (
                String::new(),
                "unauthenticated".to_string(),
                ActorRole::ReadOnlyObserver,
                RdeTier::Tier0Observe,
            );
        };
        let sid = {
            let idx = self.lock_or_recover(&self.token_index);
            idx.get(token).cloned()
        };
        let Some(sid) = sid else {
            return (
                String::new(),
                "unknown".to_string(),
                ActorRole::ReadOnlyObserver,
                RdeTier::Tier0Observe,
            );
        };
        let sessions = self.lock_or_recover(&self.sessions);
        if let Some(s) = sessions.get(&sid)
            && !s.revoked
        {
            return (sid, s.actor_id.clone(), s.role, s.tier);
        }
        (
            String::new(),
            "unknown".to_string(),
            ActorRole::ReadOnlyObserver,
            RdeTier::Tier0Observe,
        )
    }

    /// Dynamic minimum-tier gate for parameterized RPCs (e.g. `cicd_run_start(deploy=true)` or cross-actor `surface_kill`).
    pub fn enforce_min_tier(
        &self,
        session_token: Option<&str>,
        method: &str,
        required: RdeTier,
        reason: &str,
    ) -> Result<RdeTier, PolicyBlocked> {
        if let Some(reason) = self.fail_closed_detail() {
            return Err(PolicyBlocked {
                session_id: String::new(),
                actor_id: "broker-failed-closed".into(),
                tier: RdeTier::Tier0Observe,
                method: method.to_string(),
                required_tier: required,
                detail: reason,
            });
        }
        let (sid, actor, role, tier) = self.resolve_actor(session_token);
        if !tier.at_least(required) || tier.level() > role.max_tier().level() {
            let detail = format!(
                "actor '{actor}' ({}) denied '{method}' ({reason}; requires {})",
                tier.as_str(),
                required.as_str()
            );
            let _ = self.record(&sid, &actor, role, tier, method, AuditDecision::PolicyBlocked, &detail);
            return Err(PolicyBlocked {
                session_id: sid,
                actor_id: actor,
                tier,
                method: method.to_string(),
                required_tier: required,
                detail,
            });
        }
        Ok(tier)
    }

    /// Record a domain policy block (secret denylist, confinement escape, etc.) in the BLAKE3 audit chain.
    pub fn record_policy_blocked(&self, session_token: Option<&str>, method: &str, detail: &str) {
        if self.fail_closed_detail().is_some() {
            return;
        }
        let (sid, actor, role, tier) = self.resolve_actor(session_token);
        let _ = self.record(&sid, &actor, role, tier, method, AuditDecision::PolicyBlocked, detail);
    }

    /// Record a verified domain action receipt in the BLAKE3 audit chain.
    pub fn record_audit_event(&self, session_token: Option<&str>, method: &str, detail: &str) {
        let (sid, actor, role, tier) = self.resolve_actor(session_token);
        let _ = self.record(&sid, &actor, role, tier, method, AuditDecision::Allow, detail);
    }

    pub fn audit_log(&self, limit: usize) -> Vec<AuditEvent> {
        let capped = limit.min(AUDIT_RING_CAPACITY);
        let ring = self.lock_or_recover(&self.audit);
        let n = ring.len();
        let start = n.saturating_sub(capped);
        ring.iter().skip(start).cloned().collect()
    }

    pub fn list_sessions(&self) -> Vec<ActorSession> { self.lock_or_recover(&self.sessions).values().cloned().collect() }
    pub fn active_sessions(&self) -> Vec<ActorSession> { self.lock_or_recover(&self.sessions).values().filter(|s| !s.revoked).cloned().collect() }
    pub fn policy_blocked_total(&self) -> u64 { self.policy_blocked_total.load(Ordering::Acquire) }
    pub fn seq(&self) -> u64 { self.seq.load(Ordering::Acquire) }

    /// Consistent `(sequence, head hash)` pair for checkpointing.
    ///
    /// The `prev_hash` lock is taken before reading `seq`. `record()` increments
    /// `seq` only after acquiring that lock and publishes the new head before
    /// releasing it, so a concurrent record is either fully reflected in both
    /// values or in neither.
    pub fn audit_head(&self) -> (u64, String) {
        let head = self.lock_or_recover(&self.prev_hash);
        let seq = self.seq.load(Ordering::Acquire);
        (seq, head.clone())
    }

    fn valid_link(&self, ev: &AuditEvent, expected_seq: u64, prev: &str) -> bool {
        ev.seq == expected_seq && ev.prev_hash == prev
            && Self::compute_entry_hash(
                &self.audit_mac_key, prev, ev.seq, &ev.session_id, &ev.actor_id,
                ev.role, ev.tier, &ev.method, ev.decision, &ev.detail, ev.epoch_ms,
            ) == ev.entry_hash
    }

    pub fn audit_snapshot(&self) -> AuditSnapshot {
        let ring = self.lock_or_recover(&self.audit);
        let head = self.lock_or_recover(&self.prev_hash);
        let anchor = self.lock_or_recover(&self.evicted_anchor_hash);
        let seq = self.seq.load(Ordering::Acquire);
        let evicted_seq = self.evicted_seq.load(Ordering::Acquire);
        let verified = if let Some(first) = ring.front() {
            if first.seq != evicted_seq.saturating_add(1) || first.prev_hash != *anchor {
                false
            } else {
                let mut prev = anchor.as_str();
                let mut expected = first.seq;
                let mut ok = true;
                for ev in ring.iter() {
                    if !self.valid_link(ev, expected, prev) {
                        ok = false;
                        break;
                    }
                    prev = &ev.entry_hash;
                    expected = match expected.checked_add(1) { Some(n) => n, None => { ok = false; break; } };
                }
                ok && prev == *head && expected.saturating_sub(1) == seq
            }
        } else {
            seq == 0 && evicted_seq == 0 && *head == "0".repeat(64)
        };
        let sink = self.lock_or_recover(&self.audit_sink);
        let persisted = sink.as_ref().is_some_and(|s| {
            // Same inode and exact appended byte count; this is not an fsync or an off-host backup.
            let (Ok(path), Ok(fd)) = (fs::symlink_metadata(&s.path), s.file.metadata()) else { return false };
            let euid = unsafe { libc::geteuid() };
            path.is_file() && path.uid() == euid && path.nlink() == 1
                && fd.is_file() && fd.uid() == euid && fd.nlink() == 1
                && path.dev() == fd.dev() && path.ino() == fd.ino() && fd.len() == s.bytes
        });
        AuditSnapshot { records: seq, head: head.clone(), anchor: anchor.clone(),
            retained: ring.len(), verified, persisted }
    }

    /// Verify keyed BLAKE3-MAC audit chain integrity against both the evicted-frontier anchor
    /// and the current head hash/sequence. Detects silent truncation, dropped head/tail events,
    /// sequence gaps, and forged/rewritten entries.
    pub fn verify_audit_chain(&self) -> bool {
        let ring = self.lock_or_recover(&self.audit);
        let head_hash = self.lock_or_recover(&self.prev_hash);
        let evicted_anchor = self.lock_or_recover(&self.evicted_anchor_hash);
        let evicted_seq = self.evicted_seq.load(Ordering::Acquire);
        let current_seq = self.seq.load(Ordering::Acquire);

        let Some(first) = ring.front() else {
            return current_seq == 0 && evicted_seq == 0 && *head_hash == "0".repeat(64);
        };
        if first.seq != evicted_seq.saturating_add(1) {
            return false;
        }
        if first.prev_hash != *evicted_anchor {
            return false;
        }
        let mut prev = evicted_anchor.clone();
        let mut expected_seq = evicted_seq.saturating_add(1);
        for ev in ring.iter() {
            if ev.seq != expected_seq || ev.prev_hash != prev {
                return false;
            }
            let expect = Self::compute_entry_hash(
                &self.audit_mac_key,
                &prev,
                ev.seq,
                &ev.session_id,
                &ev.actor_id,
                ev.role,
                ev.tier,
                &ev.method,
                ev.decision,
                &ev.detail,
                ev.epoch_ms,
            );
            if expect != ev.entry_hash {
                return false;
            }
            prev = ev.entry_hash.clone();
            expected_seq = expected_seq.saturating_add(1);
        }
        prev == *head_hash && expected_seq.saturating_sub(1) == current_seq
    }

    /// Test-only helper to tamper with a retained audit event and prove chain integrity detection.
    pub fn tamper_audit_event_for_test(&self, idx: usize, fake_detail: &str) -> bool {
        let mut ring = self.lock_or_recover(&self.audit);
        if let Some(ev) = ring.get_mut(idx) {
            ev.detail = fake_detail.to_string();
            true
        } else {
            false
        }
    }

    /// Test-only helper to simulate unauthorized ring truncation and prove anchor verification catches it.
    pub fn truncate_audit_front_for_test(&self, count: usize) -> usize {
        let mut ring = self.lock_or_recover(&self.audit);
        let mut removed = 0;
        for _ in 0..count {
            if ring.pop_front().is_some() {
                removed += 1;
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_contain_nonhuman_session_revalidates_verified_identity() {
        ensure_test_rbac_state_dir();
        let broker = RbacBroker::new();
        let victim = broker
            .open_session("victim", "NmiWorker", 1, "victim-t1", false)
            .expect("victim session");
        let caller = broker
            .open_session("caller", "NmiWorker", 1, "caller-t1", false)
            .expect("caller session");

        // Containment is keyed strictly on the verified session id handed in.
        let contained = broker.contain_nonhuman_session(&caller.session_id, "burst");
        assert_eq!(
            contained.as_ref().map(|(sid, _)| sid.as_str()),
            Some(caller.session_id.as_str())
        );
        let victim_rec = broker
            .list_sessions()
            .into_iter()
            .find(|s| s.session_id == victim.session_id)
            .expect("victim session recorded");
        assert!(
            !victim_rec.revoked,
            "a sibling actor's session must never be revoked by session-keyed containment"
        );

        // The anchor is revalidated: an already-revoked session cannot drive containment again.
        assert!(broker.contain_nonhuman_session(&caller.session_id, "burst").is_none());

        // HumanOperator and Tier 2 sessions are immune by role/tier, never by actor name.
        let human = broker
            .open_session("human-m", "HumanOperator", 3, "human", false)
            .expect("human session");
        let verifier = broker
            .open_session("verifier", "VerifierNode", 2, "verifier", false)
            .expect("verifier session");
        assert!(broker.contain_nonhuman_session(&human.session_id, "burst").is_none());
        assert!(broker.contain_nonhuman_session(&verifier.session_id, "burst").is_none());
    }

    #[test]
    fn root_bootstrap_session_cannot_be_revoked() {
        ensure_test_rbac_state_dir();
        let broker = RbacBroker::new();
        let root = broker
            .list_sessions()
            .into_iter()
            .find(|s| s.session_id == ROOT_SESSION_ID)
            .expect("root session seeded");
        assert!(!root.revoked);

        assert_eq!(broker.revoke_session(ROOT_SESSION_ID), (false, None));
        let after = broker
            .list_sessions()
            .into_iter()
            .find(|s| s.session_id == ROOT_SESSION_ID)
            .expect("root session still present");
        assert!(!after.revoked, "root authority must survive a revoke attempt");

        // A normal spawned session still revokes cleanly.
        let spawned = broker
            .open_session("worker", "NmiWorker", 1, "worker-t1", false)
            .expect("spawn worker");
        assert_eq!(broker.revoke_session(&spawned.session_id), (true, None));
        let rec = broker
            .list_sessions()
            .into_iter()
            .find(|s| s.session_id == spawned.session_id)
            .expect("worker still listed");
        assert!(rec.revoked);
    }

    #[test]
    fn concurrent_audit_records_journal_strictly_in_seq_order() {
        use std::io::BufRead;

        ensure_test_rbac_state_dir();
        let broker = std::sync::Arc::new(RbacBroker::new());
        let path = crate::maia_ir::sealed::scratch().join("audit-order.jsonl");
        broker.provision_audit_log_path(&path).expect("provision audit journal");
        broker.attach_audit_log_path(&path).expect("attach audit sink");

        let mut handles = Vec::new();
        for t in 0..8 {
            let b = broker.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..100 {
                    b.record_audit_event(None, "unit_test", &format!("t{t}-i{i}"));
                }
            }));
        }
        for h in handles {
            h.join().expect("record thread");
        }

        let file = std::fs::File::open(&path).expect("open journal");
        let mut seqs = Vec::new();
        let mut prev_hashes = Vec::new();
        let mut entry_hashes = Vec::new();
        for line in std::io::BufReader::new(file).lines() {
            let line = line.expect("read journal line");
            let seq = line
                .split("\"seq\":")
                .nth(1)
                .and_then(|s| s.split(',').next())
                .and_then(|s| s.parse::<u64>().ok())
                .expect("seq field");
            let prev = line
                .split("\"prev_hash\":\"")
                .nth(1)
                .and_then(|s| s.split('"').next())
                .expect("prev_hash field")
                .to_string();
            let hash = line
                .split("\"entry_hash\":\"")
                .nth(1)
                .and_then(|s| s.split('"').next())
                .expect("entry_hash field")
                .to_string();
            seqs.push(seq);
            prev_hashes.push(prev);
            entry_hashes.push(hash);
        }
        let _ = std::fs::remove_file(&path);
        let mut anchor = path.as_os_str().to_os_string();
        anchor.push(".anchor");
        let _ = std::fs::remove_file(PathBuf::from(anchor));

        assert_eq!(seqs.len(), 800, "every record must reach the journal");
        for (i, w) in seqs.windows(2).enumerate() {
            assert_eq!(
                w[1],
                w[0] + 1,
                "journal order broken at line {i}: seq {} followed by {}",
                w[0],
                w[1]
            );
        }
        for (i, prev) in prev_hashes.iter().enumerate().skip(1) {
            assert_eq!(prev, &entry_hashes[i - 1], "journal chain broken at line {i}");
        }
        assert!(
            broker.verify_audit_chain(),
            "in-memory chain must remain valid under concurrent recording"
        );
    }

    #[test]
    fn audit_attachment_replays_whole_chain_and_detects_external_change() {
        ensure_test_rbac_state_dir();
        let path = crate::maia_ir::sealed::scratch().join("audit.jsonl");
        let first = RbacBroker::new();
        first.provision_audit_log_path(&path).unwrap();
        first.attach_audit_log_path(&path).unwrap();
        for i in 0..3 {
            first.record_audit_event(None, "unit_test", &format!("fixture-{i}"));
        }
        let before = first.audit_snapshot();
        assert!(before.verified);
        assert!(before.persisted);
        assert_eq!((before.records, before.retained), (3, 3));
        drop(first);

        let reopened = RbacBroker::new();
        reopened.attach_audit_log_path(&path).unwrap();
        let replayed = reopened.audit_snapshot();
        assert_eq!(replayed.records, 3);
        assert_eq!(replayed.head, before.head);
        assert!(replayed.verified, "replay must validate keyed links, not just the last line");
        reopened.record_audit_event(None, "unit_test", "after-reopen");
        assert_eq!(reopened.seq(), 4);

        // External mutation between writes is observable as a persistence mismatch.
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend_from_slice(b"unexpected suffix\n");
        fs::write(&path, bytes).unwrap();
        let after_change = reopened.audit_snapshot();
        assert!(after_change.verified, "memory chain itself is still valid");
        assert!(!after_change.persisted, "changed journal must not report attached/readable parity");
    }

    #[test]
    fn audit_attachment_rejects_middle_edit_and_missing_head() {
        ensure_test_rbac_state_dir();
        let base = crate::maia_ir::sealed::scratch();
        let good = base.join("good.jsonl");
        let broker = RbacBroker::new();
        broker.provision_audit_log_path(&good).unwrap();
        broker.attach_audit_log_path(&good).unwrap();
        for i in 0..3 {
            broker.record_audit_event(None, "unit_test", &format!("fixture-{i}"));
        }
        drop(broker);
        let original = fs::read_to_string(&good).unwrap();
        fs::write(&good, original.replacen("fixture-1", "fixture-X", 1)).unwrap();
        assert!(RbacBroker::new().attach_audit_log_path(&good).is_err());

        fs::write(&good, original.lines().skip(1).collect::<Vec<_>>().join("\n") + "\n").unwrap();
        assert!(RbacBroker::new().attach_audit_log_path(&good).is_err());

        // Restore the genuine chain and witness: attach succeeds again.
        fs::write(&good, original).unwrap();
        let reopened = RbacBroker::new();
        reopened.attach_audit_log_path(&good).unwrap();
        assert_eq!(reopened.seq(), 3);
        drop(reopened);
    }

    #[test]
    fn audit_snapshot_marks_fifo_window_and_anchor() {
        ensure_test_rbac_state_dir();
        let broker = RbacBroker::new();
        for i in 0..=AUDIT_RING_CAPACITY {
            broker.record_audit_event(None, "unit_test", &format!("fifo-{i}"));
        }
        let snap = broker.audit_snapshot();
        assert_eq!(snap.records, AUDIT_RING_CAPACITY as u64 + 1);
        assert_eq!(snap.retained, AUDIT_RING_CAPACITY);
        assert_ne!(snap.anchor, "0".repeat(64));
        assert!(snap.verified);
    }

    #[test]
    fn audit_head_is_anchorable_by_a_pq_checkpoint_receipt() {
        ensure_test_rbac_state_dir();
        let broker = RbacBroker::new();
        for i in 0..5 {
            broker.record_audit_event(None, "unit_test", &format!("checkpoint-{i}"));
        }
        assert!(broker.verify_audit_chain());

        let (seq, head) = broker.audit_head();
        assert_eq!(seq, 5);
        assert_eq!(head.len(), 64);
        assert_eq!(seq, broker.seq());

        let key = crate::pq::ReceiptKey::generate().expect("ML-DSA-65 key");
        let root = crate::pq::checkpoint_root(seq, &head);
        let receipt = key
            .sign("wright-audit-checkpoint-v1", &root)
            .expect("sign audit checkpoint");
        crate::pq::verify(key.public_pem(), &receipt).expect("verify audit checkpoint");

        // A receipt for a different head must not verify against this one.
        let other_root = crate::pq::checkpoint_root(seq, &"00".repeat(32));
        let mut forged = receipt.clone();
        forged.root = other_root;
        assert!(crate::pq::verify(key.public_pem(), &forged).is_err());
    }

    #[test]
    fn principals_db_rejects_symlink_hardlink_and_nonregular_without_following() {
        ensure_test_rbac_state_dir();
        use std::os::unix::fs::symlink;
        let base = crate::maia_ir::sealed::scratch();
        let outside = base.join("outside_target.db");
        let sentinel = b"OUTSIDE_SENTINEL";
        fs::write(&outside, sentinel).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o644)).unwrap();
        let link = base.join("principals.db");
        symlink(&outside, &link).unwrap();

        let broker = RbacBroker::new();
        assert!(matches!(
            broker.attach_principals_db(&link),
            Err(RbacError::PrincipalRegistryUnavailable(_))
        ));
        assert!(
            broker.enroll_principal("blocked", "VerifierNode", 2).is_err(),
            "failed principals attach must disable enrollment instead of memory-only ok:true"
        );
        assert!(broker.authenticate_principal("not-a-secret", "blocked").is_err());
        assert!(broker.list_principals().is_empty());
        assert_eq!(fs::read(&outside).unwrap(), sentinel);
        assert_eq!(
            fs::symlink_metadata(&outside).unwrap().permissions().mode() & 0o7777,
            0o644
        );

        // Hardlinked and directory paths are also non-regular/non-exclusive.
        let real_db = base.join("real_principals.db");
        let hard = base.join("hard_principals.db");
        RbacBroker::new().attach_principals_db_for_provisioning(&real_db).unwrap();
        fs::hard_link(&real_db, &hard).unwrap();
        assert!(RbacBroker::new().attach_principals_db(&hard).is_err());

        let dir = base.join("principals_dir");
        fs::create_dir(&dir).unwrap();
        assert!(RbacBroker::new().attach_principals_db(&dir).is_err());
    }

    #[test]
    fn attached_principals_db_tamper_or_deletion_fails_closed_at_runtime() {
        ensure_test_rbac_state_dir();
        use std::os::unix::fs::symlink;
        let base = crate::maia_ir::sealed::scratch();
        let db = base.join("principals.db");
        let broker = RbacBroker::new();
        broker.attach_principals_db_for_provisioning(&db).unwrap();
        let (info, secret) = broker.enroll_principal("alice", "VerifierNode", 2).unwrap();
        broker.authenticate_principal(&secret, "alice").unwrap();

        let outside = base.join("outside_target.db");
        fs::write(&outside, b"KEEP_OUTSIDE").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o644)).unwrap();
        fs::remove_file(&db).unwrap();
        symlink(&outside, &db).unwrap();

        assert!(broker.enroll_principal("bob", "VerifierNode", 2).is_err());
        assert!(broker.authenticate_principal(&secret, "alice").is_err());
        assert!(broker.revoke_principal(&info.principal_id, "test").is_err());
        assert!(broker.list_principals().is_empty());
        assert_eq!(fs::read(&outside).unwrap(), b"KEEP_OUTSIDE");
        assert_eq!(
            fs::symlink_metadata(&outside).unwrap().permissions().mode() & 0o7777,
            0o644
        );

        // A deleted store after a successful attach is never re-created by runtime enrollment.
        let base2 = crate::maia_ir::sealed::scratch();
        let db2 = base2.join("principals.db");
        let broker2 = RbacBroker::new();
        broker2.attach_principals_db_for_provisioning(&db2).unwrap();
        fs::remove_file(&db2).unwrap();
        assert!(broker2.enroll_principal("carol", "VerifierNode", 2).is_err());
        assert!(!db2.exists(), "runtime enroll must not silently re-genesis a deleted principals.db");
    }

    #[test]
    fn audit_attach_requires_provisioned_log_locks_exclusively_and_rejects_truncation_or_deletion() {
        ensure_test_rbac_state_dir();
        let base = crate::maia_ir::sealed::scratch();
        let path = base.join("audit.jsonl");
        let broker = RbacBroker::new();

        // Missing audit journal is never auto-created by runtime attach.
        assert!(broker.attach_audit_log_path(&path).is_err());
        assert!(!path.exists(), "attach must not create a missing audit journal");

        broker.provision_audit_log_path(&path).unwrap();
        assert!(broker.provision_audit_log_path(&path).is_err(), "provision must never overwrite");
        broker.attach_audit_log_path(&path).unwrap();

        // Exclusive non-blocking flock is held for the sink lifetime.
        let second = RbacBroker::new();
        assert!(second.attach_audit_log_path(&path).is_err());

        for i in 0..3 {
            broker.record_audit_event(None, "unit_test", &format!("ev-{i}"));
        }
        assert!(broker.verify_audit_chain());
        drop(broker);
        drop(second);

        let reopen = RbacBroker::new();
        reopen.attach_audit_log_path(&path).unwrap();
        assert_eq!(reopen.seq(), 3);
        drop(reopen);

        let original = fs::read_to_string(&path).unwrap();
        let truncated: Vec<&str> = original.lines().collect::<Vec<_>>();
        let tail_removed = truncated[..truncated.len() - 1].join("\n") + "\n";
        fs::write(&path, tail_removed).unwrap();
        assert!(
            RbacBroker::new().attach_audit_log_path(&path).is_err(),
            "tail-truncated journal must be rejected by the anchored head witness"
        );

        fs::remove_file(&path).unwrap();
        assert!(RbacBroker::new().attach_audit_log_path(&path).is_err());
        assert!(!path.exists(), "deleted audit journal must not be re-created");

        fs::write(&path, &original).unwrap();
        let witness = base.join("audit.jsonl.anchor");
        fs::remove_file(&witness).unwrap();
        assert!(
            RbacBroker::new().attach_audit_log_path(&path).is_err(),
            "missing head witness must fail closed"
        );
    }

    #[test]
    fn audit_append_failure_poisons_broker_and_rolls_back_bytes() {
        ensure_test_rbac_state_dir();
        let base = crate::maia_ir::sealed::scratch();
        let path = base.join("audit.jsonl");
        let broker = RbacBroker::new();
        broker.provision_audit_log_path(&path).unwrap();
        broker.attach_audit_log_path(&path).unwrap();
        let ops = broker
            .open_session("audit-op", "HumanOperator", 3, "audit", false)
            .unwrap();
        assert!(broker.check(Some(&ops.session_token), "ping").is_ok());

        let before_len = fs::metadata(&path).unwrap().len();
        broker.inject_audit_efbig.store(true, Ordering::SeqCst);
        assert!(broker.check(Some(&ops.session_token), "git_stage_file").is_err());
        assert!(broker.audit_persistence_error().is_some());
        assert_eq!(fs::metadata(&path).unwrap().len(), before_len);
        assert!(
            broker.check(Some(&ops.session_token), "ping").is_err(),
            "poisoned broker must deny all authority operations"
        );
        assert!(broker.open_session("x", "NmiWorker", 1, "x", false).is_err());
        assert!(broker.authenticate_principal("secret", "x").is_err());

        // Witness persistence failure must roll back the journal bytes as well.
        let base2 = crate::maia_ir::sealed::scratch();
        let path2 = base2.join("audit.jsonl");
        let broker2 = RbacBroker::new();
        broker2.provision_audit_log_path(&path2).unwrap();
        broker2.attach_audit_log_path(&path2).unwrap();
        let ops2 = broker2
            .open_session("audit-op2", "HumanOperator", 3, "audit2", false)
            .unwrap();
        let before_bytes = fs::read(&path2).unwrap();
        let witness2 = base2.join("audit.jsonl.anchor");
        fs::remove_file(&witness2).unwrap();
        fs::create_dir(&witness2).unwrap();
        assert!(broker2.check(Some(&ops2.session_token), "git_stage_file").is_err());
        assert!(broker2.audit_persistence_error().is_some());
        assert_eq!(
            fs::read(&path2).unwrap(),
            before_bytes,
            "failed witness persistence must truncate back to the prior journal length"
        );
    }

    #[test]
    fn principals_anchor_rejects_offline_row_role_key_tier_anchor_and_ceiling_tamper() {
        ensure_test_rbac_state_dir();
        let base = crate::maia_ir::sealed::scratch();
        let db = base.join("principals.db");
        let anchor = base.join("principals.db.anchor");
        let broker = RbacBroker::new();
        broker.attach_principals_db_for_provisioning(&db).unwrap();
        let (info, secret) = broker.enroll_principal("alice", "VerifierNode", 2).unwrap();
        broker.authenticate_principal(&secret, "alice").unwrap();
        drop(broker);
        {
            let conn = Connection::open(&db).unwrap();
            let _: (i64, i64, i64) = conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .unwrap();
        }
        for suffix in ["-wal", "-shm"] {
            let _ = fs::remove_file(base.join(format!("principals.db{suffix}")));
        }
        let orig_db = fs::read(&db).unwrap();
        let orig_anchor = fs::read(&anchor).unwrap();
        let reset = || {
            for suffix in ["-wal", "-shm"] {
                let _ = fs::remove_file(base.join(format!("principals.db{suffix}")));
            }
            fs::write(&db, &orig_db).unwrap();
            fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(&anchor, &orig_anchor).unwrap();
            fs::set_permissions(&anchor, fs::Permissions::from_mode(0o600)).unwrap();
        };

        // Offline row tamper (actor) -> row MAC / anchor mismatch.
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute(
                "UPDATE enrolled_principals SET actor_id = 'mallory' WHERE principal_id = ?1",
                params![info.principal_id],
            )
            .unwrap();
        }
        assert!(RbacBroker::new().attach_principals_db(&db).is_err());
        reset();

        // Offline role escalation -> rejected.
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute(
                "UPDATE enrolled_principals SET role = 'HumanOperator', tier = 3 WHERE principal_id = ?1",
                params![info.principal_id],
            )
            .unwrap();
        }
        assert!(RbacBroker::new().attach_principals_db(&db).is_err());
        reset();

        // Offline signing-key replacement -> rejected.
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute(
                "UPDATE enrolled_principals SET signing_key_hex = ?1 WHERE principal_id = ?2",
                params![hex_encode_32(&[7u8; 32]), info.principal_id],
            )
            .unwrap();
        }
        assert!(RbacBroker::new().attach_principals_db(&db).is_err());
        reset();

        // Offline tier tamper -> rejected.
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute(
                "UPDATE enrolled_principals SET tier = 0 WHERE principal_id = ?1",
                params![info.principal_id],
            )
            .unwrap();
        }
        assert!(RbacBroker::new().attach_principals_db(&db).is_err());
        reset();

        // Offline row deletion -> anchor row_count/head mismatch.
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute("DELETE FROM enrolled_principals", []).unwrap();
        }
        assert!(RbacBroker::new().attach_principals_db(&db).is_err());
        reset();

        // Missing anchor -> fail closed.
        fs::remove_file(&anchor).unwrap();
        assert!(RbacBroker::new().attach_principals_db(&db).is_err());
        reset();

        // Tampered anchor bytes -> MAC mismatch.
        let mut tampered_anchor = orig_anchor.clone();
        let pos = tampered_anchor.iter().position(|&b| b == b'1').unwrap_or(0);
        tampered_anchor[pos] ^= 0x01;
        fs::write(&anchor, &tampered_anchor).unwrap();
        assert!(RbacBroker::new().attach_principals_db(&db).is_err());
        reset();

        // Role-tier ceiling is enforced at hydration even if an attacker could
        // produce a internally valid row MAC/anchor (e.g. compromised writer key).
        let probe = RbacBroker::new();
        let key = probe.audit_mac_key;
        let bind = fs::canonicalize(&db).unwrap().as_os_str().as_bytes().to_vec();
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute(
                "UPDATE enrolled_principals SET role = 'ReadOnlyObserver', tier = 3 WHERE principal_id = ?1",
                params![info.principal_id],
            )
            .unwrap();
            let store_id: String = conn
                .query_row(
                    "SELECT value FROM principals_meta WHERE key = 'store_id'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let mut rows = load_principals_rows(&conn).unwrap();
            let (row_count, head) =
                rewrite_principals_row_macs(&conn, &key, &bind, &store_id, &mut rows).unwrap();
            drop(conn);
            let old_anchor = parse_principals_anchor(&orig_anchor, &key, &bind).unwrap();
            let new_anchor = PrincipalsAnchor {
                store_id,
                row_count,
                head,
                epoch: old_anchor.epoch + 1,
            };
            let raw = encode_principals_anchor(&key, &bind, &new_anchor);
            let parent = File::open(&base).unwrap();
            atomic_write_atomic_child(&parent, "principals.db.anchor", raw.as_bytes()).unwrap();
        }
        let res = RbacBroker::new().attach_principals_db(&db);
        assert!(
            res.is_err(),
            "hydration must reject a role/tier ceiling violation even with a recomputed MAC"
        );
        reset();
    }

    #[test]
    fn principals_anchor_rollback_is_rejected_live_and_moved_store_fails_path_binding() {
        ensure_test_rbac_state_dir();
        let base = crate::maia_ir::sealed::scratch();
        let db = base.join("principals.db");
        let anchor = base.join("principals.db.anchor");
        let broker = RbacBroker::new();
        broker.attach_principals_db_for_provisioning(&db).unwrap();
        broker.enroll_principal("alice", "VerifierNode", 2).unwrap();
        {
            let conn = Connection::open(&db).unwrap();
            let _: (i64, i64, i64) = conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .unwrap();
        }
        for suffix in ["-wal", "-shm"] {
            let _ = fs::remove_file(base.join(format!("principals.db{suffix}")));
        }
        let old_db = fs::read(&db).unwrap();
        let old_anchor = fs::read(&anchor).unwrap();
        broker.enroll_principal("bob", "VerifierNode", 2).unwrap();
        for suffix in ["-wal", "-shm"] {
            let _ = fs::remove_file(base.join(format!("principals.db{suffix}")));
        }
        // Roll the live store back to the earlier (validly MAC'd) snapshot.
        fs::write(&db, &old_db).unwrap();
        fs::write(&anchor, &old_anchor).unwrap();
        assert!(
            broker.attach_principals_db(&db).is_err(),
            "anchor epoch/head rollback must be rejected while the process is live"
        );

        // Copying a valid store to another path breaks the path-bound anchor MAC.
        let base2 = crate::maia_ir::sealed::scratch();
        let db2 = base2.join("principals.db");
        let anchor2 = base2.join("principals.db.anchor");
        fs::write(&db2, &old_db).unwrap();
        fs::write(&anchor2, &old_anchor).unwrap();
        fs::set_permissions(&db2, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&anchor2, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(RbacBroker::new().attach_principals_db(&db2).is_err());
    }

    #[test]
    fn broker_failed_closed_state_denies_authority_and_runtime_never_creates_principals_db() {
        ensure_test_rbac_state_dir();
        let base = crate::maia_ir::sealed::scratch();
        let missing = base.join("missing_principals.db");
        let broker = RbacBroker::new();
        assert!(broker.attach_principals_db(&missing).is_err());
        assert!(!missing.exists(), "runtime attach must never create principals.db");
        assert!(!base.join("missing_principals.db.anchor").exists());
        assert!(broker.enroll_principal("x", "NmiWorker", 1).is_err());

        let poisoned = RbacBroker::failed_closed_for_test("machine anchor trust root unavailable");
        assert!(poisoned.init_error().is_some());
        assert_eq!(poisoned.bootstrap_operator_token(), "");
        assert!(poisoned.check(None, "ping").is_err());
        assert!(poisoned.open_session("x", "NmiWorker", 1, "x", false).is_err());
        assert!(poisoned.authenticate_principal("secret", "x").is_err());
        assert!(
            poisoned
                .open_session_authorized(None, "x", "NmiWorker", 1, "x", false)
                .is_err()
        );
    }

    #[test]
    fn cold_rollback_of_principals_db_and_anchor_fails_closed_via_external_witness() {
        ensure_test_rbac_state_dir();
        let base = crate::maia_ir::sealed::scratch();
        let db = base.join("principals.db");
        let anchor = base.join("principals.db.anchor");
        let checkpoint = |path: &Path| {
            let conn = Connection::open(path).unwrap();
            let _: (i64, i64, i64) = conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .unwrap();
        };
        let remove_sidecars = || {
            for suffix in ["-wal", "-shm"] {
                let _ = fs::remove_file(base.join(format!("principals.db{suffix}")));
            }
        };

        let broker = RbacBroker::new();
        broker.attach_principals_db_for_provisioning(&db).unwrap();
        let (_alice, alice_secret) = broker.enroll_principal("alice", "VerifierNode", 2).unwrap();
        checkpoint(&db);
        remove_sidecars();
        let old_db = fs::read(&db).unwrap();
        let old_anchor = fs::read(&anchor).unwrap();
        broker.enroll_principal("bob", "VerifierNode", 2).unwrap();
        checkpoint(&db);
        remove_sidecars();
        let bind = fs::canonicalize(&db)
            .unwrap()
            .as_os_str()
            .as_bytes()
            .to_vec();
        let ext_name = external_witness_name("principals", &bind);
        let ext_path = rbac_state_dir().join(&ext_name);
        let ext_orig = fs::read(&ext_path).unwrap();
        drop(broker);
        remove_sidecars();

        // A valid current workspace pair attaches only when the external witness is intact.
        let current_db = fs::read(&db).unwrap();
        let current_anchor = fs::read(&anchor).unwrap();
        fs::remove_file(&ext_path).unwrap();
        assert!(
            RbacBroker::new().attach_principals_db(&db).is_err(),
            "missing external monotonic witness must fail closed"
        );
        fs::write(&ext_path, &ext_orig).unwrap();
        fs::set_permissions(&ext_path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut tampered_ext = ext_orig.clone();
        let pos = tampered_ext.iter().position(|&b| b != b'w').unwrap_or(0);
        tampered_ext[pos] ^= 0x01;
        fs::write(&ext_path, &tampered_ext).unwrap();
        assert!(
            RbacBroker::new().attach_principals_db(&db).is_err(),
            "tampered external monotonic witness must fail closed"
        );
        fs::write(&ext_path, &ext_orig).unwrap();
        fs::set_permissions(&ext_path, fs::Permissions::from_mode(0o600)).unwrap();
        {
            let ok = RbacBroker::new();
            assert_eq!(ok.attach_principals_db(&db).unwrap(), 2);
            assert!(ok.authenticate_principal(&alice_secret, "alice").is_ok());
        }

        // Cold workspace-only rollback: restore the older internally-valid db+anchor pair
        // while the external witness remains at the newer epoch/head; must fail closed.
        fs::write(&db, &old_db).unwrap();
        fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&anchor, &old_anchor).unwrap();
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            RbacBroker::new().attach_principals_db(&db).is_err(),
            "cold rollback of principals.db + anchor must be rejected by the external witness"
        );
        // Sanity: the newer pair still verifies after the rollback attempt.
        fs::write(&db, &current_db).unwrap();
        fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&anchor, &current_anchor).unwrap();
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            RbacBroker::new().attach_principals_db(&db).unwrap(),
            2
        );
    }

    #[test]
    fn cold_rollback_of_audit_journal_and_anchor_fails_closed_via_external_witness() {
        ensure_test_rbac_state_dir();
        let base = crate::maia_ir::sealed::scratch();
        let path = base.join("audit.jsonl");
        let witness_path = base.join("audit.jsonl.anchor");

        let first = RbacBroker::new();
        first.provision_audit_log_path(&path).unwrap();
        first.attach_audit_log_path(&path).unwrap();
        for i in 0..3 {
            first.record_audit_event(None, "unit_test", &format!("ev-{i}"));
        }
        drop(first);
        let old_journal = fs::read(&path).unwrap();
        let old_witness = fs::read(&witness_path).unwrap();

        let second = RbacBroker::new();
        second.attach_audit_log_path(&path).unwrap();
        second.record_audit_event(None, "unit_test", "ev-3");
        assert_eq!(second.seq(), 4);
        let current_journal = fs::read(&path).unwrap();
        let current_witness = fs::read(&witness_path).unwrap();
        let bind = fs::canonicalize(&path)
            .unwrap()
            .as_os_str()
            .as_bytes()
            .to_vec();
        let ext_name = external_witness_name("audit", &bind);
        let ext_path = rbac_state_dir().join(&ext_name);
        let ext_orig = fs::read(&ext_path).unwrap();
        drop(second);

        // Missing or tampered external witness fails closed even for the current pair.
        fs::remove_file(&ext_path).unwrap();
        assert!(
            RbacBroker::new().attach_audit_log_path(&path).is_err(),
            "missing external audit witness must fail closed"
        );
        fs::write(&ext_path, &ext_orig).unwrap();
        fs::set_permissions(&ext_path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut tampered_ext = ext_orig.clone();
        let pos = tampered_ext.iter().position(|&b| b != b'w').unwrap_or(0);
        tampered_ext[pos] ^= 0x01;
        fs::write(&ext_path, &tampered_ext).unwrap();
        assert!(
            RbacBroker::new().attach_audit_log_path(&path).is_err(),
            "tampered external audit witness must fail closed"
        );
        fs::write(&ext_path, &ext_orig).unwrap();
        fs::set_permissions(&ext_path, fs::Permissions::from_mode(0o600)).unwrap();
        {
            let ok = RbacBroker::new();
            ok.attach_audit_log_path(&path).unwrap();
            assert_eq!(ok.seq(), 4);
        }

        // Cold workspace-only rollback to the older valid journal+witness pair.
        fs::write(&path, &old_journal).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&witness_path, &old_witness).unwrap();
        fs::set_permissions(&witness_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            RbacBroker::new().attach_audit_log_path(&path).is_err(),
            "cold rollback of audit.jsonl + anchor must be rejected by the external witness"
        );
        // Sanity: the newer pair still verifies after the rollback attempt.
        fs::write(&path, &current_journal).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&witness_path, &current_witness).unwrap();
        fs::set_permissions(&witness_path, fs::Permissions::from_mode(0o600)).unwrap();
        let ok = RbacBroker::new();
        ok.attach_audit_log_path(&path).unwrap();
        assert_eq!(ok.seq(), 4);
    }

    #[test]
    fn enroll_principal_rejects_invalid_actor_id_before_store_writes() {
        ensure_test_rbac_state_dir();
        let base = crate::maia_ir::sealed::scratch();
        let db = base.join("principals.db");
        let anchor = base.join("principals.db.anchor");
        let broker = RbacBroker::new();
        broker.attach_principals_db_for_provisioning(&db).unwrap();
        {
            let conn = Connection::open(&db).unwrap();
            let _: (i64, i64, i64) = conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .unwrap();
        }
        for suffix in ["-wal", "-shm"] {
            let _ = fs::remove_file(base.join(format!("principals.db{suffix}")));
        }
        let orig_db = fs::read(&db).unwrap();
        let orig_anchor = fs::read(&anchor).unwrap();
        let bind = fs::canonicalize(&db)
            .unwrap()
            .as_os_str()
            .as_bytes()
            .to_vec();
        let ext_path = rbac_state_dir().join(external_witness_name("principals", &bind));
        let orig_ext = fs::read(&ext_path).unwrap();
        let long = "a".repeat(PRINCIPAL_ACTOR_ID_MAX_BYTES + 1);
        let invalid = vec![
            String::new(),
            " ".to_string(),
            "bad id".to_string(),
            "bad/id".to_string(),
            "bad\nid".to_string(),
            "bad\0id".to_string(),
            "bad|id".to_string(),
            "Mallory!".to_string(),
            long,
        ];
        for bad in &invalid {
            assert!(
                matches!(
                    broker.enroll_principal(bad.as_str(), "NmiWorker", 1),
                    Err(RbacError::InvalidActorId)
                ),
                "invalid actor_id must be rejected: {:?}",
                bad
            );
        }
        assert_eq!(fs::read(&db).unwrap(), orig_db);
        assert_eq!(fs::read(&anchor).unwrap(), orig_anchor);
        assert_eq!(fs::read(&ext_path).unwrap(), orig_ext);
        assert!(broker.list_principals().is_empty());
        assert_eq!(fs::read(&anchor).unwrap(), orig_anchor);

        let (_info, secret) = broker.enroll_principal("alice", "VerifierNode", 2).unwrap();
        drop(broker);
        let reopened = RbacBroker::new();
        assert_eq!(reopened.attach_principals_db(&db).unwrap(), 1);
        assert!(reopened.authenticate_principal(&secret, "alice").is_ok());
    }

    fn write_legacy_signed_journal(path: &Path) -> (u64, String) {
        let legacy = RbacBroker::new();
        assert!(legacy.init_error().is_none());
        for i in 0..3 {
            legacy.record_audit_event(None, "unit_test", &format!("legacy-{i}"));
        }
        let events = legacy.audit_log(16);
        assert_eq!(events.len(), 3);
        let mut content = String::new();
        for ev in &events {
            content.push_str(&ev.json_line());
        }
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        legacy.audit_head()
    }

    #[test]
    fn legacy_audit_log_migration_preserves_signed_chain_and_enables_attach() {
        ensure_test_rbac_state_dir();
        let base = crate::maia_ir::sealed::scratch();
        let path = base.join("legacy-audit.jsonl");
        let witness_path = base.join("legacy-audit.jsonl.anchor");
        let (seq, head) = write_legacy_signed_journal(&path);
        assert!(!witness_path.exists());

        assert!(
            RbacBroker::new().attach_audit_log_path(&path).is_err(),
            "ordinary attach must fail closed and never auto-migrate"
        );
        assert!(!witness_path.exists());

        let migrator = RbacBroker::new();
        migrator
            .migrate_legacy_audit_log_path(&path)
            .expect("migrate valid legacy chain");
        assert!(witness_path.exists());
        assert_eq!(
            fs::symlink_metadata(&witness_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
        let bind = fs::canonicalize(&path)
            .unwrap()
            .as_os_str()
            .as_bytes()
            .to_vec();
        let ext_path = rbac_state_dir().join(external_witness_name("audit", &bind));
        assert_eq!(
            fs::symlink_metadata(&ext_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
        drop(migrator);

        let attached = RbacBroker::new();
        attached
            .attach_audit_log_path(&path)
            .expect("attach migrated journal");
        let (attached_seq, attached_head) = attached.audit_head();
        assert_eq!(attached_seq, seq);
        assert_eq!(attached_head, head);
        assert!(attached.verify_audit_chain());
        assert!(attached.audit_snapshot().persisted);
        attached.record_audit_event(None, "unit_test", "after-migration");
        assert_eq!(attached.seq(), seq + 1);
    }

    #[test]
    fn legacy_audit_log_migration_refuses_existing_local_or_external_witness() {
        ensure_test_rbac_state_dir();
        let base = crate::maia_ir::sealed::scratch();
        let path = base.join("legacy-local-witness.jsonl");
        let witness_path = base.join("legacy-local-witness.jsonl.anchor");
        write_legacy_signed_journal(&path);
        let sentinel = b"SENTINEL-LOCAL-ANCHOR\n";
        fs::write(&witness_path, sentinel).unwrap();
        fs::set_permissions(&witness_path, fs::Permissions::from_mode(0o600)).unwrap();
        let err = RbacBroker::new()
            .migrate_legacy_audit_log_path(&path)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&witness_path).unwrap(), sentinel);

        let base2 = crate::maia_ir::sealed::scratch();
        let path2 = base2.join("legacy-external-witness.jsonl");
        write_legacy_signed_journal(&path2);
        let bind2 = fs::canonicalize(&path2)
            .unwrap()
            .as_os_str()
            .as_bytes()
            .to_vec();
        let state_dir = rbac_state_dir();
        fs::create_dir_all(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let ext_path = state_dir.join(external_witness_name("audit", &bind2));
        let ext_sentinel = b"SENTINEL-EXTERNAL-WITNESS\n";
        fs::write(&ext_path, ext_sentinel).unwrap();
        fs::set_permissions(&ext_path, fs::Permissions::from_mode(0o600)).unwrap();
        let err = RbacBroker::new()
            .migrate_legacy_audit_log_path(&path2)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&ext_path).unwrap(), ext_sentinel);
        assert!(!base2.join("legacy-external-witness.jsonl.anchor").exists());
    }

    #[test]
    fn legacy_audit_log_migration_refuses_tampered_or_corrupt_chain() {
        ensure_test_rbac_state_dir();
        let base = crate::maia_ir::sealed::scratch();
        let path = base.join("legacy-tampered.jsonl");
        let witness_path = base.join("legacy-tampered.jsonl.anchor");
        write_legacy_signed_journal(&path);
        let original = fs::read_to_string(&path).unwrap();
        assert!(original.contains("legacy-1"));
        let tampered = original.replacen("legacy-1", "legacy-X", 1);
        fs::write(&path, &tampered).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let err = RbacBroker::new()
            .migrate_legacy_audit_log_path(&path)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(!witness_path.exists());

        let unterminated = original.strip_suffix('\n').unwrap();
        fs::write(&path, unterminated).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let err = RbacBroker::new()
            .migrate_legacy_audit_log_path(&path)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(!witness_path.exists());

        let dropped_head = original.lines().skip(1).collect::<Vec<_>>().join("\n") + "\n";
        fs::write(&path, dropped_head).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let err = RbacBroker::new()
            .migrate_legacy_audit_log_path(&path)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(!witness_path.exists());

        let mut corrupt = original;
        corrupt.push_str("{\"seq\":4}\n");
        fs::write(&path, corrupt).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let err = RbacBroker::new()
            .migrate_legacy_audit_log_path(&path)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(!witness_path.exists());
    }

    #[test]
    fn legacy_audit_log_migration_refuses_locked_active_writer() {
        ensure_test_rbac_state_dir();
        let base = crate::maia_ir::sealed::scratch();
        let path = base.join("legacy-locked.jsonl");
        let witness_path = base.join("legacy-locked.jsonl.anchor");
        write_legacy_signed_journal(&path);
        let active = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        acquire_exclusive_audit_lock(&active).unwrap();
        let err = RbacBroker::new()
            .migrate_legacy_audit_log_path(&path)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
        assert!(!witness_path.exists());
        drop(active);
        RbacBroker::new()
            .migrate_legacy_audit_log_path(&path)
            .expect("migration succeeds once exclusive lock is released");
        assert!(witness_path.exists());
    }

    #[test]
    fn legacy_audit_log_migration_refuses_missing_file() {
        ensure_test_rbac_state_dir();
        let base = crate::maia_ir::sealed::scratch();
        let path = base.join("missing-legacy.jsonl");
        let err = RbacBroker::new()
            .migrate_legacy_audit_log_path(&path)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        assert!(!path.exists());
        assert!(!base.join("missing-legacy.jsonl.anchor").exists());
    }
}
