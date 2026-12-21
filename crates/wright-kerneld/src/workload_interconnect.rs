//! Workload Interconnect with a replicated general ledger of load.
//!
//! Modelled on the Konektika interconnect and NII (Neural Interconnection and
//! Infrastructure System) principles:
//!
//! - dedicated typed load events separate from the RPC fast path, with
//!   bounded queues and atomic metrics;
//! - an append-only tamper-evident general ledger where every grant, queue
//!   and release carries a canonical BLAKE3 hash chained to the previous
//!   record (single O_APPEND JSONL write + fsync);
//! - no single point of failure: three independent replica controllers run
//!   as separate supervised child processes, each with its own journal
//!   directory, and commits require a 2-of-3 quorum.
//!
//! Lower Effort Profiles queue workload requests behind smaller budgets
//! instead of disabling features. The fast inline ping path never touches
//! this module.

use crate::vcs::{blake3_hash_parts, blake3_hex};
use crate::wire::{MsgValue, decode_frame, encode_frame};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const REPLICA_COUNT: usize = 3;
pub const QUORUM: usize = 2;
pub const LEDGER_SCHEMA: &str = "wright-workload-ledger-v1";
pub const GENESIS_HASH_DOMAIN: &[u8] = b"wright-workload-ledger-genesis-v1";
const MAX_LABEL_BYTES: usize = 128;
const MAX_TAIL_RECORDS: usize = 256;
const IPC_TIMEOUT_MS: i32 = 2000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkloadAction {
    Grant,
    Queue,
    Release,
    Timeout,
}

impl WorkloadAction {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Grant => "grant",
            Self::Queue => "queue",
            Self::Release => "release",
            Self::Timeout => "timeout",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "grant" => Some(Self::Grant),
            "queue" => Some(Self::Queue),
            "release" => Some(Self::Release),
            "timeout" => Some(Self::Timeout),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadRecord {
    pub seq: u64,
    pub lease_id: String,
    pub action: WorkloadAction,
    pub owner: String,
    pub class: String,
    pub bytes: u64,
    pub profile: String,
    pub priority: u32,
    pub timestamp_ms: u64,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Clone, Debug)]
pub struct LeaseGrant {
    pub lease_id: String,
    pub owner: String,
    pub class: String,
    pub bytes: u64,
    pub profile: String,
    pub queue_wait_ms: u64,
    pub seq: u64,
    pub entry_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkloadError {
    pub code: String,
    pub message: String,
}

impl WorkloadError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

#[derive(Clone, Debug)]
struct ActiveLease {
    lease_id: String,
    owner: String,
    class: String,
    bytes: u64,
    profile: String,
    priority: u32,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn genesis_hash() -> String {
    blake3_hex(GENESIS_HASH_DOMAIN)
}

fn valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_LABEL_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

fn ensure_label(s: &str, what: &str) -> Result<(), WorkloadError> {
    if !valid_label(s) {
        return Err(WorkloadError::new(
            "INVALID_ARGUMENT",
            format!(
                "{what} must be 1..={MAX_LABEL_BYTES} ascii alphanumeric or ._:/-, got invalid value"
            ),
        ));
    }
    Ok(())
}

impl LoadRecord {
    pub fn compute_hash(&self) -> String {
        let seq = self.seq.to_string();
        let bytes = self.bytes.to_string();
        let priority = self.priority.to_string();
        let timestamp = self.timestamp_ms.to_string();
        let parts: [&[u8]; 11] = [
            LEDGER_SCHEMA.as_bytes(),
            seq.as_bytes(),
            self.lease_id.as_bytes(),
            self.action.as_str().as_bytes(),
            self.owner.as_bytes(),
            self.class.as_bytes(),
            bytes.as_bytes(),
            self.profile.as_bytes(),
            priority.as_bytes(),
            timestamp.as_bytes(),
            self.prev_hash.as_bytes(),
        ];
        blake3_hex(&blake3_hash_parts(&parts))
    }

    fn with_hash(mut self) -> Self {
        self.entry_hash = self.compute_hash();
        self
    }

    fn to_json_line(&self) -> String {
        format!(
            "{{\"schema\":\"{}\",\"seq\":{},\"lease_id\":\"{}\",\"action\":\"{}\",\"owner\":\"{}\",\"class\":\"{}\",\"bytes\":{},\"profile\":\"{}\",\"priority\":{},\"timestamp_ms\":{},\"prev_hash\":\"{}\",\"entry_hash\":\"{}\"}}\n",
            LEDGER_SCHEMA,
            self.seq,
            self.lease_id,
            self.action.as_str(),
            self.owner,
            self.class,
            self.bytes,
            self.profile,
            self.priority,
            self.timestamp_ms,
            self.prev_hash,
            self.entry_hash
        )
    }

    fn from_json_line(line: &str) -> Result<Self, String> {
        let schema = json_str(line, "schema").ok_or_else(|| "missing schema".to_string())?;
        if schema != LEDGER_SCHEMA {
            return Err(format!("unsupported ledger schema '{schema}'"));
        }
        let record = Self {
            seq: json_u64(line, "seq").ok_or_else(|| "missing seq".to_string())?,
            lease_id: json_str(line, "lease_id").ok_or_else(|| "missing lease_id".to_string())?,
            action: WorkloadAction::parse(
                &json_str(line, "action").ok_or_else(|| "missing action".to_string())?,
            )
            .ok_or_else(|| "invalid action".to_string())?,
            owner: json_str(line, "owner").ok_or_else(|| "missing owner".to_string())?,
            class: json_str(line, "class").ok_or_else(|| "missing class".to_string())?,
            bytes: json_u64(line, "bytes").ok_or_else(|| "missing bytes".to_string())?,
            profile: json_str(line, "profile").ok_or_else(|| "missing profile".to_string())?,
            priority: json_u64(line, "priority")
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| "missing/invalid priority".to_string())?,
            timestamp_ms: json_u64(line, "timestamp_ms")
                .ok_or_else(|| "missing timestamp_ms".to_string())?,
            prev_hash: json_str(line, "prev_hash").ok_or_else(|| "missing prev_hash".to_string())?,
            entry_hash: json_str(line, "entry_hash")
                .ok_or_else(|| "missing entry_hash".to_string())?,
        };
        for (label, value) in [
            ("lease_id", record.lease_id.as_str()),
            ("owner", record.owner.as_str()),
            ("class", record.class.as_str()),
            ("profile", record.profile.as_str()),
        ] {
            if !valid_label(value) {
                return Err(format!("invalid {label} in ledger"));
            }
        }
        for (label, value) in [
            ("prev_hash", record.prev_hash.as_str()),
            ("entry_hash", record.entry_hash.as_str()),
        ] {
            if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("invalid {label}"));
            }
        }
        Ok(record)
    }
}

fn json_str(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = line.find(&pat)? + pat.len();
    let end = line[start..].find('"')? + start;
    Some(line[start..end].to_string())
}

fn json_u64(line: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest.find([',', '}']).unwrap_or(rest.len());
    rest[..end].parse().ok()
}

/// The replica-side ledger engine. It is used in-process for local/test
/// replicas and inside each independent child process for production.
#[derive(Debug)]
pub struct ReplicaLedger {
    replica_id: usize,
    journal: Option<PathBuf>,
    seq: u64,
    head_hash: String,
    entries: u64,
}

impl ReplicaLedger {
    pub fn new(replica_id: usize, journal: Option<PathBuf>) -> Result<Self, String> {
        let mut ledger = Self {
            replica_id,
            journal,
            seq: 0,
            head_hash: genesis_hash(),
            entries: 0,
        };
        if let Some(path) = ledger.journal.clone() {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("create workload ledger replica dir '{}': {e}", parent.display())
                })?;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
            if path.exists() {
                let (seq, head, entries) = verify_ledger_file(&path)?;
                ledger.seq = seq;
                ledger.head_hash = head;
                ledger.entries = entries;
            }
        }
        Ok(ledger)
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn head_hash(&self) -> &str {
        &self.head_hash
    }
    pub fn replica_id(&self) -> usize {
        self.replica_id
    }

    fn append_fields(
        &mut self,
        seq: u64,
        lease_id: &str,
        action: WorkloadAction,
        owner: &str,
        class: &str,
        bytes: u64,
        profile: &str,
        priority: u32,
        timestamp_ms: u64,
        prev_hash: &str,
    ) -> Result<LoadRecord, String> {
        for (label, value) in [
            ("lease_id", lease_id),
            ("owner", owner),
            ("class", class),
            ("profile", profile),
        ] {
            if !valid_label(value) {
                return Err(format!("replica {}/invalid {label}", self.replica_id));
            }
        }
        if seq != self.seq.saturating_add(1) {
            return Err(format!(
                "replica {}/seq mismatch: expected {}, got {seq}",
                self.replica_id,
                self.seq + 1
            ));
        }
        if prev_hash != self.head_hash {
            return Err(format!("replica {}/prev_hash mismatch", self.replica_id));
        }
        let record = LoadRecord {
            seq,
            lease_id: lease_id.to_string(),
            action,
            owner: owner.to_string(),
            class: class.to_string(),
            bytes,
            profile: profile.to_string(),
            priority,
            timestamp_ms,
            prev_hash: prev_hash.to_string(),
            entry_hash: String::new(),
        }
        .with_hash();
        if let Some(path) = &self.journal {
            append_ledger_line(path, &record)?;
        }
        self.seq = record.seq;
        self.head_hash = record.entry_hash.clone();
        self.entries = self.entries.saturating_add(1);
        Ok(record)
    }

    fn status_msg(&self) -> MsgValue {
        MsgValue::Map(vec![
            (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
            (
                MsgValue::Str("replica_id".into()),
                MsgValue::Uint(self.replica_id as u64),
            ),
            (MsgValue::Str("seq".into()), MsgValue::Uint(self.seq)),
            (
                MsgValue::Str("head_hash".into()),
                MsgValue::Str(self.head_hash.clone()),
            ),
            (
                MsgValue::Str("entries".into()),
                MsgValue::Uint(self.entries),
            ),
            (
                MsgValue::Str("journal".into()),
                MsgValue::Str(
                    self.journal
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                ),
            ),
        ])
    }
}

fn append_ledger_line(path: &Path, record: &LoadRecord) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing unsafe workload ledger path '{}'",
                path.display()
            ));
        }
    }
    let line = record.to_json_line();
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open workload ledger '{}': {e}", path.display()))?;
    file.write_all(line.as_bytes())
        .map_err(|e| format!("append workload ledger '{}': {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("sync workload ledger '{}': {e}", path.display()))?;
    Ok(())
}

fn verify_ledger_file(path: &Path) -> Result<(u64, String, u64), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("stat workload ledger '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "workload ledger '{}' is not a regular file",
            path.display()
        ));
    }
    let mut text = String::new();
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open workload ledger '{}': {e}", path.display()))?
        .read_to_string(&mut text)
        .map_err(|e| format!("read workload ledger '{}': {e}", path.display()))?;
    let mut seq = 0u64;
    let mut head = genesis_hash();
    let mut entries = 0u64;
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let rec = LoadRecord::from_json_line(line)
            .map_err(|e| format!("ledger line {} invalid: {e}", idx + 1))?;
        if rec.seq != seq + 1 || rec.prev_hash != head {
            return Err(format!("ledger chain break at line {}", idx + 1));
        }
        let expected = rec.compute_hash();
        if expected != rec.entry_hash {
            return Err(format!("ledger hash mismatch at line {}", idx + 1));
        }
        seq = rec.seq;
        head = rec.entry_hash;
        entries += 1;
    }
    Ok((seq, head, entries))
}

fn read_journal_records(path: &Path) -> Result<Vec<LoadRecord>, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("read workload ledger '{}': {e}", path.display()))?;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        out.push(LoadRecord::from_json_line(line)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// IPC framing (same length-prefixed MessagePack frames as the Wright wire)
// ---------------------------------------------------------------------------

fn read_exact_timeout(stream: &mut UnixStream, buf: &mut [u8], timeout_ms: i32) -> Result<(), String> {
    if timeout_ms > 0 {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(timeout_ms as u64)));
    } else {
        let _ = stream.set_read_timeout(None);
    }
    stream
        .read_exact(buf)
        .map_err(|e| format!("workload IPC read failed: {e}"))
}

fn ipc_write(stream: &mut UnixStream, msg: &MsgValue, timeout_ms: i32) -> Result<(), String> {
    if timeout_ms > 0 {
        let _ = stream.set_write_timeout(Some(Duration::from_millis(timeout_ms as u64)));
    } else {
        let _ = stream.set_write_timeout(None);
    }
    let framed = encode_frame(msg).map_err(|e| format!("workload IPC encode: {e}"))?;
    stream
        .write_all(&framed)
        .map_err(|e| format!("workload IPC write: {e}"))
}

fn ipc_read(stream: &mut UnixStream, timeout_ms: i32) -> Result<MsgValue, String> {
    let mut hdr = [0u8; 4];
    read_exact_timeout(stream, &mut hdr, timeout_ms)?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > 16 * 1024 * 1024 {
        return Err(format!("workload IPC invalid frame length {len}"));
    }
    let mut frame = vec![0u8; 4 + len];
    frame[..4].copy_from_slice(&hdr);
    read_exact_timeout(stream, &mut frame[4..], timeout_ms)?;
    decode_frame(&frame).map_err(|e| format!("workload IPC decode: {e}"))
}

fn ipc_roundtrip(
    stream: &mut UnixStream,
    req: &MsgValue,
    timeout_ms: i32,
) -> Result<MsgValue, String> {
    ipc_write(stream, req, timeout_ms)?;
    ipc_read(stream, timeout_ms)
}

fn map_get<'a>(m: &'a [(MsgValue, MsgValue)], key: &str) -> Option<&'a MsgValue> {
    m.iter().find_map(|(k, v)| match k {
        MsgValue::Str(s) if s == key => Some(v),
        _ => None,
    })
}
fn as_str(v: &MsgValue) -> Option<&str> {
    match v {
        MsgValue::Str(s) => Some(s),
        _ => None,
    }
}
fn as_u64(v: &MsgValue) -> Option<u64> {
    match v {
        MsgValue::Uint(u) => Some(*u),
        MsgValue::Int(i) if *i >= 0 => Some(*i as u64),
        _ => None,
    }
}
fn msg_bool(v: &MsgValue, key: &str) -> Option<bool> {
    let MsgValue::Map(m) = v else { return None };
    match map_get(m, key) {
        Some(MsgValue::Bool(b)) => Some(*b),
        _ => None,
    }
}
fn msg_u64(v: &MsgValue, key: &str) -> Option<u64> {
    let MsgValue::Map(m) = v else { return None };
    map_get(m, key).and_then(as_u64)
}
fn msg_str(v: &MsgValue, key: &str) -> Option<String> {
    let MsgValue::Map(m) = v else { return None };
    map_get(m, key).and_then(as_str).map(|s| s.to_string())
}

// ---------------------------------------------------------------------------
// Child replica process
// ---------------------------------------------------------------------------

fn close_inherited_fds_except(keep_fd: RawFd) {
    // SAFETY: close_range is a best-effort hygiene step before serving IPC.
    unsafe {
        let mut r1 = 0i64;
        if keep_fd > 3 {
            r1 = libc::syscall(436, 3u32, (keep_fd - 1) as u32, 0u32);
        }
        let r2 = libc::syscall(436, (keep_fd as u32).saturating_add(1), u32::MAX, 0u32);
        if r1 < 0 || r2 < 0 {
            let mut rl = libc::rlimit {
                rlim_cur: 4096,
                rlim_max: 4096,
            };
            let _ = libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl);
            let max_fd = (rl.rlim_cur.min(65536)) as RawFd;
            for fd in 3..max_fd {
                if fd != keep_fd {
                    libc::close(fd);
                }
            }
        }
    }
}

/// Entrypoint for `wright-kerneld --internal-workload-replica ...`.
pub fn run_internal_workload_replica(args: &[String]) -> i32 {
    let mut ipc_fd: RawFd = -1;
    let mut replica_id = 0usize;
    let mut journal: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--ipc-fd" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<RawFd>().ok()) {
                    ipc_fd = v;
                    i += 2;
                    continue;
                }
            }
            "--replica-id" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<usize>().ok()) {
                    replica_id = v;
                    i += 2;
                    continue;
                }
            }
            "--journal" => {
                if let Some(v) = args.get(i + 1) {
                    journal = Some(PathBuf::from(v));
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if ipc_fd < 0 || replica_id == 0 || journal.is_none() {
        return 2;
    }
    close_inherited_fds_except(ipc_fd);
    let mut ledger = match ReplicaLedger::new(replica_id, journal) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("workload replica {replica_id} failed to load journal: {e}");
            return 4;
        }
    };
    // SAFETY: `ipc_fd` was exclusively inherited over an AF_UNIX socketpair.
    let mut stream = unsafe { UnixStream::from_raw_fd(ipc_fd) };
    loop {
        let req = match ipc_read(&mut stream, -1) {
            Ok(v) => v,
            Err(_) => return 0,
        };
        let MsgValue::Map(ref m) = req else {
            let _ = ipc_write(&mut stream, &err_msg("INVALID_ARGUMENT", "map required"), IPC_TIMEOUT_MS);
            continue;
        };
        let op = map_get(m, "op").and_then(as_str).unwrap_or("");
        let resp = match op {
            "ping" | "status" => ledger.status_msg(),
            "append" => {
                let Some(seq) = map_get(m, "seq").and_then(as_u64) else {
                    let _ = ipc_write(&mut stream, &err_msg("INVALID_ARGUMENT", "missing seq"), IPC_TIMEOUT_MS);
                    continue;
                };
                let lease_id = map_get(m, "lease_id").and_then(as_str).unwrap_or("");
                let action = WorkloadAction::parse(
                    map_get(m, "action").and_then(as_str).unwrap_or(""),
                );
                let owner = map_get(m, "owner").and_then(as_str).unwrap_or("");
                let class = map_get(m, "class").and_then(as_str).unwrap_or("");
                let bytes = map_get(m, "bytes").and_then(as_u64).unwrap_or(0);
                let profile = map_get(m, "profile").and_then(as_str).unwrap_or("");
                let priority = map_get(m, "priority")
                    .and_then(as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0);
                let timestamp_ms = map_get(m, "timestamp_ms").and_then(as_u64).unwrap_or(0);
                let prev_hash = map_get(m, "prev_hash").and_then(as_str).unwrap_or("");
                match action {
                    None => err_msg("INVALID_ARGUMENT", "invalid action"),
                    Some(action) => match ledger.append_fields(
                        seq,
                        lease_id,
                        action,
                        owner,
                        class,
                        bytes,
                        profile,
                        priority,
                        timestamp_ms,
                        prev_hash,
                    ) {
                        Ok(rec) => MsgValue::Map(vec![
                            (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                            (
                                MsgValue::Str("replica_id".into()),
                                MsgValue::Uint(replica_id as u64),
                            ),
                            (MsgValue::Str("seq".into()), MsgValue::Uint(rec.seq)),
                            (
                                MsgValue::Str("entry_hash".into()),
                                MsgValue::Str(rec.entry_hash),
                            ),
                        ]),
                        Err(e) => err_msg("REPLICA_APPEND_FAILED", &e),
                    },
                }
            }
            "verify" => match ledger.journal.clone() {
                Some(path) if !path.exists() => MsgValue::Map(vec![
                    (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("chain_valid".into()), MsgValue::Bool(true)),
                    (MsgValue::Str("seq".into()), MsgValue::Uint(0)),
                    (MsgValue::Str("head_hash".into()), MsgValue::Str(genesis_hash())),
                    (MsgValue::Str("entries".into()), MsgValue::Uint(0)),
                ]),
                Some(path) => match verify_ledger_file(&path) {
                    Ok((seq, head, entries)) => MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("chain_valid".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("seq".into()), MsgValue::Uint(seq)),
                        (MsgValue::Str("head_hash".into()), MsgValue::Str(head)),
                        (MsgValue::Str("entries".into()), MsgValue::Uint(entries)),
                    ]),
                    Err(e) => MsgValue::Map(vec![
                        (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
                        (MsgValue::Str("chain_valid".into()), MsgValue::Bool(false)),
                        (MsgValue::Str("error".into()), MsgValue::Str(e)),
                    ]),
                },
                None => ledger.status_msg(),
            },
            _ => err_msg("UNKNOWN_OP", op),
        };
        if ipc_write(&mut stream, &resp, IPC_TIMEOUT_MS).is_err() {
            return 0;
        }
    }
}

fn err_msg(code: &str, message: &str) -> MsgValue {
    MsgValue::Map(vec![
        (MsgValue::Str("ok".into()), MsgValue::Bool(false)),
        (MsgValue::Str("code".into()), MsgValue::Str(code.into())),
        (MsgValue::Str("error".into()), MsgValue::Str(message.into())),
    ])
}

// ---------------------------------------------------------------------------
// Parent-side replica handles
// ---------------------------------------------------------------------------

struct ChildReplica {
    child: Child,
    stream: Option<UnixStream>,
    pid: u32,
}

impl ChildReplica {
    fn shutdown(&mut self) {
        if let Some(stream) = self.stream.take() {
            drop(stream);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ChildReplica {
    fn drop(&mut self) {
        self.shutdown();
    }
}

enum ReplicaLink {
    Local(ReplicaLedger),
    Child(ChildReplica),
}

struct ReplicaSlot {
    id: usize,
    journal: Option<PathBuf>,
    link: ReplicaLink,
    healthy: bool,
    seq: u64,
    head_hash: String,
    last_error: Option<String>,
    append_acks: u64,
    append_errors: u64,
}

impl ReplicaSlot {
    fn status_msg(&self) -> MsgValue {
        let mode = match self.link {
            ReplicaLink::Local(_) => "in-process",
            ReplicaLink::Child(_) => "child-process",
        };
        let pid = match &self.link {
            ReplicaLink::Local(_) => std::process::id(),
            ReplicaLink::Child(c) => c.pid,
        };
        MsgValue::Map(vec![
            (MsgValue::Str("replica_id".into()), MsgValue::Uint(self.id as u64)),
            (MsgValue::Str("pid".into()), MsgValue::Uint(pid as u64)),
            (MsgValue::Str("mode".into()), MsgValue::Str(mode.into())),
            (MsgValue::Str("healthy".into()), MsgValue::Bool(self.healthy)),
            (MsgValue::Str("seq".into()), MsgValue::Uint(self.seq)),
            (
                MsgValue::Str("head_hash".into()),
                MsgValue::Str(self.head_hash.clone()),
            ),
            (
                MsgValue::Str("append_acks".into()),
                MsgValue::Uint(self.append_acks),
            ),
            (
                MsgValue::Str("append_errors".into()),
                MsgValue::Uint(self.append_errors),
            ),
            (
                MsgValue::Str("last_error".into()),
                self.last_error
                    .as_ref()
                    .map(|s| MsgValue::Str(s.clone()))
                    .unwrap_or(MsgValue::Nil),
            ),
        ])
    }

    fn append(
        &mut self,
        seq: u64,
        lease_id: &str,
        action: WorkloadAction,
        owner: &str,
        class: &str,
        bytes: u64,
        profile: &str,
        priority: u32,
        timestamp_ms: u64,
        prev_hash: &str,
    ) -> Result<String, String> {
        match &mut self.link {
            ReplicaLink::Local(l) => {
                let rec = l.append_fields(
                    seq,
                    lease_id,
                    action,
                    owner,
                    class,
                    bytes,
                    profile,
                    priority,
                    timestamp_ms,
                    prev_hash,
                )?;
                Ok(rec.entry_hash)
            }
            ReplicaLink::Child(c) => {
                let stream = c
                    .stream
                    .as_mut()
                    .ok_or_else(|| "replica stream closed".to_string())?;
                let req = MsgValue::Map(vec![
                    (MsgValue::Str("op".into()), MsgValue::Str("append".into())),
                    (MsgValue::Str("seq".into()), MsgValue::Uint(seq)),
                    (MsgValue::Str("lease_id".into()), MsgValue::Str(lease_id.into())),
                    (
                        MsgValue::Str("action".into()),
                        MsgValue::Str(action.as_str().into()),
                    ),
                    (MsgValue::Str("owner".into()), MsgValue::Str(owner.into())),
                    (MsgValue::Str("class".into()), MsgValue::Str(class.into())),
                    (MsgValue::Str("bytes".into()), MsgValue::Uint(bytes)),
                    (MsgValue::Str("profile".into()), MsgValue::Str(profile.into())),
                    (
                        MsgValue::Str("priority".into()),
                        MsgValue::Uint(u64::from(priority)),
                    ),
                    (
                        MsgValue::Str("timestamp_ms".into()),
                        MsgValue::Uint(timestamp_ms),
                    ),
                    (
                        MsgValue::Str("prev_hash".into()),
                        MsgValue::Str(prev_hash.into()),
                    ),
                ]);
                let resp = ipc_roundtrip(stream, &req, IPC_TIMEOUT_MS)?;
                if msg_bool(&resp, "ok") != Some(true) {
                    return Err(msg_str(&resp, "error").unwrap_or_else(|| "replica append failed".into()));
                }
                if msg_u64(&resp, "seq") != Some(seq) {
                    return Err("replica seq mismatch".into());
                }
                msg_str(&resp, "entry_hash").ok_or_else(|| "replica missing entry_hash".into())
            }
        }
    }

    fn verify(&mut self) -> Result<(bool, u64, String, u64), String> {
        match &mut self.link {
            ReplicaLink::Local(l) => Ok((true, l.seq(), l.head_hash().to_string(), l.entries)),
            ReplicaLink::Child(c) => {
                let stream = c
                    .stream
                    .as_mut()
                    .ok_or_else(|| "replica stream closed".to_string())?;
                let req = MsgValue::Map(vec![(MsgValue::Str("op".into()), MsgValue::Str("verify".into()))]);
                let resp = ipc_roundtrip(stream, &req, IPC_TIMEOUT_MS)?;
                Ok((
                    msg_bool(&resp, "chain_valid").unwrap_or(false),
                    msg_u64(&resp, "seq").unwrap_or(0),
                    msg_str(&resp, "head_hash").unwrap_or_else(|| genesis_hash()),
                    msg_u64(&resp, "entries").unwrap_or(0),
                ))
            }
        }
    }
}

fn discover_replica_exe() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("WRIGHT_WORKLOAD_REPLICA_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(cur) = std::env::current_exe()
        && cur.file_name().and_then(|n| n.to_str()) == Some("wright-kerneld")
        && cur.is_file()
    {
        return Some(cur);
    }
    if let Ok(cur) = std::env::current_exe()
        && let Some(deps_dir) = cur.parent()
        && let Some(profile_dir) = deps_dir.parent()
    {
        let sibling = profile_dir.join("wright-kerneld");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    let canonical = PathBuf::from("/mnt/kira1/build/wright-sde/cargo/release/wright-kerneld");
    if canonical.is_file() {
        return Some(canonical);
    }
    None
}

fn spawn_child_replica(
    exe: &Path,
    replica_id: usize,
    journal: &Path,
) -> Result<(ChildReplica, u64, String, u64), String> {
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` is a valid 2-int buffer for an AF_UNIX socketpair.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(format!(
            "workload replica socketpair failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let parent_fd = fds[0];
    let child_fd = fds[1];
    let mut cmd = Command::new(exe);
    cmd.arg("--internal-workload-replica")
        .arg("--ipc-fd")
        .arg(child_fd.to_string())
        .arg("--replica-id")
        .arg(replica_id.to_string())
        .arg("--journal")
        .arg(journal)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: Async-signal-safe pre_exec: clear CLOEXEC on the child fd,
    // isolate process group, and bind child lifetime to parent.
    unsafe {
        cmd.pre_exec(move || {
            let flags = libc::fcntl(child_fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let _ = libc::setpgid(0, 0);
            let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
            Ok(())
        });
    }
    let spawn_res = cmd.spawn();
    // SAFETY: Parent closes its child-side fd regardless of spawn result.
    unsafe { libc::close(child_fd) };
    let mut child = match spawn_res {
        Ok(c) => c,
        Err(e) => {
            // SAFETY: close parent side on spawn failure.
            unsafe { libc::close(parent_fd) };
            return Err(format!("spawn workload replica {replica_id} failed: {e}"));
        }
    };
    let pid = child.id();
    // SAFETY: `parent_fd` is exclusively owned by this UnixStream.
    let mut stream = unsafe { UnixStream::from_raw_fd(parent_fd) };
    let ping = MsgValue::Map(vec![(MsgValue::Str("op".into()), MsgValue::Str("status".into()))]);
    let resp = match ipc_roundtrip(&mut stream, &ping, IPC_TIMEOUT_MS) {
        Ok(r) => r,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("workload replica {replica_id} handshake failed: {e}"));
        }
    };
    if msg_bool(&resp, "ok") != Some(true) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "workload replica {replica_id} rejected status: {}",
            msg_str(&resp, "error").unwrap_or_else(|| "unknown".into())
        ));
    }
    let seq = msg_u64(&resp, "seq").unwrap_or(0);
    let head = msg_str(&resp, "head_hash").unwrap_or_else(genesis_hash);
    let entries = msg_u64(&resp, "entries").unwrap_or(0);
    Ok((
        ChildReplica {
            child,
            stream: Some(stream),
            pid,
        },
        seq,
        head,
        entries,
    ))
}

struct Inner {
    replicas: Vec<ReplicaSlot>,
    seq: u64,
    head_hash: String,
    active: HashMap<String, ActiveLease>,
    waiting: usize,
    tail: VecDeque<LoadRecord>,
    entries_committed: u64,
    cpu_quorum_failures: u64,
    ledger_ready: bool,
    replication_mode: &'static str,
}

pub struct WorkloadInterconnect {
    inner: Mutex<Inner>,
    cond: Condvar,
    lease_seq: AtomicU64,
}

fn owner_domain(owner: &str) -> &str {
    owner.split(':').next().unwrap_or(owner)
}

impl WorkloadInterconnect {
    /// Start the interconnect. With `Some(root)`, three independent child
    /// replica processes are spawned with separate journal directories. With
    /// `None` (library/unit-test mode), three in-process ledgers are used.
    pub fn start(root: Option<&Path>) -> Result<Arc<Self>, String> {
        let mut replicas = Vec::with_capacity(REPLICA_COUNT);
        let mut mode = "in-process";
        for id in 1..=REPLICA_COUNT {
            if let Some(root) = root {
                mode = "child-process";
                let dir = root.join(format!("replica-{id}"));
                if let Ok(meta) = fs::symlink_metadata(&dir)
                    && (meta.file_type().is_symlink() || !meta.is_dir())
                {
                    return Err(format!(
                        "unsafe workload replica directory '{}' (symlink or non-directory)",
                        dir.display()
                    ));
                }
                fs::create_dir_all(&dir)
                    .map_err(|e| format!("create workload replica dir '{}': {e}", dir.display()))?;
                let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
                let journal = dir.join("ledger.jsonl");
                let exe = discover_replica_exe().ok_or_else(|| {
                    "workload replica executable not found (set WRIGHT_WORKLOAD_REPLICA_BIN)".to_string()
                })?;
                match spawn_child_replica(&exe, id, &journal) {
                    Ok((child, seq, head, _entries)) => replicas.push(ReplicaSlot {
                        id,
                        journal: Some(journal),
                        link: ReplicaLink::Child(child),
                        healthy: true,
                        seq,
                        head_hash: head,
                        last_error: None,
                        append_acks: 0,
                        append_errors: 0,
                    }),
                    Err(e) => replicas.push(ReplicaSlot {
                        id,
                        journal: Some(journal),
                        link: ReplicaLink::Local(
                            ReplicaLedger::new(id, None).map_err(|e| e)?,
                        ),
                        healthy: false,
                        seq: 0,
                        head_hash: genesis_hash(),
                        last_error: Some(e),
                        append_acks: 0,
                        append_errors: 0,
                    }),
                }
            } else {
                let ledger = ReplicaLedger::new(id, None)?;
                let seq = ledger.seq();
                let head = ledger.head_hash().to_string();
                replicas.push(ReplicaSlot {
                    id,
                    journal: None,
                    link: ReplicaLink::Local(ledger),
                    healthy: true,
                    seq,
                    head_hash: head,
                    last_error: None,
                    append_acks: 0,
                    append_errors: 0,
                });
            }
        }

        // Reconcile against a quorum of identical (seq, head_hash) replicas.
        let mut consensus: HashMap<(u64, String), Vec<usize>> = HashMap::new();
        for (idx, slot) in replicas.iter().enumerate() {
            if slot.healthy {
                consensus
                    .entry((slot.seq, slot.head_hash.clone()))
                    .or_default()
                    .push(idx);
            }
        }
        let mut chosen = consensus
            .into_iter()
            .filter(|(_, members)| members.len() >= QUORUM)
            .max_by_key(|(_, members)| members.len())
            .map(|((seq, head), members)| (seq, head, members));
        let mut seq = 0u64;
        let mut head_hash = genesis_hash();
        let mut ledger_ready = false;
        let mut tail = VecDeque::new();
        let mut active: HashMap<String, ActiveLease> = HashMap::new();
        let mut entries_committed = 0u64;
        if let Some((cand_seq, cand_head, members)) = chosen.take() {
            // Verify the full persisted chain of every member before trusting it.
            let mut verified_members = Vec::new();
            for idx in members {
                let ok = match replicas[idx].verify() {
                    Ok((valid, vseq, vhead, _)) => {
                        valid && vseq == cand_seq && vhead == cand_head
                    }
                    Err(_) => false,
                };
                if ok {
                    verified_members.push(idx);
                } else {
                    replicas[idx].healthy = false;
                    replicas[idx].last_error = Some(format!(
                        "ledger chain verification failed at quorum seq {cand_seq}"
                    ));
                }
            }
            if verified_members.len() >= QUORUM {
                // Healthy replicas outside the quorum are stale or divergent:
                // quarantine them instead of reporting them as usable.
                for (idx, slot) in replicas.iter_mut().enumerate() {
                    if slot.healthy && !verified_members.contains(&idx) {
                        slot.healthy = false;
                        slot.last_error = Some(format!(
                            "diverged from quorum at seq {} (quorum seq {cand_seq})",
                            slot.seq
                        ));
                    }
                }
                if cand_seq == 0 {
                    seq = 0;
                    head_hash = cand_head;
                    ledger_ready = true;
                } else {
                    let mut replayed = false;
                    for idx in &verified_members {
                        let Some(path) = replicas[*idx].journal.clone() else {
                            continue;
                        };
                        let Ok((vseq, vhead, _)) = verify_ledger_file(&path) else {
                            continue;
                        };
                        if vseq != cand_seq || vhead != cand_head {
                            continue;
                        }
                        let Ok(records) = read_journal_records(&path) else {
                            continue;
                        };
                        for rec in records {
                            match rec.action {
                                WorkloadAction::Grant => {
                                    active.insert(
                                        rec.lease_id.clone(),
                                        ActiveLease {
                                            lease_id: rec.lease_id.clone(),
                                            owner: rec.owner.clone(),
                                            class: rec.class.clone(),
                                            bytes: rec.bytes,
                                            profile: rec.profile.clone(),
                                            priority: rec.priority,
                                        },
                                    );
                                }
                                WorkloadAction::Release => {
                                    active.remove(&rec.lease_id);
                                }
                                WorkloadAction::Queue | WorkloadAction::Timeout => {}
                            }
                            entries_committed = entries_committed.saturating_add(1);
                            if tail.len() >= MAX_TAIL_RECORDS {
                                tail.pop_front();
                            }
                            tail.push_back(rec);
                        }
                        replayed = true;
                        break;
                    }
                    if replayed {
                        seq = cand_seq;
                        head_hash = cand_head;
                        ledger_ready = true;
                    } else {
                        for idx in &verified_members {
                            replicas[*idx].healthy = false;
                            replicas[*idx].last_error = Some(format!(
                                "ledger journal replay failed at quorum seq {cand_seq}"
                            ));
                        }
                    }
                }
            }
        }
        let live_replicas = replicas.iter().filter(|s| s.healthy).count();
        let ready = ledger_ready
            || (seq == 0
                && head_hash == genesis_hash()
                && live_replicas >= QUORUM
                && replicas.iter().all(|s| !s.healthy || s.seq == 0));
        let arc = Arc::new(Self {
            inner: Mutex::new(Inner {
                replicas,
                seq,
                head_hash,
                active,
                waiting: 0,
                tail,
                entries_committed,
                cpu_quorum_failures: 0,
                ledger_ready: ready,
                replication_mode: mode,
            }),
            cond: Condvar::new(),
            lease_seq: AtomicU64::new(1),
        });
        // A new daemon generation has no in-memory workload held by the
        // previous generation. Close replayed leases explicitly in the ledger
        // so budgets are not leaked by an orphaned pre-restart grant.
        let orphan_ids: Vec<String> = {
            let inner = arc.lock();
            inner.active.keys().cloned().collect()
        };
        for lease_id in orphan_ids {
            if arc.release(&lease_id).is_err() {
                let mut inner = arc.lock();
                inner.active.clear();
                inner.ledger_ready = false;
                break;
            }
        }
        Ok(arc)
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn commit_record_locked(
        inner: &mut Inner,
        lease_id: &str,
        action: WorkloadAction,
        owner: &str,
        class: &str,
        bytes: u64,
        profile: &str,
        priority: u32,
        timestamp_ms: u64,
    ) -> Result<LoadRecord, WorkloadError> {
        let healthy_count = inner.replicas.iter().filter(|r| r.healthy).count();
        if !inner.ledger_ready || healthy_count < QUORUM {
            return Err(WorkloadError::new(
                "WORKLOAD_LEDGER_UNAVAILABLE",
                format!(
                    "workload ledger quorum unavailable ({healthy_count}/{REPLICA_COUNT} healthy, ready={})",
                    inner.ledger_ready
                ),
            ));
        }
        let next_seq = inner.seq.saturating_add(1);
        let prev_hash = inner.head_hash.clone();
        let expected = LoadRecord {
            seq: next_seq,
            lease_id: lease_id.to_string(),
            action: action.clone(),
            owner: owner.to_string(),
            class: class.to_string(),
            bytes,
            profile: profile.to_string(),
            priority,
            timestamp_ms,
            prev_hash,
            entry_hash: String::new(),
        }
        .with_hash();
        let mut acks = 0usize;
        for slot in inner.replicas.iter_mut() {
            if !slot.healthy {
                continue;
            }
            match slot.append(
                next_seq,
                lease_id,
                action.clone(),
                owner,
                class,
                bytes,
                profile,
                priority,
                timestamp_ms,
                &inner.head_hash,
            ) {
                Ok(hash) if hash == expected.entry_hash => {
                    slot.seq = next_seq;
                    slot.head_hash = hash;
                    slot.append_acks = slot.append_acks.saturating_add(1);
                    acks += 1;
                }
                Ok(_) => {
                    slot.healthy = false;
                    slot.append_errors = slot.append_errors.saturating_add(1);
                    slot.last_error = Some("entry hash divergence".into());
                }
                Err(e) => {
                    slot.healthy = false;
                    slot.append_errors = slot.append_errors.saturating_add(1);
                    slot.last_error = Some(e);
                }
            }
        }
        if acks < QUORUM {
            inner.cpu_quorum_failures = inner.cpu_quorum_failures.saturating_add(1);
            return Err(WorkloadError::new(
                "WORKLOAD_LEDGER_NO_QUORUM",
                format!("workload ledger commit failed: only {acks}/{REPLICA_COUNT} replica acknowledgements"),
            ));
        }
        inner.seq = next_seq;
        inner.head_hash = expected.entry_hash.clone();
        inner.entries_committed = inner.entries_committed.saturating_add(1);
        if inner.tail.len() >= MAX_TAIL_RECORDS {
            inner.tail.pop_front();
        }
        inner.tail.push_back(expected.clone());
        Ok(expected)
    }

    /// Allocate a workload lease. When the active budget is full, the request
    /// is recorded as queued and waits until capacity is released or timeout.
    pub fn allocate(
        &self,
        profile: &str,
        owner: &str,
        class: &str,
        bytes: u64,
        priority: u32,
        budget_bytes: u64,
        max_leases: usize,
        timeout_ms: u64,
    ) -> Result<LeaseGrant, WorkloadError> {
        ensure_label(profile, "profile")?;
        ensure_label(owner, "owner")?;
        ensure_label(class, "class")?;
        if bytes == 0 {
            return Err(WorkloadError::new(
                "INVALID_ARGUMENT",
                "bytes must be greater than zero",
            ));
        }
        if max_leases == 0 {
            return Err(WorkloadError::new(
                "INVALID_ARGUMENT",
                "max_leases must be greater than zero",
            ));
        }
        let started = Instant::now();
        let deadline = started + Duration::from_millis(timeout_ms);
        let priority = priority.min(1000);
        let domain = owner_domain(owner);
        let mut inner = self.lock();
        let mut queued_recorded = false;
        loop {
            let domain_leases: Vec<&ActiveLease> = inner
                .active
                .values()
                .filter(|l| owner_domain(&l.owner) == domain)
                .collect();
            let active_bytes: u64 = domain_leases.iter().map(|l| l.bytes).sum();
            let active_count = domain_leases.len();
            let capacity_ok = active_bytes.saturating_add(bytes) <= budget_bytes
                && active_count < max_leases;
            if capacity_ok {
                let seq_for_id = self.lease_seq.fetch_add(1, Ordering::Relaxed);
                let lease_id = format!("wl-{}-{}-{}", std::process::id(), seq_for_id, now_ms());
                let rec = Self::commit_record_locked(
                    &mut inner,
                    &lease_id,
                    WorkloadAction::Grant,
                    owner,
                    class,
                    bytes,
                    profile,
                    priority,
                    now_ms(),
                )?;
                inner.active.insert(
                    lease_id.clone(),
                    ActiveLease {
                        lease_id: lease_id.clone(),
                        owner: owner.to_string(),
                        class: class.to_string(),
                        bytes,
                        profile: profile.to_string(),
                        priority,
                    },
                );
                return Ok(LeaseGrant {
                    lease_id,
                    owner: owner.to_string(),
                    class: class.to_string(),
                    bytes,
                    profile: profile.to_string(),
                    queue_wait_ms: started.elapsed().as_millis() as u64,
                    seq: rec.seq,
                    entry_hash: rec.entry_hash,
                });
            }
            if !queued_recorded {
                let q_lease = format!("wlq-{}-{}", std::process::id(), now_ms());
                Self::commit_record_locked(
                    &mut inner,
                    &q_lease,
                    WorkloadAction::Queue,
                    owner,
                    class,
                    bytes,
                    profile,
                    priority,
                    now_ms(),
                )?;
                queued_recorded = true;
                inner.waiting = inner.waiting.saturating_add(1);
            }
            let now = Instant::now();
            if now >= deadline {
                let t_lease = format!("wlt-{}-{}", std::process::id(), now_ms());
                let _ = Self::commit_record_locked(
                    &mut inner,
                    &t_lease,
                    WorkloadAction::Timeout,
                    owner,
                    class,
                    bytes,
                    profile,
                    priority,
                    now_ms(),
                );
                inner.waiting = inner.waiting.saturating_sub(1);
                return Err(WorkloadError::new(
                    "WORKLOAD_QUEUE_TIMEOUT",
                    format!(
                        "workload request queued for {} ms and timed out; domain={} active={} bytes, budget={} bytes, leases={}/{}",
                        started.elapsed().as_millis(),
                        domain,
                        active_bytes,
                        budget_bytes,
                        active_count,
                        max_leases
                    ),
                ));
            }
            let wait = deadline.saturating_duration_since(now);
            let (guard, _) = self
                .cond
                .wait_timeout(inner, wait)
                .unwrap_or_else(|e| e.into_inner());
            inner = guard;
        }
    }

    pub fn release(&self, lease_id: &str) -> Result<LoadRecord, WorkloadError> {
        ensure_label(lease_id, "lease_id")?;
        let mut inner = self.lock();
        let Some(lease) = inner.active.get(lease_id).cloned() else {
            return Err(WorkloadError::new(
                "WORKLOAD_LEASE_NOT_FOUND",
                format!("no active workload lease '{lease_id}'"),
            ));
        };
        let record = Self::commit_record_locked(
            &mut inner,
            &lease.lease_id,
            WorkloadAction::Release,
            &lease.owner,
            &lease.class,
            lease.bytes,
            &lease.profile,
            lease.priority,
            now_ms(),
        )?;
        inner.active.remove(lease_id);
        drop(inner);
        self.cond.notify_all();
        Ok(record)
    }

    pub fn status_msg(
        &self,
        profile: &str,
        budget_bytes: u64,
        max_leases: usize,
    ) -> MsgValue {
        let mut inner = self.lock();
        let healthy = inner.replicas.iter().filter(|r| r.healthy).count();
        let active_bytes: u64 = inner.active.values().map(|l| l.bytes).sum();
        let mut by_class: HashMap<String, (u64, u64)> = HashMap::new();
        let mut by_owner: HashMap<String, (u64, u64)> = HashMap::new();
        for lease in inner.active.values() {
            let ce = by_class.entry(lease.class.clone()).or_default();
            ce.0 += 1;
            ce.1 = ce.1.saturating_add(lease.bytes);
            let oe = by_owner.entry(lease.owner.clone()).or_default();
            oe.0 += 1;
            oe.1 = oe.1.saturating_add(lease.bytes);
        }
        let class_rows: Vec<MsgValue> = by_class
            .into_iter()
            .map(|(class, (leases, bytes))| {
                MsgValue::Map(vec![
                    (MsgValue::Str("class".into()), MsgValue::Str(class)),
                    (MsgValue::Str("leases".into()), MsgValue::Uint(leases)),
                    (MsgValue::Str("bytes".into()), MsgValue::Uint(bytes)),
                ])
            })
            .collect();
        let owner_rows: Vec<MsgValue> = by_owner
            .into_iter()
            .map(|(owner, (leases, bytes))| {
                MsgValue::Map(vec![
                    (MsgValue::Str("owner".into()), MsgValue::Str(owner)),
                    (MsgValue::Str("leases".into()), MsgValue::Uint(leases)),
                    (MsgValue::Str("bytes".into()), MsgValue::Uint(bytes)),
                ])
            })
            .collect();
        let replica_rows: Vec<MsgValue> = inner.replicas.iter().map(|r| r.status_msg()).collect();
        let cur_seq = inner.seq;
        let cur_head = inner.head_hash.clone();
        let verify_ok = inner.replicas.iter_mut().filter(|r| r.healthy).all(|r| {
            match r.verify() {
                Ok((valid, seq, head, _)) => valid && seq == cur_seq && head == cur_head,
                Err(_) => false,
            }
        });
        MsgValue::Map(vec![
            (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
            (MsgValue::Str("profile".into()), MsgValue::Str(profile.into())),
            (
                MsgValue::Str("replication_mode".into()),
                MsgValue::Str(inner.replication_mode.into()),
            ),
            (MsgValue::Str("replica_count".into()), MsgValue::Uint(REPLICA_COUNT as u64)),
            (MsgValue::Str("quorum".into()), MsgValue::Uint(QUORUM as u64)),
            (MsgValue::Str("healthy_replicas".into()), MsgValue::Uint(healthy as u64)),
            (MsgValue::Str("quorum_available".into()), MsgValue::Bool(healthy >= QUORUM && inner.ledger_ready)),
            (MsgValue::Str("ledger_ready".into()), MsgValue::Bool(inner.ledger_ready)),
            (MsgValue::Str("chain_valid".into()), MsgValue::Bool(verify_ok)),
            (MsgValue::Str("ledger_seq".into()), MsgValue::Uint(inner.seq)),
            (MsgValue::Str("ledger_entries".into()), MsgValue::Uint(inner.entries_committed)),
            (MsgValue::Str("ledger_head_hash".into()), MsgValue::Str(inner.head_hash.clone())),
            (MsgValue::Str("quorum_failures".into()), MsgValue::Uint(inner.cpu_quorum_failures)),
            (MsgValue::Str("budget_bytes".into()), MsgValue::Uint(budget_bytes)),
            (MsgValue::Str("max_leases".into()), MsgValue::Uint(max_leases as u64)),
            (MsgValue::Str("active_leases".into()), MsgValue::Uint(inner.active.len() as u64)),
            (MsgValue::Str("active_bytes".into()), MsgValue::Uint(active_bytes)),
            (MsgValue::Str("available_bytes".into()), MsgValue::Uint(budget_bytes.saturating_sub(active_bytes))),
            (MsgValue::Str("waiting_requests".into()), MsgValue::Uint(inner.waiting as u64)),
            (MsgValue::Str("by_class".into()), MsgValue::Array(class_rows)),
            (MsgValue::Str("by_owner".into()), MsgValue::Array(owner_rows)),
            (MsgValue::Str("replicas".into()), MsgValue::Array(replica_rows)),
        ])
    }

    pub fn ledger_msg(&self, limit: usize) -> MsgValue {
        let mut inner = self.lock();
        let limit = limit.clamp(1, MAX_TAIL_RECORDS);
        let start = inner.tail.len().saturating_sub(limit);
        let records: Vec<MsgValue> = inner
            .tail
            .iter()
            .skip(start)
            .map(record_to_msg)
            .collect();
        let mut replica_verify = Vec::new();
        let cur_seq = inner.seq;
        let cur_head = inner.head_hash.clone();
        for r in inner.replicas.iter_mut() {
            if !r.healthy {
                replica_verify.push(MsgValue::Map(vec![
                    (MsgValue::Str("replica_id".into()), MsgValue::Uint(r.id as u64)),
                    (MsgValue::Str("healthy".into()), MsgValue::Bool(false)),
                    (MsgValue::Str("chain_valid".into()), MsgValue::Bool(false)),
                ]));
                continue;
            }
            let (valid, seq, head, entries) = r.verify().unwrap_or((false, 0, String::new(), 0));
            replica_verify.push(MsgValue::Map(vec![
                (MsgValue::Str("replica_id".into()), MsgValue::Uint(r.id as u64)),
                (MsgValue::Str("healthy".into()), MsgValue::Bool(true)),
                (MsgValue::Str("chain_valid".into()), MsgValue::Bool(valid && seq == cur_seq && head == cur_head)),
                (MsgValue::Str("seq".into()), MsgValue::Uint(seq)),
                (MsgValue::Str("entries".into()), MsgValue::Uint(entries)),
                (MsgValue::Str("head_hash".into()), MsgValue::Str(head)),
            ]));
        }
        MsgValue::Map(vec![
            (MsgValue::Str("ok".into()), MsgValue::Bool(true)),
            (MsgValue::Str("schema".into()), MsgValue::Str(LEDGER_SCHEMA.into())),
            (MsgValue::Str("seq".into()), MsgValue::Uint(inner.seq)),
            (MsgValue::Str("entries".into()), MsgValue::Uint(inner.entries_committed)),
            (MsgValue::Str("head_hash".into()), MsgValue::Str(inner.head_hash.clone())),
            (MsgValue::Str("records".into()), MsgValue::Array(records)),
            (MsgValue::Str("replicas".into()), MsgValue::Array(replica_verify)),
        ])
    }

    #[cfg(test)]
    fn mark_replica_unhealthy_for_test(&self, index: usize) {
        let mut inner = self.lock();
        if let Some(slot) = inner.replicas.get_mut(index) {
            slot.healthy = false;
            slot.last_error = Some("test-injected replica failure".into());
        }
    }

    pub fn active_lease_count(&self) -> usize {
        self.lock().active.len()
    }
}

fn record_to_msg(rec: &LoadRecord) -> MsgValue {
    MsgValue::Map(vec![
        (MsgValue::Str("seq".into()), MsgValue::Uint(rec.seq)),
        (MsgValue::Str("lease_id".into()), MsgValue::Str(rec.lease_id.clone())),
        (
            MsgValue::Str("action".into()),
            MsgValue::Str(rec.action.as_str().into()),
        ),
        (MsgValue::Str("owner".into()), MsgValue::Str(rec.owner.clone())),
        (MsgValue::Str("class".into()), MsgValue::Str(rec.class.clone())),
        (MsgValue::Str("bytes".into()), MsgValue::Uint(rec.bytes)),
        (MsgValue::Str("profile".into()), MsgValue::Str(rec.profile.clone())),
        (MsgValue::Str("priority".into()), MsgValue::Uint(u64::from(rec.priority))),
        (
            MsgValue::Str("timestamp_ms".into()),
            MsgValue::Uint(rec.timestamp_ms),
        ),
        (
            MsgValue::Str("prev_hash".into()),
            MsgValue::Str(rec.prev_hash.clone()),
        ),
        (
            MsgValue::Str("entry_hash".into()),
            MsgValue::Str(rec.entry_hash.clone()),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "wright-workload-test-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    #[test]
    fn ledger_hash_chain_roundtrips_and_detects_tamper() {
        let dir = unique_temp_dir("chain");
        let journal = dir.join("replica-1").join("ledger.jsonl");
        let mut ledger = ReplicaLedger::new(1, Some(journal.clone())).expect("ledger");
        let rec = ledger
            .append_fields(
                1,
                "wl-1",
                WorkloadAction::Grant,
                "ui",
                "panel",
                4096,
                "macro",
                5,
                1234,
                &genesis_hash(),
            )
            .expect("append");
        assert_eq!(rec.seq, 1);
        assert_eq!(ledger.seq(), 1);
        let (seq, head, entries) = verify_ledger_file(&journal).expect("verify");
        assert_eq!((seq, entries), (1, 1));
        assert_eq!(head, rec.entry_hash);

        let mut tampered = fs::read_to_string(&journal).unwrap();
        tampered.push_str(&format!(
            "{{\"schema\":\"{LEDGER_SCHEMA}\",\"seq\":1,\"lease_id\":\"wl-1\",\"action\":\"grant\",\"owner\":\"ui\",\"class\":\"panel\",\"bytes\":4096,\"profile\":\"macro\",\"priority\":5,\"timestamp_ms\":1234,\"prev_hash\":\"{}\",\"entry_hash\":\"{}\"}}\n",
            genesis_hash(),
            rec.entry_hash
        ));
        fs::write(&journal, tampered).unwrap();
        assert!(verify_ledger_file(&journal).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn quorum_survives_one_replica_failure_and_rejects_two() {
        let wl = WorkloadInterconnect::start(None).expect("local interconnect");
        let g1 = wl
            .allocate("macro", "ui", "panel", 64, 5, 1024, 8, 50)
            .expect("grant 1");
        assert_eq!(g1.seq, 1);
        // Fail one replica; 2-of-3 quorum still commits.
        wl.mark_replica_unhealthy_for_test(0);
        let g2 = wl
            .allocate("macro", "ui", "panel", 64, 5, 1024, 8, 50)
            .expect("grant 2 with one replica down");
        assert_eq!(g2.seq, 2);
        assert!(wl.release(&g1.lease_id).is_ok());
        // Fail a second replica; quorum is lost and allocation fails closed.
        wl.mark_replica_unhealthy_for_test(1);
        let err = wl
            .allocate("macro", "ui", "panel", 64, 5, 1024, 8, 0)
            .expect_err("quorum loss must fail closed");
        assert_eq!(err.code, "WORKLOAD_LEDGER_UNAVAILABLE");
        let status = wl.status_msg("macro", 1024, 8);
        assert_eq!(msg_u64(&status, "healthy_replicas"), Some(1));
        assert_eq!(msg_bool(&status, "quorum_available"), Some(false));
    }

    #[test]
    fn allocation_queues_until_release_and_records_ledger_actions() {
        let wl = WorkloadInterconnect::start(None).expect("local interconnect");
        let first = wl
            .allocate("micro", "ui", "panel", 100, 1, 100, 4, 50)
            .expect("first fits budget");
        let wl2 = Arc::clone(&wl);
        let started = Instant::now();
        let handle = std::thread::spawn(move || {
            wl2.allocate("micro", "ui", "panel", 50, 2, 100, 4, 1000)
        });
        // Let the queued request register before releasing capacity.
        std::thread::sleep(Duration::from_millis(40));
        let status = wl.status_msg("micro", 100, 4);
        assert_eq!(msg_bool(&status, "quorum_available"), Some(true));
        assert!(msg_u64(&status, "waiting_requests").unwrap_or(0) >= 1);
        assert!(wl.release(&first.lease_id).is_ok());
        let second = handle.join().expect("thread").expect("queued grant");
        assert!(started.elapsed() >= Duration::from_millis(30));
        assert_eq!(second.bytes, 50);
        assert!(second.queue_wait_ms >= 10);
        let ledger = wl.ledger_msg(32);
        assert_eq!(msg_bool(&ledger, "ok"), Some(true));
        assert_eq!(msg_u64(&ledger, "seq"), Some(4)); // grant, queue, release, grant
        assert_eq!(wl.active_lease_count(), 1);
        // Timeout path records a timeout event and leaves active leases intact.
        let err = wl
            .allocate("micro", "ui", "panel", 100, 1, 100, 4, 35)
            .expect_err("second 100-byte lease cannot fit");
        assert_eq!(err.code, "WORKLOAD_QUEUE_TIMEOUT");
        assert_eq!(wl.active_lease_count(), 1);
    }

    #[test]
    fn validation_rejects_bad_labels_and_unknown_release() {
        let wl = WorkloadInterconnect::start(None).expect("local interconnect");
        let err = wl
            .allocate("macro", "ui\"bad", "panel", 1, 1, 10, 1, 10)
            .expect_err("bad label must reject");
        assert_eq!(err.code, "INVALID_ARGUMENT");
        let err = wl.release("wl-missing").expect_err("unknown lease");
        assert_eq!(err.code, "WORKLOAD_LEASE_NOT_FOUND");
    }

    fn replica_pids(status: &MsgValue) -> Vec<u32> {
        let MsgValue::Map(m) = status else {
            return Vec::new();
        };
        let Some(MsgValue::Array(rows)) = map_get(m, "replicas") else {
            return Vec::new();
        };
        rows.iter()
            .filter_map(|row| msg_u64(row, "pid").map(|p| p as u32))
            .collect()
    }

    #[test]
    fn child_process_replicas_are_independent_and_quorum_fails_closed() {
        let exe = std::env::var("WRIGHT_WORKLOAD_REPLICA_BIN")
            .ok()
            .map(PathBuf::from);
        let Some(exe) = exe.filter(|p| p.is_file()) else {
            eprintln!(
                "skipping child-process replica test: set WRIGHT_WORKLOAD_REPLICA_BIN to a built wright-kerneld"
            );
            return;
        };
        // SAFETY: test-only process-wide env set before spawning child replicas.
        unsafe { std::env::set_var("WRIGHT_WORKLOAD_REPLICA_BIN", &exe) };
        let dir = unique_temp_dir("child");
        let wl = WorkloadInterconnect::start(Some(&dir)).expect("start child replicas");
        let status = wl.status_msg("macro", 1024, 8);
        assert_eq!(
            msg_str(&status, "replication_mode").as_deref(),
            Some("child-process")
        );
        assert_eq!(msg_u64(&status, "healthy_replicas"), Some(3), "{status:?}");
        assert_eq!(msg_bool(&status, "chain_valid"), Some(true), "{status:?}");

        let lease = wl
            .allocate("macro", "kernel", "semantic-graph", 256, 5, 1024, 8, 50)
            .expect("grant");
        assert_eq!(lease.seq, 1);
        for id in 1..=REPLICA_COUNT {
            let journal = dir.join(format!("replica-{id}")).join("ledger.jsonl");
            let (seq, head, entries) = verify_ledger_file(&journal).expect("journal chain");
            assert_eq!((seq, entries), (1, 1));
            assert_eq!(head, lease.entry_hash);
        }
        let pids = replica_pids(&status);
        assert_eq!(pids.len(), REPLICA_COUNT);
        assert!(pids.iter().all(|p| *p != std::process::id()));

        // Kill one independent replica process; the 2-of-3 quorum keeps committing.
        // SAFETY: pids were observed from live child replica status.
        unsafe { libc::kill(pids[0] as i32, libc::SIGKILL) };
        std::thread::sleep(Duration::from_millis(60));
        let lease2 = wl
            .allocate("macro", "kernel", "semantic-graph", 256, 5, 1024, 8, 500)
            .expect("grant with one replica down");
        assert_eq!(lease2.seq, 2);
        let status2 = wl.status_msg("macro", 1024, 8);
        assert_eq!(msg_u64(&status2, "healthy_replicas"), Some(2), "{status2:?}");

        // Kill a second replica process; quorum is lost and allocation fails closed.
        // SAFETY: pids were observed from live child replica status.
        unsafe { libc::kill(pids[1] as i32, libc::SIGKILL) };
        std::thread::sleep(Duration::from_millis(60));
        let err = wl
            .allocate("macro", "kernel", "semantic-graph", 16, 5, 1024, 8, 0)
            .expect_err("quorum loss must fail closed");
        assert_eq!(err.code, "WORKLOAD_LEDGER_NO_QUORUM");
        let taint = wl.release(&lease.lease_id).expect_err("release cannot commit after quorum loss");
        assert_eq!(taint.code, "WORKLOAD_LEDGER_UNAVAILABLE");
        let status3 = wl.status_msg("macro", 1024, 8);
        assert_eq!(msg_u64(&status3, "healthy_replicas"), Some(1));
        assert_eq!(msg_bool(&status3, "quorum_available"), Some(false));
        drop(wl);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn child_process_restart_replays_quorum_ledger_and_quarantines_divergence() {
        let exe = std::env::var("WRIGHT_WORKLOAD_REPLICA_BIN")
            .ok()
            .map(PathBuf::from);
        let Some(exe) = exe.filter(|p| p.is_file()) else {
            eprintln!(
                "skipping child-process restart test: set WRIGHT_WORKLOAD_REPLICA_BIN to a built wright-kerneld"
            );
            return;
        };
        // SAFETY: test-only process-wide env set before spawning child replicas.
        unsafe { std::env::set_var("WRIGHT_WORKLOAD_REPLICA_BIN", &exe) };
        let dir = unique_temp_dir("restart");
        let lease_id;
        {
            let wl = WorkloadInterconnect::start(Some(&dir)).expect("initial start");
            let grant = wl
                .allocate("macro", "kernel", "semantic-graph", 128, 5, 1024, 8, 50)
                .expect("initial grant");
            assert_eq!(grant.seq, 1);
            lease_id = grant.lease_id;
        }
        // Corrupt one replica's journal; the two intact replicas still form a quorum.
        let bad = dir.join("replica-2/ledger.jsonl");
        let mut text = fs::read_to_string(&bad).expect("read replica-2 journal");
        text.push_str("not-a-ledger-record\n");
        fs::write(&bad, text).expect("tamper replica-2 journal");

        let wl = WorkloadInterconnect::start(Some(&dir)).expect("restart with one divergent replica");
        let status = wl.status_msg("macro", 1024, 8);
        assert_eq!(
            msg_str(&status, "replication_mode").as_deref(),
            Some("child-process")
        );
        assert_eq!(msg_u64(&status, "healthy_replicas"), Some(2), "{status:?}");
        assert_eq!(msg_bool(&status, "quorum_available"), Some(true), "{status:?}");
        assert_eq!(msg_bool(&status, "chain_valid"), Some(true), "{status:?}");
        assert_eq!(msg_bool(&status, "ledger_ready"), Some(true), "{status:?}");
        // The pre-restart grant is explicitly closed in the ledger by the new
        // daemon generation instead of leaking budget as an orphan lease.
        assert_eq!(msg_u64(&status, "active_leases"), Some(0), "{status:?}");
        assert_eq!(msg_u64(&status, "ledger_seq"), Some(2), "{status:?}");
        let second = wl
            .allocate("macro", "kernel", "semantic-graph", 64, 5, 1024, 8, 50)
            .expect("grant after quorum replay");
        assert_eq!(second.seq, 3);
        let stale = wl
            .release(&lease_id)
            .expect_err("pre-restart lease was closed by generation reconciliation");
        assert_eq!(stale.code, "WORKLOAD_LEASE_NOT_FOUND");
        assert!(wl.release(&second.lease_id).is_ok());
        drop(wl);

        // Corrupt a second journal; only one replica verifies, so the daemon fails closed.
        let bad2 = dir.join("replica-3/ledger.jsonl");
        let mut text = fs::read_to_string(&bad2).expect("read replica-3 journal");
        text.push_str("corrupt\n");
        fs::write(&bad2, text).expect("tamper replica-3 journal");
        let wl2 = WorkloadInterconnect::start(Some(&dir)).expect("restart with two divergent replicas");
        let status = wl2.status_msg("macro", 1024, 8);
        assert_eq!(msg_u64(&status, "healthy_replicas"), Some(1), "{status:?}");
        assert_eq!(msg_bool(&status, "quorum_available"), Some(false), "{status:?}");
        // Replayed grant residuals exist yet no quorum can close them, so the
        // ledger fails closed rather than admitting unledgered allocations.
        let err = wl2
            .allocate("macro", "kernel", "semantic-graph", 16, 5, 1024, 8, 0)
            .expect_err("quorum loss must fail closed");
        assert_eq!(err.code, "WORKLOAD_LEDGER_UNAVAILABLE");
        let status = wl2.status_msg("macro", 1024, 8);
        assert_eq!(msg_u64(&status, "healthy_replicas"), Some(1), "{status:?}");
        assert_eq!(msg_bool(&status, "quorum_available"), Some(false), "{status:?}");
        drop(wl2);
        let _ = fs::remove_dir_all(&dir);
    }
}
