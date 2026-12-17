//! M29: workspace-bound, signed artifact heads. Reviews are revisions too.
use crate::flight_recorder::journal::{blocked, id, now, text};
use crate::maia_ir::{
    MaiaError,
    sealed::{self, Signer, Snapshot},
};
use crate::pq_trust::{PqTrustAuthority, PqTrustError};
use crate::rbac::{ActorRole, RbacBroker, RdeTier};
use crate::vcs::blake3_hex;
use rusqlite::{Connection, params};
use std::{collections::BTreeMap, fmt, path::Path};

const DOMAIN: &str = "wright-artifact-plane-v1";
const MAX_BYTES: usize = 256 * 1024;
const MAX_HEADS: usize = 512;
// Each SQLite row must fit sealed's 16 KiB value/record limit, including headers.
const CHUNK: usize = 12 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactError {
    pub code: String,
    pub message: String,
}
impl fmt::Display for ArtifactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for ArtifactError {}
impl From<MaiaError> for ArtifactError {
    fn from(e: MaiaError) -> Self {
        Self {
            code: e.code.into(),
            message: e.message,
        }
    }
}
macro_rules! wire_enum {
    ($name:ident { $($case:ident => $wire:literal),+ }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($case),+ }
        impl $name {
            pub fn as_str(&self) -> &'static str {
                match self { $(Self::$case => $wire),+ }
            }
            pub fn parse(s: &str) -> Option<Self> {
                $(if s.eq_ignore_ascii_case($wire) || s.eq_ignore_ascii_case(stringify!($case)) {
                    return Some(Self::$case);
                })+
                None
            }
        }
    };
}
wire_enum!(ArtifactKind {
    Plan => "PLAN", TaskChecklist => "TASK_CHECKLIST", Walkthrough => "WALKTHROUGH",
    Review => "REVIEW", AuditReceipt => "AUDIT_RECEIPT", ArchitectureSpec => "ARCHITECTURE_SPEC"
});
wire_enum!(ArtifactApprovalState {
    Draft => "DRAFT", AwaitingReview => "AWAITING_REVIEW",
    Approved => "APPROVED", Rejected => "REJECTED"
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactSummary {
    pub artifact_id: String,
    pub kind: ArtifactKind,
    pub title: String,
    pub session_id: String,
    pub run_id: String,
    pub revision: u64,
    pub approval_state: ArtifactApprovalState,
    pub reviewed_by: String,
    pub content_blake3: String,
    pub revision_mac: String,
    pub pq_alg: String,
    pub pq_public_fingerprint: String,
    pub updated_epoch_ms: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactRecord {
    pub summary: ArtifactSummary,
    pub content_md: String,
    pub review_note: String,
    pub pq_domain: String,
    pub pq_root: String,
    pub pq_signature_hex: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerificationReport {
    pub artifact_id: String,
    pub revision: u64,
    pub verified: bool,
    pub mac_valid: bool,
    pub pq_valid: bool,
    pub content_blake3: String,
    pub pq_alg: String,
    pub pq_public_fingerprint: String,
}
fn pq_error(e: PqTrustError) -> MaiaError {
    MaiaError::new(e.code, e.message)
}
fn invalid(msg: &'static str) -> MaiaError {
    MaiaError::new("INVALID_INPUT", msg)
}
fn corrupt() -> MaiaError {
    MaiaError::integrity("invalid artifact revision or signature")
}
fn missing() -> MaiaError {
    MaiaError::new("NOT_FOUND", "artifact not found")
}
fn reviewer(broker: &RbacBroker, token: Option<&str>) -> Result<String, MaiaError> {
    broker
        .resolve_verified_actor(token)
        .filter(|a| a.role == ActorRole::HumanOperator && a.tier == RdeTier::Tier3Commit)
        .map(|a| a.actor_id)
        .ok_or_else(|| blocked("live Tier3Commit HumanOperator required"))
}
impl ArtifactRecord {
    fn mac(&self, signer: &Signer) -> String {
        let s = &self.summary;
        signer.mac(
            b"wright-artifact-revision-v1",
            &[
                s.artifact_id.as_bytes(),
                s.kind.as_str().as_bytes(),
                s.title.as_bytes(),
                s.session_id.as_bytes(),
                s.run_id.as_bytes(),
                &s.revision.to_be_bytes(),
                s.approval_state.as_str().as_bytes(),
                s.reviewed_by.as_bytes(),
                self.review_note.as_bytes(),
                s.content_blake3.as_bytes(),
                &s.updated_epoch_ms.to_be_bytes(),
                s.pq_public_fingerprint.as_bytes(),
            ],
        )
    }
    fn digest(&self) -> String {
        blake3_hex(&sealed::frame(&[
            DOMAIN.as_bytes(),
            self.summary.revision_mac.as_bytes(),
        ]))
    }
    fn verify(&self, signer: &Signer) -> Result<(), MaiaError> {
        let s = &self.summary;
        if s.revision == 0
            || !id(&s.artifact_id)
            || self.content_md.len() > MAX_BYTES
            || !sealed::matches_mac(&s.content_blake3, &blake3_hex(self.content_md.as_bytes()))
            || !sealed::matches_mac(&s.revision_mac, &self.mac(signer))
            || self.pq_domain != DOMAIN
            || !sealed::matches_mac(&self.pq_root, &self.digest())
        {
            return Err(corrupt());
        }
        let auth = PqTrustAuthority::global().map_err(pq_error)?;
        if s.pq_public_fingerprint != auth.public_fingerprint() {
            return Err(corrupt());
        }
        PqTrustAuthority::verify_receipt(
            auth.public_pem(),
            &s.pq_alg,
            DOMAIN,
            &self.pq_root,
            &self.pq_signature_hex,
        )
        .map_err(|_| corrupt())
    }
    fn save(mut self, db: &Connection, signer: &Signer) -> Result<Self, MaiaError> {
        let auth = PqTrustAuthority::global().map_err(pq_error)?;
        self.summary.updated_epoch_ms = now()?;
        self.summary.pq_public_fingerprint = auth.public_fingerprint();
        self.summary.revision_mac = self.mac(signer);
        let receipt = auth
            .sign_domain_root(DOMAIN, &self.digest())
            .map_err(pq_error)?;
        self.summary.pq_alg = receipt.alg;
        self.pq_domain = receipt.domain;
        self.pq_root = receipt.root;
        self.pq_signature_hex = receipt.signature_hex;
        let s = &self.summary;
        db.execute(
            "DELETE FROM artifact_chunks WHERE artifact_id=?1",
            [&s.artifact_id],
        )?;
        db.execute(
            "DELETE FROM artifacts WHERE artifact_id=?1",
            [&s.artifact_id],
        )?;
        db.execute(
            "INSERT INTO artifacts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                s.artifact_id,
                s.kind.as_str(),
                s.title,
                s.session_id,
                s.run_id,
                s.revision,
                s.approval_state.as_str(),
                s.reviewed_by,
                s.content_blake3,
                s.revision_mac,
                s.pq_alg,
                s.pq_public_fingerprint,
                s.updated_epoch_ms,
                self.review_note,
                self.pq_domain,
                self.pq_root
            ],
        )?;
        // Part zero stores the detached signature separately from the bounded metadata row.
        let mut insert = db.prepare("INSERT INTO artifact_chunks VALUES(?,?,?)")?;
        insert.execute(params![s.artifact_id, 0, self.pq_signature_hex.as_bytes()])?;
        for (idx, part) in self.content_md.as_bytes().chunks(CHUNK).enumerate() {
            insert.execute(params![s.artifact_id, idx + 1, part])?;
        }
        // sealed::update reloads and verifies the complete post-image before publishing.
        Ok(self)
    }
}

#[derive(Default)]
struct Heads(BTreeMap<String, ArtifactRecord>);
impl Snapshot for Heads {
    const NAME: &'static str = "artifacts";
    const SCHEMA: &'static [&'static str] = &[
        "CREATE TABLE artifacts(artifact_id TEXT PRIMARY KEY,kind TEXT NOT NULL,title TEXT NOT NULL,session_id TEXT NOT NULL,run_id TEXT NOT NULL,revision INTEGER NOT NULL,approval_state TEXT NOT NULL,reviewed_by TEXT NOT NULL,content_blake3 TEXT NOT NULL,revision_mac TEXT NOT NULL,pq_alg TEXT NOT NULL,pq_public_fingerprint TEXT NOT NULL,updated_epoch_ms INTEGER NOT NULL,review_note TEXT NOT NULL,pq_domain TEXT NOT NULL,pq_root TEXT NOT NULL) STRICT, WITHOUT ROWID",
        "CREATE TABLE artifact_chunks(artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),part INTEGER NOT NULL,data BLOB NOT NULL,PRIMARY KEY(artifact_id,part)) STRICT, WITHOUT ROWID",
    ];
    fn load(db: &Connection, signer: &Signer) -> Result<Self, MaiaError> {
        let mut heads = Self::default();
        let mut query = db.prepare("SELECT * FROM artifacts ORDER BY artifact_id LIMIT ?")?;
        let mut rows = query.query([MAX_HEADS + 1])?;
        let mut chunks = db.prepare(
            "SELECT artifact_id,part,data FROM artifact_chunks ORDER BY artifact_id,part",
        )?;
        let mut parts = chunks.query([])?;
        let mut next = parts.next()?;
        while let Some(r) = rows.next()? {
            if heads.0.len() >= MAX_HEADS {
                return Err(corrupt());
            }
            let artifact_id: String = r.get(0)?;
            let kind: String = r.get(1)?;
            let state: String = r.get(6)?;
            let summary = ArtifactSummary {
                artifact_id: artifact_id.clone(),
                kind: ArtifactKind::parse(&kind).ok_or_else(corrupt)?,
                title: r.get(2)?,
                session_id: r.get(3)?,
                run_id: r.get(4)?,
                revision: r.get(5)?,
                approval_state: ArtifactApprovalState::parse(&state).ok_or_else(corrupt)?,
                reviewed_by: r.get(7)?,
                content_blake3: r.get(8)?,
                revision_mac: r.get(9)?,
                pq_alg: r.get(10)?,
                pq_public_fingerprint: r.get(11)?,
                updated_epoch_ms: r.get(12)?,
            };
            if summary.kind.as_str() != kind || summary.approval_state.as_str() != state {
                return Err(corrupt());
            }
            let mut bytes = Vec::new();
            let mut signature = String::new();
            let mut index = 0usize;
            while let Some(part) = next {
                if part.get::<_, String>(0)? != artifact_id {
                    break;
                }
                let data: Vec<u8> = part.get(2)?;
                if part.get::<_, usize>(1)? != index || data.is_empty() || data.len() > CHUNK {
                    return Err(corrupt());
                }
                if index == 0 {
                    signature = String::from_utf8(data).map_err(|_| corrupt())?;
                } else {
                    if bytes.len() != (index - 1) * CHUNK || bytes.len() + data.len() > MAX_BYTES {
                        return Err(corrupt());
                    }
                    bytes.extend_from_slice(&data);
                }
                index += 1;
                next = parts.next()?;
            }
            let record = ArtifactRecord {
                summary,
                content_md: String::from_utf8(bytes).map_err(|_| corrupt())?,
                review_note: r.get(13)?,
                pq_domain: r.get(14)?,
                pq_root: r.get(15)?,
                pq_signature_hex: signature,
            };
            record.verify(signer)?;
            heads.0.insert(artifact_id, record);
        }
        if next.is_some() {
            return Err(corrupt());
        }
        Ok(heads)
    }
    fn anchor(&self, signer: &Signer) -> String {
        let mut chain = signer.mac(
            b"wright-artifact-heads-v1",
            &[&(self.0.len() as u64).to_be_bytes()],
        );
        for record in self.0.values() {
            chain = signer.mac(
                b"wright-artifact-link-v1",
                &[
                    chain.as_bytes(),
                    record.summary.revision_mac.as_bytes(),
                    record.pq_signature_hex.as_bytes(),
                ],
            );
        }
        chain
    }
}

const QUARANTINE_PREFIX: &str = "artifacts.db.quarantined";
const BOOTSTRAP_PENDING_MARKER: &str = "artifacts.bootstrap.pending";
const BOOTSTRAP_COMPLETED_PREFIX: &str = "artifacts.bootstrap.completed";
static EVIDENCE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static BOOTSTRAP_DONE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn artifact_euid() -> u32 {
    // SAFETY: `geteuid` is always safe.
    unsafe { libc::geteuid() }
}

fn open_artifacts_dir(wright_dir: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_DIRECTORY)
        .open(wright_dir)
}

fn dir_fd_path(dir: &std::fs::File) -> std::path::PathBuf {
    use std::os::fd::AsRawFd;
    std::path::PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

fn private_wright_dir(dir: &std::fs::File) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = dir.metadata() else {
        return false;
    };
    meta.is_dir() && meta.uid() == artifact_euid() && meta.mode() & 0o7777 == 0o700
}

fn pending_marker_id(marker_path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(marker_path).ok()?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.uid() != artifact_euid()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
        || meta.len() != 0
    {
        return None;
    }
    Some((meta.dev(), meta.ino()))
}

fn store_paths_present(dir_path: &Path) -> bool {
    for name in [
        "artifacts.db",
        "artifacts.anchor",
        "artifacts.db-wal",
        "artifacts.db-shm",
        "artifacts.db-journal",
        "artifacts.initialized",
    ] {
        match std::fs::symlink_metadata(dir_path.join(name)) {
            Ok(_) => return true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return true,
        }
    }
    false
}

fn create_pending_marker(
    dir: &std::fs::File,
    dir_path: &Path,
) -> Option<(u64, u64)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let marker_path = dir_path.join(BOOTSTRAP_PENDING_MARKER);
    match std::fs::symlink_metadata(&marker_path) {
        Ok(_) => return pending_marker_id(&marker_path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    let file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&marker_path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return pending_marker_id(&marker_path);
        }
        Err(_) => return None,
    };
    let Ok(meta) = file.metadata() else {
        return None;
    };
    if !meta.is_file()
        || meta.uid() != artifact_euid()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
        || meta.len() != 0
    {
        return None;
    }
    let _ = file.sync_all();
    let _ = dir.sync_all();
    pending_marker_id(&marker_path)
}

fn arm_fresh_bootstrap_marker(ws_root: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::DirBuilderExt;
    let canon = std::fs::canonicalize(ws_root).ok()?;
    if !canon.is_dir() || crate::workspace_scan::is_unbounded_workspace_root(&canon) {
        return None;
    }
    let wright_dir = canon.join(".wright");
    match std::fs::DirBuilder::new().mode(0o700).create(&wright_dir) {
        Ok(()) => {
            if let Ok(root) = std::fs::File::open(&canon) {
                let _ = root.sync_all();
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return None,
    }
    let dir = open_artifacts_dir(&wright_dir).ok()?;
    if !private_wright_dir(&dir) {
        return None;
    }
    let dir_path = dir_fd_path(&dir);
    if store_paths_present(&dir_path) {
        return None;
    }
    create_pending_marker(&dir, &dir_path)
}

fn bootstrap_marker_pending_or_arm(ws_root: &Path) -> Option<(u64, u64)> {
    let wright_dir = ws_root.join(".wright");
    let dir = match open_artifacts_dir(&wright_dir) {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return arm_fresh_bootstrap_marker(ws_root);
        }
        Err(_) => return None,
    };
    if !private_wright_dir(&dir) {
        return None;
    }
    let dir_path = dir_fd_path(&dir);
    let marker_path = dir_path.join(BOOTSTRAP_PENDING_MARKER);
    match std::fs::symlink_metadata(&marker_path) {
        Ok(_) => pending_marker_id(&marker_path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if store_paths_present(&dir_path) {
                return None;
            }
            create_pending_marker(&dir, &dir_path)
        }
        Err(_) => None,
    }
}

/// True only for an owned, private, zero-byte unanchored artifacts DB with no
/// non-empty SQLite sidecars. Any non-empty, malformed, foreign or sidecar-bearing
/// state fails closed and is never quarantined automatically.
fn artifact_orphan_is_empty(wright_dir: &Path, db_path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::symlink_metadata(db_path) else {
        return false;
    };
    let euid = artifact_euid();
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.uid() != euid
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
        || meta.len() != 0
    {
        return false;
    }
    for suffix in ["-wal", "-journal"] {
        let side = wright_dir.join(format!("artifacts.db{suffix}"));
        match std::fs::symlink_metadata(&side) {
            Ok(sm) => {
                if sm.file_type().is_symlink()
                    || !sm.is_file()
                    || sm.uid() != euid
                    || sm.nlink() != 1
                    || sm.len() != 0
                {
                    return false;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
    }
    let shm = wright_dir.join("artifacts.db-shm");
    match std::fs::symlink_metadata(&shm) {
        Ok(sm) => {
            if sm.file_type().is_symlink()
                || !sm.is_file()
                || sm.uid() != euid
                || sm.nlink() != 1
                || sm.len() != 0
            {
                return false;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return false,
    }
    true
}

fn rename_no_replace(dir: &std::fs::File, from: &str, to: &str) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;
    let from = CString::new(from)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in name"))?;
    let to = CString::new(to)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in name"))?;
    // SAFETY: both C strings are NUL-terminated and live through the syscall; dir is an open directory fd.
    let rc = unsafe {
        libc::renameat2(
            dir.as_raw_fd(),
            from.as_ptr(),
            dir.as_raw_fd(),
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn evidence_stamp() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn quarantine_name(suffix: &str, seq: u64) -> String {
    format!(
        "{QUARANTINE_PREFIX}.{}.{}.{seq}{suffix}",
        evidence_stamp(),
        std::process::id()
    )
}

fn quarantine_exclusive(dir: &std::fs::File, src_name: &str, suffix: &str) -> bool {
    use std::sync::atomic::Ordering;
    for _ in 0..64 {
        let seq = EVIDENCE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dst_name = quarantine_name(suffix, seq);
        match rename_no_replace(dir, src_name, &dst_name) {
            Ok(()) => {
                let _ = dir.sync_all();
                return true;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return false,
        }
    }
    false
}

/// Controlled write-path recovery for a marked first-write crash only. Read
/// paths never call this, and any non-empty or anchored state returns false.
fn recover_orphan_artifact_store(ws_root: &Path) -> bool {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let wright_dir = ws_root.join(".wright");
    let Ok(dir) = open_artifacts_dir(&wright_dir) else {
        return false;
    };
    if !private_wright_dir(&dir) {
        return false;
    }
    let euid = artifact_euid();
    let dir_path = dir_fd_path(&dir);
    let marker_path = dir_path.join(BOOTSTRAP_PENDING_MARKER);
    if pending_marker_id(&marker_path).is_none() {
        return false;
    }
    let lock_path = dir_path.join("artifacts.lock");
    let Ok(lock) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
    else {
        return false;
    };
    let Ok(lmeta) = lock.metadata() else {
        return false;
    };
    if !lmeta.is_file()
        || lmeta.uid() != euid
        || lmeta.nlink() != 1
        || lmeta.mode() & 0o7777 != 0o600
    {
        return false;
    }
    if lock.lock().is_err() {
        return false;
    }
    // Re-check under the lock: another process may have completed bootstrap.
    if pending_marker_id(&marker_path).is_none() {
        return false;
    }
    let initialized_path = dir_path.join("artifacts.initialized");
    match std::fs::symlink_metadata(&initialized_path) {
        Ok(_) => return false,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return false,
    }
    let anchor_path = dir_path.join("artifacts.anchor");
    match std::fs::symlink_metadata(&anchor_path) {
        Ok(_) => return false,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return false,
    }
    let db_path = dir_path.join("artifacts.db");
    if std::fs::symlink_metadata(&db_path).is_err() {
        return false;
    }
    if !artifact_orphan_is_empty(&dir_path, &db_path) {
        return false;
    }
    for suffix in ["-shm", "-wal", "-journal"] {
        let src_name = format!("artifacts.db{suffix}");
        let src_path = dir_path.join(&src_name);
        match std::fs::symlink_metadata(&src_path) {
            Ok(_) => {
                if !quarantine_exclusive(&dir, &src_name, suffix) {
                    return false;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
    }
    quarantine_exclusive(&dir, "artifacts.db", "")
}

fn finalize_bootstrap_marker(ws_root: &Path, id: (u64, u64)) {
    use std::sync::atomic::Ordering;
    let wright_dir = ws_root.join(".wright");
    let Ok(dir) = open_artifacts_dir(&wright_dir) else {
        return;
    };
    if !private_wright_dir(&dir) {
        return;
    }
    let dir_path = dir_fd_path(&dir);
    let marker_path = dir_path.join(BOOTSTRAP_PENDING_MARKER);
    if pending_marker_id(&marker_path) != Some(id) {
        return;
    }
    for _ in 0..64 {
        let seq = BOOTSTRAP_DONE_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!(
            "{BOOTSTRAP_COMPLETED_PREFIX}.{}.{}.{seq}",
            evidence_stamp(),
            std::process::id()
        );
        match rename_no_replace(&dir, BOOTSTRAP_PENDING_MARKER, &name) {
            Ok(()) => {
                let _ = dir.sync_all();
                return;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return,
        }
    }
}

fn read_heads(ws_root: &Path) -> Result<(Heads, String), MaiaError> {
    sealed::read::<Heads>(ws_root)
}

fn update_heads<T, F>(ws_root: &Path, mut mutate: F) -> Result<T, MaiaError>
where
    F: FnMut(&Connection, &Signer, &Heads) -> Result<T, MaiaError>,
{
    sealed::update::<Heads, _>(ws_root, |db, signer, heads| {
        mutate(db, signer, heads)
    })
}

/// Explicit provisioning for an artifacts store. Runtime reads and mutations
/// never provision or auto-create genesis state. A valid pending bootstrap
/// marker with a provably zero-byte unanchored DB quarantines that crash orphan
/// under a unique non-overwriting name before provisioning.
pub fn initialize_artifacts_store(ws_root: &Path) -> Result<(), ArtifactError> {
    let marker = bootstrap_marker_pending_or_arm(ws_root);
    if marker.is_some() {
        let _ = recover_orphan_artifact_store(ws_root);
    }
    sealed::provision::<Heads>(ws_root)?;
    if let Some(id) = marker {
        finalize_bootstrap_marker(ws_root, id);
    }
    Ok(())
}

#[derive(Default)]
pub struct ArtifactManager;
impl ArtifactManager {
    pub fn new() -> Self {
        Self
    }
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_artifact(
        &self,
        ws_root: &Path,
        artifact_id: &str,
        kind: ArtifactKind,
        title: &str,
        session_id: &str,
        run_id: &str,
        content_md: &str,
        request_review: bool,
    ) -> Result<ArtifactRecord, ArtifactError> {
        if !id(artifact_id)
            || !text(title, 512)
            || [session_id, run_id].iter().any(|v| !v.is_empty() && !id(v))
            || content_md.len() > MAX_BYTES
        {
            return Err(invalid("invalid artifact metadata or content above 256 KiB").into());
        }
        Ok(update_heads(ws_root, |db, signer, heads| {
            let previous = heads.0.get(artifact_id);
            if previous.is_none() && heads.0.len() >= MAX_HEADS {
                return Err(MaiaError::new("LIMIT_EXCEEDED", "512 artifact limit"));
            }
            let revision = previous.map_or(0, |r| r.summary.revision) + 1;
            let summary = ArtifactSummary {
                artifact_id: artifact_id.into(),
                kind,
                title: title.into(),
                session_id: session_id.into(),
                run_id: run_id.into(),
                revision,
                approval_state: if request_review {
                    ArtifactApprovalState::AwaitingReview
                } else {
                    ArtifactApprovalState::Draft
                },
                reviewed_by: String::new(),
                content_blake3: blake3_hex(content_md.as_bytes()),
                revision_mac: String::new(),
                pq_alg: String::new(),
                pq_public_fingerprint: String::new(),
                updated_epoch_ms: 0,
            };
            ArtifactRecord {
                summary,
                content_md: content_md.into(),
                review_note: String::new(),
                pq_domain: String::new(),
                pq_root: String::new(),
                pq_signature_hex: String::new(),
            }
            .save(db, signer)
        })?)
    }
    pub fn get_artifact(
        &self,
        ws_root: &Path,
        artifact_id: &str,
    ) -> Result<ArtifactRecord, ArtifactError> {
        Ok(read_heads(ws_root)?
            .0
            .0
            .remove(artifact_id)
            .ok_or_else(missing)?)
    }
    pub fn delete_artifact_with_session(
        &self,
        ws_root: &Path,
        artifact_id: &str,
        broker: &RbacBroker,
        session_token: Option<&str>,
    ) -> Result<bool, ArtifactError> {
        if !id(artifact_id) {
            return Err(invalid("invalid artifact_id").into());
        }
        let actor = broker
            .resolve_verified_actor(session_token)
            .filter(|a| a.role == ActorRole::HumanOperator && a.tier == RdeTier::Tier3Commit)
            .ok_or_else(|| blocked("verified Tier 3 HumanOperator required to delete artifacts"))?;
        Ok(update_heads(ws_root, |db, _signer, heads| {
            let _live = broker
                .resolve_verified_session_identity(&actor.session_id)
                .filter(|a| {
                    a.role == ActorRole::HumanOperator
                        && a.tier == RdeTier::Tier3Commit
                        && a.actor_id == actor.actor_id
                })
                .ok_or_else(|| blocked("live Tier 3 HumanOperator session required"))?;
            if !heads.0.contains_key(artifact_id) {
                return Ok(false);
            }
            db.execute(
                "DELETE FROM artifact_chunks WHERE artifact_id=?1",
                params![artifact_id],
            )?;
            let rows = db.execute(
                "DELETE FROM artifacts WHERE artifact_id=?1",
                params![artifact_id],
            )?;
            Ok(rows > 0)
        })?)
    }
    pub fn list_artifacts(
        &self,
        ws_root: &Path,
        kind_filter: Option<ArtifactKind>,
        state_filter: Option<ArtifactApprovalState>,
    ) -> Result<(Vec<ArtifactSummary>, String), ArtifactError> {
        let (heads, anchor) = read_heads(ws_root)?;
        Ok((
            heads
                .0
                .into_values()
                .map(|r| r.summary)
                .filter(|s| {
                    kind_filter.is_none_or(|k| k == s.kind)
                        && state_filter.is_none_or(|v| v == s.approval_state)
                })
                .collect(),
            anchor,
        ))
    }
    #[allow(clippy::too_many_arguments)]
    pub fn review_artifact_with_session(
        &self,
        ws_root: &Path,
        artifact_id: &str,
        expected_rev: u64,
        approve: bool,
        note: &str,
        broker: &RbacBroker,
        session_token: Option<&str>,
    ) -> Result<ArtifactRecord, ArtifactError> {
        reviewer(broker, session_token)?;
        if note.len() > 4096 {
            return Err(invalid("review note exceeds 4096 bytes").into());
        }
        Ok(update_heads(ws_root, |db, signer, heads| {
            let actor = reviewer(broker, session_token)?;
            let mut r = heads.0.get(artifact_id).ok_or_else(missing)?.clone();
            if r.summary.revision != expected_rev {
                return Err(MaiaError::new("CONFLICT", "artifact revision changed"));
            }
            r.summary.revision += 1;
            r.summary.reviewed_by = actor;
            r.summary.approval_state = if approve {
                ArtifactApprovalState::Approved
            } else {
                ArtifactApprovalState::Rejected
            };
            r.review_note = note.into();
            r.save(db, signer)
        })?)
    }
    pub fn verify_artifact(
        &self,
        ws_root: &Path,
        artifact_id: &str,
    ) -> Result<ArtifactVerificationReport, ArtifactError> {
        // Heads::load verifies content, MAC and pinned PQ receipt; no report on failure.
        let s = self.get_artifact(ws_root, artifact_id)?.summary;
        Ok(ArtifactVerificationReport {
            artifact_id: s.artifact_id,
            revision: s.revision,
            verified: true,
            mac_valid: true,
            pq_valid: true,
            content_blake3: s.content_blake3,
            pq_alg: s.pq_alg,
            pq_public_fingerprint: s.pq_public_fingerprint,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    type Test = Result<(), Box<dyn std::error::Error>>;
    fn put(root: &Path, md: &str, review: bool) -> Result<ArtifactRecord, ArtifactError> {
        ArtifactManager.upsert_artifact(root, "a", ArtifactKind::Plan, "Plan", "s", "r", md, review)
    }
    #[test]
    fn signed_reviews_are_versioned_and_require_live_humans() -> Test {
        let root = sealed::scratch();
        initialize_artifacts_store(&root).expect("explicit provisioning");
        let broker = RbacBroker::new();
        let first = put(&root, "first", true)?;
        assert_eq!(first.summary.revision, 1);
        let review = |rev, ok, token: Option<&str>| {
            ArtifactManager
                .review_artifact_with_session(&root, "a", rev, ok, "reviewed", &broker, token)
        };
        for role in ["HumanOperator", "VerifierNode"] {
            let low = broker.open_session("junior", role, 2, "test", false)?;
            assert_eq!(
                review(1, true, Some(&low.session_token)).unwrap_err().code,
                "POLICY_BLOCKED"
            );
        }
        let op = broker.open_session("reviewer", "HumanOperator", 3, "test", false)?;
        let t = Some(op.session_token.as_str());
        let approved = review(1, true, t)?;
        assert_eq!(approved.summary.revision, 2);
        assert_eq!(
            approved.summary.approval_state,
            ArtifactApprovalState::Approved
        );
        assert_ne!(approved.pq_root, first.pq_root);
        assert_eq!(review(1, false, t).unwrap_err().code, "CONFLICT");
        let draft = put(&root, "next", false)?;
        assert_eq!(draft.summary.approval_state, ArtifactApprovalState::Draft);
        assert!(draft.summary.reviewed_by.is_empty() && draft.review_note.is_empty());
        assert_eq!(put(&root, "third", true)?.summary.revision, 4);
        assert_eq!(
            review(4, false, t)?.summary.approval_state,
            ArtifactApprovalState::Rejected
        );
        assert_eq!(
            put(&root, "fourth", true)?.summary.approval_state,
            ArtifactApprovalState::AwaitingReview
        );
        assert!(broker.revoke_session(&op.session_id).0);
        assert_eq!(review(6, true, t).unwrap_err().code, "POLICY_BLOCKED");
        Ok(())
    }
    #[test]
    fn chunk_boundary_utf8_and_tamper() -> Test {
        for part in [0, 1] {
            let root = sealed::scratch();
            initialize_artifacts_store(&root).expect("explicit provisioning");
            let md = "x".repeat(CHUNK - 1) + "é" + &"y".repeat(MAX_BYTES - CHUNK - 1);
            assert!(put(&root, &(md.clone() + "!"), false).is_err());
            let saved = put(&root, &md, false)?;
            assert_eq!(ArtifactManager.get_artifact(&root, "a")?, saved);
            let report = ArtifactManager.verify_artifact(&root, "a")?;
            assert!(report.verified && report.mac_valid && report.pq_valid);
            assert_eq!(report.pq_alg, "ML-DSA-65");
            let db = Connection::open(root.join(".wright/artifacts.db"))?;
            assert_eq!(
                db.execute(
                    "UPDATE artifact_chunks SET data=zeroblob(length(data)) WHERE part=?",
                    [part]
                )?,
                1
            );
            drop(db);
            assert_eq!(
                ArtifactManager
                    .verify_artifact(&root, "a")
                    .unwrap_err()
                    .code,
                "INTEGRITY_ERROR"
            );
        }
        Ok(())
    }
    #[test]
    fn missing_store_components_and_transplant_fail_closed() -> Test {
        let source = sealed::scratch();
        let dest = sealed::scratch();
        initialize_artifacts_store(&source).expect("provision source");
        initialize_artifacts_store(&dest).expect("provision dest");
        put(&source, "source", false)?;
        put(&dest, "dest", false)?;
        for name in [".wright/artifacts.db", ".wright/artifacts.anchor"] {
            fs::copy(source.join(name), dest.join(name))?;
        }
        let check = |root: &Path| {
            assert_eq!(
                ArtifactManager
                    .list_artifacts(root, None, None)
                    .unwrap_err()
                    .code,
                "INTEGRITY_ERROR"
            )
        };
        check(&dest);
        fs::rename(source.join(".wright/artifacts.db"), source.join("saved.db"))?;
        check(&source);
        assert_eq!(
            put(&source, "replacement", false).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        fs::rename(
            dest.join(".wright/artifacts.anchor"),
            dest.join("saved.anchor"),
        )?;
        check(&dest);
        Ok(())
    }
}

#[cfg(test)]
mod orphan_recovery_tests {
    use super::*;
    use crate::maia_ir::sealed::scratch;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn put(root: &Path, md: &str, review: bool) -> Result<ArtifactRecord, ArtifactError> {
        ArtifactManager.upsert_artifact(root, "a", ArtifactKind::Plan, "Plan", "s", "r", md, review)
    }

    fn write_zero_db(wright: &Path) {
        let db = wright.join("artifacts.db");
        fs::write(&db, b"").expect("create orphan db");
        fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).expect("private db");
    }

    fn names_with_prefix(wright: &Path, prefix: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(wright)
            .expect("read wright")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(prefix))
            .collect();
        names.sort();
        names
    }

    fn quarantine_entries(wright: &Path) -> Vec<String> {
        names_with_prefix(wright, QUARANTINE_PREFIX)
    }

    fn completed_entries(wright: &Path) -> Vec<String> {
        names_with_prefix(wright, BOOTSTRAP_COMPLETED_PREFIX)
    }

    #[test]
    fn runtime_read_and_write_require_explicit_provisioning() {
        let root = scratch();
        assert_eq!(
            ArtifactManager.list_artifacts(&root, None, None).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            put(&root, "must-fail", false).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert!(!root.join(".wright/artifacts.db").exists());
        assert!(!root.join(".wright/artifacts.initialized").exists());

        initialize_artifacts_store(&root).expect("clean explicit provisioning");
        let wright = root.join(".wright");
        assert!(wright.join("artifacts.db").is_file());
        assert!(wright.join("artifacts.anchor").is_file());
        assert!(wright.join("artifacts.initialized").is_file());
        assert!(names_with_prefix(&wright, BOOTSTRAP_PENDING_MARKER).is_empty());
        assert_eq!(completed_entries(&wright).len(), 1);
        assert!(
            ArtifactManager
                .list_artifacts(&root, None, None)
                .expect("read provisioned store")
                .0
                .is_empty()
        );

        let saved = put(&root, "first", false).expect("write provisioned store");
        assert_eq!(saved.summary.revision, 1);
        assert_eq!(
            ArtifactManager.get_artifact(&root, "a").expect("read").content_md,
            "first"
        );

        initialize_artifacts_store(&root).expect("idempotent explicit provisioning");
        assert_eq!(completed_entries(&wright).len(), 1);
    }

    #[test]
    fn first_write_crash_zero_byte_marker_orphan_recovers_on_explicit_init() {
        let root = scratch();
        assert!(
            bootstrap_marker_pending_or_arm(&root).is_some(),
            "fresh provisioning must arm a pending marker"
        );
        let wright = root.join(".wright");
        write_zero_db(&wright);

        initialize_artifacts_store(&root).expect("explicit init recovers marked orphan");
        assert!(names_with_prefix(&wright, BOOTSTRAP_PENDING_MARKER).is_empty());
        assert_eq!(completed_entries(&wright).len(), 1);
        assert!(wright.join("artifacts.initialized").is_file());
        let quarantined = quarantine_entries(&wright);
        assert_eq!(quarantined.len(), 1, "orphan bytes must be preserved under a unique name");
        assert_eq!(fs::read(wright.join(&quarantined[0])).expect("read quarantine").len(), 0);
        assert!(wright.join("artifacts.db").is_file());

        let saved = put(&root, "first", false).expect("write after explicit provisioning");
        assert_eq!(saved.summary.revision, 1);
        assert_eq!(
            ArtifactManager.get_artifact(&root, "a").expect("read").content_md,
            "first"
        );
    }

    #[test]
    fn read_and_write_never_recover_or_auto_provision_unanchored_orphan() {
        let root = scratch();
        assert!(bootstrap_marker_pending_or_arm(&root).is_some());
        let wright = root.join(".wright");
        write_zero_db(&wright);

        assert_eq!(
            ArtifactManager.list_artifacts(&root, None, None).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            ArtifactManager.get_artifact(&root, "a").unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            put(&root, "must-fail", false).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(fs::read(wright.join("artifacts.db")).expect("db intact").len(), 0);
        assert!(quarantine_entries(&wright).is_empty());
        assert_eq!(names_with_prefix(&wright, BOOTSTRAP_PENDING_MARKER).len(), 1);
        assert!(completed_entries(&wright).is_empty());
        assert!(!wright.join("artifacts.initialized").exists());
    }

    #[test]
    fn truncated_and_tampered_unanchored_stores_fail_closed_without_quarantine() {
        let root = scratch();
        assert!(bootstrap_marker_pending_or_arm(&root).is_some());
        let wright = root.join(".wright");
        let db = wright.join("artifacts.db");
        let mut partial = vec![0u8; 4096];
        partial[..16].copy_from_slice(b"SQLite format 3\0");
        fs::write(&db, &partial).expect("write partial db");
        fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).expect("private db");

        assert_eq!(
            ArtifactManager.list_artifacts(&root, None, None).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            put(&root, "must-fail", false).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            initialize_artifacts_store(&root).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(fs::read(&db).expect("partial db intact"), partial);
        assert!(quarantine_entries(&wright).is_empty());

        let healthy = scratch();
        initialize_artifacts_store(&healthy).expect("provision healthy store");
        put(&healthy, "seed", false).expect("seed healthy store");
        let healthy_wright = healthy.join(".wright");
        let healthy_db = healthy_wright.join("artifacts.db");
        let saved_anchor = healthy_wright.join("artifacts.anchor.saved");
        fs::rename(healthy_wright.join("artifacts.anchor"), &saved_anchor).expect("remove anchor");
        fs::write(&healthy_db, b"").expect("truncate db");
        fs::set_permissions(&healthy_db, fs::Permissions::from_mode(0o600)).expect("private db");
        let dir = open_artifacts_dir(&healthy_wright).expect("open wright");
        let dir_path = dir_fd_path(&dir);
        assert!(create_pending_marker(&dir, &dir_path).is_some());

        assert_eq!(
            ArtifactManager.list_artifacts(&healthy, None, None).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            put(&healthy, "must-fail", false).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            initialize_artifacts_store(&healthy).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert!(healthy_db.is_file());
        assert_eq!(fs::read(&healthy_db).expect("zero db intact").len(), 0);
        assert!(quarantine_entries(&healthy_wright).is_empty());
        assert!(healthy_wright.join("artifacts.initialized").is_file());
        fs::rename(&saved_anchor, healthy_wright.join("artifacts.anchor")).expect("restore anchor");
    }

    #[test]
    fn repeated_first_write_crash_recovery_preserves_unique_quarantine_names() {
        let root = scratch();
        assert!(bootstrap_marker_pending_or_arm(&root).is_some());
        let wright = root.join(".wright");
        write_zero_db(&wright);
        assert!(recover_orphan_artifact_store(&root));
        let first = quarantine_entries(&wright);
        assert_eq!(first.len(), 1);

        write_zero_db(&wright);
        initialize_artifacts_store(&root).expect("explicit init recovers second marked orphan");
        let both = quarantine_entries(&wright);
        assert_eq!(both.len(), 2, "repeat recovery must not overwrite prior quarantine");
        assert!(both.contains(&first[0]));
        assert_ne!(both[0], both[1]);
        assert!(names_with_prefix(&wright, BOOTSTRAP_PENDING_MARKER).is_empty());
        assert_eq!(completed_entries(&wright).len(), 1);
        assert!(wright.join("artifacts.initialized").is_file());

        let saved = put(&root, "after-repeats", false).expect("write after explicit provisioning");
        assert_eq!(saved.summary.revision, 1);
        assert_eq!(quarantine_entries(&wright).len(), 2);
    }

    #[test]
    fn non_empty_unanchored_store_fails_closed_even_with_pending_marker() {
        let root = scratch();
        assert!(bootstrap_marker_pending_or_arm(&root).is_some());
        let wright = root.join(".wright");
        let db = wright.join("artifacts.db");
        {
            let conn = Connection::open(&db).expect("open schema-only db");
            for ddl in Heads::SCHEMA {
                conn.execute_batch(ddl).expect("create expected schema");
            }
        }
        fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).expect("private db");
        let bytes = fs::read(&db).expect("schema db bytes");
        assert!(!bytes.is_empty());

        assert_eq!(
            put(&root, "must-fail", false).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            ArtifactManager.list_artifacts(&root, None, None).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(
            initialize_artifacts_store(&root).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert_eq!(fs::read(&db).expect("schema db intact"), bytes);
        assert!(quarantine_entries(&wright).is_empty());
    }

    #[test]
    fn anchored_store_missing_anchor_with_rows_is_never_quarantined() {
        let root = scratch();
        let wright = root.join(".wright");
        initialize_artifacts_store(&root).expect("provision store");
        put(&root, "seed", false).expect("seed");
        let saved_anchor = wright.join("artifacts.anchor.saved");
        fs::rename(wright.join("artifacts.anchor"), &saved_anchor).expect("remove anchor");
        let err = ArtifactManager
            .list_artifacts(&root, None, None)
            .unwrap_err();
        assert_eq!(err.code, "INTEGRITY_ERROR");
        assert!(
            quarantine_entries(&wright).is_empty(),
            "non-empty unanchored state must fail closed, not quarantine"
        );
        assert!(wright.join("artifacts.db").is_file());
        let err = put(&root, "must-fail", false).unwrap_err();
        assert_eq!(err.code, "INTEGRITY_ERROR");
        assert!(quarantine_entries(&wright).is_empty());
        assert_eq!(
            initialize_artifacts_store(&root).unwrap_err().code,
            "INTEGRITY_ERROR"
        );
        assert!(quarantine_entries(&wright).is_empty());
        fs::rename(&saved_anchor, wright.join("artifacts.anchor")).expect("restore anchor");
        assert_eq!(ArtifactManager.get_artifact(&root, "a").expect("recovered").content_md, "seed");
    }
}
