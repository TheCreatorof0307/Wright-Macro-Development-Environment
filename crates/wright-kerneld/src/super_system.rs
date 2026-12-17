//! Operational Super System Signed Release-Artifact & Telemetry Handoff Bridge (M27 v3.0.0).
//!
//! Seals and verifies deterministic, cryptographically attested handoff bundles uniting
//! verified binaries, Maia Canonical IR anchors, active Domain Modality & Konektika policies,
//! 3D CAD/BOM assemblies, and HumanOperator Tier-3 quorum provenance before transitioning
//! artifacts from Wright RDE v3.0.0 into Wright MDE or live Operational Super System pipelines.
//!
//! Security invariants (H1–H12):
//! - Persistence backed by `crate::maia_ir::sealed`: pinned-dirfd `O_NOFOLLOW`, `0600` private
//!   files, owner/nlink verification, `flock`, `SQLITE_OPEN_NOFOLLOW`, `SQLITE_DBCONFIG_DEFENSIVE`,
//!   `ENABLE_TRIGGER=false`, `PRAGMA trusted_schema=OFF`, `SQLITE_LIMIT_LENGTH`, schema allowlist,
//!   bounded anchor reads, workspace-root-bound keyed BLAKE3 (`wright_blake3_keyed_hash_parts`),
//!   and signed two-phase anchor transitions.
//! - Normalized child table + length-prefixed MAC framing for artifacts (no flat delimiter parsing;
//!   rejects `|` and control characters in `rel_path`).
//! - Hard-blocks sealing if unresolved Maia IR violations exist or if human Tier-3 quorum sign-off
//!   is missing.
//! - Re-hashes every referenced workspace artifact via component-wise `O_NOFOLLOW` `openat` and
//!   bounded `.take(SUPER_SYSTEM_MAX_ARTIFACT_BYTES + 1)` at both seal and verify time.

use crate::maia_ir::{
    MaiaError,
    sealed::{self, Signer, Snapshot},
};
use crate::pq_trust::{PQ_DOMAIN_OSS_HANDOFF, PqSignedEnvelope, PqTrustAuthority};
use crate::vcs::blake3_hex;
use rusqlite::{Connection, params};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const BUNDLE_MAC_DOMAIN: &[u8] = b"wright-oss-handoff-bundle-v3";
const ANCHOR_MAC_DOMAIN: &[u8] = b"wright-oss-handoff-anchor-v3";
const MAX_BUNDLES: usize = 4096;
pub const SUPER_SYSTEM_MAX_ARTIFACTS: usize = 64;
pub const SUPER_SYSTEM_MAX_ARTIFACT_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuperSystemError {
    pub code: &'static str,
    pub message: String,
}

impl SuperSystemError {
    fn new(code: &'static str, msg: impl Into<String>) -> Self {
        Self {
            code,
            message: msg.into(),
        }
    }
}

impl fmt::Display for SuperSystemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for SuperSystemError {}

impl From<MaiaError> for SuperSystemError {
    fn from(e: MaiaError) -> Self {
        Self {
            code: e.code,
            message: e.message,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoffArtifactSpec {
    pub kind: String, // "binary" | "maia_ir" | "policy" | "cad_mesh" | "firmware" | "telemetry_schema"
    pub rel_path: String,
    pub blake3_hash: String,
    pub byte_len: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoffSealRequest {
    pub bundle_id: String,
    pub target_system: String,
    pub modality: String,
    pub maia_ir_anchor: String,
    pub unresolved_maia_violations: usize,
    pub quorum_proposal_id: String,
    pub human_approver_id: String,
    pub human_approver_fingerprint: String,
    pub policy_digest: String,
    pub flight_run_id: Option<String>,
    pub flight_bundle_blake3: Option<String>,
    pub compliance_cert_id: Option<String>,
    pub artifact_paths: Vec<(String, String)>, // (kind, workspace_rel_path)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoffBundleRecord {
    pub seq: u64,
    pub bundle_id: String,
    pub target_system: String,
    pub modality: String,
    pub maia_ir_anchor: String,
    pub quorum_proposal_id: String,
    pub human_approver_id: String,
    pub human_approver_fingerprint: String,
    pub policy_digest: String,
    pub flight_run_id: String,
    pub flight_bundle_blake3: String,
    pub compliance_cert_id: String,
    pub artifacts: Vec<HandoffArtifactSpec>,
    pub sealed_epoch_ms: u64,
    pub bundle_mac: String,
    pub pq_alg: String,
    pub pq_root: String,
    pub pq_public_fingerprint: String,
    pub pq_signature_hex: String,
    pub pq_public_pem: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoffVerifyReport {
    pub bundle_id: String,
    pub verified: bool,
    pub mac_valid: bool,
    pub pq_valid: bool,
    pub pq_alg: String,
    pub pq_public_fingerprint: String,
    pub artifacts_checked: usize,
    pub drifted_artifacts: Vec<String>,
    pub detail: String,
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn validate_ident(s: &str, field: &str) -> Result<(), SuperSystemError> {
    if s.is_empty()
        || s.len() > 128
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/'))
        || s.contains("..")
    {
        return Err(SuperSystemError::new(
            "INVALID_INPUT",
            format!("invalid {field}: '{s}'"),
        ));
    }
    Ok(())
}

fn validate_rel_path(rel: &str) -> Result<Vec<String>, SuperSystemError> {
    if rel.is_empty()
        || rel.len() > 512
        || rel.starts_with('/')
        || rel.contains("..")
        || rel.contains('|')
        || rel.contains('\\')
        || rel.chars().any(char::is_control)
    {
        return Err(SuperSystemError::new(
            "POLICY_BLOCKED",
            format!(
                "artifact path escapes workspace confinement or contains forbidden characters: '{rel}'"
            ),
        ));
    }
    let mut parts = Vec::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    SuperSystemError::new("POLICY_BLOCKED", "non-utf8 artifact path component")
                })?;
                if s.is_empty() || s.contains('|') || s.chars().any(char::is_control) {
                    return Err(SuperSystemError::new(
                        "POLICY_BLOCKED",
                        "forbidden artifact path component",
                    ));
                }
                parts.push(s.to_string());
            }
            _ => {
                return Err(SuperSystemError::new(
                    "POLICY_BLOCKED",
                    format!("non-normal artifact path component rejected: '{rel}'"),
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err(SuperSystemError::new(
            "POLICY_BLOCKED",
            "empty artifact path rejected",
        ));
    }
    Ok(parts)
}

/// Opens and hashes a workspace-confined artifact using component-wise `openat(..., O_NOFOLLOW)`
/// from a pinned workspace root descriptor so intermediate directories and leaf files cannot be
/// swapped via symlinks, then reads via a strictly bounded `.take(SUPER_SYSTEM_MAX_ARTIFACT_BYTES + 1)`.
fn open_and_hash_confined_artifact(
    canon_root: &Path,
    rel: &str,
) -> Result<(String, String, u64), SuperSystemError> {
    let parts = validate_rel_path(rel)?;
    let mut dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(canon_root)
        .map_err(|e| {
            SuperSystemError::new("IO_ERROR", format!("open workspace root failed: {e}"))
        })?;

    for seg in &parts[..parts.len() - 1] {
        let cname = CString::new(seg.as_bytes()).map_err(|_| {
            SuperSystemError::new("POLICY_BLOCKED", "interior NUL in artifact path")
        })?;
        // SAFETY: `dir.as_raw_fd()` is a live directory descriptor and `cname` is a valid NUL-terminated path segment.
        let next_fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                cname.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let err = std::io::Error::last_os_error();
            let code = if err.raw_os_error() == Some(libc::ELOOP)
                || err.raw_os_error() == Some(libc::ENOTDIR)
            {
                "POLICY_BLOCKED"
            } else {
                "NOT_FOUND"
            };
            return Err(SuperSystemError::new(
                code,
                format!("artifact '{rel}' directory traversal failed: {err}"),
            ));
        }
        // SAFETY: `next_fd` is a freshly opened valid descriptor.
        dir = unsafe { File::from_raw_fd(next_fd) };
    }

    let leaf = &parts[parts.len() - 1];
    let cleaf = CString::new(leaf.as_bytes()).map_err(|_| {
        SuperSystemError::new("POLICY_BLOCKED", "interior NUL in artifact filename")
    })?;
    // SAFETY: `dir.as_raw_fd()` is a live directory descriptor and `cleaf` is a valid NUL-terminated filename.
    let leaf_fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            cleaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if leaf_fd < 0 {
        let err = std::io::Error::last_os_error();
        let code = if err.raw_os_error() == Some(libc::ELOOP) {
            "POLICY_BLOCKED"
        } else if err.kind() == std::io::ErrorKind::NotFound {
            "NOT_FOUND"
        } else {
            "IO_ERROR"
        };
        return Err(SuperSystemError::new(
            code,
            format!("artifact '{rel}' unreadable: {err}"),
        ));
    }
    // SAFETY: `leaf_fd` is a freshly opened valid file descriptor.
    let f = unsafe { File::from_raw_fd(leaf_fd) };
    let meta = f
        .metadata()
        .map_err(|e| SuperSystemError::new("IO_ERROR", format!("stat artifact failed: {e}")))?;
    if !meta.is_file() || meta.len() > SUPER_SYSTEM_MAX_ARTIFACT_BYTES {
        return Err(SuperSystemError::new(
            "POLICY_BLOCKED",
            "artifact exceeds SUPER_SYSTEM_MAX_ARTIFACT_BYTES or is not a regular file",
        ));
    }

    let norm = parts.join("/");
    let cap = (meta.len().min(SUPER_SYSTEM_MAX_ARTIFACT_BYTES)) as usize;
    let mut bytes = Vec::with_capacity(cap);
    f.take(SUPER_SYSTEM_MAX_ARTIFACT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| SuperSystemError::new("IO_ERROR", format!("read artifact failed: {e}")))?;
    if (bytes.len() as u64) > SUPER_SYSTEM_MAX_ARTIFACT_BYTES {
        return Err(SuperSystemError::new(
            "POLICY_BLOCKED",
            "artifact grew past SUPER_SYSTEM_MAX_ARTIFACT_BYTES during read",
        ));
    }
    // Confirm canonical path remains confined inside `canon_root` (belt-and-suspenders).
    let expected_path = canon_root.join(&norm);
    if let Ok(canon_file) = fs::canonicalize(&expected_path)
        && !canon_file.starts_with(canon_root)
    {
        return Err(SuperSystemError::new(
            "POLICY_BLOCKED",
            format!("artifact '{rel}' resolves outside workspace confinement"),
        ));
    }
    Ok((norm, blake3_hex(&bytes), bytes.len() as u64))
}

fn frame_artifacts(arts: &[HandoffArtifactSpec]) -> Vec<u8> {
    let mut framed_items = Vec::with_capacity(arts.len());
    for a in arts {
        let len_b = a.byte_len.to_le_bytes();
        framed_items.push(sealed::frame(&[
            a.kind.as_bytes(),
            a.rel_path.as_bytes(),
            a.blake3_hash.as_bytes(),
            &len_b,
        ]));
    }
    let refs: Vec<&[u8]> = framed_items.iter().map(Vec::as_slice).collect();
    sealed::frame(&refs)
}

fn compute_bundle_mac(signer: &Signer, rec: &HandoffBundleRecord) -> String {
    let seq_b = rec.seq.to_le_bytes();
    let ts_b = rec.sealed_epoch_ms.to_le_bytes();
    let arts_framed = frame_artifacts(&rec.artifacts);
    signer.mac(
        BUNDLE_MAC_DOMAIN,
        &[
            &seq_b,
            rec.bundle_id.as_bytes(),
            rec.target_system.as_bytes(),
            rec.modality.as_bytes(),
            rec.maia_ir_anchor.as_bytes(),
            rec.quorum_proposal_id.as_bytes(),
            rec.human_approver_id.as_bytes(),
            rec.human_approver_fingerprint.as_bytes(),
            rec.policy_digest.as_bytes(),
            rec.flight_run_id.as_bytes(),
            rec.flight_bundle_blake3.as_bytes(),
            rec.compliance_cert_id.as_bytes(),
            &arts_framed,
            &ts_b,
        ],
    )
}

fn oss_handoff_pq_root(rec: &HandoffBundleRecord) -> String {
    let seq_b = rec.seq.to_be_bytes();
    let ts_b = rec.sealed_epoch_ms.to_be_bytes();
    let arts_framed = frame_artifacts(&rec.artifacts);
    blake3_hex(&sealed::frame(&[
        b"wright-oss-handoff-pq-root-v1",
        &seq_b,
        rec.bundle_id.as_bytes(),
        rec.target_system.as_bytes(),
        rec.modality.as_bytes(),
        rec.maia_ir_anchor.as_bytes(),
        rec.quorum_proposal_id.as_bytes(),
        rec.human_approver_id.as_bytes(),
        rec.human_approver_fingerprint.as_bytes(),
        rec.policy_digest.as_bytes(),
        rec.flight_run_id.as_bytes(),
        rec.flight_bundle_blake3.as_bytes(),
        rec.compliance_cert_id.as_bytes(),
        &arts_framed,
        &ts_b,
        rec.bundle_mac.as_bytes(),
    ]))
}

#[derive(Default)]
struct HandoffStore {
    records: Vec<HandoffBundleRecord>,
}

impl Snapshot for HandoffStore {
    const NAME: &'static str = "super_system";
    const SCHEMA: &'static [&'static str] = &[
        "CREATE TABLE handoff_bundles(
            seq INTEGER PRIMARY KEY, bundle_id TEXT NOT NULL, target_system TEXT NOT NULL,
            modality TEXT NOT NULL, maia_ir_anchor TEXT NOT NULL, quorum_proposal_id TEXT NOT NULL,
            human_approver_id TEXT NOT NULL, human_approver_fingerprint TEXT NOT NULL,
            policy_digest TEXT NOT NULL, flight_run_id TEXT NOT NULL,
            flight_bundle_blake3 TEXT NOT NULL, compliance_cert_id TEXT NOT NULL,
            sealed_epoch_ms INTEGER NOT NULL, bundle_mac TEXT NOT NULL,
            pq_alg TEXT NOT NULL, pq_root TEXT NOT NULL, pq_public_fingerprint TEXT NOT NULL,
            pq_signature_hex TEXT NOT NULL, pq_public_pem TEXT NOT NULL
        ) STRICT, WITHOUT ROWID",
        "CREATE TABLE handoff_artifacts(
            bundle_seq INTEGER NOT NULL REFERENCES handoff_bundles(seq),
            idx INTEGER NOT NULL, kind TEXT NOT NULL, rel_path TEXT NOT NULL,
            blake3_hash TEXT NOT NULL, byte_len INTEGER NOT NULL,
            PRIMARY KEY(bundle_seq, idx)
        ) STRICT, WITHOUT ROWID",
    ];

    fn load(db: &Connection, signer: &Signer) -> Result<Self, MaiaError> {
        let mut store = Self::default();
        let mut seen_ids = BTreeSet::new();
        {
            let mut stmt = db.prepare(
                "SELECT seq, bundle_id, target_system, modality, maia_ir_anchor,
                        quorum_proposal_id, human_approver_id, human_approver_fingerprint,
                        policy_digest, flight_run_id, flight_bundle_blake3, compliance_cert_id,
                        sealed_epoch_ms, bundle_mac, pq_alg, pq_root, pq_public_fingerprint,
                        pq_signature_hex, pq_public_pem
                 FROM handoff_bundles ORDER BY seq ASC LIMIT ?1",
            )?;
            let mut rows = stmt.query([(MAX_BUNDLES + 1) as i64])?;
            while let Some(row) = rows.next()? {
                if store.records.len() >= MAX_BUNDLES {
                    return Err(MaiaError::integrity("super_system bundle limit exceeded"));
                }
                let seq_raw: i64 = row.get(0)?;
                let seq = u64::try_from(seq_raw)
                    .map_err(|_| MaiaError::integrity("negative bundle seq"))?;
                if seq != (store.records.len() as u64) + 1 {
                    return Err(MaiaError::integrity("non-contiguous bundle sequence"));
                }
                let bundle_id: String = row.get(1)?;
                if !seen_ids.insert(bundle_id.clone()) {
                    return Err(MaiaError::integrity("duplicate bundle_id in store"));
                }
                let epoch_raw: i64 = row.get(12)?;
                let sealed_epoch_ms = u64::try_from(epoch_raw)
                    .map_err(|_| MaiaError::integrity("negative bundle epoch"))?;
                store.records.push(HandoffBundleRecord {
                    seq,
                    bundle_id,
                    target_system: row.get(2)?,
                    modality: row.get(3)?,
                    maia_ir_anchor: row.get(4)?,
                    quorum_proposal_id: row.get(5)?,
                    human_approver_id: row.get(6)?,
                    human_approver_fingerprint: row.get(7)?,
                    policy_digest: row.get(8)?,
                    flight_run_id: row.get(9)?,
                    flight_bundle_blake3: row.get(10)?,
                    compliance_cert_id: row.get(11)?,
                    artifacts: Vec::new(),
                    sealed_epoch_ms,
                    bundle_mac: row.get(13)?,
                    pq_alg: row.get(14)?,
                    pq_root: row.get(15)?,
                    pq_public_fingerprint: row.get(16)?,
                    pq_signature_hex: row.get(17)?,
                    pq_public_pem: row.get(18)?,
                });
            }
        }

        let max_art_rows = (MAX_BUNDLES * SUPER_SYSTEM_MAX_ARTIFACTS) as i64;
        {
            let mut astmt = db.prepare(
                "SELECT bundle_seq, idx, kind, rel_path, blake3_hash, byte_len
                 FROM handoff_artifacts ORDER BY bundle_seq ASC, idx ASC LIMIT ?1",
            )?;
            let mut rows = astmt.query([max_art_rows + 1])?;
            let mut total_arts = 0i64;
            while let Some(row) = rows.next()? {
                total_arts += 1;
                if total_arts > max_art_rows {
                    return Err(MaiaError::integrity(
                        "super_system artifact row limit exceeded",
                    ));
                }
                let bseq_raw: i64 = row.get(0)?;
                let idx_raw: i64 = row.get(1)?;
                let len_raw: i64 = row.get(5)?;
                let bseq = usize::try_from(bseq_raw)
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .ok_or_else(|| MaiaError::integrity("invalid artifact bundle_seq"))?;
                let rec = store
                    .records
                    .get_mut(bseq)
                    .ok_or_else(|| MaiaError::integrity("orphan artifact row"))?;
                let idx = usize::try_from(idx_raw)
                    .map_err(|_| MaiaError::integrity("invalid artifact idx"))?;
                if idx != rec.artifacts.len() || rec.artifacts.len() >= SUPER_SYSTEM_MAX_ARTIFACTS {
                    return Err(MaiaError::integrity(
                        "non-contiguous or excessive artifact idx",
                    ));
                }
                let byte_len = u64::try_from(len_raw)
                    .map_err(|_| MaiaError::integrity("negative artifact byte_len"))?;
                let rel_path: String = row.get(3)?;
                validate_rel_path(&rel_path)
                    .map_err(|_| MaiaError::integrity("unsafe stored artifact rel_path"))?;
                rec.artifacts.push(HandoffArtifactSpec {
                    kind: row.get(2)?,
                    rel_path,
                    blake3_hash: row.get(4)?,
                    byte_len,
                });
            }
        }

        for rec in &store.records {
            if rec.artifacts.is_empty() {
                return Err(MaiaError::integrity("bundle missing artifacts"));
            }
            let expected = compute_bundle_mac(signer, rec);
            if !sealed::matches_mac(&rec.bundle_mac, &expected) {
                return Err(MaiaError::integrity(format!(
                    "bundle '{}' keyed BLAKE3 MAC mismatch",
                    rec.bundle_id
                )));
            }
        }
        Ok(store)
    }

    fn anchor(&self, signer: &Signer) -> String {
        let count_b = (self.records.len() as u64).to_le_bytes();
        let mut chain = String::from("genesis");
        for r in &self.records {
            chain = signer.mac(
                ANCHOR_MAC_DOMAIN,
                &[
                    chain.as_bytes(),
                    &r.seq.to_le_bytes(),
                    r.bundle_id.as_bytes(),
                    r.bundle_mac.as_bytes(),
                    r.pq_alg.as_bytes(),
                    r.pq_root.as_bytes(),
                    r.pq_public_fingerprint.as_bytes(),
                    r.pq_signature_hex.as_bytes(),
                ],
            );
        }
        signer.mac(ANCHOR_MAC_DOMAIN, &[&count_b, chain.as_bytes()])
    }
}

/// Explicitly provision the sealed super-system handoff store in `<ws_root>/.wright`.
/// Runtime reads and writes fail closed until this is invoked during workspace
/// initialization or explicit recovery.
pub fn initialize_super_system_store(ws_root: &Path) -> Result<(), SuperSystemError> {
    sealed::provision::<HandoffStore>(ws_root).map_err(SuperSystemError::from)
}

#[derive(Default)]
pub struct SuperSystemBridge {
    mu: Mutex<()>,
}

impl SuperSystemBridge {
    pub fn new() -> Self {
        Self { mu: Mutex::new(()) }
    }

    /// Seals a cryptographically signed Operational Super System handoff bundle.
    /// Hard-blocks on unresolved Maia IR violations, missing human T3 quorum sign-off,
    /// or unconfined/unreadable artifacts.
    pub fn seal_handoff_bundle(
        &self,
        ws_root: &Path,
        req: HandoffSealRequest,
    ) -> Result<HandoffBundleRecord, SuperSystemError> {
        let _guard = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        validate_ident(&req.bundle_id, "bundle_id")?;
        validate_ident(&req.target_system, "target_system")?;
        validate_ident(&req.modality, "modality")?;

        if req.unresolved_maia_violations > 0 {
            return Err(SuperSystemError::new(
                "POLICY_BLOCKED",
                format!(
                    "cannot seal Operational Super System bundle with {} unresolved Maia IR violation(s)",
                    req.unresolved_maia_violations
                ),
            ));
        }
        if req.quorum_proposal_id.trim().is_empty()
            || req.human_approver_id.trim().is_empty()
            || req.human_approver_fingerprint.trim().len() < 16
        {
            return Err(SuperSystemError::new(
                "POLICY_BLOCKED",
                "Operational Super System handoff requires verified HumanOperator Tier-3 quorum sign-off",
            ));
        }
        if req.artifact_paths.is_empty() || req.artifact_paths.len() > SUPER_SYSTEM_MAX_ARTIFACTS {
            return Err(SuperSystemError::new(
                "INVALID_INPUT",
                format!(
                    "artifact_paths must contain 1..={SUPER_SYSTEM_MAX_ARTIFACTS} workspace artifacts"
                ),
            ));
        }
        for (kind, rel) in &req.artifact_paths {
            validate_ident(kind, "artifact_kind")?;
            validate_rel_path(rel)?;
        }

        let res = sealed::update::<HandoffStore, _>(ws_root, |db, signer, before| {
            if before.records.len() >= MAX_BUNDLES {
                return Err(MaiaError::new(
                    "POLICY_BLOCKED",
                    "super_system bundle capacity reached",
                ));
            }
            if before.records.iter().any(|r| r.bundle_id == req.bundle_id) {
                return Err(MaiaError::new(
                    "INVALID_INPUT",
                    format!("bundle_id '{}' already sealed", req.bundle_id),
                ));
            }

            let mut artifacts = Vec::with_capacity(req.artifact_paths.len());
            for (kind, rel) in &req.artifact_paths {
                let (norm_rel, digest, byte_len) =
                    open_and_hash_confined_artifact(signer.root(), rel)
                        .map_err(|e| MaiaError::new(e.code, e.message))?;
                artifacts.push(HandoffArtifactSpec {
                    kind: kind.clone(),
                    rel_path: norm_rel,
                    blake3_hash: digest,
                    byte_len,
                });
            }

            let next_seq = (before.records.len() as u64) + 1;
            let flight_run_id = req.flight_run_id.unwrap_or_default();
            let flight_bundle_blake3 = req.flight_bundle_blake3.unwrap_or_default();
            let compliance_cert_id = req.compliance_cert_id.unwrap_or_default();
            if !flight_run_id.is_empty() {
                validate_ident(&flight_run_id, "flight_run_id")
                    .map_err(|e| MaiaError::new(e.code, e.message))?;
            }
            if !compliance_cert_id.is_empty() {
                validate_ident(&compliance_cert_id, "compliance_cert_id")
                    .map_err(|e| MaiaError::new(e.code, e.message))?;
            }
            let mut rec = HandoffBundleRecord {
                seq: next_seq,
                bundle_id: req.bundle_id,
                target_system: req.target_system,
                modality: req.modality,
                maia_ir_anchor: req.maia_ir_anchor,
                quorum_proposal_id: req.quorum_proposal_id,
                human_approver_id: req.human_approver_id,
                human_approver_fingerprint: req.human_approver_fingerprint,
                policy_digest: req.policy_digest,
                flight_run_id,
                flight_bundle_blake3,
                compliance_cert_id,
                artifacts,
                sealed_epoch_ms: epoch_ms(),
                bundle_mac: String::new(),
                pq_alg: String::new(),
                pq_root: String::new(),
                pq_public_fingerprint: String::new(),
                pq_signature_hex: String::new(),
                pq_public_pem: String::new(),
            };
            rec.bundle_mac = compute_bundle_mac(signer, &rec);
            let pq_root = oss_handoff_pq_root(&rec);
            let pq_auth = PqTrustAuthority::global()
                .map_err(|e| MaiaError::new(e.code, e.message))?;
            let pq_env = pq_auth
                .sign_domain_root(PQ_DOMAIN_OSS_HANDOFF, &pq_root)
                .map_err(|e| MaiaError::new(e.code, e.message))?;
            rec.pq_alg = pq_env.alg;
            rec.pq_root = pq_env.root;
            rec.pq_public_fingerprint = pq_env.public_fingerprint;
            rec.pq_signature_hex = pq_env.signature_hex;
            rec.pq_public_pem = pq_env.public_pem;

            db.execute(
                "INSERT INTO handoff_bundles (
                     seq, bundle_id, target_system, modality, maia_ir_anchor,
                     quorum_proposal_id, human_approver_id, human_approver_fingerprint,
                     policy_digest, flight_run_id, flight_bundle_blake3, compliance_cert_id,
                     sealed_epoch_ms, bundle_mac, pq_alg, pq_root, pq_public_fingerprint,
                     pq_signature_hex, pq_public_pem
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
                params![
                    rec.seq as i64,
                    rec.bundle_id,
                    rec.target_system,
                    rec.modality,
                    rec.maia_ir_anchor,
                    rec.quorum_proposal_id,
                    rec.human_approver_id,
                    rec.human_approver_fingerprint,
                    rec.policy_digest,
                    rec.flight_run_id,
                    rec.flight_bundle_blake3,
                    rec.compliance_cert_id,
                    rec.sealed_epoch_ms as i64,
                    rec.bundle_mac,
                    rec.pq_alg,
                    rec.pq_root,
                    rec.pq_public_fingerprint,
                    rec.pq_signature_hex,
                    rec.pq_public_pem,
                ],
            )?;
            for (idx, art) in rec.artifacts.iter().enumerate() {
                db.execute(
                    "INSERT INTO handoff_artifacts (
                         bundle_seq, idx, kind, rel_path, blake3_hash, byte_len
                     ) VALUES (?1,?2,?3,?4,?5,?6)",
                    params![
                        rec.seq as i64,
                        idx as i64,
                        art.kind,
                        art.rel_path,
                        art.blake3_hash,
                        art.byte_len as i64,
                    ],
                )?;
            }
            Ok(rec)
        })?;
        Ok(res)
    }

    /// Verifies a sealed handoff bundle's external anchor, keyed BLAKE3 signature, AND
    /// re-hashes every referenced workspace artifact on disk to detect post-seal TOCTOU drift.
    pub fn verify_handoff_bundle(
        &self,
        ws_root: &Path,
        bundle_id: &str,
    ) -> Result<HandoffVerifyReport, SuperSystemError> {
        let _guard = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        validate_ident(bundle_id, "bundle_id")?;
        let canon: PathBuf = fs::canonicalize(ws_root).map_err(|e| {
            SuperSystemError::new("INVALID_INPUT", format!("workspace invalid: {e}"))
        })?;
        let (store, _anchor) = sealed::read::<HandoffStore>(&canon)?;
        let rec = store
            .records
            .iter()
            .find(|r| r.bundle_id == bundle_id)
            .ok_or_else(|| {
                SuperSystemError::new("NOT_FOUND", format!("bundle '{bundle_id}' not found"))
            })?;

        let mut drifted = Vec::new();
        for art in &rec.artifacts {
            match open_and_hash_confined_artifact(&canon, &art.rel_path) {
                Ok((_, digest, len))
                    if sealed::matches_mac(&digest, &art.blake3_hash) && len == art.byte_len => {}
                Ok(_) => drifted.push(format!("{}:digest_or_len_mismatch", art.rel_path)),
                Err(e) => drifted.push(format!("{}:{}", art.rel_path, e.code)),
            }
        }
        let expected_pq_root = oss_handoff_pq_root(rec);
        let pq_env = PqSignedEnvelope {
            alg: rec.pq_alg.clone(),
            domain: PQ_DOMAIN_OSS_HANDOFF.to_string(),
            root: rec.pq_root.clone(),
            signature_hex: rec.pq_signature_hex.clone(),
            public_fingerprint: rec.pq_public_fingerprint.clone(),
            public_pem: rec.pq_public_pem.clone(),
        };
        let pq_valid =
            sealed::matches_mac(&rec.pq_root, &expected_pq_root) && pq_env.verify_self().is_ok();
        let verified = drifted.is_empty() && pq_valid;
        Ok(HandoffVerifyReport {
            bundle_id: rec.bundle_id.clone(),
            verified,
            mac_valid: true,
            pq_valid,
            pq_alg: rec.pq_alg.clone(),
            pq_public_fingerprint: rec.pq_public_fingerprint.clone(),
            artifacts_checked: rec.artifacts.len(),
            drifted_artifacts: drifted.clone(),
            detail: if verified {
                format!(
                    "VERIFIED: {} artifacts bit-exact + keyed BLAKE3 + {} PQ provenance (fp={})",
                    rec.artifacts.len(),
                    rec.pq_alg,
                    &rec.pq_public_fingerprint[..rec.pq_public_fingerprint.len().min(16)]
                )
            } else if !pq_valid {
                "PQ_SIGNATURE_INVALID: ML-DSA-65 provenance verification failed".to_string()
            } else {
                format!("DRIFT_DETECTED: {}", drifted.join(", "))
            },
        })
    }

    pub fn list_bundles(
        &self,
        ws_root: &Path,
    ) -> Result<(Vec<HandoffBundleRecord>, String), SuperSystemError> {
        let _guard = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        let (store, anchor) = sealed::read::<HandoffStore>(ws_root)?;
        Ok((store.records, anchor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn sample_req(bundle_id: &str, artifacts: Vec<(String, String)>) -> HandoffSealRequest {
        HandoffSealRequest {
            bundle_id: bundle_id.into(),
            target_system: "flight-ctrl-01".into(),
            modality: "AerospaceCad".into(),
            maia_ir_anchor: "a".repeat(64),
            unresolved_maia_violations: 0,
            quorum_proposal_id: "q-100".into(),
            human_approver_id: "M".into(),
            human_approver_fingerprint: "f".repeat(64),
            policy_digest: "p".repeat(64),
            flight_run_id: Some("flight-100".into()),
            flight_bundle_blake3: Some("b".repeat(64)),
            compliance_cert_id: Some("cert-do178c-1".into()),
            artifact_paths: artifacts,
        }
    }

    #[test]
    fn test_m27_super_system_handoff_seal_verify_toctou_gates_and_fail_closed_anchor() {
        let ws = sealed::scratch();
        initialize_super_system_store(&ws).expect("provision super-system store");
        fs::write(ws.join("firmware.bin"), b"\x7fELF-wright-firmware-v3").unwrap();
        fs::write(ws.join("wing_spar.stl"), b"solid spar\nendsolid spar\n").unwrap();

        let bridge = SuperSystemBridge::new();

        // 1. Unresolved Maia IR violations -> hard POLICY_BLOCKED.
        let mut req_bad_maia = sample_req(
            "rel-bad-maia",
            vec![("firmware".into(), "firmware.bin".into())],
        );
        req_bad_maia.unresolved_maia_violations = 1;
        let bad_maia = bridge.seal_handoff_bundle(&ws, req_bad_maia).unwrap_err();
        assert_eq!(bad_maia.code, "POLICY_BLOCKED");

        // 2. Missing human T3 quorum sign-off -> hard POLICY_BLOCKED.
        let mut req_bad_q = sample_req(
            "rel-bad-q",
            vec![("firmware".into(), "firmware.bin".into())],
        );
        req_bad_q.quorum_proposal_id.clear();
        req_bad_q.human_approver_id.clear();
        req_bad_q.human_approver_fingerprint.clear();
        let bad_quorum = bridge.seal_handoff_bundle(&ws, req_bad_q).unwrap_err();
        assert_eq!(bad_quorum.code, "POLICY_BLOCKED");

        // 3. Valid seal + bit-exact verify.
        let rec = bridge
            .seal_handoff_bundle(
                &ws,
                sample_req(
                    "rel-v3.0.0",
                    vec![
                        ("firmware".into(), "firmware.bin".into()),
                        ("cad_mesh".into(), "wing_spar.stl".into()),
                    ],
                ),
            )
            .expect("valid seal");
        assert_eq!(rec.bundle_mac.len(), 64);
        assert_eq!(rec.pq_alg, "ML-DSA-65");
        assert_eq!(rec.pq_public_fingerprint.len(), 64);
        assert_eq!(rec.pq_signature_hex.len(), 3309 * 2);
        assert_eq!(rec.artifacts.len(), 2);

        let vr = bridge
            .verify_handoff_bundle(&ws, "rel-v3.0.0")
            .expect("verify clean");
        assert!(vr.verified && vr.mac_valid && vr.pq_valid && vr.drifted_artifacts.is_empty());

        // 4. Post-seal disk mutation (TOCTOU drift) MUST be caught.
        fs::write(ws.join("firmware.bin"), b"\x7fELF-TAMPERED").unwrap();
        let vr_drift = bridge
            .verify_handoff_bundle(&ws, "rel-v3.0.0")
            .expect("verify drift");
        assert!(!vr_drift.verified);
        assert_eq!(vr_drift.drifted_artifacts.len(), 1);

        // 5. Missing DB while external anchor exists -> fail closed INTEGRITY_ERROR.
        fs::remove_file(ws.join(".wright/super_system.db")).unwrap();
        let missing_err = bridge.list_bundles(&ws).unwrap_err();
        assert_eq!(missing_err.code, "INTEGRITY_ERROR");
    }

    #[test]
    fn test_m27_super_system_blocks_delimiter_injection_and_symlinks() {
        let ws = sealed::scratch();
        initialize_super_system_store(&ws).expect("provision super-system store");
        let bridge = SuperSystemBridge::new();

        // Delimiter '|' and newline '\n' in rel_path MUST be rejected with POLICY_BLOCKED.
        for bad_rel in [
            "fw|forged|0000|1",
            "fw.bin\nfirmware|evil|abcd|9",
            "../outside.bin",
            "/etc/passwd",
        ] {
            let err = bridge
                .seal_handoff_bundle(
                    &ws,
                    sample_req("rel-delim", vec![("firmware".into(), bad_rel.into())]),
                )
                .unwrap_err();
            assert_eq!(
                err.code, "POLICY_BLOCKED",
                "must block unsafe rel_path '{bad_rel}'"
            );
        }

        // Symlinked artifact inside workspace MUST be rejected via O_NOFOLLOW.
        fs::write(ws.join("real.bin"), b"payload").unwrap();
        std::os::unix::fs::symlink(ws.join("real.bin"), ws.join("link.bin")).unwrap();
        let sym_err = bridge
            .seal_handoff_bundle(
                &ws,
                sample_req("rel-sym", vec![("firmware".into(), "link.bin".into())]),
            )
            .unwrap_err();
        assert_eq!(sym_err.code, "POLICY_BLOCKED");
    }

    #[test]
    fn test_m27_super_system_rejects_cross_workspace_transplant_and_deleted_anchor() {
        let ws_a = sealed::scratch();
        let ws_b = sealed::scratch();
        initialize_super_system_store(&ws_a).expect("provision source super-system store");
        initialize_super_system_store(&ws_b).expect("provision destination super-system store");
        fs::write(ws_a.join("firmware.bin"), b"alpha").unwrap();
        fs::write(ws_b.join("firmware.bin"), b"alpha").unwrap();

        let bridge = SuperSystemBridge::new();
        bridge
            .seal_handoff_bundle(
                &ws_a,
                sample_req("rel-a", vec![("firmware".into(), "firmware.bin".into())]),
            )
            .expect("seal in workspace A");

        // Transplant full (.db, .anchor) pair from workspace A into workspace B.
        let wb_dir = ws_b.join(".wright");
        fs::create_dir_all(&wb_dir).unwrap();
        fs::set_permissions(&wb_dir, fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["super_system.db", "super_system.anchor"] {
            let dst = wb_dir.join(name);
            fs::copy(ws_a.join(".wright").join(name), &dst).unwrap();
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let transplant_err = bridge.list_bundles(&ws_b).unwrap_err();
        assert_eq!(
            transplant_err.code, "INTEGRITY_ERROR",
            "workspace-root-bound MAC must reject cross-workspace transplant"
        );

        // Deleting external anchor on workspace A MUST fail closed (even on reads).
        fs::remove_file(ws_a.join(".wright/super_system.anchor")).unwrap();
        let orphan_db_err = bridge.list_bundles(&ws_a).unwrap_err();
        assert_eq!(orphan_db_err.code, "INTEGRITY_ERROR");
    }
}
