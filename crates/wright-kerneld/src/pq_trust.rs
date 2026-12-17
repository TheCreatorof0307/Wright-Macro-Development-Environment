//! Post-Quantum Trust Runtime & Live PQ-TLS 1.3 Mesh Peering (Wright MDE v4.0.0).
//!
//! Wires the OpenSSL 4.x `pq` (`ML-DSA-65`) and `mesh_tls` (`TLS 1.3` + `X25519MLKEM768` +
//! `ML-DSA-65` + BLAKE3 SPKI pinning) primitives into live Ring 0 control-plane operations:
//! - Persistent `0600` node `ML-DSA-65` signing identity (`O_NOFOLLOW`, owner/nlink checks,
//!   explicit volatile zeroization of temporary private key buffers).
//! - Domain-separated `ML-DSA-65` provenance receipts for:
//!     * `wright-audit-checkpoint-v1` (RBAC BLAKE3 audit chain head checkpoints)
//!     * `wright-cicd-release-v1` (air-gapped CI/CD provenance & release rollbacks)
//!     * `wright-oss-handoff-pq-v1` (Operational Super System signed handoff bundles)
//!     * `wright-mesh-batch-v1` (peered State B delta batch exchange)
//!     * `wright-mde-compliance-v1` / `wright-mde-twin-v1` / `wright-mde-federation-v1`
//! - Live mutually-authenticated `PQ-TLS 1.3` (`X25519MLKEM768` + `ML-DSA-65` + BLAKE3 SPKI pin)
//!   State B delta batch transport between peered `SyncMeshManager` workspaces.
//!
//! Frame-path invariant: `ML-DSA-65` signing (~369 us) and TLS 1.3 handshakes execute strictly on
//! control-plane / release / peering RPCs and NEVER touch the `< 10000 ns` SHM frame hot path.

use crate::mesh_tls::{
    MeshTlsClient, MeshTlsConfig, MeshTlsServer, decode_delta_envelope, encode_delta_envelope,
    spki_pin_for_cert_pem,
};
use crate::pq::{self, PqError, RECEIPT_ALG, Receipt, ReceiptKey};
use crate::sync_mesh::{SignedDeltaEnvelope, SyncMeshManager, SyncState};
use crate::vcs::blake3_hex;
use crate::wire::{MsgValue, decode_raw, encode_raw};
use std::ffi::{CStr, CString};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const PQ_DOMAIN_AUDIT_CHECKPOINT: &str = "wright-audit-checkpoint-v1";
pub const PQ_DOMAIN_CICD_RELEASE: &str = "wright-cicd-release-v1";
pub const PQ_DOMAIN_OSS_HANDOFF: &str = "wright-oss-handoff-pq-v1";
pub const PQ_DOMAIN_MESH_BATCH: &str = "wright-mesh-batch-v1";
pub const PQ_DOMAIN_MDE_COMPLIANCE: &str = "wright-mde-compliance-v1";
pub const PQ_DOMAIN_MDE_TWIN: &str = "wright-mde-twin-v1";
pub const PQ_DOMAIN_MDE_FEDERATION: &str = "wright-mde-federation-v1";

const MAX_KEY_PEM_BYTES: u64 = 64 * 1024;
const MAX_MESH_FRAME_BYTES: usize = 1024 * 1024;
const ERR_CAP: usize = 512;

unsafe extern "C" {
    fn wright_pq_keygen(
        alg: *const c_char,
        out_priv_pem: *mut *mut c_char,
        out_pub_pem: *mut *mut c_char,
        err: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn wright_pq_free(p: *mut c_void);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqTrustError {
    pub code: &'static str,
    pub message: String,
}

impl PqTrustError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for PqTrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for PqTrustError {}

impl From<PqError> for PqTrustError {
    fn from(e: PqError) -> Self {
        Self::new("PQ_ERROR", e.message().to_string())
    }
}

/// Volatile memory zeroizer so temporary private PEM bytes cannot linger in freed heap buffers.
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid aligned mutable reference within `buf`.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSignedEnvelope {
    pub alg: String,
    pub domain: String,
    pub root: String,
    pub signature_hex: String,
    pub public_fingerprint: String,
    pub public_pem: String,
}

impl PqSignedEnvelope {
    pub fn to_receipt(&self) -> Receipt {
        Receipt {
            alg: self.alg.clone(),
            domain: self.domain.clone(),
            root: self.root.clone(),
            signature_hex: self.signature_hex.clone(),
        }
    }

    /// Independently verifies the detached ML-DSA-65 signature and public-key fingerprint binding.
    pub fn verify_self(&self) -> Result<(), PqTrustError> {
        if self.public_pem.trim().is_empty() {
            return Err(PqTrustError::new(
                "INTEGRITY_ERROR",
                "missing ML-DSA-65 public_pem",
            ));
        }
        let expected_fp = blake3_hex(self.public_pem.as_bytes());
        if !ct_eq_str(&expected_fp, &self.public_fingerprint) {
            return Err(PqTrustError::new(
                "INTEGRITY_ERROR",
                "ML-DSA-65 public_fingerprint does not match public_pem",
            ));
        }
        pq::verify(&self.public_pem, &self.to_receipt())
            .map_err(|e| PqTrustError::new("INTEGRITY_ERROR", e.message().to_string()))
    }
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqPostureSnapshot {
    pub backend_verified: bool,
    pub signature_alg: String,
    pub tls_protocol: String,
    pub tls_hybrid_group: String,
    pub tls_ciphers: Vec<String>,
    pub spki_pinning: bool,
    pub zero_rtt_disabled: bool,
    pub public_fingerprint: String,
    pub public_pem: String,
    pub key_storage_path: String,
    pub receipts_signed_total: u64,
}

/// Persistent or ephemeral sovereign `ML-DSA-65` trust authority for a Wright kernel node.
pub struct PqTrustAuthority {
    key: ReceiptKey,
    key_storage_path: String,
    receipts_signed: std::sync::atomic::AtomicU64,
}

impl PqTrustAuthority {
    /// Loads or atomically generates a `0600` persistent `ML-DSA-65` keypair under `state_dir`.
    pub fn load_or_create(state_dir: &Path) -> Result<Self, PqTrustError> {
        pq::ensure_backend()?;
        ensure_private_dir(state_dir)?;
        let priv_path = state_dir.join("pq_mldsa65_node.key.pem");
        let pub_path = state_dir.join("pq_mldsa65_node.pub.pem");

        if priv_path.exists() && pub_path.exists() {
            let mut priv_bytes = read_private_file_strict(&priv_path, true)?;
            let pub_bytes = read_private_file_strict(&pub_path, false)?;
            let priv_pem = String::from_utf8(priv_bytes.clone()).map_err(|_| {
                zeroize_bytes(&mut priv_bytes);
                PqTrustError::new("INTEGRITY_ERROR", "PQ private key PEM is not valid UTF-8")
            })?;
            zeroize_bytes(&mut priv_bytes);
            let pub_pem = String::from_utf8(pub_bytes).map_err(|_| {
                PqTrustError::new("INTEGRITY_ERROR", "PQ public key PEM is not valid UTF-8")
            })?;
            let key = ReceiptKey::from_pems(priv_pem, pub_pem);
            // Prove loaded keypair self-signs and verifies before trusting it.
            let probe = key
                .sign("wright-pq-boot-probe-v1", &blake3_hex(b"wright-v4-pq-probe"))
                .map_err(|e| {
                    PqTrustError::new(
                        "INTEGRITY_ERROR",
                        format!("stored ML-DSA-65 key failed self-sign probe: {e}"),
                    )
                })?;
            pq::verify(key.public_pem(), &probe).map_err(|e| {
                PqTrustError::new(
                    "INTEGRITY_ERROR",
                    format!("stored ML-DSA-65 key failed self-verify probe: {e}"),
                )
            })?;
            return Ok(Self {
                key,
                key_storage_path: priv_path.to_string_lossy().into_owned(),
                receipts_signed: std::sync::atomic::AtomicU64::new(0),
            });
        }

        let (mut priv_pem, pub_pem) = generate_mldsa65_pem_pair()?;
        write_atomic_file_strict(&priv_path, priv_pem.as_bytes(), 0o600)?;
        write_atomic_file_strict(&pub_path, pub_pem.as_bytes(), 0o644)?;
        let key = ReceiptKey::from_pems(priv_pem.clone(), pub_pem);
        // SAFETY: clearing temporary Rust String copy of private key PEM after transfer.
        unsafe { zeroize_bytes(priv_pem.as_bytes_mut()) };
        Ok(Self {
            key,
            key_storage_path: priv_path.to_string_lossy().into_owned(),
            receipts_signed: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// In-memory ephemeral `ML-DSA-65` authority (used for isolated unit tests / fallback).
    pub fn ephemeral() -> Result<Self, PqTrustError> {
        let key = ReceiptKey::generate()?;
        Ok(Self {
            key,
            key_storage_path: "ephemeral-memory".to_string(),
            receipts_signed: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Process-global default node authority backed by `$XDG_DATA_HOME/wright-sde/pq`.
    pub fn global() -> Result<&'static Arc<Self>, PqTrustError> {
        static GLOBAL: OnceLock<Result<Arc<PqTrustAuthority>, PqTrustError>> = OnceLock::new();
        GLOBAL
            .get_or_init(|| {
                let dir = default_pq_state_dir();
                Self::load_or_create(&dir).map(Arc::new)
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    pub fn public_pem(&self) -> &str {
        self.key.public_pem()
    }

    pub fn public_fingerprint(&self) -> String {
        self.key.public_fingerprint_hex()
    }

    pub fn posture(&self) -> PqPostureSnapshot {
        let backend_verified = pq::ensure_backend().is_ok();
        PqPostureSnapshot {
            backend_verified,
            signature_alg: RECEIPT_ALG.to_string(),
            tls_protocol: "TLSv1.3".to_string(),
            tls_hybrid_group: "X25519MLKEM768".to_string(),
            tls_ciphers: vec![
                "TLS_AES_256_GCM_SHA384".to_string(),
                "TLS_CHACHA20_POLY1305_SHA256".to_string(),
            ],
            spki_pinning: true,
            zero_rtt_disabled: true,
            public_fingerprint: self.public_fingerprint(),
            public_pem: self.public_pem().to_string(),
            key_storage_path: self.key_storage_path.clone(),
            receipts_signed_total: self
                .receipts_signed
                .load(std::sync::atomic::Ordering::Acquire),
        }
    }

    pub fn sign_domain_root(
        &self,
        domain: &str,
        root_hex: &str,
    ) -> Result<PqSignedEnvelope, PqTrustError> {
        let receipt = self.key.sign(domain, root_hex)?;
        self.receipts_signed
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Ok(PqSignedEnvelope {
            alg: receipt.alg,
            domain: receipt.domain,
            root: receipt.root,
            signature_hex: receipt.signature_hex,
            public_fingerprint: self.public_fingerprint(),
            public_pem: self.public_pem().to_string(),
        })
    }

    pub fn sign_audit_checkpoint(
        &self,
        seq: u64,
        head_hash: &str,
    ) -> Result<PqSignedEnvelope, PqTrustError> {
        let root = pq::checkpoint_root(seq, head_hash);
        self.sign_domain_root(PQ_DOMAIN_AUDIT_CHECKPOINT, &root)
    }

    pub fn verify_receipt(
        public_pem: &str,
        alg: &str,
        domain: &str,
        root: &str,
        signature_hex: &str,
    ) -> Result<(), PqTrustError> {
        let receipt = Receipt {
            alg: alg.to_string(),
            domain: domain.to_string(),
            root: root.to_string(),
            signature_hex: signature_hex.to_string(),
        };
        pq::verify(public_pem, &receipt)
            .map_err(|e| PqTrustError::new("INTEGRITY_ERROR", e.message().to_string()))
    }
}

pub fn default_pq_state_dir() -> PathBuf {
    #[cfg(test)]
    {
        // Hermetic unit tests must never read or create PQ keys in the
        // operator's real `$XDG_DATA_HOME` / `$HOME` trust store.
        return crate::vcs::ensure_test_machine_anchor_key().join("pq");
    }
    #[cfg(not(test))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("wright-sde").join("pq");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("wright-sde")
                .join("pq");
        }
        // SAFETY: `geteuid` is always safe.
        let uid = unsafe { libc::geteuid() };
        std::env::temp_dir().join(format!("wright-sde-pq-{uid}"))
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), PqTrustError> {
    if let Ok(meta) = fs::symlink_metadata(dir)
        && meta.file_type().is_symlink()
    {
        return Err(PqTrustError::new(
            "INTEGRITY_ERROR",
            "symlinked PQ state directory rejected",
        ));
    }
    fs::create_dir_all(dir)
        .map_err(|e| PqTrustError::new("IO_ERROR", format!("create PQ state dir failed: {e}")))?;
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| PqTrustError::new("IO_ERROR", format!("stat PQ state dir failed: {e}")))?;
    // SAFETY: `geteuid` is always safe.
    let euid = unsafe { libc::geteuid() };
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != euid {
        return Err(PqTrustError::new(
            "INTEGRITY_ERROR",
            "PQ state directory failed ownership or type verification",
        ));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| PqTrustError::new("IO_ERROR", format!("chmod 0700 PQ state dir failed: {e}")))?;
    Ok(())
}

fn read_private_file_strict(path: &Path, require_0600: bool) -> Result<Vec<u8>, PqTrustError> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| PqTrustError::new("IO_ERROR", format!("open PQ key file failed: {e}")))?;
    let meta = f
        .metadata()
        .map_err(|e| PqTrustError::new("IO_ERROR", format!("stat PQ key file failed: {e}")))?;
    // SAFETY: `geteuid` is always safe.
    let euid = unsafe { libc::geteuid() };
    if !meta.is_file() || meta.uid() != euid || meta.nlink() != 1 || meta.len() > MAX_KEY_PEM_BYTES {
        return Err(PqTrustError::new(
            "INTEGRITY_ERROR",
            "PQ key file failed owner/nlink/size check",
        ));
    }
    if require_0600 && (meta.mode() & 0o077) != 0 {
        return Err(PqTrustError::new(
            "INTEGRITY_ERROR",
            "PQ private key file permissions are too permissive (require 0600)",
        ));
    }
    let mut buf = Vec::new();
    std::io::Read::by_ref(&mut f)
        .take(MAX_KEY_PEM_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| PqTrustError::new("IO_ERROR", format!("read PQ key file failed: {e}")))?;
    if (buf.len() as u64) > MAX_KEY_PEM_BYTES {
        zeroize_bytes(&mut buf);
        return Err(PqTrustError::new("INTEGRITY_ERROR", "PQ key file exceeded bound"));
    }
    Ok(buf)
}

fn write_atomic_file_strict(path: &Path, bytes: &[u8], mode: u32) -> Result<(), PqTrustError> {
    let parent = path
        .parent()
        .ok_or_else(|| PqTrustError::new("IO_ERROR", "PQ key path has no parent"))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(".pq.tmp.{}.{nanos}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .map_err(|e| PqTrustError::new("IO_ERROR", format!("create PQ temp key failed: {e}")))?;
        f.write_all(bytes)
            .map_err(|e| PqTrustError::new("IO_ERROR", format!("write PQ temp key failed: {e}")))?;
        f.sync_all()
            .map_err(|e| PqTrustError::new("IO_ERROR", format!("fsync PQ temp key failed: {e}")))?;
    }
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        PqTrustError::new("IO_ERROR", format!("rename PQ key failed: {e}"))
    })?;
    if let Ok(dir_f) = fs::File::open(parent) {
        let _ = dir_f.sync_all();
    }
    Ok(())
}

fn generate_mldsa65_pem_pair() -> Result<(String, String), PqTrustError> {
    pq::ensure_backend()?;
    let alg = CString::new(RECEIPT_ALG)
        .map_err(|_| PqTrustError::new("PQ_ERROR", "invalid algorithm identifier"))?;
    let mut priv_out: *mut c_char = std::ptr::null_mut();
    let mut pub_out: *mut c_char = std::ptr::null_mut();
    let mut err = [0 as c_char; ERR_CAP];
    // SAFETY: valid out-pointers and error buffer; shim returns malloc'd NUL-terminated PEMs.
    let rc = unsafe {
        wright_pq_keygen(
            alg.as_ptr(),
            &mut priv_out,
            &mut pub_out,
            err.as_mut_ptr(),
            err.len(),
        )
    };
    if rc != 0 || priv_out.is_null() || pub_out.is_null() {
        // SAFETY: releasing any partially allocated buffer from `wright_pq_keygen`.
        unsafe {
            wright_pq_free(priv_out.cast());
            wright_pq_free(pub_out.cast());
        }
        // SAFETY: shim always NUL-terminates `err`.
        let msg = unsafe { CStr::from_ptr(err.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        return Err(PqTrustError::new("PQ_ERROR", format!("ML-DSA-65 keygen failed: {msg}")));
    }
    // SAFETY: both PEM pointers are non-null and NUL-terminated per shim contract.
    let priv_cstr = unsafe { CStr::from_ptr(priv_out) };
    let priv_len = priv_cstr.to_bytes().len();
    let priv_pem = priv_cstr.to_string_lossy().into_owned();
    let pub_pem = unsafe { CStr::from_ptr(pub_out) }
        .to_string_lossy()
        .into_owned();
    // Cleanse raw malloc'd private PEM buffer before freeing.
    if priv_len > 0 {
        // SAFETY: `priv_out` is a writable malloc'd buffer of at least `priv_len` bytes.
        let slice = unsafe { std::slice::from_raw_parts_mut(priv_out.cast::<u8>(), priv_len) };
        zeroize_bytes(slice);
    }
    // SAFETY: returning malloc'd pointers to shim allocator.
    unsafe {
        wright_pq_free(priv_out.cast());
        wright_pq_free(pub_out.cast());
    }
    Ok((priv_pem, pub_pem))
}

// ============================================================================
// Live PQ-TLS 1.3 Mesh Peering Transport (State B) + ML-DSA-65 Batch Receipts
// ============================================================================

#[derive(Clone, Debug)]
struct CachedMeshPki {
    server_cfg: MeshTlsConfig,
    client_cfg: MeshTlsConfig,
    server_pin_hex: String,
    client_pin_hex: String,
}

fn run_openssl_pki(dir: &Path, args: &[&str]) -> Result<(), PqTrustError> {
    let out = Command::new("/usr/bin/openssl")
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| PqTrustError::new("IO_ERROR", format!("openssl invocation failed: {e}")))?;
    if !out.status.success() {
        return Err(PqTrustError::new(
            "PQ_ERROR",
            format!(
                "openssl {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    Ok(())
}

fn load_or_create_loopback_mesh_pki() -> Result<CachedMeshPki, PqTrustError> {
    static PKI_CACHE: OnceLock<Mutex<Option<CachedMeshPki>>> = OnceLock::new();
    let mu = PKI_CACHE.get_or_init(|| Mutex::new(None));
    let mut guard = mu.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref pki) = *guard {
        return Ok(pki.clone());
    }
    pq::ensure_backend()?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir = std::env::temp_dir().join(format!(
        "wright-mesh-pq-pki-{}-{nanos}",
        std::process::id()
    ));
    ensure_private_dir(&tmp_dir)?;
    let build = (|| -> Result<CachedMeshPki, PqTrustError> {
        run_openssl_pki(&tmp_dir, &["genpkey", "-algorithm", "ML-DSA-65", "-out", "ca.key"])?;
        run_openssl_pki(
            &tmp_dir,
            &[
                "req", "-x509", "-new", "-key", "ca.key", "-out", "ca.crt",
                "-subj", "/CN=wright-mde-mesh-ca", "-days", "2",
            ],
        )?;
        for (name, cn, serial) in [
            ("srv", "/CN=wright-mesh-peer-server", "1"),
            ("cli", "/CN=wright-mesh-peer-client", "2"),
        ] {
            let key = format!("{name}.key");
            let csr = format!("{name}.csr");
            let crt = format!("{name}.crt");
            run_openssl_pki(&tmp_dir, &["genpkey", "-algorithm", "ML-DSA-65", "-out", &key])?;
            run_openssl_pki(&tmp_dir, &["req", "-new", "-key", &key, "-subj", cn, "-out", &csr])?;
            run_openssl_pki(
                &tmp_dir,
                &[
                    "x509", "-req", "-in", &csr, "-CA", "ca.crt", "-CAkey", "ca.key",
                    "-set_serial", serial, "-days", "2", "-out", &crt,
                ],
            )?;
        }
        let ca_pem = fs::read_to_string(tmp_dir.join("ca.crt"))
            .map_err(|e| PqTrustError::new("IO_ERROR", e.to_string()))?;
        let srv_cert = fs::read_to_string(tmp_dir.join("srv.crt"))
            .map_err(|e| PqTrustError::new("IO_ERROR", e.to_string()))?;
        let srv_key = fs::read_to_string(tmp_dir.join("srv.key"))
            .map_err(|e| PqTrustError::new("IO_ERROR", e.to_string()))?;
        let cli_cert = fs::read_to_string(tmp_dir.join("cli.crt"))
            .map_err(|e| PqTrustError::new("IO_ERROR", e.to_string()))?;
        let cli_key = fs::read_to_string(tmp_dir.join("cli.key"))
            .map_err(|e| PqTrustError::new("IO_ERROR", e.to_string()))?;
        let server_pin_hex = spki_pin_for_cert_pem(&srv_cert)
            .map_err(|e| PqTrustError::new("PQ_ERROR", e.to_string()))?;
        let client_pin_hex = spki_pin_for_cert_pem(&cli_cert)
            .map_err(|e| PqTrustError::new("PQ_ERROR", e.to_string()))?;
        Ok(CachedMeshPki {
            server_cfg: MeshTlsConfig {
                cert_pem: srv_cert,
                key_pem: srv_key,
                ca_pem: ca_pem.clone(),
                peer_spki_pin_hex: client_pin_hex.clone(),
            },
            client_cfg: MeshTlsConfig {
                cert_pem: cli_cert,
                key_pem: cli_key,
                ca_pem,
                peer_spki_pin_hex: server_pin_hex.clone(),
            },
            server_pin_hex,
            client_pin_hex,
        })
    })();
    let _ = fs::remove_dir_all(&tmp_dir);
    let pki = build?;
    *guard = Some(pki.clone());
    Ok(pki)
}

fn tls_write_framed(conn: &mut crate::mesh_tls::MeshTlsConn, payload: &[u8]) -> Result<(), PqTrustError> {
    if payload.len() > MAX_MESH_FRAME_BYTES {
        return Err(PqTrustError::new("POLICY_BLOCKED", "mesh TLS frame exceeds 1 MiB cap"));
    }
    let len_b = (payload.len() as u32).to_be_bytes();
    conn.write_all(&len_b)
        .map_err(|e| PqTrustError::new("TLS_ERROR", e.to_string()))?;
    conn.write_all(payload)
        .map_err(|e| PqTrustError::new("TLS_ERROR", e.to_string()))?;
    Ok(())
}

fn tls_read_framed(conn: &mut crate::mesh_tls::MeshTlsConn) -> Result<Vec<u8>, PqTrustError> {
    let mut len_b = [0u8; 4];
    tls_read_exact(conn, &mut len_b)?;
    let n = u32::from_be_bytes(len_b) as usize;
    if n == 0 || n > MAX_MESH_FRAME_BYTES {
        return Err(PqTrustError::new(
            "INTEGRITY_ERROR",
            format!("invalid mesh TLS frame length {n}"),
        ));
    }
    let mut buf = vec![0u8; n];
    tls_read_exact(conn, &mut buf)?;
    Ok(buf)
}

fn tls_read_exact(conn: &mut crate::mesh_tls::MeshTlsConn, mut out: &mut [u8]) -> Result<(), PqTrustError> {
    while !out.is_empty() {
        let n = conn
            .read(out)
            .map_err(|e| PqTrustError::new("TLS_ERROR", e.to_string()))?;
        if n == 0 {
            return Err(PqTrustError::new("TLS_ERROR", "unexpected EOF on PQ-TLS mesh stream"));
        }
        out = &mut out[n..];
    }
    Ok(())
}

fn encode_delta_batch_frame(
    deltas: &[SignedDeltaEnvelope],
    batch_receipt: &PqSignedEnvelope,
) -> Result<Vec<u8>, PqTrustError> {
    // Reuse the canonical domain-tagged wire codec from `mesh_tls` for every envelope.
    let arr: Vec<MsgValue> = deltas
        .iter()
        .map(|d| MsgValue::Bin(encode_delta_envelope(d)))
        .collect();
    let msg = MsgValue::Map(vec![
        (MsgValue::Str("deltas".into()), MsgValue::Array(arr)),
        (MsgValue::Str("pq_alg".into()), MsgValue::Str(batch_receipt.alg.clone())),
        (MsgValue::Str("pq_domain".into()), MsgValue::Str(batch_receipt.domain.clone())),
        (MsgValue::Str("pq_root".into()), MsgValue::Str(batch_receipt.root.clone())),
        (
            MsgValue::Str("pq_sig".into()),
            MsgValue::Str(batch_receipt.signature_hex.clone()),
        ),
        (
            MsgValue::Str("pq_fp".into()),
            MsgValue::Str(batch_receipt.public_fingerprint.clone()),
        ),
        (
            MsgValue::Str("pq_pub".into()),
            MsgValue::Str(batch_receipt.public_pem.clone()),
        ),
    ]);
    encode_raw(&msg).map_err(|e| PqTrustError::new("WIRE_ERROR", e.to_string()))
}

fn map_lookup<'a>(pairs: &'a [(MsgValue, MsgValue)], key: &str) -> Option<&'a MsgValue> {
    pairs.iter().find_map(|(k, v)| match k {
        MsgValue::Str(s) if s == key => Some(v),
        _ => None,
    })
}

fn msg_str<'a>(v: Option<&'a MsgValue>) -> Option<&'a str> {
    match v {
        Some(MsgValue::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn decode_delta_batch_frame(
    raw: &[u8],
) -> Result<(Vec<SignedDeltaEnvelope>, PqSignedEnvelope), PqTrustError> {
    let MsgValue::Map(pairs) =
        decode_raw(raw).map_err(|e| PqTrustError::new("WIRE_ERROR", e.to_string()))?
    else {
        return Err(PqTrustError::new("WIRE_ERROR", "mesh TLS frame is not a map"));
    };
    let receipt = PqSignedEnvelope {
        alg: msg_str(map_lookup(&pairs, "pq_alg"))
            .ok_or_else(|| PqTrustError::new("INTEGRITY_ERROR", "missing pq_alg"))?
            .to_string(),
        domain: msg_str(map_lookup(&pairs, "pq_domain"))
            .ok_or_else(|| PqTrustError::new("INTEGRITY_ERROR", "missing pq_domain"))?
            .to_string(),
        root: msg_str(map_lookup(&pairs, "pq_root"))
            .ok_or_else(|| PqTrustError::new("INTEGRITY_ERROR", "missing pq_root"))?
            .to_string(),
        signature_hex: msg_str(map_lookup(&pairs, "pq_sig"))
            .ok_or_else(|| PqTrustError::new("INTEGRITY_ERROR", "missing pq_sig"))?
            .to_string(),
        public_fingerprint: msg_str(map_lookup(&pairs, "pq_fp"))
            .ok_or_else(|| PqTrustError::new("INTEGRITY_ERROR", "missing pq_fp"))?
            .to_string(),
        public_pem: msg_str(map_lookup(&pairs, "pq_pub"))
            .ok_or_else(|| PqTrustError::new("INTEGRITY_ERROR", "missing pq_pub"))?
            .to_string(),
    };
    let Some(MsgValue::Array(arr)) = map_lookup(&pairs, "deltas") else {
        return Err(PqTrustError::new("WIRE_ERROR", "missing deltas array"));
    };
    let mut deltas = Vec::with_capacity(arr.len());
    for item in arr {
        let MsgValue::Bin(wire_bytes) = item else {
            return Err(PqTrustError::new(
                "WIRE_ERROR",
                "delta entry is not canonical mesh wire bytes",
            ));
        };
        let env = decode_delta_envelope(wire_bytes)
            .map_err(|e| PqTrustError::new("INTEGRITY_ERROR", e.to_string()))?;
        deltas.push(env);
    }
    Ok((deltas, receipt))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshTlsExchangeReport {
    pub tls_client_posture: String,
    pub tls_server_posture: String,
    pub server_spki_pin: String,
    pub client_spki_pin: String,
    pub deltas_sent: usize,
    pub deltas_applied: usize,
    pub batch_receipt: PqSignedEnvelope,
}

/// Executes a live, mutually-authenticated `PQ-TLS 1.3` (`X25519MLKEM768` + `ML-DSA-65` +
/// BLAKE3 SPKI pin) State B delta-batch exchange between `src_ws` (outbox) and `dst_ws` (inbox).
/// Strictly refuses if either workspace is in `AirGappedStateA` or if any raw source is flagged.
pub fn run_mesh_tls_delta_exchange(
    sync_mesh: &SyncMeshManager,
    pq_auth: &PqTrustAuthority,
    src_ws: &Path,
    dst_ws: &Path,
) -> Result<MeshTlsExchangeReport, PqTrustError> {
    let src_st = sync_mesh
        .status(src_ws)
        .map_err(|e| PqTrustError::new(e.code, e.message))?;
    let dst_st = sync_mesh
        .status(dst_ws)
        .map_err(|e| PqTrustError::new(e.code, e.message))?;
    if src_st.state != SyncState::PeeredMeshStateB || dst_st.state != SyncState::PeeredMeshStateB {
        return Err(PqTrustError::new(
            "POLICY_BLOCKED",
            "PQ-TLS 1.3 mesh exchange requires both peers to be in PeeredMeshStateB (air-gap enforced)",
        ));
    }

    let (src_outbox, _) = sync_mesh
        .list_deltas(src_ws)
        .map_err(|e| PqTrustError::new(e.code, e.message))?;
    let (_, dst_inbox) = sync_mesh
        .list_deltas(dst_ws)
        .map_err(|e| PqTrustError::new(e.code, e.message))?;
    let already_applied: std::collections::BTreeSet<&str> =
        dst_inbox.iter().map(|d| d.delta_id.as_str()).collect();
    let pending: Vec<SignedDeltaEnvelope> = src_outbox
        .into_iter()
        .filter(|d| !already_applied.contains(d.delta_id.as_str()))
        .collect();
    for d in &pending {
        if d.contains_raw_source {
            return Err(PqTrustError::new(
                "POLICY_BLOCKED",
                "raw source delta cannot cross PQ-TLS 1.3 mesh transport",
            ));
        }
    }

    let delta_ids: Vec<String> = pending.iter().map(|d| d.delta_id.clone()).collect();
    let b_root = pq::batch_root(&delta_ids);
    let batch_receipt = pq_auth.sign_domain_root(PQ_DOMAIN_MESH_BATCH, &b_root)?;
    let frame = encode_delta_batch_frame(&pending, &batch_receipt)?;

    let pki = load_or_create_loopback_mesh_pki()?;
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| PqTrustError::new("IO_ERROR", format!("mesh TLS bind failed: {e}")))?;
    let addr = listener
        .local_addr()
        .map_err(|e| PqTrustError::new("IO_ERROR", e.to_string()))?;
    let server = MeshTlsServer::new(&pki.server_cfg)
        .map_err(|e| PqTrustError::new("TLS_ERROR", e.to_string()))?;

    let expected_pub_pem = pq_auth.public_pem().to_string();
    let server_thread = thread::spawn(move || -> Result<(String, Vec<SignedDeltaEnvelope>), PqTrustError> {
        let mut sconn = server
            .accept(&listener)
            .map_err(|e| PqTrustError::new("TLS_ERROR", e.to_string()))?;
        let srv_desc = sconn
            .describe()
            .map_err(|e| PqTrustError::new("TLS_ERROR", e.to_string()))?;
        if !srv_desc.starts_with("TLSv1.3|X25519MLKEM768|ML-DSA-65|") {
            return Err(PqTrustError::new(
                "POLICY_BLOCKED",
                format!("non-PQ TLS posture rejected: {srv_desc}"),
            ));
        }
        let wire_bytes = tls_read_framed(&mut sconn)?;
        let (rx_deltas, rx_receipt) = decode_delta_batch_frame(&wire_bytes)?;
        if rx_receipt.domain != PQ_DOMAIN_MESH_BATCH {
            return Err(PqTrustError::new(
                "INTEGRITY_ERROR",
                "mesh batch receipt domain mismatch",
            ));
        }
        if rx_receipt.public_pem != expected_pub_pem {
            return Err(PqTrustError::new(
                "INTEGRITY_ERROR",
                "mesh batch signer public key does not match pinned node authority",
            ));
        }
        let rx_ids: Vec<String> = rx_deltas.iter().map(|d| d.delta_id.clone()).collect();
        let recomputed = pq::batch_root(&rx_ids);
        if !ct_eq_str(&recomputed, &rx_receipt.root) {
            return Err(PqTrustError::new(
                "INTEGRITY_ERROR",
                "mesh batch_root mismatch on received deltas",
            ));
        }
        rx_receipt.verify_self()?;
        tls_write_framed(&mut sconn, b"WRIGHT_PQ_TLS_ACK_V1")?;
        Ok((srv_desc, rx_deltas))
    });

    let mut cconn = MeshTlsClient::connect(&pki.client_cfg, addr)
        .map_err(|e| PqTrustError::new("TLS_ERROR", e.to_string()))?;
    let cli_desc = cconn
        .describe()
        .map_err(|e| PqTrustError::new("TLS_ERROR", e.to_string()))?;
    if !cli_desc.starts_with("TLSv1.3|X25519MLKEM768|ML-DSA-65|") {
        return Err(PqTrustError::new(
            "POLICY_BLOCKED",
            format!("client negotiated non-PQ TLS posture: {cli_desc}"),
        ));
    }
    tls_write_framed(&mut cconn, &frame)?;
    let ack = tls_read_framed(&mut cconn)?;
    if ack != b"WRIGHT_PQ_TLS_ACK_V1" {
        return Err(PqTrustError::new("INTEGRITY_ERROR", "invalid PQ-TLS peer ACK"));
    }
    drop(cconn);

    let (srv_desc, rx_deltas) = server_thread
        .join()
        .map_err(|_| PqTrustError::new("INTERNAL_ERROR", "mesh TLS server thread panicked"))??;

    let mut applied = 0usize;
    for env in rx_deltas {
        sync_mesh
            .ingest_peer_delta(dst_ws, env)
            .map_err(|e| PqTrustError::new(e.code, e.message))?;
        applied += 1;
    }

    // Small settle barrier not needed — `sconn` and `cconn` already dropped cleanly.
    let _ = Duration::from_millis(0);

    Ok(MeshTlsExchangeReport {
        tls_client_posture: cli_desc,
        tls_server_posture: srv_desc,
        server_spki_pin: pki.server_pin_hex,
        client_spki_pin: pki.client_pin_hex,
        deltas_sent: pending.len(),
        deltas_applied: applied,
        batch_receipt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maia_ir::sealed;
    use crate::sync_mesh::{DeltaKind, SyncPeerRecord, initialize_sync_mesh_store};

    #[test]
    fn pq_trust_authority_persists_reloads_and_verifies_audit_checkpoint() {
        let dir = sealed::scratch().join("pq_store");
        let auth1 = PqTrustAuthority::load_or_create(&dir).expect("create ML-DSA-65 authority");
        let fp1 = auth1.public_fingerprint();
        let rec = auth1
            .sign_audit_checkpoint(17, &"ab".repeat(32))
            .expect("sign checkpoint");
        assert_eq!(rec.alg, "ML-DSA-65");
        assert_eq!(rec.domain, PQ_DOMAIN_AUDIT_CHECKPOINT);
        rec.verify_self().expect("verify receipt");

        // Reload from disk and verify fingerprint parity + cross-verification.
        let auth2 = PqTrustAuthority::load_or_create(&dir).expect("reload authority");
        assert_eq!(auth2.public_fingerprint(), fp1);
        PqTrustAuthority::verify_receipt(
            auth2.public_pem(),
            &rec.alg,
            &rec.domain,
            &rec.root,
            &rec.signature_hex,
        )
        .expect("reloaded public key must verify prior signature");

        // Tampering root or domain must fail closed.
        assert!(
            PqTrustAuthority::verify_receipt(
                auth2.public_pem(),
                &rec.alg,
                PQ_DOMAIN_CICD_RELEASE,
                &rec.root,
                &rec.signature_hex,
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn live_pq_tls_mesh_exchange_blocks_state_a_and_transfers_verified_deltas_in_state_b() {
        let ws_a = sealed::scratch();
        let ws_b = sealed::scratch();
        initialize_sync_mesh_store(&ws_a).expect("provision sender sync_mesh store");
        initialize_sync_mesh_store(&ws_b).expect("provision receiver sync_mesh store");
        let sync = SyncMeshManager::new().with_channel_key([0x42; 32]).unwrap();
        let auth = PqTrustAuthority::ephemeral().unwrap();
        let peer = SyncPeerRecord {
            peer_id: "peer-frontier".into(),
            org_id: "org-alpha".into(),
            key_fingerprint: blake3_hex(&[0x42; 32]),
            allowed_kinds: vec![DeltaKind::MerkleAstDelta],
            revoked: false,
        };
        sync.register_peer(&ws_a, peer.clone()).unwrap();
        sync.register_peer(&ws_b, peer).unwrap();
        sync.queue_outbox_delta(
            &ws_a,
            "peer-frontier",
            DeltaKind::MerkleAstDelta,
            &blake3_hex(b"root-0"),
            &blake3_hex(b"root-1"),
            r#"{"nodes":4,"edges":2}"#,
            false,
        )
        .unwrap();

        // Air-gapped State A must fail closed before opening any TLS socket.
        let err = run_mesh_tls_delta_exchange(&sync, &auth, &ws_a, &ws_b)
            .expect_err("State A must block PQ-TLS mesh transfer");
        assert_eq!(err.code, "POLICY_BLOCKED");

        // Transition both peers to State B -> live PQ-TLS 1.3 + ML-DSA-65 batch verification.
        sync.set_state(&ws_a, SyncState::PeeredMeshStateB).unwrap();
        sync.set_state(&ws_b, SyncState::PeeredMeshStateB).unwrap();
        let rep = run_mesh_tls_delta_exchange(&sync, &auth, &ws_a, &ws_b)
            .expect("State B PQ-TLS 1.3 exchange must succeed");
        assert!(rep.tls_client_posture.starts_with("TLSv1.3|X25519MLKEM768|ML-DSA-65|"));
        assert!(rep.tls_server_posture.starts_with("TLSv1.3|X25519MLKEM768|ML-DSA-65|"));
        assert_eq!(rep.deltas_sent, 1);
        assert_eq!(rep.deltas_applied, 1);
        rep.batch_receipt.verify_self().unwrap();
        assert_eq!(sync.status(&ws_b).unwrap().inbox_applied, 1);
    }
}
