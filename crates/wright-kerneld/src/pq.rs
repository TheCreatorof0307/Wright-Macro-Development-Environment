//! Post-quantum provenance receipts (ML-DSA-65).
//!
//! The audit chain and the mesh deltas are protected by keyed BLAKE3, which is
//! already post-quantum adequate: Grover's algorithm only halves a 256-bit MAC
//! to 128 bits. What a symmetric MAC cannot do is prove provenance to a third
//! party who never held the key — anyone able to verify a MAC can also forge it.
//!
//! A receipt closes that gap. It carries an ML-DSA-65 (FIPS 204) signature over
//! a domain-separated BLAKE3 statement, so an auditor with only the public key
//! can verify a delta, or a whole batch, and cannot mint one.
//!
//! Statement framing is length-prefixed and domain-tagged, so no two distinct
//! `(domain, root)` pairs can produce the same signed statement (`("ab","c")`
//! and `("a","bc")` hash differently).
//!
//! Signing is a control-plane operation: measured at 369 us p50 on PolyARCH
//! versus 284 ns for a frame round trip. It belongs on deltas and batches,
//! never on the frame path.

use std::ffi::{CStr, CString};
use std::fmt;
use std::os::raw::{c_char, c_int, c_void};
use std::sync::OnceLock;

use crate::vcs::{blake3_hash_parts, blake3_hex};

/// Signature algorithm identifier carried in every receipt, so a future
/// migration (for example to SLH-DSA or a successor scheme) is a data change,
/// not a chain break.
pub const RECEIPT_ALG: &str = "ML-DSA-65";

const ERR_CAP: usize = 512;

unsafe extern "C" {
    fn wright_pq_selftest(err: *mut c_char, err_cap: usize) -> c_int;
    fn wright_pq_keygen(
        alg: *const c_char,
        out_priv_pem: *mut *mut c_char,
        out_pub_pem: *mut *mut c_char,
        err: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn wright_pq_sign(
        priv_pem: *const c_char,
        msg: *const u8,
        msg_len: usize,
        out_sig: *mut *mut u8,
        out_sig_len: *mut usize,
        err: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn wright_pq_verify(
        pub_pem: *const c_char,
        msg: *const u8,
        msg_len: usize,
        sig: *const u8,
        sig_len: usize,
        err: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn wright_pq_free(p: *mut c_void);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqError {
    message: String,
}

impl PqError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for PqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PqError {}

fn last_error(buf: &[c_char; ERR_CAP]) -> String {
    // SAFETY: the shim always NUL-terminates its error buffer; the buffer is
    // ERR_CAP bytes and lives for the duration of this call.
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

static BACKEND: OnceLock<Result<(), String>> = OnceLock::new();

/// Verify once that the linked OpenSSL actually carries the post-quantum
/// primitives. A build against a PQ-disabled library fails closed here rather
/// than at the first handshake.
pub fn ensure_backend() -> Result<(), PqError> {
    match BACKEND.get_or_init(|| {
        let mut err = [0 as c_char; ERR_CAP];
        // SAFETY: valid buffer and length; the shim writes at most ERR_CAP bytes.
        let rc = unsafe { wright_pq_selftest(err.as_mut_ptr(), err.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(last_error(&err))
        }
    }) {
        Ok(()) => Ok(()),
        Err(e) => Err(PqError::new(format!(
            "post-quantum backend unavailable: {e}"
        ))),
    }
}

/// An ML-DSA-65 keypair held as PEM. The private half never leaves the process
/// and is never formatted into an error or log line.
pub struct ReceiptKey {
    private_pem: String,
    public_pem: String,
}

impl Drop for ReceiptKey {
    fn drop(&mut self) {
        // SAFETY: clearing private key PEM bytes before deallocation; buffer is owned and uniquely borrowed.
        let bytes = unsafe { self.private_pem.as_bytes_mut() };
        for b in bytes.iter_mut() {
            // SAFETY: valid aligned byte inside owned `private_pem`.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl ReceiptKey {
    /// Generate a fresh ML-DSA-65 keypair.
    pub fn generate() -> Result<Self, PqError> {
        ensure_backend()?;
        let alg = CString::new(RECEIPT_ALG).map_err(|_| PqError::new("invalid algorithm id"))?;
        let mut priv_out: *mut c_char = std::ptr::null_mut();
        let mut pub_out: *mut c_char = std::ptr::null_mut();
        let mut err = [0 as c_char; ERR_CAP];
        // SAFETY: all pointers are valid for the call; the shim returns two
        // malloc'd, NUL-terminated PEM strings.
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
            // SAFETY: scrub any partially allocated private PEM before freeing.
            unsafe {
                if !priv_out.is_null() {
                    let n = libc::strlen(priv_out);
                    for i in 0..n {
                        std::ptr::write_volatile(priv_out.add(i), 0);
                    }
                    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
                }
                wright_pq_free(priv_out.cast());
                wright_pq_free(pub_out.cast());
            }
            return Err(PqError::new(format!(
                "ML-DSA-65 key generation failed: {}",
                last_error(&err)
            )));
        }
        // SAFETY: both pointers are non-null and NUL-terminated per the shim contract.
        let private_pem = unsafe { CStr::from_ptr(priv_out) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: same contract for the public half.
        let public_pem = unsafe { CStr::from_ptr(pub_out) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: scrub private PEM in C heap before returning both buffers to the shim allocator.
        unsafe {
            let n = libc::strlen(priv_out);
            for i in 0..n {
                std::ptr::write_volatile(priv_out.add(i), 0);
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            wright_pq_free(priv_out.cast());
            wright_pq_free(pub_out.cast());
        }
        Ok(Self {
            private_pem,
            public_pem,
        })
    }

    /// Rebuild a key from PEM material already held by the caller.
    pub fn from_pems(private_pem: impl Into<String>, public_pem: impl Into<String>) -> Self {
        Self {
            private_pem: private_pem.into(),
            public_pem: public_pem.into(),
        }
    }

    pub fn public_pem(&self) -> &str {
        &self.public_pem
    }

    /// Stable identity for provisioning and pinning: BLAKE3 of the public PEM.
    pub fn public_fingerprint_hex(&self) -> String {
        blake3_hex(self.public_pem.as_bytes())
    }

    /// Sign a receipt statement binding `domain` to `root_hex`.
    pub fn sign(&self, domain: &str, root_hex: &str) -> Result<Receipt, PqError> {
        ensure_backend()?;
        let msg = statement(domain, root_hex);
        struct ZeroizeBytes(Vec<u8>);
        impl Drop for ZeroizeBytes {
            fn drop(&mut self) {
                for b in &mut self.0 {
                    // SAFETY: `b` points to valid owned memory inside `self.0`.
                    unsafe { std::ptr::write_volatile(b, 0) };
                }
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            }
        }
        let priv_c =
            CString::new(self.private_pem.as_str()).map_err(|_| PqError::new("invalid PEM"))?;
        let priv_buf = ZeroizeBytes(priv_c.into_bytes_with_nul());
        let mut sig_out: *mut u8 = std::ptr::null_mut();
        let mut sig_len: usize = 0;
        let mut err = [0 as c_char; ERR_CAP];
        // SAFETY: `priv_buf.0` is NUL-terminated (from `CString::into_bytes_with_nul`) and
        // stays alive for the entire FFI call; zeroized deterministically on drop.
        let rc = unsafe {
            wright_pq_sign(
                priv_buf.0.as_ptr().cast::<c_char>(),
                msg.as_ptr(),
                msg.len(),
                &mut sig_out,
                &mut sig_len,
                err.as_mut_ptr(),
                err.len(),
            )
        };
        drop(priv_buf);
        if rc != 0 || sig_out.is_null() || sig_len == 0 {
            // SAFETY: release a partially allocated buffer if one exists.
            unsafe { wright_pq_free(sig_out.cast()) };
            return Err(PqError::new(format!(
                "ML-DSA-65 signing failed: {}",
                last_error(&err)
            )));
        }
        // SAFETY: the shim returned a buffer of exactly sig_len bytes.
        let sig = unsafe { std::slice::from_raw_parts(sig_out, sig_len) }.to_vec();
        // SAFETY: ownership of the malloc'd buffer returns to the shim allocator.
        unsafe { wright_pq_free(sig_out.cast()) };
        Ok(Receipt {
            alg: RECEIPT_ALG.to_string(),
            domain: domain.to_string(),
            root: root_hex.to_string(),
            signature_hex: encode_hex(&sig),
        })
    }
}

/// A detached provenance receipt. `alg` is part of the data, not the code path,
/// so verifiers can reject unknown algorithms explicitly instead of silently
/// downgrading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub alg: String,
    pub domain: String,
    pub root: String,
    pub signature_hex: String,
}

/// Verify a receipt against a public key. Returns `Ok(())` only for a valid
/// ML-DSA-65 signature over the exact `(domain, root)` statement.
pub fn verify(public_pem: &str, receipt: &Receipt) -> Result<(), PqError> {
    ensure_backend()?;
    if receipt.alg != RECEIPT_ALG {
        return Err(PqError::new(format!(
            "unsupported receipt algorithm '{}' (expected '{RECEIPT_ALG}')",
            receipt.alg
        )));
    }
    let sig = decode_hex(&receipt.signature_hex)
        .ok_or_else(|| PqError::new("receipt signature is not valid hex"))?;
    let msg = statement(&receipt.domain, &receipt.root);
    let pub_c = CString::new(public_pem).map_err(|_| PqError::new("invalid public PEM"))?;
    let mut err = [0 as c_char; ERR_CAP];
    // SAFETY: valid pointers for the duration of the call; no ownership transfer.
    let rc = unsafe {
        wright_pq_verify(
            pub_c.as_ptr(),
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            sig.len(),
            err.as_mut_ptr(),
            err.len(),
        )
    };
    match rc {
        0 => Ok(()),
        1 => Err(PqError::new("receipt signature is invalid")),
        _ => Err(PqError::new(format!(
            "receipt verification error: {}",
            last_error(&err)
        ))),
    }
}

/// The exact 32-byte statement a receipt signs.
///
/// Framing: a fixed domain tag, then each field length-prefixed big-endian.
/// This makes the encoding injective, so field-boundary tricks cannot produce
/// two receipts that verify against each other's payloads.
pub fn statement(domain: &str, root_hex: &str) -> [u8; 32] {
    let dl = (domain.len() as u32).to_be_bytes();
    let rl = (root_hex.len() as u32).to_be_bytes();
    blake3_hash_parts(&[
        b"wright-pq-receipt-v1",
        &dl,
        domain.as_bytes(),
        &rl,
        root_hex.as_bytes(),
    ])
}

/// Root binding an audit checkpoint to both its sequence number and head hash.
/// A receipt over this root cannot be replayed for the same head at a different
/// position in the chain.
pub fn checkpoint_root(seq: u64, head_hex: &str) -> String {
    let sl = seq.to_be_bytes();
    let hl = (head_hex.len() as u32).to_be_bytes();
    blake3_hex(&blake3_hash_parts(&[
        b"wright-audit-checkpoint-v1",
        &sl,
        &hl,
        head_hex.as_bytes(),
    ]))
}

/// Root over a set of delta identifiers.
///
/// Sorting makes the root independent of delivery order, and length-prefixing
/// makes it independent of identifier contents. One ML-DSA-65 signature over
/// this root covers the whole batch at constant cost.
pub fn batch_root(delta_ids: &[String]) -> String {
    let mut sorted: Vec<&str> = delta_ids.iter().map(|s| s.as_str()).collect();
    sorted.sort_unstable();
    let lens: Vec<[u8; 4]> = sorted
        .iter()
        .map(|s| (s.len() as u32).to_be_bytes())
        .collect();
    let mut parts: Vec<&[u8]> = Vec::with_capacity(sorted.len() * 2 + 1);
    parts.push(b"wright-pq-batch-v1");
    for (i, s) in sorted.iter().enumerate() {
        parts.push(&lens[i]);
        parts.push(s.as_bytes());
    }
    blake3_hex(&blake3_hash_parts(&parts))
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    let nib = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut i = 0;
    while i < bytes.len() {
        out.push((nib(bytes[i])? << 4) | nib(bytes[i + 1])?);
        i += 2;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> ReceiptKey {
        ReceiptKey::generate().expect("ML-DSA-65 keygen")
    }

    #[test]
    fn backend_reports_post_quantum_primitives() {
        ensure_backend().expect("OpenSSL must provide ML-DSA-65 and X25519MLKEM768");
    }

    #[test]
    fn receipt_roundtrip_verifies() {
        let k = key();
        let root = "ab".repeat(32);
        let receipt = k.sign("wright-mesh-delta-v1", &root).expect("sign");
        assert_eq!(receipt.alg, RECEIPT_ALG);
        assert_eq!(receipt.root, root);
        assert_eq!(receipt.signature_hex.len(), 3309 * 2);
        verify(k.public_pem(), &receipt).expect("verify");
    }

    #[test]
    fn tampered_root_is_rejected() {
        let k = key();
        let root = "cd".repeat(32);
        let mut receipt = k.sign("wright-mesh-delta-v1", &root).expect("sign");
        receipt.root = "ce".repeat(32);
        assert!(verify(k.public_pem(), &receipt).is_err());
    }

    #[test]
    fn foreign_key_cannot_verify() {
        let signer = key();
        let other = key();
        let receipt = signer
            .sign("wright-audit-checkpoint-v1", &"11".repeat(32))
            .expect("sign");
        assert!(verify(other.public_pem(), &receipt).is_err());
    }

    #[test]
    fn domain_separation_is_enforced() {
        let k = key();
        let root = "22".repeat(32);
        let mut receipt = k.sign("wright-mesh-delta-v1", &root).expect("sign");
        receipt.domain = "wright-audit-checkpoint-v1".to_string();
        assert!(verify(k.public_pem(), &receipt).is_err());
    }

    #[test]
    fn statement_framing_is_injective_across_field_boundaries() {
        // Naive concatenation would make these identical; framing must not.
        assert_ne!(statement("ab", "cd"), statement("a", "bcd"));
        assert_ne!(statement("", "abcd"), statement("abcd", ""));
        assert_ne!(statement("a", "bc"), statement("ab", "c"));
    }

    #[test]
    fn audit_checkpoint_is_sequence_bound() {
        let k = key();
        let head = "3f".repeat(32);
        let root = checkpoint_root(42, &head);
        let receipt = k
            .sign("wright-audit-checkpoint-v1", &root)
            .expect("sign checkpoint");
        verify(k.public_pem(), &receipt).expect("verify checkpoint");
        assert_ne!(checkpoint_root(42, &head), checkpoint_root(43, &head));
    }

    #[test]
    fn batch_root_is_order_independent() {
        let a = vec!["delta-1".to_string(), "delta-2".to_string(), "delta-3".to_string()];
        let b = vec!["delta-3".to_string(), "delta-1".to_string(), "delta-2".to_string()];
        assert_eq!(batch_root(&a), batch_root(&b));
    }

    #[test]
    fn batch_root_is_content_bound() {
        let a = vec!["delta-1".to_string(), "delta-2".to_string()];
        let mut b = a.clone();
        b[1] = "delta-3".to_string();
        assert_ne!(batch_root(&a), batch_root(&b));

        // Length prefixes keep identifier boundaries meaningful.
        let x = vec!["ab".to_string(), "c".to_string()];
        let y = vec!["a".to_string(), "bc".to_string()];
        assert_ne!(batch_root(&x), batch_root(&y));
    }

    #[test]
    fn batch_receipt_covers_every_delta() {
        let k = key();
        let ids = vec!["delta-1".to_string(), "delta-2".to_string()];
        let root = batch_root(&ids);
        let receipt = k.sign("wright-mesh-batch-v1", &root).expect("sign");
        verify(k.public_pem(), &receipt).expect("verify");

        let mut tampered = ids.clone();
        tampered.push("delta-3".to_string());
        assert_ne!(batch_root(&tampered), root);
    }
}
