//! Wright OSS WROS v2 signed handoff wire image: ML-DSA-65 bundle packer and
//! structural verifier.
//!
//! This module mirrors the frozen ABI in `wright-oss/kernel/oss_abi.h`
//! (`oss_bundle_hdr_t`, exactly 3525 bytes) and the fail-closed verification
//! order of `wright-oss/kernel/bundle_verify.c`:
//!
//! ```text
//! offset  size  field
//! 0       4     magic            "WROS" little-endian (0x534F5257)
//! 4       2     version          2
//! 6       2     slot             0 = Slot A, 1 = Slot B
//! 8       4     flags            WROS_V2_FLAG_*
//! 12      4     cap_mask         Ring 2 capability bits
//! 16      4     payload_len      bytes immediately following the header
//! 20      4     reserved         must be 0
//! 24      32    bundle_id        NUL-padded printable ASCII
//! 56      32    target_system    NUL-padded printable ASCII
//! 88      32    payload_blake3   BLAKE3(payload)
//! 120     32    pq_receipt_hash  BLAKE3("wright-oss-pq-receipt-v1" || signature || bundle_root)
//! 152     32    header_blake3    BLAKE3(header[0..152])
//! 184     32    pq_key_id        BLAKE3(pinned ML-DSA-65 public key)
//! 216     3309  pq_signature     ML-DSA-65 over header[0..120) || pq_key_id || payload
//! ```
//!
//! Provenance definitions (identical to `tools/oss_bundle_intake.py`):
//!
//! ```text
//! bundle_root     = BLAKE3(b"wright-oss-bundle-root-v1" || header[0..120))
//! pq_receipt_hash = BLAKE3(b"wright-oss-pq-receipt-v1" || signature || bundle_root)
//! ```
//!
//! Trust model: the ML-DSA-65 signature over
//! `header[0..120) || pq_key_id || payload` is the only trust anchor. The
//! BLAKE3 fields are integrity self-checks that anyone can recompute, so this
//! module treats them as defense in depth and never as proof of provenance.
//! [`WROS_V2_FLAG_PQ_PREVERIFIED`] is a producer hint and is never consulted.
//!
//! Raw-message ML-DSA-65 signing enters through
//! [`pack_wros_v2_via_signer_fn`] so a host signer (OpenSSL 3.5+/4.x, an HSM, or
//! the kernel's pinned-key ceremony) stays pluggable. [`crate::pq`] is not used
//! here on purpose: it signs domain-separated provenance receipts, not raw WROS
//! messages. [`pack_wros_v2_dev_signed_via_intake`] drives the reference intake
//! tool with the published dev/test key for bare-metal QEMU fixtures.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::vcs::{blake3_hash, blake3_hex};

// ---------------------------------------------------------------------------
// Frozen WROS v2 ABI constants (mirrored from kernel/oss_abi.h)
// ---------------------------------------------------------------------------

/// Wire magic: `"WROS"` read as a little-endian `u32`.
pub const WROS_V2_MAGIC: u32 = 0x534F_5257;
/// Wire format version carried by every v2 bundle.
pub const WROS_V2_VERSION: u16 = 2;
/// Total header size: 120 prefix bytes + 32 receipt + 32 header hash + 32 key id
/// + 3309 ML-DSA-65 signature.
pub const WROS_V2_HDR_LEN: usize = 3525;
/// Raw ML-DSA-65 public key size (FIPS 204).
pub const WROS_V2_MLDSA65_PUBKEY_LEN: usize = 1952;
/// ML-DSA-65 detached signature size (FIPS 204).
pub const WROS_V2_MLDSA65_SIG_LEN: usize = 3309;
/// Maximum capability set a Ring 2 payload may ever be granted
/// (telemetry_tx | bundle_read | sched_observe).
pub const WROS_V2_CAP_RING2_MAX: u32 = 0x07;
/// Privileged Ring 0 capabilities no Ring 2 payload may request
/// (OTA_COMMIT | RING0_HALT).
pub const WROS_V2_CAP_PRIV_FORBIDDEN: u32 = (1 << 3) | (1 << 4);
/// Fixture intent: the Ring 2 payload attempts an unauthorized Ring 0 call.
pub const WROS_V2_FLAG_SIMULATE_CAP_FAULT: u32 = 1 << 0;
/// Fixture intent: force the OTA health path to fail and roll back.
pub const WROS_V2_FLAG_SIMULATE_OTA_FAIL: u32 = 1 << 1;
/// Producer hint only. The kernel always verifies the signature itself and
/// never treats this bit as a trust gate.
pub const WROS_V2_FLAG_PQ_PREVERIFIED: u32 = 1 << 2;

/// Maximum Ring 2 payload carried by a bundle (`OSS_BUNDLE_MAX_PAYLOAD`).
pub const WROS_V2_MAX_PAYLOAD: usize = 4 * 1024 * 1024;
/// Bytes covered by the PQ bundle root: `header[0..120)`.
pub const WROS_V2_HDR_PREFIX_LEN: usize = 120;
/// Bytes covered by `header_blake3`: `header[0..152)`.
pub const WROS_V2_HDR_HASHED_LEN: usize = 152;
/// Offset of `pq_receipt_hash`.
pub const WROS_V2_PQ_RECEIPT_OFFSET: usize = 120;
/// Offset of `header_blake3`.
pub const WROS_V2_HEADER_HASH_OFFSET: usize = 152;
/// Offset of `pq_key_id`.
pub const WROS_V2_PQ_KEY_ID_OFFSET: usize = 184;
/// Offset of the ML-DSA-65 signature.
pub const WROS_V2_PQ_SIG_OFFSET: usize = 216;
/// Longest `bundle_id` / `target_system` accepted: 31 bytes guarantees NUL
/// termination inside the kernel's `char[33]` views, matching the reference
/// intake tool.
pub const WROS_V2_MAX_ID_LEN: usize = 31;

/// Domain tag for the PQ bundle root.
pub const WROS_V2_DOMAIN_BUNDLE_ROOT: &str = "wright-oss-bundle-root-v1";
/// Domain tag for the PQ receipt hash.
pub const WROS_V2_DOMAIN_PQ_RECEIPT: &str = "wright-oss-pq-receipt-v1";

/// Interpreter driving the reference intake tool.
pub const WROS_V2_INTAKE_PYTHON: &str = "/usr/bin/python3";
/// Reference WROS v2 packer/verifier used for dev/test-signed fixtures.
pub const WROS_V2_INTAKE_TOOL: &str = "/home/kira0/wright-oss/tools/oss_bundle_intake.py";

// Error codes. The first block mirrors `oss_verify_status_t` names so callers
// can compare against the kernel's status strings directly.
/// Image shorter than a full header, or `payload_len` disagrees with the image.
pub const WROS_V2_ERR_TRUNCATED: &str = "OSS_VERIFY_ERR_TRUNCATED";
/// Wire magic is not `"WROS"`.
pub const WROS_V2_ERR_MAGIC: &str = "OSS_VERIFY_ERR_MAGIC";
/// Version, slot or reserved field is non-canonical.
pub const WROS_V2_ERR_VERSION: &str = "OSS_VERIFY_ERR_VERSION";
/// `header_blake3` does not cover header bytes `0..152`.
pub const WROS_V2_ERR_HEADER_HASH: &str = "OSS_VERIFY_ERR_HEADER_HASH";
/// `payload_blake3` does not cover the payload bytes.
pub const WROS_V2_ERR_PAYLOAD_HASH: &str = "OSS_VERIFY_ERR_PAYLOAD_HASH";
/// Capability mask escapes the Ring 2 allowlist.
pub const WROS_V2_ERR_CAP_ESCALATION: &str = "OSS_VERIFY_ERR_CAP_ESCALATION";
/// `pq_receipt_hash` does not match signature plus bundle root.
pub const WROS_V2_ERR_PQ_RECEIPT: &str = "OSS_VERIFY_ERR_PQ_RECEIPT";
/// Caller supplied an invalid envelope (slot, identifiers, payload size).
pub const WROS_V2_ERR_INPUT: &str = "WROS_V2_ERR_INPUT";
/// Filesystem or process I/O failed.
pub const WROS_V2_ERR_IO: &str = "WROS_V2_ERR_IO";
/// The reference intake tool failed or could not be executed.
pub const WROS_V2_ERR_INTAKE: &str = "WROS_V2_ERR_INTAKE";

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Structured WROS v2 failure. `code` is stable and machine-matchable;
/// `message` is for humans and never carries key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrosV2Error {
    pub code: String,
    pub message: String,
}

impl WrosV2Error {
    /// Build an error from a stable code and a human-readable message.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for WrosV2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for WrosV2Error {}

/// Sanitized view of a structurally valid WROS v2 header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrosV2HeaderInfo {
    pub version: u16,
    pub slot: u16,
    pub flags: u32,
    pub cap_mask: u32,
    pub payload_len: u32,
    pub bundle_id: String,
    pub target_system: String,
    pub payload_blake3_hex: String,
    pub pq_receipt_hash_hex: String,
    pub header_blake3_hex: String,
    pub pq_key_id_hex: String,
}

/// A packed WROS v2 image (header plus payload) with its parsed header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrosV2SignedImage {
    pub bytes: Vec<u8>,
    pub header: WrosV2HeaderInfo,
    /// Hex of the first 16 signature bytes, for logs and receipts.
    pub pq_signature_hex_prefix: String,
    /// BLAKE3 of the complete image (header plus payload).
    pub image_blake3_hex: String,
}

// ---------------------------------------------------------------------------
// Byte-level helpers
// ---------------------------------------------------------------------------

fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Constant-time 32-byte digest comparison. Every byte is always touched and
/// `black_box` keeps the optimizer from turning it into an early-exit memcmp.
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Bounds-checked fixed-size field extraction; never panics on short input.
fn field<const N: usize>(image: &[u8], offset: usize) -> Result<[u8; N], WrosV2Error> {
    let end = offset
        .checked_add(N)
        .ok_or_else(|| WrosV2Error::new(WROS_V2_ERR_TRUNCATED, "field offset overflows usize"))?;
    let slice = image.get(offset..end).ok_or_else(|| {
        WrosV2Error::new(
            WROS_V2_ERR_TRUNCATED,
            format!("image is too short for {N} bytes at offset {offset}"),
        )
    })?;
    <[u8; N]>::try_from(slice).map_err(|_| {
        WrosV2Error::new(
            WROS_V2_ERR_TRUNCATED,
            format!("field at offset {offset} is not {N} bytes"),
        )
    })
}

fn read_u16(image: &[u8], offset: usize) -> Result<u16, WrosV2Error> {
    Ok(u16::from_le_bytes(field(image, offset)?))
}

fn read_u32(image: &[u8], offset: usize) -> Result<u32, WrosV2Error> {
    Ok(u32::from_le_bytes(field(image, offset)?))
}

/// Kernel-parity sanitization of a 32-byte NUL-padded metadata field: stop at
/// the first NUL and replace non-printable bytes with `.`.
fn c_string32(raw: &[u8; 32]) -> String {
    let mut out = String::with_capacity(32);
    for &byte in raw {
        if byte == 0 {
            break;
        }
        out.push(if (0x20..0x7f).contains(&byte) {
            char::from(byte)
        } else {
            '.'
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Envelope validation and header construction
// ---------------------------------------------------------------------------

fn validate_id(name: &str, value: &str) -> Result<(), WrosV2Error> {
    if value.is_empty() {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_INPUT,
            format!("{name} must not be empty"),
        ));
    }
    if value.len() > WROS_V2_MAX_ID_LEN {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_INPUT,
            format!(
                "{name} must be at most {WROS_V2_MAX_ID_LEN} bytes, got {}",
                value.len()
            ),
        ));
    }
    if !value.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_INPUT,
            format!("{name} must be printable ASCII without control characters"),
        ));
    }
    Ok(())
}

fn validate_envelope(
    payload: &[u8],
    slot: u16,
    cap_mask: u32,
    bundle_id: &str,
    target_system: &str,
) -> Result<(), WrosV2Error> {
    if slot > 1 {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_INPUT,
            format!("slot must be 0 or 1, got {slot}"),
        ));
    }
    if cap_mask & WROS_V2_CAP_PRIV_FORBIDDEN != 0 {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_CAP_ESCALATION,
            format!(
                "cap_mask 0x{cap_mask:08x} requests privileged Ring 0 capabilities \
                 (OTA_COMMIT/RING0_HALT)"
            ),
        ));
    }
    if cap_mask & !WROS_V2_CAP_RING2_MAX != 0 {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_CAP_ESCALATION,
            format!(
                "cap_mask 0x{cap_mask:08x} exceeds the Ring 2 allowlist \
                 0x{WROS_V2_CAP_RING2_MAX:08x}"
            ),
        ));
    }
    if payload.len() > WROS_V2_MAX_PAYLOAD {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_INPUT,
            format!(
                "payload is {} bytes, exceeding the {WROS_V2_MAX_PAYLOAD}-byte cap",
                payload.len()
            ),
        ));
    }
    validate_id("bundle_id", bundle_id)?;
    validate_id("target_system", target_system)
}

/// Assemble header bytes `0..120` from validated envelope fields.
fn build_prefix_120(
    bundle_id: &str,
    target_system: &str,
    slot: u16,
    flags: u32,
    cap_mask: u32,
    payload_len: u32,
    payload_blake3: &[u8; 32],
) -> [u8; WROS_V2_HDR_PREFIX_LEN] {
    let mut prefix = [0u8; WROS_V2_HDR_PREFIX_LEN];
    prefix[0..4].copy_from_slice(&WROS_V2_MAGIC.to_le_bytes());
    prefix[4..6].copy_from_slice(&WROS_V2_VERSION.to_le_bytes());
    prefix[6..8].copy_from_slice(&slot.to_le_bytes());
    prefix[8..12].copy_from_slice(&flags.to_le_bytes());
    prefix[12..16].copy_from_slice(&cap_mask.to_le_bytes());
    prefix[16..20].copy_from_slice(&payload_len.to_le_bytes());
    // 20..24 reserved stays zero.
    prefix[24..24 + bundle_id.len()].copy_from_slice(bundle_id.as_bytes());
    prefix[56..56 + target_system.len()].copy_from_slice(target_system.as_bytes());
    prefix[88..120].copy_from_slice(payload_blake3);
    prefix
}

/// Fill the derived header fields around a prefix, key id and signature.
fn assemble_header(
    prefix: &[u8; WROS_V2_HDR_PREFIX_LEN],
    pq_key_id: &[u8; 32],
    pq_signature: &[u8; WROS_V2_MLDSA65_SIG_LEN],
) -> [u8; WROS_V2_HDR_LEN] {
    let mut header = [0u8; WROS_V2_HDR_LEN];
    header[..WROS_V2_HDR_PREFIX_LEN].copy_from_slice(prefix);
    let bundle_root = compute_wros_v2_bundle_root(prefix);
    let receipt = compute_wros_v2_pq_receipt_hash(pq_signature, &bundle_root);
    header[WROS_V2_PQ_RECEIPT_OFFSET..WROS_V2_HEADER_HASH_OFFSET].copy_from_slice(&receipt);
    let header_hash = blake3_hash(&header[..WROS_V2_HDR_HASHED_LEN]);
    header[WROS_V2_HEADER_HASH_OFFSET..WROS_V2_PQ_KEY_ID_OFFSET].copy_from_slice(&header_hash);
    header[WROS_V2_PQ_KEY_ID_OFFSET..WROS_V2_PQ_SIG_OFFSET].copy_from_slice(pq_key_id);
    header[WROS_V2_PQ_SIG_OFFSET..].copy_from_slice(pq_signature);
    header
}

/// Parse and validate a complete image into the public signed-image type.
fn signed_image_from_bytes(bytes: Vec<u8>) -> Result<WrosV2SignedImage, WrosV2Error> {
    let header = verify_wros_v2_structure(&bytes)?;
    let signature: [u8; WROS_V2_MLDSA65_SIG_LEN] = field(&bytes, WROS_V2_PQ_SIG_OFFSET)?;
    let pq_signature_hex_prefix = to_hex(&signature[..16]);
    let image_blake3_hex = blake3_hex(&bytes);
    Ok(WrosV2SignedImage {
        bytes,
        header,
        pq_signature_hex_prefix,
        image_blake3_hex,
    })
}

// ---------------------------------------------------------------------------
// Public hashing and packing API
// ---------------------------------------------------------------------------

/// The exact ML-DSA-65 message: `header[0..120) || pq_key_id || payload`.
pub fn build_wros_v2_signing_message(
    hdr_prefix_120: &[u8; WROS_V2_HDR_PREFIX_LEN],
    pq_key_id: &[u8; 32],
    payload: &[u8],
) -> Vec<u8> {
    let mut message = Vec::with_capacity(WROS_V2_HDR_PREFIX_LEN + pq_key_id.len() + payload.len());
    message.extend_from_slice(hdr_prefix_120);
    message.extend_from_slice(pq_key_id);
    message.extend_from_slice(payload);
    message
}

/// PQ bundle root: `BLAKE3("wright-oss-bundle-root-v1" || header[0..120))`.
pub fn compute_wros_v2_bundle_root(hdr_prefix_120: &[u8; WROS_V2_HDR_PREFIX_LEN]) -> [u8; 32] {
    let mut framed = Vec::with_capacity(WROS_V2_DOMAIN_BUNDLE_ROOT.len() + hdr_prefix_120.len());
    framed.extend_from_slice(WROS_V2_DOMAIN_BUNDLE_ROOT.as_bytes());
    framed.extend_from_slice(hdr_prefix_120);
    blake3_hash(&framed)
}

/// PQ receipt: `BLAKE3("wright-oss-pq-receipt-v1" || signature || bundle_root)`.
pub fn compute_wros_v2_pq_receipt_hash(
    signature: &[u8; WROS_V2_MLDSA65_SIG_LEN],
    bundle_root: &[u8; 32],
) -> [u8; 32] {
    let mut framed =
        Vec::with_capacity(WROS_V2_DOMAIN_PQ_RECEIPT.len() + signature.len() + bundle_root.len());
    framed.extend_from_slice(WROS_V2_DOMAIN_PQ_RECEIPT.as_bytes());
    framed.extend_from_slice(signature);
    framed.extend_from_slice(bundle_root);
    blake3_hash(&framed)
}

/// Pack a WROS v2 image around an already-produced ML-DSA-65 signature.
///
/// This is a packer, not a verifier: the signature and key id are carried
/// verbatim and the ML-DSA-65 trust decision belongs to the kernel or to
/// [`crate::pq`]-backed audit flows. The returned image is guaranteed to pass
/// [`verify_wros_v2_structure`].
pub fn pack_wros_v2_with_signature(
    bundle_id: &str,
    target_system: &str,
    slot: u16,
    cap_mask: u32,
    flags: u32,
    payload: &[u8],
    pq_key_id: [u8; 32],
    pq_signature: [u8; WROS_V2_MLDSA65_SIG_LEN],
) -> Result<WrosV2SignedImage, WrosV2Error> {
    validate_envelope(payload, slot, cap_mask, bundle_id, target_system)?;
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| WrosV2Error::new(WROS_V2_ERR_INPUT, "payload length does not fit in u32"))?;
    let payload_blake3 = blake3_hash(payload);
    let prefix = build_prefix_120(
        bundle_id,
        target_system,
        slot,
        flags,
        cap_mask,
        payload_len,
        &payload_blake3,
    );
    let header = assemble_header(&prefix, &pq_key_id, &pq_signature);
    let mut bytes = Vec::with_capacity(WROS_V2_HDR_LEN + payload.len());
    bytes.extend_from_slice(&header);
    bytes.extend_from_slice(payload);
    signed_image_from_bytes(bytes)
}

/// Pack a WROS v2 image by invoking a caller-supplied ML-DSA-65 signer.
///
/// `pq_key_id` is derived as `BLAKE3(pq_pubkey)`, exactly as the kernel's
/// pinned-key fingerprint. `sign_fn` receives the exact message
/// `header[0..120) || pq_key_id || payload` and must return the detached
/// 3309-byte signature; the result is packed and structurally verified.
pub fn pack_wros_v2_via_signer_fn<F>(
    bundle_id: &str,
    target_system: &str,
    slot: u16,
    cap_mask: u32,
    flags: u32,
    payload: &[u8],
    pq_pubkey: &[u8; WROS_V2_MLDSA65_PUBKEY_LEN],
    sign_fn: F,
) -> Result<WrosV2SignedImage, WrosV2Error>
where
    F: FnOnce(&[u8]) -> Result<[u8; WROS_V2_MLDSA65_SIG_LEN], WrosV2Error>,
{
    validate_envelope(payload, slot, cap_mask, bundle_id, target_system)?;
    let pq_key_id = blake3_hash(pq_pubkey);
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| WrosV2Error::new(WROS_V2_ERR_INPUT, "payload length does not fit in u32"))?;
    let payload_blake3 = blake3_hash(payload);
    let prefix = build_prefix_120(
        bundle_id,
        target_system,
        slot,
        flags,
        cap_mask,
        payload_len,
        &payload_blake3,
    );
    let message = build_wros_v2_signing_message(&prefix, &pq_key_id, payload);
    let pq_signature = sign_fn(&message)?;
    pack_wros_v2_with_signature(
        bundle_id,
        target_system,
        slot,
        cap_mask,
        flags,
        payload,
        pq_key_id,
        pq_signature,
    )
}

/// Pack a dev/test-signed image through the reference intake tool, then read
/// and validate the result with [`verify_wros_v2_structure`].
///
/// The tool derives the published, non-secret dev/test ML-DSA-65 key from
/// `DEV_TEST_SEED_HEX` (matching `kernel/wros_pinned_key.h`) and really signs
/// the bundle, so the result boots under bare-metal QEMU verification. It is
/// invoked with an explicit argv list (no shell) and a private 0700 scratch
/// directory holding 0600 files. Because the tool signs, the returned image
/// always carries [`WROS_V2_FLAG_PQ_PREVERIFIED`]; bits 0 and 1 of `flags` map
/// to the tool's fault-injection options and any other bit is rejected.
pub fn pack_wros_v2_dev_signed_via_intake(
    bundle_id: &str,
    target_system: &str,
    slot: u16,
    cap_mask: u32,
    flags: u32,
    payload: &[u8],
) -> Result<WrosV2SignedImage, WrosV2Error> {
    validate_envelope(payload, slot, cap_mask, bundle_id, target_system)?;
    let expressible = WROS_V2_FLAG_SIMULATE_CAP_FAULT
        | WROS_V2_FLAG_SIMULATE_OTA_FAIL
        | WROS_V2_FLAG_PQ_PREVERIFIED;
    if flags & !expressible != 0 {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_INPUT,
            format!(
                "flags 0x{flags:08x} carry bits the intake tool cannot express \
                 (allowed 0x{expressible:08x})"
            ),
        ));
    }

    let mut workspace = TempWorkspace::create()?;
    let payload_path = workspace.dir.join("payload.bin");
    let payload_path = workspace.track(payload_path);
    write_private(&payload_path, payload)?;
    let out_path = workspace.dir.join("bundle.wros");
    let out_path = workspace.track(out_path);
    let receipt_path = workspace.dir.join("bundle.wros.json");
    let receipt_path = workspace.track(receipt_path);

    let mut command = Command::new(WROS_V2_INTAKE_PYTHON);
    command
        .arg(WROS_V2_INTAKE_TOOL)
        .arg("pack")
        .arg("--bundle-id")
        .arg(bundle_id)
        .arg("--target")
        .arg(target_system)
        .arg("--payload")
        .arg(&payload_path)
        .arg("--out")
        .arg(&out_path)
        .arg("--json-receipt")
        .arg(&receipt_path)
        .arg("--slot")
        .arg(slot.to_string())
        .arg("--cap-mask")
        .arg(format!("0x{cap_mask:08x}"))
        .arg("--sign-pq");
    if flags & WROS_V2_FLAG_SIMULATE_CAP_FAULT != 0 {
        command.arg("--simulate-cap-fault");
    }
    if flags & WROS_V2_FLAG_SIMULATE_OTA_FAIL != 0 {
        command.arg("--simulate-ota-fail");
    }
    let output = command.output().map_err(|err| {
        WrosV2Error::new(
            WROS_V2_ERR_INTAKE,
            format!(
                "cannot run {} {}: {err}",
                WROS_V2_INTAKE_PYTHON, WROS_V2_INTAKE_TOOL
            ),
        )
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(WrosV2Error::new(
            WROS_V2_ERR_INTAKE,
            format!(
                "oss_bundle_intake.py pack exited with {}: {}",
                output.status,
                stderr.trim()
            ),
        ));
    }

    let bytes = fs::read(&out_path).map_err(|err| {
        WrosV2Error::new(
            WROS_V2_ERR_IO,
            format!("cannot read packed bundle {}: {err}", out_path.display()),
        )
    })?;
    let image = signed_image_from_bytes(bytes)?;

    // Cross-check the tool's header against the requested envelope.
    let expected_flags = (flags
        & (WROS_V2_FLAG_SIMULATE_CAP_FAULT | WROS_V2_FLAG_SIMULATE_OTA_FAIL))
        | WROS_V2_FLAG_PQ_PREVERIFIED;
    if image.header.flags != expected_flags {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_INPUT,
            format!(
                "intake flags 0x{:08x} != requested 0x{expected_flags:08x}",
                image.header.flags
            ),
        ));
    }
    if image.header.slot != slot {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_INPUT,
            format!("intake slot {} != requested {slot}", image.header.slot),
        ));
    }
    if image.header.cap_mask != cap_mask {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_INPUT,
            format!(
                "intake cap_mask 0x{:08x} != requested 0x{cap_mask:08x}",
                image.header.cap_mask
            ),
        ));
    }
    if image.header.bundle_id != bundle_id {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_INPUT,
            format!(
                "intake bundle_id {:?} != requested {bundle_id:?}",
                image.header.bundle_id
            ),
        ));
    }
    if image.header.target_system != target_system {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_INPUT,
            format!(
                "intake target_system {:?} != requested {target_system:?}",
                image.header.target_system
            ),
        ));
    }
    let expected_payload_len = u32::try_from(payload.len())
        .map_err(|_| WrosV2Error::new(WROS_V2_ERR_INPUT, "payload length does not fit in u32"))?;
    if image.header.payload_len != expected_payload_len {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_INPUT,
            format!(
                "intake payload_len {} != requested {expected_payload_len}",
                image.header.payload_len
            ),
        ));
    }
    Ok(image)
}

/// Structurally verify a WROS v2 image in the kernel's fail-closed order.
///
/// Checks, first failure wins: header length, magic, version/slot/reserved,
/// exact payload length, Ring 2 capability allowlist, `header_blake3`,
/// `payload_blake3`, and `pq_receipt_hash` (constant-time digest comparisons).
/// This is an integrity check, not a trust gate: it cannot and does not verify
/// the ML-DSA-65 signature, which requires the pinned public key.
pub fn verify_wros_v2_structure(image: &[u8]) -> Result<WrosV2HeaderInfo, WrosV2Error> {
    if image.len() < WROS_V2_HDR_LEN {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_TRUNCATED,
            format!(
                "image is {} bytes, shorter than the {WROS_V2_HDR_LEN}-byte WROS v2 header",
                image.len()
            ),
        ));
    }
    if read_u32(image, 0)? != WROS_V2_MAGIC {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_MAGIC,
            "bad magic: expected \"WROS\" (0x534f5257 little-endian)",
        ));
    }
    let version = read_u16(image, 4)?;
    let slot = read_u16(image, 6)?;
    let flags = read_u32(image, 8)?;
    let cap_mask = read_u32(image, 12)?;
    let payload_len = read_u32(image, 16)?;
    let reserved = read_u32(image, 20)?;
    if version != WROS_V2_VERSION || reserved != 0 || slot > 1 {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_VERSION,
            format!("non-canonical header: version={version}, reserved={reserved}, slot={slot}"),
        ));
    }
    let payload_len = usize::try_from(payload_len).map_err(|_| {
        WrosV2Error::new(WROS_V2_ERR_TRUNCATED, "payload_len does not fit in usize")
    })?;
    if payload_len > WROS_V2_MAX_PAYLOAD || WROS_V2_HDR_LEN + payload_len != image.len() {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_TRUNCATED,
            format!(
                "module length mismatch: {} != {WROS_V2_HDR_LEN} + {payload_len} \
                 (trailing bytes rejected)",
                image.len()
            ),
        ));
    }
    if cap_mask & !WROS_V2_CAP_RING2_MAX != 0 {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_CAP_ESCALATION,
            format!(
                "cap_mask 0x{cap_mask:08x} exceeds the Ring 2 allowlist \
                 0x{WROS_V2_CAP_RING2_MAX:08x}"
            ),
        ));
    }

    let stored_header_hash: [u8; 32] = field(image, WROS_V2_HEADER_HASH_OFFSET)?;
    let computed_header_hash = blake3_hash(&image[..WROS_V2_HDR_HASHED_LEN]);
    if !ct_eq_32(&stored_header_hash, &computed_header_hash) {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_HEADER_HASH,
            "header_blake3 mismatch (header bytes 0..152 were modified)",
        ));
    }

    let stored_payload_hash: [u8; 32] = field(image, 88)?;
    let payload = &image[WROS_V2_HDR_LEN..];
    let computed_payload_hash = blake3_hash(payload);
    if !ct_eq_32(&stored_payload_hash, &computed_payload_hash) {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_PAYLOAD_HASH,
            "payload_blake3 mismatch (payload was modified)",
        ));
    }

    let stored_receipt: [u8; 32] = field(image, WROS_V2_PQ_RECEIPT_OFFSET)?;
    let prefix: [u8; WROS_V2_HDR_PREFIX_LEN] = field(image, 0)?;
    let signature: [u8; WROS_V2_MLDSA65_SIG_LEN] = field(image, WROS_V2_PQ_SIG_OFFSET)?;
    let bundle_root = compute_wros_v2_bundle_root(&prefix);
    let expected_receipt = compute_wros_v2_pq_receipt_hash(&signature, &bundle_root);
    if !ct_eq_32(&stored_receipt, &expected_receipt) {
        return Err(WrosV2Error::new(
            WROS_V2_ERR_PQ_RECEIPT,
            "pq_receipt_hash mismatch (signature or header prefix was modified)",
        ));
    }

    let pq_key_id: [u8; 32] = field(image, WROS_V2_PQ_KEY_ID_OFFSET)?;
    Ok(WrosV2HeaderInfo {
        version,
        slot,
        flags,
        cap_mask,
        payload_len: u32::try_from(payload_len).map_err(|_| {
            WrosV2Error::new(WROS_V2_ERR_TRUNCATED, "payload_len does not fit in u32")
        })?,
        bundle_id: c_string32(&field(image, 24)?),
        target_system: c_string32(&field(image, 56)?),
        payload_blake3_hex: to_hex(&stored_payload_hash),
        pq_receipt_hash_hex: to_hex(&stored_receipt),
        header_blake3_hex: to_hex(&stored_header_hash),
        pq_key_id_hex: to_hex(&pq_key_id),
    })
}

// ---------------------------------------------------------------------------
// Private scratch space for the intake-tool handoff
// ---------------------------------------------------------------------------

/// A 0700 scratch directory whose tracked files are removed on drop.
struct TempWorkspace {
    dir: PathBuf,
    files: Vec<PathBuf>,
}

impl TempWorkspace {
    fn create() -> Result<Self, WrosV2Error> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |delta| delta.as_nanos());
        for attempt in 0..64u32 {
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "wros-v2-{}-{nanos}-{seq}-{attempt}",
                std::process::id()
            ));
            match DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {
                    return Ok(Self {
                        dir,
                        files: Vec::new(),
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => {
                    return Err(WrosV2Error::new(
                        WROS_V2_ERR_IO,
                        format!(
                            "cannot create private temp directory {}: {err}",
                            dir.display()
                        ),
                    ));
                }
            }
        }
        Err(WrosV2Error::new(
            WROS_V2_ERR_IO,
            "cannot allocate a unique private temp directory",
        ))
    }

    fn track(&mut self, path: PathBuf) -> PathBuf {
        self.files.push(path.clone());
        path
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        for path in &self.files {
            let _ = fs::remove_file(path);
        }
        let _ = fs::remove_dir(&self.dir);
    }
}

fn write_private(path: &Path, data: &[u8]) -> Result<(), WrosV2Error> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| {
            WrosV2Error::new(
                WROS_V2_ERR_IO,
                format!("cannot create {}: {err}", path.display()),
            )
        })?;
    file.write_all(data).map_err(|err| {
        WrosV2Error::new(
            WROS_V2_ERR_IO,
            format!("cannot write {}: {err}", path.display()),
        )
    })?;
    file.sync_all().map_err(|err| {
        WrosV2Error::new(
            WROS_V2_ERR_IO,
            format!("cannot sync {}: {err}", path.display()),
        )
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vcs::{blake3_hash, blake3_hex};

    fn sample_key_id() -> [u8; 32] {
        std::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(1))
    }

    fn sample_signature() -> [u8; WROS_V2_MLDSA65_SIG_LEN] {
        std::array::from_fn(|i| (i % 251) as u8)
    }

    fn sample_image() -> Result<WrosV2SignedImage, WrosV2Error> {
        pack_wros_v2_with_signature(
            "sample.bundle",
            "sample-target",
            1,
            0x05,
            0x03,
            b"sample payload for wros v2",
            sample_key_id(),
            sample_signature(),
        )
    }

    fn require_err<T>(result: Result<T, WrosV2Error>) -> WrosV2Error {
        match result {
            Err(err) => err,
            Ok(_) => WrosV2Error::new("TEST_UNEXPECTED_OK", "operation unexpectedly succeeded"),
        }
    }

    #[test]
    fn abi_constants_match_frozen_wire_format() {
        assert_eq!(WROS_V2_MAGIC, 0x534F_5257);
        assert_eq!(WROS_V2_MAGIC.to_le_bytes(), *b"WROS");
        assert_eq!(WROS_V2_VERSION, 2);
        assert_eq!(WROS_V2_HDR_LEN, 3525);
        assert_eq!(WROS_V2_MLDSA65_PUBKEY_LEN, 1952);
        assert_eq!(WROS_V2_MLDSA65_SIG_LEN, 3309);
        assert_eq!(WROS_V2_CAP_RING2_MAX, 0x07);
        assert_eq!(WROS_V2_CAP_PRIV_FORBIDDEN, 0x18);
        assert_eq!(WROS_V2_FLAG_SIMULATE_CAP_FAULT, 0x01);
        assert_eq!(WROS_V2_FLAG_SIMULATE_OTA_FAIL, 0x02);
        assert_eq!(WROS_V2_FLAG_PQ_PREVERIFIED, 0x04);
        assert_eq!(WROS_V2_MAX_PAYLOAD, 4 * 1024 * 1024);
        assert_eq!(WROS_V2_HDR_HASHED_LEN, WROS_V2_HEADER_HASH_OFFSET);
        assert_eq!(WROS_V2_PQ_RECEIPT_OFFSET + 32, WROS_V2_HEADER_HASH_OFFSET);
        assert_eq!(WROS_V2_HEADER_HASH_OFFSET + 32, WROS_V2_PQ_KEY_ID_OFFSET);
        assert_eq!(WROS_V2_PQ_KEY_ID_OFFSET + 32, WROS_V2_PQ_SIG_OFFSET);
        assert_eq!(
            WROS_V2_PQ_SIG_OFFSET + WROS_V2_MLDSA65_SIG_LEN,
            WROS_V2_HDR_LEN
        );
        assert_eq!(WROS_V2_CAP_RING2_MAX & WROS_V2_CAP_PRIV_FORBIDDEN, 0);
    }

    #[test]
    fn domain_separated_hashes_match_reference_vectors() {
        // Vectors produced independently by the pure-Python reference in
        // tools/oss_bundle_intake.py.
        let prefix: [u8; WROS_V2_HDR_PREFIX_LEN] = std::array::from_fn(|i| (i % 251) as u8);
        let key_id: [u8; 32] = std::array::from_fn(|i| ((i * 7 + 3) % 256) as u8);
        let signature: [u8; WROS_V2_MLDSA65_SIG_LEN] =
            std::array::from_fn(|i| ((i * 13 + 5) % 256) as u8);
        let payload = b"wros-v2-rust-interop-payload";

        let bundle_root = compute_wros_v2_bundle_root(&prefix);
        assert_eq!(
            to_hex(&bundle_root),
            "6d267f207b54f9a3777c42084d3504731c7fc1074ef0772f4cb985beeb3cfe46"
        );
        assert_eq!(
            to_hex(&compute_wros_v2_pq_receipt_hash(&signature, &bundle_root)),
            "bca8d813abd5f3f540dc9b0f2d2b75b41101fa532fe38d064675263aee0fc407"
        );

        let message = build_wros_v2_signing_message(&prefix, &key_id, payload);
        assert_eq!(message.len(), 120 + 32 + payload.len());
        assert_eq!(&message[..120], &prefix);
        assert_eq!(&message[120..152], &key_id);
        assert_eq!(&message[152..], payload);
        assert_eq!(
            blake3_hex(&message),
            "7828025874a2ed90b4f53fba9650ffe372c796fe10071359bfc070f3b02471f4"
        );

        // Official BLAKE3 vector for the empty input pins the backend itself.
        assert_eq!(
            blake3_hex(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }

    #[test]
    fn packed_header_layout_has_exact_offsets() -> Result<(), WrosV2Error> {
        let payload = b"hello wros v2 payload";
        let key_id = sample_key_id();
        let signature = sample_signature();
        let image = pack_wros_v2_with_signature(
            "layout.test",
            "target-x",
            1,
            0x05,
            0x03,
            payload,
            key_id,
            signature,
        )?;

        assert_eq!(image.bytes.len(), WROS_V2_HDR_LEN + payload.len());
        assert_eq!(&image.bytes[0..4], b"WROS");
        assert_eq!(read_u16(&image.bytes, 4)?, 2);
        assert_eq!(read_u16(&image.bytes, 6)?, 1);
        assert_eq!(read_u32(&image.bytes, 8)?, 0x03);
        assert_eq!(read_u32(&image.bytes, 12)?, 0x05);
        assert_eq!(
            read_u32(&image.bytes, 16)?,
            u32::try_from(payload.len()).map_err(|_| WrosV2Error::new("TEST", "len"))?
        );
        assert_eq!(read_u32(&image.bytes, 20)?, 0);
        assert_eq!(&image.bytes[24..35], b"layout.test");
        assert!(image.bytes[35..56].iter().all(|&b| b == 0));
        assert_eq!(&image.bytes[56..64], b"target-x");
        assert!(image.bytes[64..88].iter().all(|&b| b == 0));
        assert_eq!(&image.bytes[88..120], blake3_hash(payload).as_slice());
        assert_eq!(&image.bytes[184..216], &key_id);
        assert_eq!(&image.bytes[216..216 + WROS_V2_MLDSA65_SIG_LEN], &signature);

        let prefix: [u8; WROS_V2_HDR_PREFIX_LEN] = field(&image.bytes, 0)?;
        let root = compute_wros_v2_bundle_root(&prefix);
        assert_eq!(
            &image.bytes[WROS_V2_PQ_RECEIPT_OFFSET..WROS_V2_HEADER_HASH_OFFSET],
            compute_wros_v2_pq_receipt_hash(&signature, &root).as_slice()
        );
        assert_eq!(
            &image.bytes[WROS_V2_HEADER_HASH_OFFSET..WROS_V2_PQ_KEY_ID_OFFSET],
            blake3_hash(&image.bytes[..WROS_V2_HDR_HASHED_LEN]).as_slice()
        );

        assert_eq!(image.header.version, 2);
        assert_eq!(image.header.slot, 1);
        assert_eq!(image.header.flags, 0x03);
        assert_eq!(image.header.cap_mask, 0x05);
        assert_eq!(image.header.bundle_id, "layout.test");
        assert_eq!(image.header.target_system, "target-x");
        assert_eq!(image.header.payload_blake3_hex, blake3_hex(payload));
        assert_eq!(image.header.pq_key_id_hex, to_hex(&key_id));
        assert_eq!(image.pq_signature_hex_prefix, to_hex(&signature[..16]));
        assert_eq!(image.image_blake3_hex, blake3_hex(&image.bytes));

        // Empty payloads are legal: the header alone is a complete image.
        let empty = pack_wros_v2_with_signature(
            "empty.bundle",
            "target-x",
            0,
            0,
            0,
            b"",
            key_id,
            signature,
        )?;
        assert_eq!(empty.header.payload_len, 0);
        assert_eq!(empty.bytes.len(), WROS_V2_HDR_LEN);
        Ok(())
    }

    #[test]
    fn capability_escalation_is_rejected() {
        for cap in [
            1u32 << 3,
            1u32 << 4,
            1u32 << 5,
            0x8000_0000,
            WROS_V2_CAP_RING2_MAX | (1 << 3),
        ] {
            let err = require_err(pack_wros_v2_with_signature(
                "cap.test",
                "unit",
                0,
                cap,
                0,
                b"payload",
                [0u8; 32],
                [0u8; WROS_V2_MLDSA65_SIG_LEN],
            ));
            assert_eq!(err.code, WROS_V2_ERR_CAP_ESCALATION, "cap 0x{cap:08x}");
        }
        let ok = pack_wros_v2_with_signature(
            "cap.test",
            "unit",
            0,
            WROS_V2_CAP_RING2_MAX,
            0,
            b"payload",
            [0u8; 32],
            [0u8; WROS_V2_MLDSA65_SIG_LEN],
        );
        assert!(ok.is_ok());
    }

    #[test]
    fn tampered_payload_byte_is_detected() -> Result<(), WrosV2Error> {
        let image = sample_image()?;
        let mut bytes = image.bytes.clone();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        assert_eq!(
            require_err(verify_wros_v2_structure(&bytes)).code,
            WROS_V2_ERR_PAYLOAD_HASH
        );
        Ok(())
    }

    #[test]
    fn tampered_header_byte_is_detected() -> Result<(), WrosV2Error> {
        let image = sample_image()?;
        let mut bytes = image.bytes.clone();
        bytes[8] ^= 0xFF; // flags
        assert_eq!(
            require_err(verify_wros_v2_structure(&bytes)).code,
            WROS_V2_ERR_HEADER_HASH
        );
        Ok(())
    }

    #[test]
    fn tampered_pq_receipt_is_detected() -> Result<(), WrosV2Error> {
        let image = sample_image()?;
        let mut bytes = image.bytes.clone();
        bytes[WROS_V2_PQ_RECEIPT_OFFSET] ^= 0xFF;
        // Repair header_blake3 so the receipt check itself is what fires.
        let repaired = blake3_hash(&bytes[..WROS_V2_HDR_HASHED_LEN]);
        bytes[WROS_V2_HEADER_HASH_OFFSET..WROS_V2_PQ_KEY_ID_OFFSET].copy_from_slice(&repaired);
        assert_eq!(
            require_err(verify_wros_v2_structure(&bytes)).code,
            WROS_V2_ERR_PQ_RECEIPT
        );
        Ok(())
    }

    #[test]
    fn magic_version_slot_and_reserved_are_rejected() -> Result<(), WrosV2Error> {
        let image = sample_image()?;

        let mut magic = image.bytes.clone();
        magic[0] ^= 0xFF;
        assert_eq!(
            require_err(verify_wros_v2_structure(&magic)).code,
            WROS_V2_ERR_MAGIC
        );

        let mut version = image.bytes.clone();
        version[4..6].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(
            require_err(verify_wros_v2_structure(&version)).code,
            WROS_V2_ERR_VERSION
        );

        let mut slot = image.bytes.clone();
        slot[6..8].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            require_err(verify_wros_v2_structure(&slot)).code,
            WROS_V2_ERR_VERSION
        );

        let mut reserved = image.bytes.clone();
        reserved[20] = 1;
        assert_eq!(
            require_err(verify_wros_v2_structure(&reserved)).code,
            WROS_V2_ERR_VERSION
        );
        Ok(())
    }

    #[test]
    fn truncated_and_missized_images_are_rejected() -> Result<(), WrosV2Error> {
        let image = sample_image()?;
        assert_eq!(
            require_err(verify_wros_v2_structure(
                &image.bytes[..WROS_V2_HDR_LEN - 1]
            ))
            .code,
            WROS_V2_ERR_TRUNCATED
        );

        let mut trailing = image.bytes.clone();
        trailing.push(0);
        assert_eq!(
            require_err(verify_wros_v2_structure(&trailing)).code,
            WROS_V2_ERR_TRUNCATED
        );

        let mut inflated = image.bytes.clone();
        let len = u32::from_le_bytes([inflated[16], inflated[17], inflated[18], inflated[19]])
            .wrapping_add(1);
        inflated[16..20].copy_from_slice(&len.to_le_bytes());
        assert_eq!(
            require_err(verify_wros_v2_structure(&inflated)).code,
            WROS_V2_ERR_TRUNCATED
        );
        Ok(())
    }

    #[test]
    fn envelope_validation_is_fail_closed() {
        let sig = [0u8; WROS_V2_MLDSA65_SIG_LEN];
        let key = [0u8; 32];
        let payload = b"p";

        assert_eq!(
            require_err(pack_wros_v2_with_signature(
                "id", "t", 2, 0, 0, payload, key, sig
            ))
            .code,
            WROS_V2_ERR_INPUT
        );
        assert_eq!(
            require_err(pack_wros_v2_with_signature(
                "", "t", 0, 0, 0, payload, key, sig
            ))
            .code,
            WROS_V2_ERR_INPUT
        );
        assert_eq!(
            require_err(pack_wros_v2_with_signature(
                "id", "", 0, 0, 0, payload, key, sig
            ))
            .code,
            WROS_V2_ERR_INPUT
        );

        let max_id = "a".repeat(WROS_V2_MAX_ID_LEN);
        assert!(pack_wros_v2_with_signature(&max_id, "t", 0, 0, 0, payload, key, sig).is_ok());
        let long_id = "a".repeat(WROS_V2_MAX_ID_LEN + 1);
        assert_eq!(
            require_err(pack_wros_v2_with_signature(
                &long_id, "t", 0, 0, 0, payload, key, sig
            ))
            .code,
            WROS_V2_ERR_INPUT
        );
        assert_eq!(
            require_err(pack_wros_v2_with_signature(
                "caf\u{e9}",
                "t",
                0,
                0,
                0,
                payload,
                key,
                sig
            ))
            .code,
            WROS_V2_ERR_INPUT
        );
        assert_eq!(
            require_err(pack_wros_v2_with_signature(
                "bad\u{1}id",
                "t",
                0,
                0,
                0,
                payload,
                key,
                sig
            ))
            .code,
            WROS_V2_ERR_INPUT
        );

        let oversized = vec![0u8; WROS_V2_MAX_PAYLOAD + 1];
        assert_eq!(
            require_err(pack_wros_v2_with_signature(
                "id", "t", 0, 0, 0, &oversized, key, sig
            ))
            .code,
            WROS_V2_ERR_INPUT
        );
    }

    #[test]
    fn signer_fn_receives_exact_ml_dsa_message() -> Result<(), WrosV2Error> {
        use std::cell::RefCell;

        let pubkey = [0xA5u8; WROS_V2_MLDSA65_PUBKEY_LEN];
        let payload = b"signer-fn-payload";
        let signature = sample_signature();
        let seen = RefCell::new(Vec::new());
        let image = pack_wros_v2_via_signer_fn(
            "signer.fn",
            "unit-target",
            0,
            0x01,
            0,
            payload,
            &pubkey,
            |message| {
                seen.borrow_mut().extend_from_slice(message);
                Ok(signature)
            },
        )?;

        let key_id = blake3_hash(&pubkey);
        assert_eq!(image.header.pq_key_id_hex, to_hex(&key_id));
        let prefix: [u8; WROS_V2_HDR_PREFIX_LEN] = field(&image.bytes, 0)?;
        let expected = build_wros_v2_signing_message(&prefix, &key_id, payload);
        assert_eq!(*seen.borrow(), expected);
        assert_eq!(
            seen.borrow().len(),
            WROS_V2_HDR_PREFIX_LEN + 32 + payload.len()
        );
        Ok(())
    }

    #[test]
    fn signer_fn_error_propagates() {
        let err = require_err(pack_wros_v2_via_signer_fn(
            "signer.fn",
            "unit",
            0,
            0,
            0,
            b"payload",
            &[0u8; WROS_V2_MLDSA65_PUBKEY_LEN],
            |_| Err(WrosV2Error::new("SIGNER_DENIED", "host signer refused")),
        ));
        assert_eq!(err.code, "SIGNER_DENIED");
    }

    #[test]
    fn pq_preverified_flag_is_only_a_hint() -> Result<(), WrosV2Error> {
        // Structure verification never consults the flag and never verifies
        // the signature; the flag changes no structural outcome.
        let image = pack_wros_v2_with_signature(
            "hint.only",
            "unit",
            0,
            0,
            WROS_V2_FLAG_PQ_PREVERIFIED,
            b"unsigned payload",
            [0u8; 32],
            [0u8; WROS_V2_MLDSA65_SIG_LEN],
        )?;
        let info = verify_wros_v2_structure(&image.bytes)?;
        assert_eq!(info.flags, WROS_V2_FLAG_PQ_PREVERIFIED);
        Ok(())
    }

    #[test]
    fn dev_intake_rejects_unexpressible_flags() {
        let err = require_err(pack_wros_v2_dev_signed_via_intake(
            "id",
            "t",
            0,
            0,
            1 << 7,
            b"p",
        ));
        assert_eq!(err.code, WROS_V2_ERR_INPUT);
    }

    #[test]
    fn intake_packed_bundle_verifies_in_rust() -> Result<(), WrosV2Error> {
        let mut workspace = TempWorkspace::create()?;
        let payload = b"cross-tool intake to rust verifier";
        let payload_path = workspace.dir.join("payload.bin");
        let payload_path = workspace.track(payload_path);
        write_private(&payload_path, payload)?;
        let out_path = workspace.dir.join("intake.wros");
        let out_path = workspace.track(out_path);
        let receipt_path = workspace.dir.join("intake.wros.json");
        let receipt_path = workspace.track(receipt_path);

        let output = Command::new(WROS_V2_INTAKE_PYTHON)
            .arg(WROS_V2_INTAKE_TOOL)
            .arg("pack")
            .arg("--bundle-id")
            .arg("cross.tool")
            .arg("--target")
            .arg("rust-verify")
            .arg("--payload")
            .arg(&payload_path)
            .arg("--out")
            .arg(&out_path)
            .arg("--json-receipt")
            .arg(&receipt_path)
            .arg("--slot")
            .arg("0")
            .arg("--cap-mask")
            .arg("0x7")
            .arg("--sign-pq")
            .output()
            .map_err(|err| {
                WrosV2Error::new(WROS_V2_ERR_INTAKE, format!("cannot run intake pack: {err}"))
            })?;
        assert!(
            output.status.success(),
            "intake pack failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let bytes = fs::read(&out_path).map_err(|err| {
            WrosV2Error::new(
                WROS_V2_ERR_IO,
                format!("cannot read {}: {err}", out_path.display()),
            )
        })?;
        let info = verify_wros_v2_structure(&bytes)?;
        assert_eq!(info.version, WROS_V2_VERSION);
        assert_eq!(info.slot, 0);
        assert_eq!(info.flags, WROS_V2_FLAG_PQ_PREVERIFIED);
        assert_eq!(info.cap_mask, WROS_V2_CAP_RING2_MAX);
        assert_eq!(info.bundle_id, "cross.tool");
        assert_eq!(info.target_system, "rust-verify");
        let payload_len = usize::try_from(info.payload_len)
            .map_err(|_| WrosV2Error::new("TEST", "payload_len conversion"))?;
        assert_eq!(payload_len, payload.len());

        let receipt = fs::read_to_string(&receipt_path).map_err(|err| {
            WrosV2Error::new(
                WROS_V2_ERR_IO,
                format!("cannot read {}: {err}", receipt_path.display()),
            )
        })?;
        let image_hex = blake3_hex(&bytes);
        assert!(receipt.contains(&format!("\"module_blake3\": \"{image_hex}\"")));
        assert!(receipt.contains(&format!("\"pq_key_id\": \"{}\"", info.pq_key_id_hex)));
        assert!(receipt.contains("\"pq_signature_verified\": true"));
        Ok(())
    }

    #[test]
    fn rust_dev_packed_bundle_verifies_with_real_mldsa65() -> Result<(), WrosV2Error> {
        let mut workspace = TempWorkspace::create()?;
        let image = pack_wros_v2_dev_signed_via_intake(
            "rust.dev.pack",
            "qemu-bare-metal",
            1,
            0x05,
            WROS_V2_FLAG_SIMULATE_CAP_FAULT,
            b"rust packed dev signed payload",
        )?;
        assert_eq!(
            image.header.flags,
            WROS_V2_FLAG_SIMULATE_CAP_FAULT | WROS_V2_FLAG_PQ_PREVERIFIED
        );
        assert_eq!(image.header.slot, 1);
        assert_eq!(image.header.cap_mask, 0x05);

        let path = workspace.dir.join("rust.wros");
        let path = workspace.track(path);
        write_private(&path, &image.bytes)?;
        let output = Command::new(WROS_V2_INTAKE_PYTHON)
            .arg(WROS_V2_INTAKE_TOOL)
            .arg("verify")
            .arg("--in")
            .arg(&path)
            .output()
            .map_err(|err| {
                WrosV2Error::new(
                    WROS_V2_ERR_INTAKE,
                    format!("cannot run intake verify: {err}"),
                )
            })?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(
            output.status.success(),
            "intake verify failed: {stdout} {stderr}"
        );
        assert!(stdout.contains("\"ok\": true"));
        assert!(stdout.contains("\"pq_signature_verified\": true"));
        assert!(stdout.contains("\"status_name\": \"OSS_VERIFY_OK\""));
        Ok(())
    }
}
