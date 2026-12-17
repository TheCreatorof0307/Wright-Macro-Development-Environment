use crate::CapabilityTier;
use crate::ffi_arena::{OwnedBuffer, UniversalParser, atomic_write_synced, detect_language};
use crate::registry::{self, CapabilityRecord, classify_tier, exec_capability, sha256_file_hex};
use crate::supervisor::JobSummary;
use crate::vcs::{TMP_SEQ, blake3_hash_parts, blake3_hex, hex_32, read_file_safe, zstd_decompress};
use rusqlite::{Connection, OpenFlags};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fmt;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const ECC_MAGIC: &[u8; 8] = b"WRIGHTEC";
const ECC_VERSION: u32 = 1;
const ECC_HEADER_BYTES: usize = 48;

#[derive(Debug)]
pub enum EccError {
    Io(std::io::Error),
    MissingParity(String),
    CorruptParity(String),
    Uncorrectable(String),
    ZstdOrHash(String),
}

impl fmt::Display for EccError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "ECC I/O error: {e}"),
            Self::MissingParity(s) => write!(f, "missing ECC parity sidecar: {s}"),
            Self::CorruptParity(s) => write!(f, "corrupt ECC parity sidecar: {s}"),
            Self::Uncorrectable(s) => write!(f, "ECC_UNCORRECTABLE: {s}"),
            Self::ZstdOrHash(s) => write!(f, "ECC decompression/hash failure: {s}"),
        }
    }
}

impl std::error::Error for EccError {}

impl From<std::io::Error> for EccError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

// ============================================================================
// Hardware SSE4.2 CRC32C (Castagnoli 0x82F63B78) + Byte-Exact Scalar Fallback
// ============================================================================

const fn build_crc32c_table() -> [u32; 256] {
    const POLY: u32 = 0x82F6_3B78;
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

#[inline]
pub fn crc32c_scalar(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_sse42(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0usize;
    while i + 8 <= data.len() {
        let word = u64::from_le_bytes([
            data[i],
            data[i + 1],
            data[i + 2],
            data[i + 3],
            data[i + 4],
            data[i + 5],
            data[i + 6],
            data[i + 7],
        ]);
        // SAFETY: `sse4.2` target feature enabled by caller check.
        crc = core::arch::x86_64::_mm_crc32_u64(crc as u64, word) as u32;
        i += 8;
    }
    while i < data.len() {
        crc = core::arch::x86_64::_mm_crc32_u8(crc, data[i]);
        i += 1;
    }
    !crc
}

#[inline]
pub fn crc32c_hw(data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("sse4.2") {
            // SAFETY: Runtime feature detection verified `sse4.2`.
            return unsafe { crc32c_sse42(data) };
        }
    }
    crc32c_scalar(data)
}

// ============================================================================
// Systematic Reed-Solomon RS(4, 2) over GF(2^8) (Primitive Poly 0x11D)
// ============================================================================

const fn build_gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x = 1u16;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= 0x11D;
        }
        i += 1;
    }
    (exp, log)
}

const GF_TABLES: ([u8; 512], [u8; 256]) = build_gf_tables();

const fn gf_mul_const(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let idx = (GF_TABLES.1[a as usize] as usize) + (GF_TABLES.1[b as usize] as usize);
    GF_TABLES.0[idx]
}

const fn gf_inv_const(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    GF_TABLES.0[255 - (GF_TABLES.1[a as usize] as usize)]
}

const fn build_gf_mul_table() -> [[u8; 256]; 256] {
    let mut tbl = [[0u8; 256]; 256];
    let mut a = 0usize;
    while a < 256 {
        let mut b = 0usize;
        while b < 256 {
            tbl[a][b] = gf_mul_const(a as u8, b as u8);
            b += 1;
        }
        a += 1;
    }
    tbl
}

const GF_MUL: [[u8; 256]; 256] = build_gf_mul_table();

/// Cauchy parity generator rows `x=[0,1]`, `y=[2,3,4,5]` guarantees any 4x4 submatrix of `[I_4; G]` is invertible.
const CAUCHY_G: [[u8; 4]; 2] = [
    [
        gf_inv_const(0 ^ 2),
        gf_inv_const(0 ^ 3),
        gf_inv_const(0 ^ 4),
        gf_inv_const(0 ^ 5),
    ],
    [
        gf_inv_const(1 ^ 2),
        gf_inv_const(1 ^ 3),
        gf_inv_const(1 ^ 4),
        gf_inv_const(1 ^ 5),
    ],
];

const ALL_ROWS: [[u8; 4]; 6] = [
    [1, 0, 0, 0],
    [0, 1, 0, 0],
    [0, 0, 1, 0],
    [0, 0, 0, 1],
    CAUCHY_G[0],
    CAUCHY_G[1],
];

#[inline]
fn mul_add_slice(dst: &mut [u8], coeff: u8, src: &[u8]) {
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
        return;
    }
    let row = &GF_MUL[coeff as usize];
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= row[s as usize];
    }
}

pub fn rs42_encode(blob: &[u8]) -> ([Vec<u8>; 4], [Vec<u8>; 2], usize) {
    let shard_len = blob.len().div_ceil(4).max(1);
    let mut data: [Vec<u8>; 4] = [
        vec![0u8; shard_len],
        vec![0u8; shard_len],
        vec![0u8; shard_len],
        vec![0u8; shard_len],
    ];
    for (idx, shard) in data.iter_mut().enumerate() {
        let st = idx * shard_len;
        if st < blob.len() {
            let take = (blob.len() - st).min(shard_len);
            shard[..take].copy_from_slice(&blob[st..st + take]);
        }
    }
    let mut p0 = vec![0u8; shard_len];
    let mut p1 = vec![0u8; shard_len];
    for c in 0..4 {
        mul_add_slice(&mut p0, CAUCHY_G[0][c], &data[c]);
        mul_add_slice(&mut p1, CAUCHY_G[1][c], &data[c]);
    }
    (data, [p0, p1], shard_len)
}

fn invert_4x4_gf(mut mat: [[u8; 4]; 4]) -> Result<[[u8; 4]; 4], EccError> {
    let mut inv = [
        [1u8, 0, 0, 0],
        [0, 1, 0, 0],
        [0, 0, 1, 0],
        [0, 0, 0, 1],
    ];
    for col in 0..4 {
        let mut pivot = col;
        while pivot < 4 && mat[pivot][col] == 0 {
            pivot += 1;
        }
        if pivot == 4 {
            return Err(EccError::Uncorrectable("singular RS decode matrix".into()));
        }
        if pivot != col {
            mat.swap(pivot, col);
            inv.swap(pivot, col);
        }
        let inv_diag = gf_inv_const(mat[col][col]);
        if inv_diag == 0 {
            return Err(EccError::Uncorrectable("zero pivot in RS decode".into()));
        }
        for c in 0..4 {
            mat[col][c] = GF_MUL[mat[col][c] as usize][inv_diag as usize];
            inv[col][c] = GF_MUL[inv[col][c] as usize][inv_diag as usize];
        }
        for row in 0..4 {
            if row == col || mat[row][col] == 0 {
                continue;
            }
            let factor = mat[row][col];
            for c in 0..4 {
                mat[row][c] ^= GF_MUL[factor as usize][mat[col][c] as usize];
                inv[row][c] ^= GF_MUL[factor as usize][inv[col][c] as usize];
            }
        }
    }
    Ok(inv)
}

pub fn rs42_decode(
    shards: &[Option<Vec<u8>>; 6],
    shard_len: usize,
    orig_len: usize,
) -> Result<Vec<u8>, EccError> {
    if shards[0].is_some() && shards[1].is_some() && shards[2].is_some() && shards[3].is_some() {
        let mut out = Vec::with_capacity(shard_len * 4);
        for s in &shards[0..4] {
            out.extend_from_slice(s.as_ref().expect("checked"));
        }
        out.truncate(orig_len);
        return Ok(out);
    }

    let mut chosen_rows: [usize; 4] = [0; 4];
    let mut picked = 0usize;
    for (idx, item) in shards.iter().enumerate() {
        if let Some(s) = item
            && s.len() == shard_len
        {
            chosen_rows[picked] = idx;
            picked += 1;
            if picked == 4 {
                break;
            }
        }
    }
    if picked < 4 {
        return Err(EccError::Uncorrectable(format!(
            "only {picked}/6 shards valid (need >= 4 for RS(4,2))"
        )));
    }

    let mut sub = [[0u8; 4]; 4];
    for r in 0..4 {
        sub[r] = ALL_ROWS[chosen_rows[r]];
    }
    let inv = invert_4x4_gf(sub)?;

    let mut out = Vec::with_capacity(shard_len * 4);
    for d_row in 0..4 {
        if let Some(existing) = &shards[d_row]
            && existing.len() == shard_len
        {
            out.extend_from_slice(existing);
            continue;
        }
        let mut recovered = vec![0u8; shard_len];
        for c in 0..4 {
            let src = shards[chosen_rows[c]].as_ref().expect("valid");
            mul_add_slice(&mut recovered, inv[d_row][c], src);
        }
        out.extend_from_slice(&recovered);
    }
    out.truncate(orig_len);
    Ok(out)
}

// ============================================================================
// M26 Generalized Systematic Cauchy Reed-Solomon RS(k, m) over GF(2^8)
// + Multi-Shard Replication Striping & Idle-Only Scrub Gate
// ============================================================================

pub const RS_KM_MAX_K: usize = 32;
pub const RS_KM_MAX_M: usize = 16;
const RS_KM_MAX_ARTIFACT_ID_LEN: usize = 128;
const RS_KM_MAX_SHARD_BYTES: u64 = 64 * 1024 * 1024;
const RS_KM_MAX_MANIFEST_BYTES: u64 = 16 * 1024;
const RS_KM_MANIFEST_MAC_DOMAIN: &[u8] = b"wright-rs-km-manifest-v2";

unsafe extern "C" {
    fn wright_blake3_keyed_hash_parts(
        key32: *const u8,
        parts: *const *const u8,
        lens: *const usize,
        count: usize,
        out: *mut u8,
        out_len: usize,
    );
}

fn rs_km_keyed_blake3_framed(key: &[u8; 32], domain: &[u8], fields: &[&[u8]]) -> String {
    let mut buf = Vec::with_capacity(domain.len() + fields.len() * 24 + 16);
    buf.extend_from_slice(&(domain.len() as u64).to_be_bytes());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(&(fields.len() as u64).to_be_bytes());
    for field in fields {
        buf.extend_from_slice(&(field.len() as u64).to_be_bytes());
        buf.extend_from_slice(field);
    }
    let ptrs = [buf.as_ptr()];
    let lens = [buf.len()];
    let mut out = [0u8; 32];
    // SAFETY: `key` is 32 bytes, `ptrs`/`lens` reference one live framed slice, `out` is 32 bytes.
    unsafe {
        wright_blake3_keyed_hash_parts(
            key.as_ptr(),
            ptrs.as_ptr(),
            lens.as_ptr(),
            1,
            out.as_mut_ptr(),
            out.len(),
        );
    }
    hex_32(&out)
}

fn rs_km_ct_eq(a: &str, b: &str) -> bool {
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

fn validate_rs_km_artifact_id(artifact_id: &str) -> Result<(), EccError> {
    if artifact_id.is_empty()
        || artifact_id.len() > RS_KM_MAX_ARTIFACT_ID_LEN
        || artifact_id == "."
        || artifact_id == ".."
        || artifact_id.starts_with('.')
        || artifact_id.contains("..")
        || !artifact_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(EccError::CorruptParity(format!(
            "invalid RS(k,m) artifact_id '{artifact_id}'"
        )));
    }
    Ok(())
}

struct RsKmLockGuard(fs::File);

impl Drop for RsKmLockGuard {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // SAFETY: Releases exclusive flock owned by this guard.
        unsafe {
            let _ = libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn open_rs_km_stripe_dir(stripe_dir: &Path, create: bool) -> Result<(PathBuf, RsKmLockGuard), EccError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    if let Ok(meta) = fs::symlink_metadata(stripe_dir)
        && meta.file_type().is_symlink()
    {
        return Err(EccError::CorruptParity(
            "INTEGRITY_ERROR: symlinked RS(k,m) stripe_dir rejected".into(),
        ));
    }
    if create {
        fs::create_dir_all(stripe_dir)?;
    }
    let canon = fs::canonicalize(stripe_dir)?;
    if !canon.is_dir() || crate::workspace_scan::is_unbounded_workspace_root(&canon) {
        return Err(EccError::CorruptParity(
            "POLICY_BLOCKED: unbounded or non-directory RS(k,m) stripe_dir rejected".into(),
        ));
    }
    if let Some(parent) = canon.parent()
        && parent.file_name().and_then(|n| n.to_str()) == Some(".wright")
        && let Some(ws) = parent.parent()
        && crate::workspace_scan::is_unbounded_workspace_root(ws)
    {
        return Err(EccError::CorruptParity(
            "POLICY_BLOCKED: unbounded RS(k,m) workspace root rejected".into(),
        ));
    }

    let dir_file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(&canon)?;
    let dir_meta = dir_file.metadata()?;
    // SAFETY: geteuid takes no arguments and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if dir_meta.uid() != euid {
        return Err(EccError::CorruptParity(
            "INTEGRITY_ERROR: RS(k,m) stripe_dir owned by foreign uid".into(),
        ));
    }
    if create && dir_meta.mode() & 0o7777 != 0o700 {
        let _ = dir_file.set_permissions(fs::Permissions::from_mode(0o700));
    }

    let lock_path = canon.join(".rskm.lock");
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)?;
    let lock_meta = lock_file.metadata()?;
    if !lock_meta.is_file() || lock_meta.uid() != euid || lock_meta.nlink() != 1 {
        return Err(EccError::CorruptParity(
            "INTEGRITY_ERROR: unsafe RS(k,m) lock file".into(),
        ));
    }
    // SAFETY: Exclusive flock on owned file descriptor.
    if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(EccError::Io(std::io::Error::last_os_error()));
    }
    Ok((canon, RsKmLockGuard(lock_file)))
}

fn open_rs_km_art_dir_nofollow(canon_stripe_dir: &Path, artifact_id: &str, create: bool) -> Result<PathBuf, EccError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

    let art_dir = canon_stripe_dir.join(artifact_id);
    if create {
        match fs::DirBuilder::new().mode(0o700).create(&art_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(EccError::Io(e)),
        }
    }
    let lmeta = fs::symlink_metadata(&art_dir).map_err(|_| {
        EccError::MissingParity(art_dir.join("manifest.rskm").display().to_string())
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.is_dir() {
        return Err(EccError::CorruptParity(
            "INTEGRITY_ERROR: RS(k,m) artifact directory is a symlink or non-directory".into(),
        ));
    }
    let dir_fd = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(&art_dir)?;
    let dmeta = dir_fd.metadata()?;
    // SAFETY: geteuid takes no arguments.
    let euid = unsafe { libc::geteuid() };
    if dmeta.uid() != euid || (dmeta.dev(), dmeta.ino()) != (lmeta.dev(), lmeta.ino()) {
        return Err(EccError::CorruptParity(
            "INTEGRITY_ERROR: RS(k,m) artifact directory ownership or inode mismatch".into(),
        ));
    }
    if create && dmeta.mode() & 0o7777 != 0o700 {
        let _ = dir_fd.set_permissions(fs::Permissions::from_mode(0o700));
    }
    Ok(art_dir)
}

fn read_rs_km_file_nofollow(path: &Path, max_bytes: u64) -> Result<Vec<u8>, EccError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                EccError::MissingParity(path.display().to_string())
            } else {
                EccError::CorruptParity(format!("INTEGRITY_ERROR: open {}: {e}", path.display()))
            }
        })?;
    let meta = f.metadata()?;
    // SAFETY: geteuid takes no arguments.
    let euid = unsafe { libc::geteuid() };
    if !meta.is_file() || meta.uid() != euid || meta.nlink() != 1 || meta.len() > max_bytes {
        return Err(EccError::CorruptParity(format!(
            "INTEGRITY_ERROR: unsafe RS(k,m) file metadata or size cap exceeded: {}",
            path.display()
        )));
    }
    let mut out = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    f.take(max_bytes + 1).read_to_end(&mut out)?;
    if (out.len() as u64) > max_bytes {
        return Err(EccError::CorruptParity(
            "INTEGRITY_ERROR: RS(k,m) file grew past bounded read limit".into(),
        ));
    }
    Ok(out)
}

fn rs_km_manifest_mac(
    anchor_key: &[u8; 32],
    canon_stripe_dir: &Path,
    artifact_id: &str,
    k: usize,
    m: usize,
    orig_len: usize,
    shard_len: usize,
    payload_blake3: &str,
    crc_csv: &str,
) -> String {
    use std::os::unix::ffi::OsStrExt;
    rs_km_keyed_blake3_framed(
        anchor_key,
        RS_KM_MANIFEST_MAC_DOMAIN,
        &[
            canon_stripe_dir.as_os_str().as_bytes(),
            artifact_id.as_bytes(),
            &(k as u64).to_le_bytes(),
            &(m as u64).to_le_bytes(),
            &(orig_len as u64).to_le_bytes(),
            &(shard_len as u64).to_le_bytes(),
            payload_blake3.as_bytes(),
            crc_csv.as_bytes(),
        ],
    )
}

fn cauchy_row_km(k: usize, parity_idx: usize) -> Vec<u8> {
    // Distinct x_i = parity_idx (0..m), y_j = m + j (m..m+k). Since m+k <= 48 < 256,
    // x_i ^ y_j != 0 for all i, j, so every k x k submatrix of [I_k; G] is invertible over GF(2^8).
    let x = parity_idx as u8;
    let base_y = RS_KM_MAX_M as u8;
    (0..k)
        .map(|j| gf_inv_const(x ^ (base_y + (j as u8))))
        .collect()
}

fn rs_km_encoding_row(k: usize, m: usize, row_idx: usize) -> Vec<u8> {
    if row_idx < k {
        let mut r = vec![0u8; k];
        r[row_idx] = 1;
        r
    } else {
        debug_assert!(row_idx < k + m);
        cauchy_row_km(k, row_idx - k)
    }
}

fn invert_kxk_gf(mut mat: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, EccError> {
    let k = mat.len();
    if k == 0 {
        return Err(EccError::Uncorrectable("empty RS(k,m) matrix".into()));
    }
    let mut inv = vec![vec![0u8; k]; k];
    for (i, row) in inv.iter_mut().enumerate() {
        row[i] = 1;
    }
    for col in 0..k {
        let mut pivot = col;
        while pivot < k && mat[pivot][col] == 0 {
            pivot += 1;
        }
        if pivot == k {
            return Err(EccError::Uncorrectable(format!(
                "singular RS({k},m) decode matrix at col {col}"
            )));
        }
        if pivot != col {
            mat.swap(pivot, col);
            inv.swap(pivot, col);
        }
        let inv_diag = gf_inv_const(mat[col][col]);
        if inv_diag == 0 {
            return Err(EccError::Uncorrectable("zero pivot in RS(k,m) decode".into()));
        }
        for c in 0..k {
            mat[col][c] = GF_MUL[mat[col][c] as usize][inv_diag as usize];
            inv[col][c] = GF_MUL[inv[col][c] as usize][inv_diag as usize];
        }
        for row in 0..k {
            if row == col || mat[row][col] == 0 {
                continue;
            }
            let factor = mat[row][col];
            for c in 0..k {
                mat[row][c] ^= GF_MUL[factor as usize][mat[col][c] as usize];
                inv[row][c] ^= GF_MUL[factor as usize][inv[col][c] as usize];
            }
        }
    }
    Ok(inv)
}

/// Systematic Cauchy Reed-Solomon RS(k, m) encoder (`1 <= k <= 32`, `1 <= m <= 16`).
/// Returns `(all_k_plus_m_shards, shard_len)`.
pub fn rs_km_encode(blob: &[u8], k: usize, m: usize) -> Result<(Vec<Vec<u8>>, usize), EccError> {
    if k == 0 || k > RS_KM_MAX_K || m == 0 || m > RS_KM_MAX_M {
        return Err(EccError::CorruptParity(format!(
            "invalid RS(k={k}, m={m}) parameters (allowed k=1..={RS_KM_MAX_K}, m=1..={RS_KM_MAX_M})"
        )));
    }
    let shard_len = blob.len().div_ceil(k).max(1);
    let mut shards = vec![vec![0u8; shard_len]; k + m];
    for (idx, shard) in shards.iter_mut().take(k).enumerate() {
        let st = idx * shard_len;
        if st < blob.len() {
            let take = (blob.len() - st).min(shard_len);
            shard[..take].copy_from_slice(&blob[st..st + take]);
        }
    }
    for p in 0..m {
        let coeff_row = cauchy_row_km(k, p);
        let mut parity = vec![0u8; shard_len];
        for (c, &coeff) in coeff_row.iter().enumerate() {
            mul_add_slice(&mut parity, coeff, &shards[c]);
        }
        shards[k + p] = parity;
    }
    Ok((shards, shard_len))
}

/// Systematic Cauchy Reed-Solomon RS(k, m) decoder healing up to `m` lost/corrupted shards.
/// Fails closed with `EccError::Uncorrectable` when fewer than `k` valid shards remain.
pub fn rs_km_decode(
    shards: &[Option<Vec<u8>>],
    k: usize,
    m: usize,
    shard_len: usize,
    orig_len: usize,
) -> Result<Vec<u8>, EccError> {
    if k == 0
        || k > RS_KM_MAX_K
        || m == 0
        || m > RS_KM_MAX_M
        || shard_len == 0
        || orig_len > k.saturating_mul(shard_len)
        || shards.len() != k + m
    {
        return Err(EccError::CorruptParity(format!(
            "invalid RS(k={k}, m={m}) parameters or shard count {}",
            shards.len()
        )));
    }
    if (0..k).all(|i| shards[i].as_ref().is_some_and(|s| s.len() == shard_len)) {
        let mut out = Vec::with_capacity(shard_len * k);
        for s in shards.iter().take(k) {
            if let Some(bytes) = s {
                out.extend_from_slice(bytes);
            }
        }
        out.truncate(orig_len);
        return Ok(out);
    }

    let mut chosen_rows = Vec::with_capacity(k);
    for (idx, item) in shards.iter().enumerate() {
        if let Some(s) = item
            && s.len() == shard_len
        {
            chosen_rows.push(idx);
            if chosen_rows.len() == k {
                break;
            }
        }
    }
    if chosen_rows.len() < k {
        return Err(EccError::Uncorrectable(format!(
            "only {}/{} shards valid (need >= {k} for RS({k},{m}))",
            chosen_rows.len(),
            k + m
        )));
    }

    let sub: Vec<Vec<u8>> = chosen_rows
        .iter()
        .map(|&row_idx| rs_km_encoding_row(k, m, row_idx))
        .collect();
    let inv = invert_kxk_gf(sub)?;

    let mut out = Vec::with_capacity(shard_len * k);
    for d_row in 0..k {
        if let Some(existing) = &shards[d_row]
            && existing.len() == shard_len
        {
            out.extend_from_slice(existing);
            continue;
        }
        let mut recovered = vec![0u8; shard_len];
        for (c, &src_row) in chosen_rows.iter().enumerate() {
            let Some(src) = shards[src_row].as_ref() else {
                return Err(EccError::Uncorrectable("missing selected RS(k,m) shard".into()));
            };
            mul_add_slice(&mut recovered, inv[d_row][c], src);
        }
        out.extend_from_slice(&recovered);
    }
    out.truncate(orig_len);
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct RsKmStripeReport {
    pub artifact_id: String,
    pub k: usize,
    pub m: usize,
    pub orig_len: usize,
    pub shard_len: usize,
    pub payload_blake3: String,
    pub shards_healthy: usize,
    pub shards_healed: usize,
    pub manifest_mac: String,
}

/// Persists an artifact striped across `k + m` individual shard files under `<stripe_dir>/<artifact_id>/`
/// with per-shard CRC32C, BLAKE3 payload digest, and workspace-bound keyed framed BLAKE3 manifest MAC (`0700`/`0600`).
pub fn write_rs_km_stripe(
    stripe_dir: &Path,
    artifact_id: &str,
    blob: &[u8],
    k: usize,
    m: usize,
) -> Result<RsKmStripeReport, EccError> {
    validate_rs_km_artifact_id(artifact_id)?;
    let (shards, shard_len) = rs_km_encode(blob, k, m)?;
    if (shard_len as u64) > RS_KM_MAX_SHARD_BYTES {
        return Err(EccError::CorruptParity(
            "RS(k,m) shard exceeds RS_KM_MAX_SHARD_BYTES".into(),
        ));
    }
    let (canon_stripe_dir, _flock) = open_rs_km_stripe_dir(stripe_dir, true)?;
    let art_dir = open_rs_km_art_dir_nofollow(&canon_stripe_dir, artifact_id, true)?;

    let payload_blake3 = blake3_hex(blob);
    let mut crcs = Vec::with_capacity(k + m);
    for (idx, shard) in shards.iter().enumerate() {
        let crc = crc32c_hw(shard);
        crcs.push(crc);
        let sp = art_dir.join(format!("shard_{idx:02}.bin"));
        atomic_write_synced(&sp, shard, Some(0o600))
            .map_err(|e| EccError::ZstdOrHash(e.to_string()))?;
    }

    let anchor_key = crate::vcs::load_or_create_machine_anchor_key()
        .map_err(|e| EccError::ZstdOrHash(e.to_string()))?;
    let crc_csv: String = crcs
        .iter()
        .map(|c| format!("{c:08x}"))
        .collect::<Vec<_>>()
        .join(",");
    let manifest_mac = rs_km_manifest_mac(
        &anchor_key,
        &canon_stripe_dir,
        artifact_id,
        k,
        m,
        blob.len(),
        shard_len,
        &payload_blake3,
        &crc_csv,
    );
    let manifest_body = format!(
        "artifact_id={artifact_id}\nk={k}\nm={m}\norig_len={}\nshard_len={shard_len}\npayload_blake3={payload_blake3}\ncrcs={crc_csv}\nmac={manifest_mac}\n",
        blob.len()
    );
    let mp = art_dir.join("manifest.rskm");
    atomic_write_synced(&mp, manifest_body.as_bytes(), Some(0o600))
        .map_err(|e| EccError::ZstdOrHash(e.to_string()))?;

    Ok(RsKmStripeReport {
        artifact_id: artifact_id.to_string(),
        k,
        m,
        orig_len: blob.len(),
        shard_len,
        payload_blake3,
        shards_healthy: k + m,
        shards_healed: 0,
        manifest_mac,
    })
}

/// Verifies a striped RS(k,m) artifact, auto-heals up to `m` missing/bit-rotted shards on disk
/// (re-verifying the recovered payload BLAKE3), and fails closed on manifest MAC tamper or `> m` lost shards.
pub fn recover_rs_km_stripe(
    stripe_dir: &Path,
    artifact_id: &str,
    heal_disk: bool,
) -> Result<(Vec<u8>, RsKmStripeReport), EccError> {
    validate_rs_km_artifact_id(artifact_id)?;
    let (canon_stripe_dir, _flock) = open_rs_km_stripe_dir(stripe_dir, false)?;
    let art_dir = open_rs_km_art_dir_nofollow(&canon_stripe_dir, artifact_id, false)?;
    let mp = art_dir.join("manifest.rskm");
    let raw = read_rs_km_file_nofollow(&mp, RS_KM_MAX_MANIFEST_BYTES)?;
    let text = String::from_utf8(raw)
        .map_err(|_| EccError::CorruptParity("non-utf8 RS(k,m) manifest".into()))?;

    let mut kv = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let stored_id = kv
        .get("artifact_id")
        .cloned()
        .ok_or_else(|| EccError::CorruptParity("missing artifact_id".into()))?;
    if stored_id != artifact_id {
        return Err(EccError::CorruptParity(
            "INTEGRITY_ERROR: RS(k,m) manifest artifact_id mismatch".into(),
        ));
    }
    let k: usize = kv
        .get("k")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| EccError::CorruptParity("missing k".into()))?;
    let m: usize = kv
        .get("m")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| EccError::CorruptParity("missing m".into()))?;
    let orig_len: usize = kv
        .get("orig_len")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| EccError::CorruptParity("missing orig_len".into()))?;
    let shard_len: usize = kv
        .get("shard_len")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| EccError::CorruptParity("missing shard_len".into()))?;
    let payload_blake3 = kv
        .get("payload_blake3")
        .cloned()
        .ok_or_else(|| EccError::CorruptParity("missing payload_blake3".into()))?;
    let crc_csv = kv
        .get("crcs")
        .cloned()
        .ok_or_else(|| EccError::CorruptParity("missing crcs".into()))?;
    let stored_mac = kv
        .get("mac")
        .cloned()
        .ok_or_else(|| EccError::CorruptParity("missing manifest mac".into()))?;

    let anchor_key = crate::vcs::load_or_create_machine_anchor_key()
        .map_err(|e| EccError::ZstdOrHash(e.to_string()))?;
    let expected_mac = rs_km_manifest_mac(
        &anchor_key,
        &canon_stripe_dir,
        artifact_id,
        k,
        m,
        orig_len,
        shard_len,
        &payload_blake3,
        &crc_csv,
    );
    if !rs_km_ct_eq(&stored_mac, &expected_mac) {
        return Err(EccError::CorruptParity(
            "INTEGRITY_ERROR: RS(k,m) manifest MAC verification failed".into(),
        ));
    }
    if k == 0
        || k > RS_KM_MAX_K
        || m == 0
        || m > RS_KM_MAX_M
        || shard_len == 0
        || (shard_len as u64) > RS_KM_MAX_SHARD_BYTES
        || orig_len > k.saturating_mul(shard_len)
    {
        return Err(EccError::CorruptParity(
            "INTEGRITY_ERROR: RS(k,m) manifest parameters out of bounds".into(),
        ));
    }

    let expected_crcs: Vec<u32> = crc_csv
        .split(',')
        .map(|h| u32::from_str_radix(h, 16))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| EccError::CorruptParity("malformed crc list".into()))?;
    if expected_crcs.len() != k + m {
        return Err(EccError::CorruptParity("crc count mismatch".into()));
    }

    let mut shards: Vec<Option<Vec<u8>>> = Vec::with_capacity(k + m);
    let mut healthy = 0usize;
    let mut broken_indices = Vec::new();
    for (idx, &exp_crc) in expected_crcs.iter().enumerate() {
        let sp = art_dir.join(format!("shard_{idx:02}.bin"));
        match read_rs_km_file_nofollow(&sp, RS_KM_MAX_SHARD_BYTES) {
            Ok(bytes) if bytes.len() == shard_len && crc32c_hw(&bytes) == exp_crc => {
                healthy += 1;
                shards.push(Some(bytes));
            }
            _ => {
                broken_indices.push(idx);
                shards.push(None);
            }
        }
    }

    let recovered = rs_km_decode(&shards, k, m, shard_len, orig_len)?;
    if !rs_km_ct_eq(&blake3_hex(&recovered), &payload_blake3) {
        return Err(EccError::Uncorrectable(
            "recovered RS(k,m) payload BLAKE3 digest mismatch".into(),
        ));
    }

    let mut healed = 0usize;
    if heal_disk && !broken_indices.is_empty() {
        let (rebuilt_shards, _) = rs_km_encode(&recovered, k, m)?;
        for idx in broken_indices {
            let sp = art_dir.join(format!("shard_{idx:02}.bin"));
            atomic_write_synced(&sp, &rebuilt_shards[idx], Some(0o600))
                .map_err(|e| EccError::ZstdOrHash(e.to_string()))?;
            healed += 1;
        }
    }

    Ok((
        recovered,
        RsKmStripeReport {
            artifact_id: artifact_id.to_string(),
            k,
            m,
            orig_len,
            shard_len,
            payload_blake3,
            shards_healthy: healthy,
            shards_healed: healed,
            manifest_mac: expected_mac,
        },
    ))
}

/// Idle-only scrub gate (M26): returns `true` only when host CPU busy ratio is below
/// `max_busy_pct` and the hottest readable hwmon `temp*_input` sensor is strictly positive
/// and below `max_temp_c` (fail-closed when thermal telemetry is unavailable or non-finite).
pub fn is_host_idle_for_scrub(max_busy_pct: f64, max_temp_c: f64) -> (bool, f64, f64) {
    let mut temp_c = 0.0f64;
    if let Ok(rd) = fs::read_dir("/sys/class/hwmon") {
        for ent in rd.flatten() {
            let Ok(sensors) = fs::read_dir(ent.path()) else {
                continue;
            };
            for sensor in sensors.flatten() {
                let fname = sensor.file_name();
                let Some(name) = fname.to_str() else {
                    continue;
                };
                if name.starts_with("temp")
                    && name.ends_with("_input")
                    && let Some(t) = read_temp_c_file(&sensor.path())
                    && t.is_finite()
                    && t > temp_c
                {
                    temp_c = t;
                }
            }
        }
    }
    let busy_pct = sample_host_cpu_busy_pct(40).unwrap_or(100.0);
    let idle = max_busy_pct.is_finite()
        && max_temp_c.is_finite()
        && temp_c > 0.0
        && busy_pct <= max_busy_pct
        && temp_c <= max_temp_c;
    (idle, busy_pct, temp_c)
}

fn read_proc_stat_totals() -> Option<(u64, u64)> {
    let text = fs::read_to_string("/proc/stat").ok()?;
    let line = text.lines().next()?;
    let mut nums = line
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok());
    let user = nums.next()?;
    let nice = nums.next()?;
    let sys = nums.next()?;
    let idle = nums.next()?;
    let iowait = nums.next().unwrap_or(0);
    let irq = nums.next().unwrap_or(0);
    let softirq = nums.next().unwrap_or(0);
    let steal = nums.next().unwrap_or(0);
    let idle_all = idle.saturating_add(iowait);
    let total = user
        .saturating_add(nice)
        .saturating_add(sys)
        .saturating_add(idle_all)
        .saturating_add(irq)
        .saturating_add(softirq)
        .saturating_add(steal);
    Some((idle_all, total))
}

fn sample_host_cpu_busy_pct(window_ms: u64) -> Option<f64> {
    let (i1, t1) = read_proc_stat_totals()?;
    std::thread::sleep(Duration::from_millis(window_ms));
    let (i2, t2) = read_proc_stat_totals()?;
    let dt = t2.saturating_sub(t1);
    if dt == 0 {
        return Some(0.0);
    }
    let di = i2.saturating_sub(i1);
    let busy = dt.saturating_sub(di) as f64 / (dt as f64) * 100.0;
    Some(busy.clamp(0.0, 100.0))
}

#[cfg(test)]
mod rs_km_tests {
    use super::*;

    #[test]
    fn test_m26_rs_km_heal_up_to_m_shards_fail_closed_m_plus_1_and_manifest_mac() {
        crate::vcs::ensure_test_machine_anchor_key();
        let mut payload = Vec::with_capacity(65_537);
        for i in 0..65_537usize {
            payload.push(((i.wrapping_mul(131) ^ (i >> 3)) & 0xFF) as u8);
        }
        let dir = PathBuf::from(format!(
            "/mnt/kira1/build/wright-rskm-test-{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);

        // Stripe RS(6, 3): 6 data + 3 parity shards
        let rep = write_rs_km_stripe(&dir, "artifact_m26", &payload, 6, 3).expect("write stripe");
        assert_eq!(rep.shards_healthy, 9);

        // Corrupt 1 data shard, delete 1 data shard, and corrupt 1 parity shard (3 == m failures!)
        let art_dir = dir.join("artifact_m26");
        let s0 = art_dir.join("shard_00.bin");
        let mut b0 = fs::read(&s0).unwrap();
        b0[17] ^= 0xA5;
        fs::write(&s0, &b0).unwrap();
        let _ = fs::remove_file(art_dir.join("shard_03.bin"));
        let s7 = art_dir.join("shard_07.bin");
        let mut b7 = fs::read(&s7).unwrap();
        b7[0] ^= 0xFF;
        fs::write(&s7, &b7).unwrap();

        let (healed_bytes, heal_rep) =
            recover_rs_km_stripe(&dir, "artifact_m26", true).expect("RS(6,3) must heal 3 lost shards");
        assert_eq!(healed_bytes, payload);
        assert_eq!(heal_rep.shards_healthy, 6);
        assert_eq!(heal_rep.shards_healed, 3);

        // Re-verify all 9 shards are now healthy on disk.
        let (clean_bytes, clean_rep) =
            recover_rs_km_stripe(&dir, "artifact_m26", false).expect("post-heal verify");
        assert_eq!(clean_bytes, payload);
        assert_eq!(clean_rep.shards_healthy, 9);
        assert_eq!(clean_rep.shards_healed, 0);

        // Corrupt 4 == m+1 shards -> MUST fail closed with EccError::Uncorrectable!
        for idx in [0usize, 1, 2, 6] {
            let _ = fs::remove_file(art_dir.join(format!("shard_{idx:02}.bin")));
        }
        let err = recover_rs_km_stripe(&dir, "artifact_m26", false).unwrap_err();
        assert!(
            matches!(err, EccError::Uncorrectable(_)),
            "expected Uncorrectable on m+1 failures, got: {err}"
        );

        // Tamper manifest MAC -> MUST fail closed with CorruptParity/INTEGRITY_ERROR!
        let _ = write_rs_km_stripe(&dir, "artifact_mac", &payload[..1024], 4, 2).unwrap();
        let mp = dir.join("artifact_mac/manifest.rskm");
        let tampered = fs::read_to_string(&mp).unwrap().replace("k=4", "k=5");
        fs::write(&mp, tampered).unwrap();
        let mac_err = recover_rs_km_stripe(&dir, "artifact_mac", false).unwrap_err();
        assert!(
            mac_err.to_string().contains("INTEGRITY_ERROR"),
            "tampered manifest must fail closed: {mac_err}"
        );

        // Clean up scratch directory cleanly (single test dir under /mnt/kira1/build via std::fs).
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_m26_rs_km_rejects_dot_artifact_id_symlink_dir_and_cross_dir_transplant() {
        crate::vcs::ensure_test_machine_anchor_key();
        let dir_a = PathBuf::from(format!(
            "/mnt/kira1/build/wright-rskm-hardening-a-{}",
            std::process::id()
        ));
        let dir_b = PathBuf::from(format!(
            "/mnt/kira1/build/wright-rskm-hardening-b-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();

        let long_id = "a".repeat(RS_KM_MAX_ARTIFACT_ID_LEN + 1);
        for bad_id in [".", "..", ".hidden", "foo..bar", long_id.as_str()] {
            assert!(
                write_rs_km_stripe(&dir_a, bad_id, b"payload", 2, 1).is_err(),
                "write must reject bad artifact_id '{bad_id}'"
            );
            assert!(
                recover_rs_km_stripe(&dir_a, bad_id, false).is_err(),
                "recover must reject bad artifact_id '{bad_id}'"
            );
        }

        // Symlinked artifact directory MUST fail closed.
        let target_dir = dir_b.join("real_target");
        fs::create_dir_all(&target_dir).unwrap();
        std::os::unix::fs::symlink(&target_dir, dir_a.join("sym_art")).unwrap();
        let sym_err = write_rs_km_stripe(&dir_a, "sym_art", b"payload", 2, 1).unwrap_err();
        assert!(
            sym_err.to_string().contains("INTEGRITY_ERROR"),
            "symlinked art_dir must fail closed: {sym_err}"
        );

        // Cross-directory manifest+shard transplant MUST fail closed with INTEGRITY_ERROR.
        let _ = write_rs_km_stripe(&dir_a, "bound_art", b"bound-payload-bytes", 2, 1).unwrap();
        let copied = dir_b.join("bound_art");
        fs::create_dir_all(&copied).unwrap();
        for name in ["manifest.rskm", "shard_00.bin", "shard_01.bin", "shard_02.bin"] {
            let dst = copied.join(name);
            fs::copy(dir_a.join("bound_art").join(name), &dst).unwrap();
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let transplant_err = recover_rs_km_stripe(&dir_b, "bound_art", false).unwrap_err();
        assert!(
            transplant_err.to_string().contains("INTEGRITY_ERROR"),
            "cross-directory transplant must fail closed: {transplant_err}"
        );

        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }
}

fn encode_sidecar_bytes(orig_len: u64, shard_len: u32, data: &[Vec<u8>; 4], parity: &[Vec<u8>; 2]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ECC_HEADER_BYTES + (shard_len as usize) * 2);
    out.extend_from_slice(ECC_MAGIC);
    out.extend_from_slice(&ECC_VERSION.to_le_bytes());
    out.extend_from_slice(&orig_len.to_le_bytes());
    out.extend_from_slice(&shard_len.to_le_bytes());
    for d in data {
        out.extend_from_slice(&crc32c_hw(d).to_le_bytes());
    }
    for p in parity {
        out.extend_from_slice(&crc32c_hw(p).to_le_bytes());
    }
    out.extend_from_slice(&parity[0]);
    out.extend_from_slice(&parity[1]);
    out
}

pub(crate) struct ParsedSidecar {
    pub orig_len: usize,
    pub shard_len: usize,
    pub shard_crc: [u32; 4],
    pub parity_crc: [u32; 2],
    pub parity: [Option<Vec<u8>>; 2],
}

fn parse_sidecar(raw: &[u8]) -> Result<ParsedSidecar, EccError> {
    if raw.len() < ECC_HEADER_BYTES || &raw[0..8] != ECC_MAGIC {
        return Err(EccError::CorruptParity("invalid ECC magic or header".into()));
    }
    let ver = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if ver != ECC_VERSION {
        return Err(EccError::CorruptParity(format!("unsupported ECC version {ver}")));
    }
    let orig_len = u64::from_le_bytes(raw[12..20].try_into().expect("8")) as usize;
    let shard_len = u32::from_le_bytes(raw[20..24].try_into().expect("4")) as usize;
    if shard_len == 0 || raw.len() != ECC_HEADER_BYTES + shard_len * 2 {
        return Err(EccError::CorruptParity("ECC sidecar length mismatch".into()));
    }
    let mut shard_crc = [0u32; 4];
    for i in 0..4 {
        let off = 24 + i * 4;
        shard_crc[i] = u32::from_le_bytes(raw[off..off + 4].try_into().expect("4"));
    }
    let parity_crc = [
        u32::from_le_bytes(raw[40..44].try_into().expect("4")),
        u32::from_le_bytes(raw[44..48].try_into().expect("4")),
    ];
    let p0_slice = &raw[ECC_HEADER_BYTES..ECC_HEADER_BYTES + shard_len];
    let p1_slice = &raw[ECC_HEADER_BYTES + shard_len..];
    let p0 = if crc32c_hw(p0_slice) == parity_crc[0] {
        Some(p0_slice.to_vec())
    } else {
        None
    };
    let p1 = if crc32c_hw(p1_slice) == parity_crc[1] {
        Some(p1_slice.to_vec())
    } else {
        None
    };
    Ok(ParsedSidecar {
        orig_len,
        shard_len,
        shard_crc,
        parity_crc,
        parity: [p0, p1],
    })
}

pub fn write_ecc_sidecar(ecc_dir: &Path, key_hex: &str, blob_bytes: &[u8]) -> Result<(), EccError> {
    fs::create_dir_all(ecc_dir)?;
    let final_path = ecc_dir.join(format!("{key_hex}.ecc"));
    let (data, parity, shard_len) = rs42_encode(blob_bytes);
    let encoded = encode_sidecar_bytes(blob_bytes.len() as u64, shard_len as u32, &data, &parity);
    atomic_write_synced(&final_path, &encoded, Some(0o600))
        .map_err(|e| EccError::Io(std::io::Error::other(e.to_string())))?;
    Ok(())
}

pub fn recover_from_ecc_sidecar(
    ecc_dir: &Path,
    key_hex: &str,
    corrupted_blob: &[u8],
) -> Result<Vec<u8>, EccError> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let sidecar_path = ecc_dir.join(format!("{key_hex}.ecc"));
    const MAX_ECC_SIDECAR_BYTES: u64 = 320 * 1024 * 1024; // covers RS(4,2) sidecars for up to 512 MiB oplog.db
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&sidecar_path)
        .map_err(|e| EccError::MissingParity(format!("{}: {e}", sidecar_path.display())))?;
    let sidecar_meta = file
        .metadata()
        .map_err(|e| EccError::MissingParity(e.to_string()))?;
    if !sidecar_meta.is_file() || sidecar_meta.len() > MAX_ECC_SIDECAR_BYTES {
        return Err(EccError::MissingParity(format!(
            "sidecar '{}' invalid or exceeds {} byte cap",
            sidecar_path.display(),
            MAX_ECC_SIDECAR_BYTES
        )));
    }
    let mut sidecar_raw = Vec::with_capacity(sidecar_meta.len().min(4 * 1024 * 1024) as usize);
    file.take(MAX_ECC_SIDECAR_BYTES + 1)
        .read_to_end(&mut sidecar_raw)
        .map_err(|e| EccError::MissingParity(e.to_string()))?;
    if sidecar_raw.len() as u64 > MAX_ECC_SIDECAR_BYTES {
        return Err(EccError::MissingParity(format!(
            "sidecar '{}' grew past {} byte cap during read",
            sidecar_path.display(),
            MAX_ECC_SIDECAR_BYTES
        )));
    }
    let parsed = parse_sidecar(&sidecar_raw)?;

    let mut shards: [Option<Vec<u8>>; 6] = [None, None, None, None, parsed.parity[0].clone(), parsed.parity[1].clone()];
    for idx in 0..4 {
        let st = idx * parsed.shard_len;
        let expected_valid_len = parsed.orig_len.saturating_sub(st).min(parsed.shard_len);
        if corrupted_blob.len() < st + expected_valid_len {
            continue;
        }
        if expected_valid_len < parsed.shard_len && corrupted_blob.len() != parsed.orig_len {
            // Tail size drifted; mark tail shard invalid so parity reconstructs exact length cleanly.
            continue;
        }
        let mut buf = vec![0u8; parsed.shard_len];
        if expected_valid_len > 0 {
            buf[..expected_valid_len].copy_from_slice(&corrupted_blob[st..st + expected_valid_len]);
        }
        if crc32c_hw(&buf) == parsed.shard_crc[idx] {
            shards[idx] = Some(buf);
        }
    }

    let _ = parsed.parity_crc;
    rs42_decode(&shards, parsed.shard_len, parsed.orig_len)
}

pub(crate) fn recover_zst_chunk_and_heal(
    cas_dir: &Path,
    ecc_dir: &Path,
    chunk_hex: &str,
    expected_raw_len: Option<usize>,
    corrupted_zst: &[u8],
) -> Result<Vec<u8>, EccError> {
    let recovered_zst = recover_from_ecc_sidecar(ecc_dir, chunk_hex, corrupted_zst)?;
    let raw = zstd_decompress(&recovered_zst, expected_raw_len)
        .map_err(|e| EccError::ZstdOrHash(e.to_string()))?;
    let actual_hex = blake3_hex(&raw);
    if actual_hex != chunk_hex || expected_raw_len.is_some_and(|exp| raw.len() != exp) {
        return Err(EccError::Uncorrectable(format!(
            "recovered chunk {chunk_hex} failed BLAKE3 cryptographic verification (got {actual_hex})"
        )));
    }
    let shard_dir = cas_dir.join(&chunk_hex[..2]);
    let zst_path = shard_dir.join(format!("{chunk_hex}.zst"));
    atomic_write_synced(&zst_path, &recovered_zst, Some(0o600))
        .map_err(|e| EccError::Io(std::io::Error::other(e.to_string())))?;
    Ok(raw)
}

#[derive(Clone, Debug)]
pub struct ScrubReport {
    pub scanned: usize,
    pub healthy: usize,
    pub healed: usize,
    pub uncorrectable: usize,
    pub missing_parity: usize,
    pub healed_hashes: Vec<String>,
    pub uncorrectable_hashes: Vec<String>,
    pub scrub_us: u64,
}

pub fn ecc_scrub_repo(repo_root: &Path, heal: bool) -> Result<ScrubReport, EccError> {
    let t0 = Instant::now();
    let canon = fs::canonicalize(repo_root)?;
    let wright_dir = canon.join(".wright");
    let cas_dir = wright_dir.join("cas");
    let ecc_dir = wright_dir.join("ecc");
    if !cas_dir.is_dir() {
        return Err(EccError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no WrightVCS CAS directory at {}", cas_dir.display()),
        )));
    }

    let mut zst_files: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(&cas_dir)? {
        let entry = entry?;
        let dir_path = entry.path();
        if !dir_path.is_dir() {
            continue;
        }
        let dname = entry.file_name().to_string_lossy().into_owned();
        if dname.len() != 2 {
            continue;
        }
        for sub in fs::read_dir(&dir_path)? {
            let sub = sub?;
            let p = sub.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("zst") {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    zst_files.push((stem.to_string(), p));
                }
            }
        }
    }
    zst_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut report = ScrubReport {
        scanned: 0,
        healthy: 0,
        healed: 0,
        uncorrectable: 0,
        missing_parity: 0,
        healed_hashes: Vec::new(),
        uncorrectable_hashes: Vec::new(),
        scrub_us: 0,
    };

    for (expected_hex, zst_path) in zst_files {
        report.scanned += 1;
        let zst_bytes = match read_file_safe(&zst_path) {
            Ok(b) => b,
            Err(_) => {
                report.uncorrectable += 1;
                report.uncorrectable_hashes.push(expected_hex);
                continue;
            }
        };
        let is_valid = match zstd_decompress(&zst_bytes, None) {
            Ok(raw) => blake3_hex(&raw) == expected_hex,
            Err(_) => false,
        };
        if is_valid {
            report.healthy += 1;
            continue;
        }

        let sidecar_path = ecc_dir.join(format!("{expected_hex}.ecc"));
        if !sidecar_path.exists() {
            report.missing_parity += 1;
            report.uncorrectable += 1;
            report.uncorrectable_hashes.push(expected_hex);
            continue;
        }

        if heal {
            match recover_zst_chunk_and_heal(&cas_dir, &ecc_dir, &expected_hex, None, &zst_bytes) {
                Ok(_) => {
                    report.healed += 1;
                    report.healed_hashes.push(expected_hex);
                }
                Err(_) => {
                    report.uncorrectable += 1;
                    report.uncorrectable_hashes.push(expected_hex);
                }
            }
        } else {
            match recover_from_ecc_sidecar(&ecc_dir, &expected_hex, &zst_bytes)
                .and_then(|rec| {
                    let raw = zstd_decompress(&rec, None).map_err(|e| EccError::ZstdOrHash(e.to_string()))?;
                    if blake3_hex(&raw) == expected_hex {
                        Ok(())
                    } else {
                        Err(EccError::Uncorrectable("blake3 mismatch".into()))
                    }
                }) {
                Ok(()) => report.healthy += 1,
                Err(_) => {
                    report.uncorrectable += 1;
                    report.uncorrectable_hashes.push(expected_hex);
                }
            }
        }
    }

    report.scrub_us = t0.elapsed().as_micros() as u64;
    Ok(report)
}

// ============================================================================
// Cross-FFI ABI & Compiler Type-Enforcer
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AbiType {
    SignedInt(u16),
    UnsignedInt(u16),
    Float(u16),
    Char8,
    Bool,
    Void,
    Ptr { is_const: bool, pointee: Box<AbiType> },
    Struct(String),
    Unknown(String),
}

impl fmt::Display for AbiType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SignedInt(b) => write!(f, "i{b}"),
            Self::UnsignedInt(b) => write!(f, "u{b}"),
            Self::Float(b) => write!(f, "f{b}"),
            Self::Char8 => write!(f, "c_char"),
            Self::Bool => write!(f, "bool"),
            Self::Void => write!(f, "void"),
            Self::Ptr { is_const, pointee } => {
                write!(f, "*{} {pointee}", if *is_const { "const" } else { "mut" })
            }
            Self::Struct(name) => write!(f, "struct {name}"),
            Self::Unknown(raw) => write!(f, "unknown({raw})"),
        }
    }
}

#[derive(Clone, Debug)]
struct FfiFnSig {
    file: String,
    line: u32,
    name: String,
    params: Vec<(String, AbiType)>,
    ret: AbiType,
}

#[derive(Clone, Debug)]
struct RustStructInfo {
    file: String,
    line: u32,
    has_repr_c: bool,
}

#[derive(Clone, Debug)]
pub struct TypeViolation {
    pub file: String,
    pub line: u32,
    pub symbol: String,
    pub violation_kind: String,
    pub expected_abi: String,
    pub actual_abi: String,
}

#[derive(Clone, Debug)]
pub struct CompilerCheckEntry {
    pub language: String,
    pub tool: String,
    pub target: String,
    pub ok: bool,
    pub exit_code: i32,
    pub diagnostics: String,
}

#[derive(Clone, Debug)]
pub struct TypeEnforceReport {
    pub ok: bool,
    pub files_checked: usize,
    pub ffi_pairs_checked: usize,
    pub violations: Vec<TypeViolation>,
    pub compiler_checks: Vec<CompilerCheckEntry>,
    pub type_receipt_hash: String,
    pub enforce_us: u64,
}

const MAX_INTEGRITY_ABI_PTR_DEPTH: usize = 32;

fn parse_c_type(raw: &str) -> AbiType {
    let mut s = raw.trim().replace('*', " * ");
    let mut parts: Vec<&str> = s.split_whitespace().collect();
    if parts.is_empty() {
        return AbiType::Void;
    }
    let mut ptr_layers: Vec<bool> = Vec::new();
    while let Some(star_idx) = parts.iter().rposition(|p| *p == "*") {
        if ptr_layers.len() >= MAX_INTEGRITY_ABI_PTR_DEPTH {
            return AbiType::Struct("__wright_abi_ptr_depth_exceeded__".to_string());
        }
        let seg_start = parts[..star_idx]
            .iter()
            .rposition(|p| *p == "*")
            .map_or(0, |i| i + 1);
        let is_const = parts[seg_start..star_idx].contains(&"const");
        ptr_layers.push(is_const);
        parts.truncate(star_idx);
    }
    s = parts
        .into_iter()
        .filter(|t| *t != "const" && *t != "volatile" && *t != "restrict")
        .collect::<Vec<_>>()
        .join(" ");
    let mut ty = match s.as_str() {
        "" | "void" => AbiType::Void,
        "bool" | "_Bool" => AbiType::Bool,
        "char" | "signed char" => AbiType::Char8,
        "unsigned char" | "uint8_t" => AbiType::UnsignedInt(8),
        "int8_t" => AbiType::SignedInt(8),
        "short" | "short int" | "signed short" | "int16_t" => AbiType::SignedInt(16),
        "unsigned short" | "unsigned short int" | "uint16_t" => AbiType::UnsignedInt(16),
        "int" | "signed" | "signed int" | "int32_t" => AbiType::SignedInt(32),
        "unsigned" | "unsigned int" | "uint32_t" => AbiType::UnsignedInt(32),
        "long" | "long int" | "signed long" | "long long" | "long long int" | "int64_t"
        | "ssize_t" | "ptrdiff_t" | "intptr_t" => AbiType::SignedInt(64),
        "unsigned long" | "unsigned long int" | "unsigned long long"
        | "unsigned long long int" | "uint64_t" | "size_t" | "uintptr_t" => {
            AbiType::UnsignedInt(64)
        }
        "float" => AbiType::Float(32),
        "double" => AbiType::Float(64),
        "long double" | "__float128" | "_Float128" => AbiType::Float(128),
        other => {
            if let Some(st) = other.strip_prefix("struct ") {
                AbiType::Struct(st.trim().to_string())
            } else {
                AbiType::Struct(other.to_string())
            }
        }
    };
    for is_const in ptr_layers.into_iter().rev() {
        ty = AbiType::Ptr {
            is_const,
            pointee: Box::new(ty),
        };
    }
    ty
}

fn parse_rust_type(raw: &str) -> AbiType {
    let mut s = raw.trim();
    if s.is_empty() || s == "()" {
        return AbiType::Void;
    }
    let mut ptr_layers: Vec<bool> = Vec::new();
    loop {
        if let Some(rest) = s.strip_prefix("*const ") {
            if ptr_layers.len() >= MAX_INTEGRITY_ABI_PTR_DEPTH {
                return AbiType::Struct("__wright_abi_ptr_depth_exceeded__".to_string());
            }
            ptr_layers.push(true);
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix("*mut ") {
            if ptr_layers.len() >= MAX_INTEGRITY_ABI_PTR_DEPTH {
                return AbiType::Struct("__wright_abi_ptr_depth_exceeded__".to_string());
            }
            ptr_layers.push(false);
            s = rest.trim_start();
            continue;
        }
        break;
    }
    let clean = s.rsplit("::").next().unwrap_or(s).trim();
    let mut ty = match clean {
        "" | "()" | "c_void" => AbiType::Void,
        "bool" => AbiType::Bool,
        "c_char" => AbiType::Char8,
        "i8" | "c_schar" => AbiType::SignedInt(8),
        "u8" | "c_uchar" => AbiType::UnsignedInt(8),
        "i16" | "c_short" => AbiType::SignedInt(16),
        "u16" | "c_ushort" => AbiType::UnsignedInt(16),
        "i32" | "c_int" => AbiType::SignedInt(32),
        "u32" | "c_uint" => AbiType::UnsignedInt(32),
        "i64" | "isize" | "c_long" | "c_longlong" => AbiType::SignedInt(64),
        "u64" | "usize" | "c_ulong" | "c_ulonglong" => AbiType::UnsignedInt(64),
        "f32" | "c_float" => AbiType::Float(32),
        "f64" | "c_double" => AbiType::Float(64),
        "f128" => AbiType::Float(128),
        other => AbiType::Struct(other.to_string()),
    };
    for is_const in ptr_layers.into_iter().rev() {
        ty = AbiType::Ptr {
            is_const,
            pointee: Box::new(ty),
        };
    }
    ty
}

fn strip_c_comments(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < b.len() {
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                if b[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(b.len());
            continue;
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

fn extract_c_header_protos(rel_path: &str, src: &str, out: &mut Vec<FfiFnSig>) {
    let clean = strip_c_comments(src);
    let mut acc = String::new();
    let mut start_line = 1u32;
    for (idx, line) in clean.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if acc.is_empty() {
            start_line = (idx as u32) + 1;
        } else {
            acc.push(' ');
        }
        acc.push_str(trimmed);
        if trimmed.ends_with('{') || trimmed.contains('{') {
            acc.clear();
            continue;
        }
        if let Some(stmt) = acc.strip_suffix(';') {
            let stmt_trim = stmt.trim();
            if let Some(open_p) = stmt_trim.find('(')
                && let Some(close_p) = stmt_trim.rfind(')')
                && close_p > open_p
            {
                let before_paren = stmt_trim[..open_p].trim();
                let params_str = stmt_trim[open_p + 1..close_p].trim();
                let tokens: Vec<&str> = before_paren.split_whitespace().collect();
                if tokens.len() >= 2 && !tokens.contains(&"typedef") {
                    let mut fn_name = *tokens.last().expect("len >= 2");
                    let mut ret_tokens = tokens[..tokens.len() - 1].to_vec();
                    while let Some(stripped) = fn_name.strip_prefix('*') {
                        fn_name = stripped;
                        ret_tokens.push("*");
                    }
                    let ret_ty = parse_c_type(&ret_tokens.join(" "));
                    let mut params = Vec::new();
                    if !params_str.is_empty() && params_str != "void" {
                        for p in params_str.split(',') {
                            let pt = p.trim();
                            if pt.is_empty() || pt == "..." {
                                continue;
                            }
                            let parts: Vec<&str> = pt.split_whitespace().collect();
                            if parts.len() == 1 {
                                params.push(("arg".into(), parse_c_type(parts[0])));
                            } else {
                                let last = *parts.last().expect("nonempty");
                                let mut type_str = parts[..parts.len() - 1].join(" ");
                                if last.starts_with('*') {
                                    type_str.push_str(" *");
                                }
                                let pname = last.trim_start_matches('*').to_string();
                                params.push((pname, parse_c_type(&type_str)));
                            }
                        }
                    }
                    out.push(FfiFnSig {
                        file: rel_path.to_string(),
                        line: start_line,
                        name: fn_name.to_string(),
                        params,
                        ret: ret_ty,
                    });
                }
            }
            acc.clear();
        }
    }
}

fn split_rust_params(params_raw: &str) -> Vec<(String, AbiType)> {
    let mut out = Vec::new();
    let trimmed = params_raw.trim();
    if trimmed.is_empty() {
        return out;
    }
    let mut depth = 0usize;
    let mut start = 0usize;
    let bytes = trimmed.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' | b'<' => depth += 1,
            b')' | b']' | b'>' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                let piece = trimmed[start..i].trim();
                if let Some((pname, pty)) = piece.split_once(':') {
                    out.push((pname.trim().to_string(), parse_rust_type(pty)));
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = trimmed[start..].trim();
    if let Some((pname, pty)) = tail.split_once(':') {
        out.push((pname.trim().to_string(), parse_rust_type(pty)));
    }
    out
}

fn extract_rust_ffi_and_structs(
    rel_path: &str,
    src: &str,
    out_fns: &mut Vec<FfiFnSig>,
    out_structs: &mut BTreeMap<String, RustStructInfo>,
) {
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0usize;
    let mut recent_repr_c = false;
    let mut in_extern_block = false;
    let mut brace_depth = 0isize;
    let mut extern_entry_depth = 0isize;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        let line_no = (i as u32) + 1;

        if trimmed.contains("#[repr(C") || trimmed.contains("#[repr(transparent") {
            recent_repr_c = true;
        }

        if let Some(after_struct) = trimmed
            .strip_prefix("pub struct ")
            .or_else(|| trimmed.strip_prefix("struct "))
        {
            let sname = after_struct
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .next()
                .unwrap_or("")
                .to_string();
            if !sname.is_empty() {
                out_structs.insert(
                    sname,
                    RustStructInfo {
                        file: rel_path.to_string(),
                        line: line_no,
                        has_repr_c: recent_repr_c,
                    },
                );
            }
            recent_repr_c = false;
        } else if !trimmed.starts_with('#') && !trimmed.is_empty() {
            recent_repr_c = false;
        }

        let opens = trimmed.bytes().filter(|&b| b == b'{').count() as isize;
        let closes = trimmed.bytes().filter(|&b| b == b'}').count() as isize;

        if (trimmed.starts_with("extern \"C\"") || trimmed.starts_with("unsafe extern \"C\""))
            && trimmed.contains('{')
            && !trimmed.contains("fn ")
        {
            in_extern_block = true;
            extern_entry_depth = brace_depth;
        }

        if let Some(fn_pos) = trimmed.find("fn ")
            && (in_extern_block || trimmed.contains("extern \"C\""))
        {
            let mut sig_acc = trimmed[fn_pos + 3..].to_string();
            let mut j = i + 1;
            while !sig_acc.contains(';') && !sig_acc.contains('{') && j < lines.len() {
                sig_acc.push(' ');
                sig_acc.push_str(lines[j].trim());
                j += 1;
            }
            if let Some(open_p) = sig_acc.find('(')
                && let Some(close_p) = sig_acc.find(')')
                && close_p > open_p
            {
                let fname = sig_acc[..open_p].trim().to_string();
                let params = split_rust_params(&sig_acc[open_p + 1..close_p]);
                let after_close = sig_acc[close_p + 1..].trim();
                let ret_str = if let Some(arrow) = after_close.find("->") {
                    after_close[arrow + 2..]
                        .split([';', '{'])
                        .next()
                        .unwrap_or("")
                        .trim()
                } else {
                    "()"
                };
                out_fns.push(FfiFnSig {
                    file: rel_path.to_string(),
                    line: line_no,
                    name: fname,
                    params,
                    ret: parse_rust_type(ret_str),
                });
            }
        }

        brace_depth += opens - closes;
        if in_extern_block && brace_depth <= extern_entry_depth {
            in_extern_block = false;
        }
        i += 1;
    }
}

fn abi_types_compatible(mut c_ty: &AbiType, mut r_ty: &AbiType) -> Option<&'static str> {
    let mut depth = 0usize;
    loop {
        if depth > MAX_INTEGRITY_ABI_PTR_DEPTH {
            return Some("FFI_TYPE_MISMATCH");
        }
        if c_ty == r_ty {
            return None;
        }
        match (c_ty, r_ty) {
            (
                AbiType::Ptr {
                    is_const: c_const,
                    pointee: cp,
                },
                AbiType::Ptr {
                    is_const: r_const,
                    pointee: rp,
                },
            ) => {
                if *c_const && !*r_const {
                    return Some("FFI_CONST_VIOLATION");
                }
                if **cp == AbiType::Void || **rp == AbiType::Void {
                    return None;
                }
                c_ty = cp;
                r_ty = rp;
                depth += 1;
            }
            (AbiType::Char8, AbiType::SignedInt(8))
            | (AbiType::Char8, AbiType::UnsignedInt(8)) => return None,
            (AbiType::Float(cb), AbiType::Float(rb)) if cb != rb => {
                return Some("FFI_NARROWING_RISK");
            }
            (AbiType::SignedInt(cb), AbiType::SignedInt(rb))
            | (AbiType::UnsignedInt(cb), AbiType::UnsignedInt(rb))
                if cb != rb =>
            {
                return Some("FFI_NARROWING_RISK");
            }
            _ => return Some("FFI_TYPE_MISMATCH"),
        }
    }
}

pub fn enforce_types(
    workspace_root: &Path,
    run_compiler_gate: bool,
    db_path: Option<&Path>,
    confirm_secret: &[u8; 32],
) -> Result<TypeEnforceReport, String> {
    let t0 = Instant::now();
    let canon = fs::canonicalize(workspace_root).map_err(|e| e.to_string())?;
    if !canon.is_dir() {
        return Err(format!("{} is not a directory", canon.display()));
    }
    let _ = UniversalParser::new();

    let mut files = crate::vcs::collect_workspace_files(&canon).map_err(|e| e.to_string())?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut c_protos: Vec<FfiFnSig> = Vec::new();
    let mut rust_fns: Vec<FfiFnSig> = Vec::new();
    let mut rust_structs: BTreeMap<String, RustStructInfo> = BTreeMap::new();
    let mut c_sources: Vec<(String, PathBuf)> = Vec::new();
    let mut py_sources: Vec<(String, PathBuf)> = Vec::new();
    let mut has_cargo = false;
    let mut has_go = false;
    let mut files_checked = 0usize;

    for (rel, abs, _) in &files {
        if rel == "Cargo.toml" {
            has_cargo = true;
        }
        let ext = Path::new(rel).extension().and_then(|s| s.to_str()).unwrap_or("");
        if !matches!(
            ext,
            "h" | "hpp" | "hh" | "hxx" | "c" | "cpp" | "rs" | "go" | "py" | "f90" | "f95"
        ) {
            continue;
        }
        let Ok(buf) = OwnedBuffer::open(abs) else {
            continue;
        };
        let bytes = buf.as_bytes();
        if bytes[..bytes.len().min(8192)].contains(&0) {
            continue;
        }
        files_checked += 1;
        let lang = detect_language(Path::new(rel), bytes);
        let text = String::from_utf8_lossy(bytes);
        if matches!(ext, "h" | "hpp" | "hh" | "hxx") {
            extract_c_header_protos(rel, &text, &mut c_protos);
        } else if lang == "rust" {
            extract_rust_ffi_and_structs(rel, &text, &mut rust_fns, &mut rust_structs);
        } else if lang == "c" {
            c_sources.push((rel.clone(), abs.clone()));
        } else if lang == "go" {
            has_go = true;
        } else if lang == "python" {
            py_sources.push((rel.clone(), abs.clone()));
        }
    }

    let mut c_map: BTreeMap<&str, &FfiFnSig> = BTreeMap::new();
    for cp in &c_protos {
        c_map.insert(cp.name.as_str(), cp);
    }

    let mut violations: Vec<TypeViolation> = Vec::new();
    let mut ffi_pairs_checked = 0usize;

    for rf in &rust_fns {
        // Check #[repr(C)] on any Rust struct referenced by `extern "C"`.
        for (_, pty) in &rf.params {
            let inner = match pty {
                AbiType::Ptr { pointee, .. } => pointee.as_ref(),
                other => other,
            };
            if let AbiType::Struct(sname) = inner
                && let Some(st) = rust_structs.get(sname)
                && !st.has_repr_c
            {
                violations.push(TypeViolation {
                    file: st.file.clone(),
                    line: st.line,
                    symbol: format!("{sname} (in {})", rf.name),
                    violation_kind: "FFI_MISSING_REPR_C".into(),
                    expected_abi: "#[repr(C)] struct".into(),
                    actual_abi: "unannotated Rust struct".into(),
                });
            }
        }
        if let AbiType::Struct(sname) = &rf.ret
            && let Some(st) = rust_structs.get(sname)
            && !st.has_repr_c
        {
            violations.push(TypeViolation {
                file: st.file.clone(),
                line: st.line,
                symbol: format!("{sname} (return of {})", rf.name),
                violation_kind: "FFI_MISSING_REPR_C".into(),
                expected_abi: "#[repr(C)] struct".into(),
                actual_abi: "unannotated Rust struct".into(),
            });
        }

        if let Some(cf) = c_map.get(rf.name.as_str()) {
            ffi_pairs_checked += 1;
            if cf.params.len() != rf.params.len() {
                violations.push(TypeViolation {
                    file: rf.file.clone(),
                    line: rf.line,
                    symbol: rf.name.clone(),
                    violation_kind: "FFI_ARITY_MISMATCH".into(),
                    expected_abi: format!("{} params ({})", cf.params.len(), cf.file),
                    actual_abi: format!("{} params", rf.params.len()),
                });
                continue;
            }
            for ((_, cty), (rname, rty)) in cf.params.iter().zip(rf.params.iter()) {
                if let Some(vkind) = abi_types_compatible(cty, rty) {
                    violations.push(TypeViolation {
                        file: rf.file.clone(),
                        line: rf.line,
                        symbol: format!("{}::{}", rf.name, rname),
                        violation_kind: vkind.into(),
                        expected_abi: cty.to_string(),
                        actual_abi: rty.to_string(),
                    });
                }
            }
            if let Some(vkind) = abi_types_compatible(&cf.ret, &rf.ret) {
                violations.push(TypeViolation {
                    file: rf.file.clone(),
                    line: rf.line,
                    symbol: format!("{}::<return>", rf.name),
                    violation_kind: vkind.into(),
                    expected_abi: cf.ret.to_string(),
                    actual_abi: rf.ret.to_string(),
                });
            }
        }
    }

    let mut compiler_checks = Vec::new();
    if let Some(effective_db) = db_path.filter(|_| run_compiler_gate) {
        let inc_dir = canon.join("include");
        for (rel, abs) in &c_sources {
            let mut args = vec![
                "-fsyntax-only".to_string(),
                "-Werror=conversion".to_string(),
                "-Werror=sign-conversion".to_string(),
            ];
            if inc_dir.is_dir() {
                args.push("-I".into());
                args.push(inc_dir.to_string_lossy().into_owned());
            }
            args.push(abs.to_string_lossy().into_owned());
            if let Ok(res) = exec_capability(
                effective_db,
                "clang",
                &args,
                Some(&canon),
                None,
                confirm_secret,
                Duration::from_secs(15),
            ) {
                compiler_checks.push(CompilerCheckEntry {
                    language: "c".into(),
                    tool: "clang".into(),
                    target: rel.clone(),
                    ok: res.exit_code == 0,
                    exit_code: res.exit_code,
                    diagnostics: res.stderr,
                });
            }
        }
        if has_cargo {
            if let Ok(res) = exec_capability(
                effective_db,
                "cargo",
                &["check".into(), "--offline".into(), "-j".into(), "2".into()],
                Some(&canon),
                None,
                confirm_secret,
                Duration::from_secs(30),
            ) {
                compiler_checks.push(CompilerCheckEntry {
                    language: "rust".into(),
                    tool: "cargo".into(),
                    target: "Cargo.toml".into(),
                    ok: res.exit_code == 0,
                    exit_code: res.exit_code,
                    diagnostics: res.stderr,
                });
            }
        }
        if has_go {
            if let Ok(res) = exec_capability(
                effective_db,
                "go",
                &["vet".into(), "./...".into()],
                Some(&canon),
                None,
                confirm_secret,
                Duration::from_secs(20),
            ) {
                compiler_checks.push(CompilerCheckEntry {
                    language: "go".into(),
                    tool: "go".into(),
                    target: "./...".into(),
                    ok: res.exit_code == 0,
                    exit_code: res.exit_code,
                    diagnostics: res.stderr,
                });
            }
        }
        for (rel, abs) in py_sources.iter().take(16) {
            if let Ok(res) = exec_capability(
                effective_db,
                "python3",
                &[
                    "-m".into(),
                    "py_compile".into(),
                    abs.to_string_lossy().into_owned(),
                ],
                Some(&canon),
                None,
                confirm_secret,
                Duration::from_secs(10),
            ) {
                compiler_checks.push(CompilerCheckEntry {
                    language: "python".into(),
                    tool: "python3".into(),
                    target: rel.clone(),
                    ok: res.exit_code == 0,
                    exit_code: res.exit_code,
                    diagnostics: res.stderr,
                });
            }
        }
    }

    let compilers_ok = compiler_checks.iter().all(|c| c.ok);
    let ok = violations.is_empty() && compilers_ok;
    let mut receipt_acc = Vec::new();
    receipt_acc.extend_from_slice(canon.to_string_lossy().as_bytes());
    receipt_acc.extend_from_slice(if ok { b"|PASS|" } else { b"|FAIL|" });
    for v in &violations {
        receipt_acc.extend_from_slice(v.violation_kind.as_bytes());
        receipt_acc.extend_from_slice(v.symbol.as_bytes());
    }
    for c in &compiler_checks {
        receipt_acc.extend_from_slice(c.tool.as_bytes());
        receipt_acc.extend_from_slice(c.target.as_bytes());
        receipt_acc.extend_from_slice(&c.exit_code.to_le_bytes());
    }
    let type_receipt_hash = hex_32(&blake3_hash_parts(&[&receipt_acc]));

    Ok(TypeEnforceReport {
        ok,
        files_checked,
        ffi_pairs_checked,
        violations,
        compiler_checks,
        type_receipt_hash,
        enforce_us: t0.elapsed().as_micros() as u64,
    })
}

// ============================================================================
// On-Demand Probing Infrastructure (`probe_system`, `probe_job`, `probe_airgap`)
// ============================================================================

#[derive(Clone, Debug)]
pub struct ThermalZoneReading {
    pub zone: String,
    pub sensor_type: String,
    pub temp_mc: i64,
}

#[derive(Clone, Debug)]
pub struct SensorReading {
    pub driver: String,
    pub label: String,
    pub temp_c: f64,
    pub crit_c: Option<f64>,
    pub max_c: Option<f64>,
}

#[derive(Clone, Debug)]
pub struct DriftedBinary {
    pub name: String,
    pub path: String,
    pub expected_sha256: String,
    pub actual_sha256: String,
}

#[derive(Clone, Debug)]
pub struct SystemProbeReport {
    pub max_temp_mc: i64,
    pub thermal_ceiling_mc: i64,
    pub thermal_throttled: bool,
    pub thermal_zones: Vec<ThermalZoneReading>,
    pub primary_temp_c: f64,
    pub primary_sensor_driver: String,
    pub primary_sensor_label: String,
    pub primary_crit_c: Option<f64>,
    pub hwmon_sensors: Vec<SensorReading>,
    pub throttle_state: String,
    pub pkg_throttle_total: Option<u64>,
    pub pkg_throttle_delta: u64,
    pub core_throttle_total: Option<u64>,
    pub core_throttle_delta: u64,
    pub cpu_cur_mhz: Option<u64>,
    pub cpu_max_mhz: Option<u64>,
    pub cpu_governor: Option<String>,
    pub host_mem_total_kib: u64,
    pub host_mem_available_kib: u64,
    pub host_mem_used_kib: u64,
    pub host_mem_used_pct: f64,
    pub vm_rss_kib: u64,
    pub kernel_vm_hwm_kib: u64,
    pub open_fds: usize,
    pub shm_crc32c_errors: u64,
    pub shm_crc_frames_checked: u64,
    pub binaries_checked: usize,
    pub binary_check_ms: u64,
    pub drifted_binaries: Vec<DriftedBinary>,
    pub missing_binaries: Vec<String>,
}

struct ProcMemStatus {
    vm_rss_kib: u64,
    vm_hwm_kib: u64,
    threads: u32,
}

fn read_proc_mem_status(status_path: &Path) -> ProcMemStatus {
    let mut out = ProcMemStatus {
        vm_rss_kib: 0,
        vm_hwm_kib: 0,
        threads: 0,
    };
    if let Ok(text) = fs::read_to_string(status_path) {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(num) = rest.split_whitespace().next() {
                    out.vm_rss_kib = num.parse().unwrap_or(0);
                }
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                if let Some(num) = rest.split_whitespace().next() {
                    out.vm_hwm_kib = num.parse().unwrap_or(0);
                }
            } else if let Some(rest) = line.strip_prefix("Threads:") {
                if let Some(num) = rest.split_whitespace().next() {
                    out.threads = num.parse().unwrap_or(0);
                }
            }
        }
    }
    out
}

fn read_proc_rss_and_threads(status_path: &Path) -> (u64, u32) {
    let st = read_proc_mem_status(status_path);
    (st.vm_rss_kib, st.threads)
}

fn count_dir_entries(dir: &Path) -> usize {
    fs::read_dir(dir).map(|it| it.count()).unwrap_or(0)
}

struct HostMemInfo {
    total_kib: u64,
    available_kib: u64,
    used_kib: u64,
    used_pct: f64,
}

fn read_host_meminfo() -> HostMemInfo {
    let mut total_kib = 0u64;
    let mut available_kib = 0u64;
    let mut free_kib = 0u64;
    let mut saw_available = false;
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                if let Some(num) = rest.split_whitespace().next() {
                    total_kib = num.parse().unwrap_or(0);
                }
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                if let Some(num) = rest.split_whitespace().next() {
                    available_kib = num.parse().unwrap_or(0);
                    saw_available = true;
                }
            } else if let Some(rest) = line.strip_prefix("MemFree:")
                && let Some(num) = rest.split_whitespace().next()
            {
                free_kib = num.parse().unwrap_or(0);
            }
        }
    }
    if !saw_available {
        available_kib = free_kib;
    }
    let used_kib = total_kib.saturating_sub(available_kib);
    let used_pct = if total_kib > 0 {
        (used_kib as f64 / total_kib as f64) * 100.0
    } else {
        0.0
    };
    HostMemInfo {
        total_kib,
        available_kib,
        used_kib,
        used_pct,
    }
}

struct GroundTruthThermal {
    primary_temp_c: f64,
    primary_driver: String,
    primary_label: String,
    primary_crit_c: Option<f64>,
    sensors: Vec<SensorReading>,
    fallback_zones: Vec<ThermalZoneReading>,
}

fn read_trimmed_file(p: &Path) -> Option<String> {
    fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_temp_c_file(p: &Path) -> Option<f64> {
    let raw = read_trimmed_file(p)?;
    let mc: i64 = raw.parse().ok()?;
    let c = (mc as f64) / 1000.0;
    if (-40.0..=150.0).contains(&c) {
        Some(c)
    } else {
        None
    }
}

fn read_ground_truth_thermals() -> GroundTruthThermal {
    let mut hwmon_sensors = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/hwmon") {
        let mut dirs: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|d| d.path())).collect();
        dirs.sort();
        for dir in dirs {
            let driver = read_trimmed_file(&dir.join("name")).unwrap_or_else(|| "hwmon".to_string());
            let Ok(files) = fs::read_dir(&dir) else {
                continue;
            };
            let mut inputs: Vec<(u32, PathBuf)> = Vec::new();
            for item in files.flatten() {
                let name = item.file_name().to_string_lossy().into_owned();
                if let Some(rest) = name.strip_prefix("temp").and_then(|s| s.strip_suffix("_input"))
                    && let Ok(idx) = rest.parse::<u32>()
                {
                    inputs.push((idx, item.path()));
                }
            }
            inputs.sort_by_key(|(idx, _)| *idx);
            for (idx, input_path) in inputs {
                let Some(temp_c) = read_temp_c_file(&input_path) else {
                    continue;
                };
                if temp_c == 0.0 {
                    continue;
                }
                let prefix = format!("temp{idx}");
                let label = read_trimmed_file(&dir.join(format!("{prefix}_label")))
                    .unwrap_or_else(|| prefix.clone());
                let crit_c = read_temp_c_file(&dir.join(format!("{prefix}_crit")));
                let max_c = read_temp_c_file(&dir.join(format!("{prefix}_max")));
                if hwmon_sensors.len() < 32 {
                    hwmon_sensors.push(SensorReading {
                        driver: driver.clone(),
                        label,
                        temp_c,
                        crit_c,
                        max_c,
                    });
                }
            }
        }
    }

    // Priority selection matching ksystemstats / lm_sensors:
    // P1: coretemp + Package id 0
    // P2: k10temp / zenpower + Tctl / Tdie
    // P3: Any coretemp / k10temp / zenpower / cpu_thermal / x86_pkg_temp
    let picked = hwmon_sensors
        .iter()
        .find(|s| s.driver == "coretemp" && s.label.eq_ignore_ascii_case("Package id 0"))
        .or_else(|| {
            hwmon_sensors.iter().find(|s| {
                (s.driver == "k10temp" || s.driver == "zenpower")
                    && (s.label.eq_ignore_ascii_case("Tctl") || s.label.eq_ignore_ascii_case("Tdie"))
            })
        })
        .or_else(|| {
            hwmon_sensors.iter().find(|s| {
                matches!(
                    s.driver.as_str(),
                    "coretemp" | "k10temp" | "zenpower" | "cpu_thermal" | "x86_pkg_temp"
                )
            })
        })
        .cloned();

    // Collect named thermal_zone fallback list (for backward struct fields and Priority 4 fallback)
    let mut thermal_zones = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/thermal") {
        let mut names: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|d| d.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("thermal_zone"))
            })
            .collect();
        names.sort();
        for zp in names {
            let zone_name = zp
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let sensor_type = read_trimmed_file(&zp.join("type")).unwrap_or_else(|| "unknown".into());
            if let Some(raw_t) = read_trimmed_file(&zp.join("temp"))
                && let Ok(mc) = raw_t.parse::<i64>()
            {
                let c = (mc as f64) / 1000.0;
                if (-40.0..=150.0).contains(&c) {
                    thermal_zones.push(ThermalZoneReading {
                        zone: zone_name,
                        sensor_type,
                        temp_mc: mc,
                    });
                }
            }
        }
    }

    if let Some(sel) = picked {
        return GroundTruthThermal {
            primary_temp_c: sel.temp_c,
            primary_driver: sel.driver,
            primary_label: sel.label,
            primary_crit_c: sel.crit_c,
            sensors: hwmon_sensors,
            fallback_zones: thermal_zones,
        };
    }

    // Priority 4 fallback: explicit x86_pkg_temp thermal_zone, else first valid hwmon sensor, else unavailability sentinel.
    if let Some(pkg_z) = thermal_zones.iter().find(|z| z.sensor_type == "x86_pkg_temp") {
        return GroundTruthThermal {
            primary_temp_c: (pkg_z.temp_mc as f64) / 1000.0,
            primary_driver: "thermal_zone".to_string(),
            primary_label: pkg_z.sensor_type.clone(),
            primary_crit_c: None,
            sensors: hwmon_sensors,
            fallback_zones: thermal_zones,
        };
    }

    if let Some(any_hw) = hwmon_sensors.first().cloned() {
        return GroundTruthThermal {
            primary_temp_c: any_hw.temp_c,
            primary_driver: any_hw.driver,
            primary_label: any_hw.label,
            primary_crit_c: any_hw.crit_c,
            sensors: hwmon_sensors,
            fallback_zones: thermal_zones,
        };
    }

    GroundTruthThermal {
        primary_temp_c: 0.0,
        primary_driver: "unavailable".to_string(),
        primary_label: "none".to_string(),
        primary_crit_c: None,
        sensors: hwmon_sensors,
        fallback_zones: thermal_zones,
    }
}

struct ThrottleAndCpuFreq {
    pkg_total: Option<u64>,
    pkg_delta: u64,
    core_total: Option<u64>,
    core_delta: u64,
    cpu_cur_mhz: Option<u64>,
    cpu_max_mhz: Option<u64>,
    cpu_governor: Option<String>,
}

fn update_monotonic_delta(prev_store: &AtomicU64, current: Option<u64>) -> u64 {
    let Some(cur) = current else {
        return 0;
    };
    let prev = prev_store.swap(cur, Ordering::AcqRel);
    if prev == u64::MAX {
        0
    } else {
        cur.saturating_sub(prev)
    }
}

fn read_hw_throttle_and_cpufreq(prev_pkg: &AtomicU64, prev_core: &AtomicU64) -> ThrottleAndCpuFreq {
    let pkg_total = read_trimmed_file(Path::new(
        "/sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count",
    ))
    .and_then(|s| s.parse::<u64>().ok());

    let mut core_max: Option<u64> = None;
    if let Ok(entries) = fs::read_dir("/sys/devices/system/cpu") {
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if let Some(suffix) = fname.strip_prefix("cpu")
                && !suffix.is_empty()
                && suffix.chars().all(|c| c.is_ascii_digit())
            {
                let p = entry.path().join("thermal_throttle/core_throttle_count");
                if let Some(val) = read_trimmed_file(&p).and_then(|s| s.parse::<u64>().ok()) {
                    core_max = Some(core_max.map_or(val, |m| m.max(val)));
                }
            }
        }
    }

    let pkg_delta = update_monotonic_delta(prev_pkg, pkg_total);
    let core_delta = update_monotonic_delta(prev_core, core_max);

    let cpu_cur_mhz = read_trimmed_file(Path::new("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq"))
        .and_then(|s| s.parse::<u64>().ok())
        .map(|khz| khz / 1000);
    let cpu_max_mhz = read_trimmed_file(Path::new("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq"))
        .and_then(|s| s.parse::<u64>().ok())
        .map(|khz| khz / 1000);
    let cpu_governor = read_trimmed_file(Path::new("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"));

    ThrottleAndCpuFreq {
        pkg_total,
        pkg_delta,
        core_total: core_max,
        core_delta,
        cpu_cur_mhz,
        cpu_max_mhz,
        cpu_governor,
    }
}

pub fn probe_system_with_context(
    db_path: &Path,
    shm_crc32c_errors: u64,
    shm_crc_frames_checked: u64,
    prev_pkg_throttle: &AtomicU64,
    prev_core_throttle: &AtomicU64,
    thermal_ceiling_mc: i64,
    check_binaries_limit: usize,
) -> SystemProbeReport {
    let therm = read_ground_truth_thermals();
    let tf = read_hw_throttle_and_cpufreq(prev_pkg_throttle, prev_core_throttle);

    let primary_temp_mc = (therm.primary_temp_c * 1000.0).round() as i64;
    let active_by_hw_delta = tf.pkg_delta > 0 || tf.core_delta > 0;
    let active_by_crit = therm
        .primary_crit_c
        .is_some_and(|crit| therm.primary_temp_c > 0.0 && therm.primary_temp_c >= crit - 2.0);
    let thermal_throttled = active_by_hw_delta || active_by_crit;

    let throttle_state = if therm.primary_driver == "unavailable" && tf.pkg_total.is_none() {
        "UNAVAILABLE".to_string()
    } else if thermal_throttled {
        "THROTTLING_ACTIVE".to_string()
    } else if therm.primary_temp_c >= 80.0 || tf.pkg_total.is_some_and(|n| n > 0) {
        "WARM".to_string()
    } else {
        "NOMINAL".to_string()
    };

    let host_mem = read_host_meminfo();
    let proc_mem = read_proc_mem_status(Path::new("/proc/self/status"));
    let open_fds = count_dir_entries(Path::new("/proc/self/fd"));

    let bin_t0 = Instant::now();
    let mut binaries_checked = 0usize;
    let mut drifted_binaries = Vec::new();
    let mut missing_binaries = Vec::new();
    if check_binaries_limit > 0 && db_path.exists() {
        if let Ok(conn) = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT name, canonical_path, sha256 FROM capabilities
                 WHERE source = 'path' AND sha256 IS NOT NULL AND sha256 != ''
                   AND sha256 NOT LIKE 'deferred:%'
                 ORDER BY tier ASC, id ASC LIMIT ?1",
            ) {
                if let Ok(rows) = stmt.query_map([check_binaries_limit as i64], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                }) {
                    for item in rows.flatten() {
                        let (name, cpath, expected) = item;
                        let p = Path::new(&cpath);
                        if !p.exists() {
                            missing_binaries.push(cpath);
                            continue;
                        }
                        if let Ok(actual) = sha256_file_hex(p) {
                            binaries_checked += 1;
                            if actual != expected {
                                drifted_binaries.push(DriftedBinary {
                                    name,
                                    path: cpath,
                                    expected_sha256: expected,
                                    actual_sha256: actual,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    let binary_check_ms = bin_t0.elapsed().as_millis() as u64;

    SystemProbeReport {
        max_temp_mc: primary_temp_mc,
        thermal_ceiling_mc,
        thermal_throttled,
        thermal_zones: therm.fallback_zones,
        primary_temp_c: therm.primary_temp_c,
        primary_sensor_driver: therm.primary_driver,
        primary_sensor_label: therm.primary_label,
        primary_crit_c: therm.primary_crit_c,
        hwmon_sensors: therm.sensors,
        throttle_state,
        pkg_throttle_total: tf.pkg_total,
        pkg_throttle_delta: tf.pkg_delta,
        core_throttle_total: tf.core_total,
        core_throttle_delta: tf.core_delta,
        cpu_cur_mhz: tf.cpu_cur_mhz,
        cpu_max_mhz: tf.cpu_max_mhz,
        cpu_governor: tf.cpu_governor,
        host_mem_total_kib: host_mem.total_kib,
        host_mem_available_kib: host_mem.available_kib,
        host_mem_used_kib: host_mem.used_kib,
        host_mem_used_pct: host_mem.used_pct,
        vm_rss_kib: proc_mem.vm_rss_kib,
        kernel_vm_hwm_kib: proc_mem.vm_hwm_kib,
        open_fds,
        shm_crc32c_errors,
        shm_crc_frames_checked,
        binaries_checked,
        binary_check_ms,
        drifted_binaries,
        missing_binaries,
    }
}

pub fn probe_system(
    db_path: &Path,
    shm_crc32c_errors: u64,
    thermal_ceiling_mc: i64,
    check_binaries_limit: usize,
) -> SystemProbeReport {
    let dummy_pkg = AtomicU64::new(u64::MAX);
    let dummy_core = AtomicU64::new(u64::MAX);
    probe_system_with_context(
        db_path,
        shm_crc32c_errors,
        0,
        &dummy_pkg,
        &dummy_core,
        thermal_ceiling_mc,
        check_binaries_limit,
    )
}

#[derive(Clone, Debug)]
pub struct JobProbeReport {
    pub job_id: u64,
    pub pid: i32,
    pub running: bool,
    pub vm_rss_kib: u64,
    pub threads: u32,
    pub open_fds: usize,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

pub fn probe_job(summary: &JobSummary) -> JobProbeReport {
    let running = matches!(summary.state, crate::supervisor::JobState::Running);
    let mut vm_rss_kib = 0u64;
    let mut threads = 0u32;
    let mut open_fds = 0usize;
    let mut read_bytes = 0u64;
    let mut write_bytes = 0u64;

    if summary.pid > 0 {
        let base = PathBuf::from(format!("/proc/{}", summary.pid));
        if base.is_dir() {
            (vm_rss_kib, threads) = read_proc_rss_and_threads(&base.join("status"));
            open_fds = count_dir_entries(&base.join("fd"));
            if let Ok(io_text) = fs::read_to_string(base.join("io")) {
                for line in io_text.lines() {
                    if let Some(rest) = line.strip_prefix("read_bytes:") {
                        read_bytes = rest.trim().parse().unwrap_or(0);
                    } else if let Some(rest) = line.strip_prefix("write_bytes:") {
                        write_bytes = rest.trim().parse().unwrap_or(0);
                    }
                }
            }
        }
    }

    JobProbeReport {
        job_id: summary.job_id,
        pid: summary.pid,
        running,
        vm_rss_kib,
        threads,
        open_fds,
        read_bytes,
        write_bytes,
    }
}

#[derive(Clone, Debug)]
pub struct AirgapProbeReport {
    pub ok: bool,
    pub isolated: bool,
    pub isolation_mode: String,
    pub exit_code: i32,
    pub network_blocked: bool,
    pub network_events: Vec<String>,
    pub stdout: String,
    pub stderr: String,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

// `probe_airgap` children run arbitrary policy binaries, so this default-allow profile must
// leave path resolution intact: `SYS_openat2`/`openat`/`open` (including C2 dirfd-relative
// confinement) are intentionally allowed. It blocks only AF_INET/AF_INET6 socket creation and
// io_uring setup/enter/register (io_uring can submit IORING_OP_SOCKET in kernel context and
// would otherwise bypass the socket filter).
const NET_SECCOMP_IO_URING_NRS: [u32; 3] = [
    libc::SYS_io_uring_setup as u32,
    libc::SYS_io_uring_enter as u32,
    libc::SYS_io_uring_register as u32,
];
const NET_SECCOMP_PROG_LEN: usize = 5 + NET_SECCOMP_IO_URING_NRS.len() + 4 + 2;

/// Builds the airgap network-deny cBPF program on the stack so `install_net_seccomp_filter`
/// remains allocation-free/async-signal-safe inside `pre_exec`.
fn build_net_seccomp_filter_program() -> [SockFilter; NET_SECCOMP_PROG_LEN] {
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_JMP_JGE_K: u16 = 0x35;
    const BPF_RET_K: u16 = 0x06;
    const AUDIT_ARCH_X86_64: u32 = 62 | 0x8000_0000 | 0x4000_0000;
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
    const DENY_IDX: usize = 5 + NET_SECCOMP_IO_URING_NRS.len() + 4;
    const ALLOW_IDX: usize = DENY_IDX + 1;

    let mut prog_insns = [SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    }; NET_SECCOMP_PROG_LEN];
    // 0: load seccomp_data.arch (offset 4)
    prog_insns[0] = SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 4 };
    // 1: require x86_64
    prog_insns[1] = SockFilter { code: BPF_JMP_JEQ_K, jt: 1, jf: 0, k: AUDIT_ARCH_X86_64 };
    // 2: wrong arch -> EPERM
    prog_insns[2] = SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EPERM };
    // 3: load seccomp_data.nr (offset 0)
    prog_insns[3] = SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 0 };
    // 4: deny x32 ABI (__X32_SYSCALL_BIT = 0x4000_0000) -> DENY
    prog_insns[4] = SockFilter {
        code: BPF_JMP_JGE_K,
        jt: (DENY_IDX - 5) as u8,
        jf: 0,
        k: X32_SYSCALL_BIT,
    };
    // 5..: deny io_uring setup/enter/register -> DENY
    for (i, &nr) in NET_SECCOMP_IO_URING_NRS.iter().enumerate() {
        let cur = 5 + i;
        prog_insns[cur] = SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: (DENY_IDX - (cur + 1)) as u8,
            jf: 0,
            k: nr,
        };
    }
    // socket_idx: if SYS_socket continue (load domain), else ALLOW
    let socket_idx = 5 + NET_SECCOMP_IO_URING_NRS.len();
    prog_insns[socket_idx] = SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 0,
        jf: (ALLOW_IDX - (socket_idx + 1)) as u8,
        k: libc::SYS_socket as u32,
    };
    // load args[0] = domain (offset 16 on LE x86_64)
    prog_insns[socket_idx + 1] = SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 16,
    };
    // block AF_INET (2) -> DENY
    prog_insns[socket_idx + 2] = SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: (DENY_IDX - (socket_idx + 3)) as u8,
        jf: 0,
        k: libc::AF_INET as u32,
    };
    // block AF_INET6 (10) -> DENY, else ALLOW
    prog_insns[socket_idx + 3] = SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: (DENY_IDX - (socket_idx + 4)) as u8,
        jf: (ALLOW_IDX - (socket_idx + 4)) as u8,
        k: libc::AF_INET6 as u32,
    };
    // DENY_IDX: deny with EPERM
    prog_insns[DENY_IDX] = SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EPERM };
    // ALLOW_IDX: allow (including SYS_openat2 / open / openat path resolution)
    prog_insns[ALLOW_IDX] = SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW };
    prog_insns
}

unsafe fn install_net_seccomp_filter() -> i32 {
    const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
    const PR_SET_SECCOMP: libc::c_int = 22;
    const SECCOMP_MODE_FILTER: libc::c_int = 2;

    let prog_insns = build_net_seccomp_filter_program();
    let prog = SockFprog {
        len: prog_insns.len() as u16,
        filter: prog_insns.as_ptr(),
    };
    // SAFETY: `pre_exec` runs async-signal-safe `prctl` setup before `execve`.
    unsafe {
        if libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return -1;
        }
        if libc::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog as *const SockFprog as *const c_void, 0, 0) != 0 {
            return -1;
        }
    }
    0
}

fn resolve_policy_binary(db_path: &Path, name_or_path: &str) -> Result<(String, PathBuf), String> {
    let base = Path::new(name_or_path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| name_or_path.to_string());
    if classify_tier(&base) == CapabilityTier::Tier3Quarantine {
        return Err(format!("Tier 3 quarantined binary '{base}' denied in probe_airgap"));
    }
    if name_or_path.contains('/') {
        let p = Path::new(name_or_path);
        let canon = fs::canonicalize(p).map_err(|e| format!("missing '{name_or_path}': {e}"))?;
        let cbase = canon
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| base.clone());
        if classify_tier(&cbase) == CapabilityTier::Tier3Quarantine {
            return Err(format!("Tier 3 quarantined binary '{cbase}' denied"));
        }
        return Ok((cbase, canon));
    }
    if db_path.exists()
        && let Ok(recs) = registry::search_capabilities_ro(db_path, &base, 2, 20)
        && let Some(r) = recs.into_iter().find(|r: &CapabilityRecord| r.name == base && !r.shadowed)
    {
        return Ok((base, PathBuf::from(r.canonical_path)));
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in path_env.split(':').filter(|s| !s.is_empty()) {
            let cand = Path::new(dir).join(&base);
            if let Ok(meta) = fs::metadata(&cand)
                && meta.is_file()
                && (meta.permissions().mode() & 0o111) != 0
            {
                return Ok((base, fs::canonicalize(&cand).unwrap_or(cand)));
            }
        }
    }
    Err(format!("capability '{name_or_path}' not found (Tier 0-2)"))
}

pub fn probe_airgap(
    db_path: &Path,
    name_or_path: &str,
    args: &[String],
    cwd: Option<&Path>,
    timeout_ms: u64,
) -> Result<AirgapProbeReport, String> {
    let (_base, canon_path) = resolve_policy_binary(db_path, name_or_path)?;

    let userns_ok = Command::new("/usr/bin/unshare")
        .args(["--user", "--net", "/usr/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let has_strace = Path::new("/usr/bin/strace").is_file();

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let trace_file = std::env::temp_dir().join(format!("wright_airgap_strace_{}_{seq}.log", std::process::id()));

    let mut cmd = if userns_ok && has_strace {
        let mut c = Command::new("/usr/bin/unshare");
        c.args(["--user", "--net", "/usr/bin/strace", "-f", "-e", "trace=network", "-o"])
            .arg(&trace_file)
            .arg(&canon_path)
            .args(args);
        c
    } else if userns_ok {
        let mut c = Command::new("/usr/bin/unshare");
        c.args(["--user", "--net"]).arg(&canon_path).args(args);
        c
    } else if has_strace {
        let mut c = Command::new("/usr/bin/strace");
        c.args(["-f", "-e", "trace=network", "-o"])
            .arg(&trace_file)
            .arg(&canon_path)
            .args(args);
        c
    } else {
        let mut c = Command::new(&canon_path);
        c.args(args);
        c
    };

    cmd.env_clear()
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

    // SAFETY: `install_net_seccomp_filter` installs an async-signal-safe cBPF filter
    // blocking AF_INET / AF_INET6 socket creation in the child prior to `execve`.
    unsafe {
        cmd.pre_exec(|| {
            if install_net_seccomp_filter() != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|e| format!("probe_airgap spawn failed: {e}"))?;
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(200, 30_000));
    let status = loop {
        if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&trace_file);
            return Err("probe_airgap child timed out".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    };

    let mut out_buf = Vec::new();
    if let Some(ref mut p) = out_pipe {
        let _ = p.take(256 * 1024).read_to_end(&mut out_buf);
    }
    let mut err_buf = Vec::new();
    if let Some(ref mut p) = err_pipe {
        let _ = p.take(256 * 1024).read_to_end(&mut err_buf);
    }
    let stdout = String::from_utf8_lossy(&out_buf).into_owned();
    let stderr = String::from_utf8_lossy(&err_buf).into_owned();

    let mut network_events = Vec::new();
    let mut saw_inet_block = false;
    if let Ok(trace_text) = fs::read_to_string(&trace_file) {
        for line in trace_text.lines() {
            if line.contains("AF_INET") || line.contains("AF_INET6") || line.contains("connect(") {
                network_events.push(line.to_string());
                if line.contains("EPERM") || line.contains("ENETUNREACH") || line.contains("EACCES") {
                    saw_inet_block = true;
                }
            }
        }
    }
    let _ = fs::remove_file(&trace_file);

    if stdout.contains("NET_BLOCKED")
        || stderr.contains("Operation not permitted")
        || stderr.contains("EPERM")
    {
        saw_inet_block = true;
    }

    let mode = match (userns_ok, has_strace) {
        (true, true) => "userns_net+seccomp_bpf+strace",
        (true, false) => "userns_net+seccomp_bpf",
        (false, true) => "seccomp_bpf+strace",
        (false, false) => "seccomp_bpf",
    };

    Ok(AirgapProbeReport {
        ok: true,
        isolated: true,
        isolation_mode: mode.into(),
        exit_code: status.code().unwrap_or(-1),
        network_blocked: saw_inet_block || !stdout.contains("NET_CONNECTED"),
        network_events,
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vcs::VcsEngine;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct M11bSandbox(PathBuf);

    impl M11bSandbox {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = PathBuf::from(format!("/tmp/wright-m11b-{name}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for M11bSandbox {
        fn drop(&mut self) {
            if self.0.to_string_lossy().starts_with("/tmp/wright-m11b-") {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn test_m11b_f2_crc32c_hw_scalar_parity_and_vector() {
        assert_eq!(crc32c_scalar(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c_hw(b"123456789"), 0xE306_9283);

        let mut buf = Vec::with_capacity(4099);
        for len in [0usize, 1, 7, 8, 9, 15, 63, 64, 513, 1024, 4095, 4099] {
            buf.resize(len, 0);
            for (i, b) in buf.iter_mut().enumerate() {
                *b = ((i * 37 + 13) & 0xFF) as u8;
            }
            assert_eq!(crc32c_hw(&buf), crc32c_scalar(&buf), "CRC32C mismatch at len={len}");
        }
    }

    #[test]
    fn test_m11b_f1_rs42_1shard_2shard_heal_and_3shard_abort() {
        crate::vcs::ensure_test_machine_anchor_key();
        let sb = M11bSandbox::new("f1_ecc");
        let repo = sb.0.join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

        let mut payload = String::new();
        for i in 0..400 {
            payload.push_str(&format!("pub fn f_{i}(x: f128) -> f128 {{ x + {i}.0 }}\n"));
        }
        let target = repo.join("src/big.rs");
        fs::write(&target, &payload).unwrap();

        let mut vcs = VcsEngine::new();
        let mut parser = UniversalParser::new().unwrap();
        vcs.init_repo(&repo).unwrap();
        let snap = vcs.snapshot(&repo, "with ecc", &mut parser).unwrap();

        let cas_dir = repo.join(".wright/cas");
        let ecc_dir = repo.join(".wright/ecc");
        let mut zst_path = None;
        for entry in fs::read_dir(&cas_dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() && p.file_name().unwrap().len() == 2 {
                for f in fs::read_dir(&p).unwrap() {
                    let fp = f.unwrap().path();
                    if fp.extension().and_then(|s| s.to_str()) == Some("zst") {
                        zst_path = Some(fp);
                    }
                }
            }
        }
        let zst_path = zst_path.expect("expected CAS zst file");
        let chunk_hex = zst_path.file_stem().unwrap().to_string_lossy().into_owned();
        let orig_zst = fs::read(&zst_path).unwrap();
        assert!(ecc_dir.join(format!("{chunk_hex}.ecc")).is_file());

        // 1. Corrupt 1 shard (64 consecutive bytes in shard 0) -> vcs_restore heals automatically!
        let shard_len = orig_zst.len().div_ceil(4).max(1);
        let mut rot1 = orig_zst.clone();
        for b in rot1.iter_mut().take(64.min(orig_zst.len())) {
            *b ^= 0xFF;
        }
        fs::write(&zst_path, &rot1).unwrap();
        fs::write(&target, "corrupted working file").unwrap();

        vcs.restore(&repo, &snap.op.op_hash).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), payload);
        let check1 = ecc_scrub_repo(&repo, false).unwrap();
        assert_eq!(check1.healed, 0);
        assert_eq!(check1.uncorrectable, 0);
        assert!(check1.healthy >= 1);

        // 2. Corrupt 2 distinct shards simultaneously -> ecc_scrub(heal=true) heals!
        let mut rot2 = orig_zst.clone();
        let r2_len = rot2.len();
        for b in rot2[..32.min(r2_len)].iter_mut() {
            *b ^= 0xAA;
        }
        let s2_off = (2 * shard_len).min(r2_len.saturating_sub(16));
        for b in rot2[s2_off..(s2_off + 16).min(r2_len)].iter_mut() {
            *b ^= 0x55;
        }
        fs::write(&zst_path, &rot2).unwrap();
        let scrub2 = ecc_scrub_repo(&repo, true).unwrap();
        assert!(scrub2.healed >= 1, "expected >=1 healed on 2-shard corruption: {scrub2:?}");
        assert_eq!(scrub2.uncorrectable, 0);
        fs::write(&target, "dirty").unwrap();
        vcs.restore(&repo, &snap.op.op_hash).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), payload);

        // 3. Corrupt 3 distinct shards simultaneously -> HARD-ABORT (ECC_UNCORRECTABLE)
        let mut rot3 = orig_zst.clone();
        let r3_len = rot3.len();
        for s_idx in [0usize, 1usize, 2usize] {
            let off = (s_idx * shard_len).min(r3_len.saturating_sub(4));
            for b in rot3[off..(off + 4).min(r3_len)].iter_mut() {
                *b ^= 0xCC;
            }
        }
        fs::write(&zst_path, &rot3).unwrap();
        let scrub3 = ecc_scrub_repo(&repo, true).unwrap();
        assert!(scrub3.uncorrectable >= 1, "expected uncorrectable >= 1: {scrub3:?}");
        fs::write(&target, "UNCHANGED_SENTINEL").unwrap();
        let err = vcs.restore(&repo, &snap.op.op_hash).unwrap_err();
        assert!(err.to_string().contains("ECC_UNCORRECTABLE"), "got {err}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "UNCHANGED_SENTINEL");
    }

    #[test]
    fn test_m11b_f3_cross_ffi_and_compiler_type_enforcers() {
        let sb = M11bSandbox::new("f3_types");
        let ws = sb.0.join("ws");
        fs::create_dir_all(ws.join("include")).unwrap();
        fs::create_dir_all(ws.join("src")).unwrap();
        let db_path = sb.0.join("caps.db");
        registry::index_capabilities(&db_path, None).unwrap();

        fs::write(
            ws.join("include/abi.h"),
            "double exact_fn(uint32_t n, const char *s);\n\
             double bad_width(int64_t x);\n\
             int bad_arity(int a, int b);\n\
             void bad_const(const char *p);\n",
        )
        .unwrap();
        fs::write(
            ws.join("src/ffi.rs"),
            "struct BadStruct { x: f64 }\n\
             extern \"C\" {\n\
                 fn exact_fn(n: u32, s: *const c_char) -> f64;\n\
                 fn bad_width(x: i32) -> f32;\n\
                 fn bad_arity(a: i32) -> i32;\n\
                 fn bad_const(p: *mut c_char);\n\
                 fn uses_bad_struct(s: BadStruct);\n\
             }\n",
        )
        .unwrap();

        let secret = [0x11u8; 32];
        let rep = enforce_types(&ws, false, Some(&db_path), &secret).unwrap();
        assert!(!rep.ok);
        let kinds: Vec<&str> = rep.violations.iter().map(|v| v.violation_kind.as_str()).collect();
        assert!(kinds.contains(&"FFI_ARITY_MISMATCH"), "missing FFI_ARITY_MISMATCH: {:?}", rep.violations);
        assert!(kinds.contains(&"FFI_NARROWING_RISK"), "missing FFI_NARROWING_RISK: {:?}", rep.violations);
        assert!(kinds.contains(&"FFI_CONST_VIOLATION"), "missing FFI_CONST_VIOLATION: {:?}", rep.violations);
        assert!(kinds.contains(&"FFI_MISSING_REPR_C"), "missing FFI_MISSING_REPR_C: {:?}", rep.violations);
        assert!(
            !rep.violations.iter().any(|v| v.symbol.contains("exact_fn")),
            "false positive on exact_fn: {:?}",
            rep.violations
        );

        // Compiler gate: narrowing int64_t -> int in C triggers -Werror=conversion
        fs::write(
            ws.join("src/narrow.c"),
            "#include <stdint.h>\nint trunc_val(int64_t x) { return x; }\n",
        )
        .unwrap();
        let crep = enforce_types(&ws, true, Some(&db_path), &secret).unwrap();
        assert!(!crep.ok);
        assert!(
            crep.compiler_checks.iter().any(|c| c.tool == "clang" && !c.ok),
            "expected clang -Werror=conversion failure: {:?}",
            crep.compiler_checks
        );
    }

    #[test]
    fn test_m11b_f4_system_probe_and_binary_drift() {
        let sb = M11bSandbox::new("f4_sys");
        let db_path = sb.0.join("caps.db");
        let target_bin = sb.0.join("fake_tool");
        fs::write(&target_bin, b"#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let live_db = sb.0.join("live_caps.db");
        registry::index_capabilities(&live_db, None).unwrap();
        let live = probe_system(&live_db, 0, 88_000, 8);
        assert!(live.vm_rss_kib > 0);
        assert!(live.open_fds > 0);
        assert!(live.binaries_checked >= 1);

        let orig_sha = sha256_file_hex(&target_bin).unwrap();
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE capabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT, path TEXT, canonical_path TEXT,
                tier INTEGER, dev INTEGER, ino INTEGER, size INTEGER,
                mtime_ns INTEGER, sha256 TEXT, shadowed INTEGER, source TEXT
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO capabilities (name, path, canonical_path, tier, dev, ino, size, mtime_ns, sha256, shadowed, source)
             VALUES ('fake_tool', ?1, ?1, 0, 0, 0, 18, 0, ?2, 0, 'path')",
            rusqlite::params![target_bin.to_string_lossy().as_ref(), orig_sha],
        )
        .unwrap();
        drop(conn);

        let clean = probe_system(&db_path, 0, 88_000, 10);
        assert_eq!(clean.binaries_checked, 1);
        assert!(clean.drifted_binaries.is_empty());

        fs::write(&target_bin, b"#!/bin/sh\necho tampered\n").unwrap();
        let drifted = probe_system(&db_path, 3, 88_000, 10);
        assert_eq!(drifted.shm_crc32c_errors, 3);
        assert_eq!(drifted.drifted_binaries.len(), 1);
    }

    #[test]
    fn test_m11b_f5_job_probe_and_airgap_network_block() {
        let sb = M11bSandbox::new("f5_probe");
        let db_path = sb.0.join("caps.db");
        registry::index_capabilities(&db_path, None).unwrap();

        let sup = crate::supervisor::JobSupervisor::new(db_path.clone(), [0x22u8; 32]).unwrap();
        let sp = sup
            .spawn_job(
                "/usr/bin/python3",
                &["-u".into(), "-c".into(), "import time; print('HI', flush=True); time.sleep(5)".into()],
                Some(&sb.0),
                false,
                80,
                24,
                None,
                Some(5000),
            )
            .unwrap();
        let summ = sup.list_jobs().into_iter().find(|j| j.job_id == sp.job_id).unwrap();
        let jp = probe_job(&summ);
        assert!(jp.running && jp.pid > 0 && jp.vm_rss_kib > 0 && jp.open_fds > 0, "{jp:?}");
        let _ = sup.cancel_job(sp.job_id, false);

        let py_net = vec![
            "-c".into(),
            concat!(
                "import ctypes, os, socket\n",
                "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n",
                "libc.syscall.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_long]\n",
                "libc.syscall.restype = ctypes.c_long\n",
                "class H(ctypes.Structure):\n",
                "    _fields_ = [('flags', ctypes.c_uint64), ('mode', ctypes.c_uint64), ('resolve', ctypes.c_uint64)]\n",
                "how = H(0, 0, 0)\n",
                "path = ctypes.create_string_buffer(b'/dev/null')\n",
                "fd = libc.syscall(437, -100, ctypes.cast(path, ctypes.c_void_p), ctypes.cast(ctypes.pointer(how), ctypes.c_void_p), ctypes.sizeof(how))\n",
                "if fd >= 0:\n",
                "    os.close(fd)\n",
                "    print('OPENAT2_OK', flush=True)\n",
                "else:\n",
                "    print('OPENAT2_ERR', ctypes.get_errno(), flush=True)\n",
                "try:\n",
                "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
                "    s.settimeout(0.5)\n",
                "    s.connect(('192.0.2.1', 80))\n",
                "    print('NET_CONNECTED')\n",
                "except Exception as e:\n",
                "    print('NET_BLOCKED', repr(e))\n",
            )
            .into(),
        ];
        let ag = probe_airgap(&db_path, "/usr/bin/python3", &py_net, Some(&sb.0), 5000).unwrap();
        assert!(ag.isolated && ag.network_blocked, "expected airgap network block: {ag:?}");
        assert!(
            ag.stdout.contains("OPENAT2_OK"),
            "airgap seccomp profile must allow SYS_openat2 for C2 path resolution: {ag:?}"
        );
    }

    #[test]
    fn test_m11b_bench_latency_sla() {
        let sb = M11bSandbox::new("bench");
        let ws = sb.0.join("ws");
        fs::create_dir_all(ws.join("include")).unwrap();
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("include/abi.h"), "double exact_fn(uint32_t n);\n").unwrap();
        fs::write(ws.join("src/ffi.rs"), "extern \"C\" { fn exact_fn(n: u32) -> f64; }\n").unwrap();

        let buf_4k = vec![0xA5u8; 4096];
        let buf_64k = vec![0x5Au8; 65536];
        let (shards_d, shards_p, slen) = rs42_encode(&buf_64k);
        let erased: [Option<Vec<u8>>; 6] = [
            None,
            Some(shards_d[1].clone()),
            None,
            Some(shards_d[3].clone()),
            Some(shards_p[0].clone()),
            Some(shards_p[1].clone()),
        ];

        const N: usize = 50;
        let mut t_crc = Vec::with_capacity(N);
        let mut t_enc = Vec::with_capacity(N);
        let mut t_dec = Vec::with_capacity(N);
        let mut t_enf = Vec::with_capacity(N);
        let secret = [0x33u8; 32];

        for _ in 0..N {
            let t0 = Instant::now();
            std::hint::black_box(crc32c_hw(&buf_4k));
            t_crc.push(t0.elapsed().as_nanos() as u64);

            let t1 = Instant::now();
            std::hint::black_box(rs42_encode(&buf_64k));
            t_enc.push(t1.elapsed().as_micros() as u64);

            let t2 = Instant::now();
            std::hint::black_box(rs42_decode(&erased, slen, buf_64k.len()).unwrap());
            t_dec.push(t2.elapsed().as_micros() as u64);

            let t3 = Instant::now();
            let _ = enforce_types(&ws, false, None, &secret).unwrap();
            t_enf.push(t3.elapsed().as_micros() as u64);
        }
        for v in [&mut t_crc, &mut t_enc, &mut t_dec, &mut t_enf] {
            v.sort_unstable();
        }
        println!(
            "M11B_RELEASE_BENCH: crc32c_4k p50={}ns | rs42_encode_64k p50={}us | rs42_recover_2shard_64k p50={}us | enforce_types_workspace p50={}us",
            t_crc[N / 2],
            t_enc[N / 2],
            t_dec[N / 2],
            t_enf[N / 2],
        );
    }

    #[test]
    fn test_m165_hwmon_ground_truth_and_throttle() {
        let sb = M11bSandbox::new("m165_hwmon");
        let db_path = sb.0.join("caps.db");
        registry::index_capabilities(&db_path, None).unwrap();

        let prev_pkg = AtomicU64::new(u64::MAX);
        let prev_core = AtomicU64::new(u64::MAX);
        let rep = probe_system_with_context(&db_path, 0, 42, &prev_pkg, &prev_core, 88_000, 4);

        assert!(rep.host_mem_total_kib > 0, "expected host MemTotal > 0");
        assert!(
            rep.host_mem_available_kib <= rep.host_mem_total_kib,
            "MemAvailable exceeded MemTotal: {:?}",
            (rep.host_mem_available_kib, rep.host_mem_total_kib)
        );
        assert!(rep.vm_rss_kib > 0);
        assert_eq!(rep.shm_crc_frames_checked, 42);

        let has_hwmon_cpu = rep
            .hwmon_sensors
            .iter()
            .any(|s| matches!(s.driver.as_str(), "coretemp" | "k10temp" | "zenpower"));
        if has_hwmon_cpu {
            assert!(
                matches!(
                    rep.primary_sensor_driver.as_str(),
                    "coretemp" | "k10temp" | "zenpower"
                ),
                "expected labeled hwmon CPU driver, got {} ({})",
                rep.primary_sensor_driver,
                rep.primary_sensor_label
            );
            assert!(rep.primary_temp_c > 0.0 && rep.primary_temp_c < 150.0);
        }
        // Nominal first-probe delta must be 0 -> must NEVER falsely declare THROTTLING_ACTIVE solely because ceiling=88_000
        assert_eq!(rep.pkg_throttle_delta, 0);
        if rep.primary_crit_c.is_none_or(|crit| rep.primary_temp_c < crit - 2.0) {
            assert_ne!(
                rep.throttle_state, "THROTTLING_ACTIVE",
                "false throttle when delta=0 and temp < crit-2C: temp={} crit={:?}",
                rep.primary_temp_c, rep.primary_crit_c
            );
        }
    }

    #[test]
    fn test_wave_a_integrity_abi_parser_depth_and_constness_parity() {
        let c_bomb = format!("const int {}", "*".repeat(200_000));
        assert_eq!(
            parse_c_type(&c_bomb),
            AbiType::Struct("__wright_abi_ptr_depth_exceeded__".to_string())
        );
        let r_bomb = format!("{}i32", "*const ".repeat(200_000));
        assert_eq!(
            parse_rust_type(&r_bomb),
            AbiType::Struct("__wright_abi_ptr_depth_exceeded__".to_string())
        );
        // ISO C: `const int **` is `*mut *const i32`; `*const *mut i32` permits UB writes to const int.
        let c_pp = parse_c_type("const int **");
        assert_eq!(
            abi_types_compatible(&c_pp, &parse_rust_type("*mut *const i32")),
            None
        );
        assert_eq!(
            abi_types_compatible(&c_pp, &parse_rust_type("*const *mut i32")),
            Some("FFI_CONST_VIOLATION")
        );
        // Leaf-mapping parity with synthesis.rs (`long double` = 16-byte Float(128), `unsigned long long int`, `ptrdiff_t`).
        assert_eq!(parse_c_type("long double"), AbiType::Float(128));
        assert_eq!(parse_c_type("unsigned long long int"), AbiType::UnsignedInt(64));
        assert_eq!(parse_c_type("ptrdiff_t"), AbiType::SignedInt(64));
    }

    #[derive(Clone, Copy)]
    struct NetSeccompEvalInput {
        arch: u32,
        nr: u32,
        args: [u64; 6],
    }

    fn eval_net_seccomp_program(prog: &[SockFilter], input: &NetSeccompEvalInput) -> u32 {
        const BPF_LD_W_ABS: u16 = 0x20;
        const BPF_JMP_JEQ_K: u16 = 0x15;
        const BPF_JMP_JGE_K: u16 = 0x35;
        const BPF_RET_K: u16 = 0x06;
        let mut a: u32 = 0;
        let mut pc: usize = 0;
        for _ in 0..1024 {
            assert!(pc < prog.len(), "net BPF pc out of bounds: {pc}");
            let ins = prog[pc];
            match ins.code {
                BPF_LD_W_ABS => {
                    a = match ins.k {
                        0 => input.nr,
                        4 => input.arch,
                        off if off >= 16 && (off - 16) % 8 == 0 => {
                            let idx = ((off - 16) / 8) as usize;
                            assert!(idx < input.args.len(), "net BPF arg index out of range: {idx}");
                            input.args[idx] as u32
                        }
                        other => panic!("unsupported net BPF load offset {other}"),
                    };
                    pc += 1;
                }
                BPF_JMP_JEQ_K => {
                    let cond = a == ins.k;
                    pc += 1 + if cond { ins.jt as usize } else { ins.jf as usize };
                }
                BPF_JMP_JGE_K => {
                    let cond = a >= ins.k;
                    pc += 1 + if cond { ins.jt as usize } else { ins.jf as usize };
                }
                BPF_RET_K => return ins.k,
                other => panic!("unsupported net BPF opcode {other:#x}"),
            }
        }
        panic!("net BPF program did not terminate");
    }

    #[test]
    fn test_r10_net_seccomp_allows_openat2_blocks_inet_and_io_uring() {
        const AUDIT_ARCH_X86_64: u32 = 62 | 0x8000_0000 | 0x4000_0000;
        const X32_SYSCALL_BIT: u32 = 0x4000_0000;
        const RET_ALLOW: u32 = 0x7FFF_0000;
        const RET_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);

        let make = |nr: i64, args: [u64; 6]| NetSeccompEvalInput {
            arch: AUDIT_ARCH_X86_64,
            nr: nr as u32,
            args,
        };
        let prog = build_net_seccomp_filter_program();

        // C2 path-resolution confinement uses openat2; this probe profile must not EPERM it.
        assert_eq!(
            eval_net_seccomp_program(&prog, &make(libc::SYS_openat2, [0; 6])),
            RET_ALLOW,
            "SYS_openat2 must be allowed by airgap probe profile"
        );
        assert_eq!(
            eval_net_seccomp_program(&prog, &make(libc::SYS_openat, [0; 6])),
            RET_ALLOW
        );
        assert_eq!(
            eval_net_seccomp_program(&prog, &make(libc::SYS_open, [0; 6])),
            RET_ALLOW
        );
        assert_eq!(
            eval_net_seccomp_program(
                &prog,
                &make(libc::SYS_socket, [libc::AF_INET as u64, 0, 0, 0, 0, 0])
            ),
            RET_EPERM
        );
        assert_eq!(
            eval_net_seccomp_program(
                &prog,
                &make(libc::SYS_socket, [libc::AF_INET6 as u64, 0, 0, 0, 0, 0])
            ),
            RET_EPERM
        );
        assert_eq!(
            eval_net_seccomp_program(
                &prog,
                &make(libc::SYS_socket, [libc::AF_UNIX as u64, 0, 0, 0, 0, 0])
            ),
            RET_ALLOW
        );
        for nr in [
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
        ] {
            assert_eq!(
                eval_net_seccomp_program(&prog, &make(nr, [0; 6])),
                RET_EPERM,
                "io_uring nr {nr} must be denied"
            );
        }
        // x32 ABI bit and wrong architecture fail closed.
        assert_eq!(
            eval_net_seccomp_program(
                &prog,
                &make(
                    ((libc::SYS_openat2 as u32) | X32_SYSCALL_BIT) as i64,
                    [0; 6]
                )
            ),
            RET_EPERM
        );
        assert_eq!(
            eval_net_seccomp_program(
                &prog,
                &NetSeccompEvalInput {
                    arch: 0xdead_beef,
                    nr: libc::SYS_openat2 as u32,
                    args: [0; 6],
                }
            ),
            RET_EPERM
        );
    }
}
