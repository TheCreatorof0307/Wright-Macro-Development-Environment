use std::collections::HashMap;
use std::ffi::CString;
use std::fmt;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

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

pub const SHM_ARENA_BYTES: usize = 4 * 1024 * 1024;
pub const SHM_MAGIC: u64 = 0x5752_4947_4854_5348; // "WRIGHTSH"
pub const SHM_VERSION: u32 = 2;
pub const SHM_REQ_OFFSET: usize = 4096;
pub const SHM_RESP_OFFSET: usize = 2 * 1024 * 1024;
pub const SHM_SLOT_HEADER_BYTES: usize = 64;
pub const SHM_SLOT_PAYLOAD_CAP: usize = SHM_RESP_OFFSET - SHM_REQ_OFFSET - SHM_SLOT_HEADER_BYTES;
pub const HYBRID_SPIN_ITERS: u32 = 1000;
pub const SHM_MAC_DOMAIN: &[u8; 16] = b"WRIGHT-SHM-MAC3\0";
pub const SHM_MAC_DIR_REQ: u8 = 0x01;
pub const SHM_MAC_DIR_RESP: u8 = 0x02;
pub const SHM_REQUIRED_SEALS: libc::c_int =
    libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;

#[repr(C, align(64))]
pub struct ShmGlobalHeader {
    pub magic: u64,
    pub version: u32,
    pub slot_payload_cap: u32,
    pub req_offset: u32,
    pub resp_offset: u32,
    pub shutdown_flag: AtomicU32,
    pub _pad: [u8; 36],
}

#[repr(C, align(64))]
pub struct ShmSlotHeader {
    pub seq: AtomicU64,
    pub ack_seq: AtomicU64,
    pub futex_word: AtomicU32,
    pub payload_len: u32,
    pub kernel_ns: u64,
    pub waiters: AtomicU32,
    pub payload_crc32c: u32,
    pub frame_mac: [u8; 24],
}

const _: () = assert!(std::mem::size_of::<ShmGlobalHeader>() == 64);
const _: () = assert!(std::mem::size_of::<ShmSlotHeader>() == 64);
const _: () = assert!(std::mem::offset_of!(ShmSlotHeader, frame_mac) == 40);

/// Compute the 192-bit keyed BLAKE3 frame MAC over one canonical SHM frame.
/// Wire-identical to the C++ implementation in `ui/src/kernel_client.cpp`.
pub fn compute_shm_frame_mac(
    key: &[u8; 32],
    dir: u8,
    seq: u64,
    payload_len: u32,
    kernel_ns: u64,
    payload_crc32c: u32,
    payload: &[u8],
) -> [u8; 24] {
    let mut hdr = [0u8; 25];
    hdr[0] = dir;
    hdr[1..9].copy_from_slice(&seq.to_le_bytes());
    hdr[9..13].copy_from_slice(&payload_len.to_le_bytes());
    hdr[13..21].copy_from_slice(&kernel_ns.to_le_bytes());
    hdr[21..25].copy_from_slice(&payload_crc32c.to_le_bytes());

    let parts: [*const u8; 3] = [
        SHM_MAC_DOMAIN.as_ptr(),
        hdr.as_ptr(),
        if payload.is_empty() {
            ptr::null()
        } else {
            payload.as_ptr()
        },
    ];
    let lens: [usize; 3] = [SHM_MAC_DOMAIN.len(), hdr.len(), payload.len()];
    let mut out = [0u8; 24];
    // SAFETY: `key` is 32 bytes, `parts`/`lens` have 3 valid entries, `out` is 24 bytes.
    unsafe {
        wright_blake3_keyed_hash_parts(
            key.as_ptr(),
            parts.as_ptr(),
            lens.as_ptr(),
            3,
            out.as_mut_ptr(),
            out.len(),
        );
    }
    out
}

/// Constant-time 24-byte MAC comparison.
#[inline]
pub fn ct_eq_24(a: &[u8; 24], b: &[u8; 24]) -> bool {
    let mut diff = 0u8;
    for i in 0..24 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

pub fn generate_shm_mac_key() -> Result<[u8; 32], ShmError> {
    let mut key = [0u8; 32];
    let mut f = std::fs::File::open("/dev/urandom").map_err(ShmError::Io)?;
    f.read_exact(&mut key).map_err(ShmError::Io)?;
    Ok(key)
}

pub fn shm_mac_key_to_hex(key: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in key {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn parse_shm_mac_key_hex(hex: &str) -> Option<[u8; 32]> {
    let b = hex.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = (b[2 * i] as char).to_digit(16)? as u8;
        let lo = (b[2 * i + 1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[derive(Debug)]
pub enum ShmError {
    Io(std::io::Error),
    InvalidName,
    InvalidLayout,
    InvalidSeals(i32),
    InvalidOwnership,
    PayloadTooLarge(usize),
    CrcMismatch { expected: u32, actual: u32 },
    MacMismatch,
}

impl fmt::Display for ShmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "SHM I/O error: {e}"),
            Self::InvalidName => write!(f, "invalid POSIX SHM name"),
            Self::InvalidLayout => write!(f, "invalid SHM header magic/version"),
            Self::InvalidSeals(s) => write!(f, "invalid memfd seals: 0x{s:x}"),
            Self::InvalidOwnership => write!(f, "memfd uid mismatch or missing FD_CLOEXEC"),
            Self::PayloadTooLarge(n) => write!(f, "SHM payload too large: {n}"),
            Self::CrcMismatch { expected, actual } => {
                write!(f, "SHM_CRC32C_MISMATCH: expected=0x{expected:08x}, actual=0x{actual:08x}")
            }
            Self::MacMismatch => write!(f, "SHM_MAC_MISMATCH: keyed BLAKE3 frame MAC verification failed"),
        }
    }
}

impl std::error::Error for ShmError {}

pub fn default_shm_name() -> String {
    // SAFETY: `geteuid()` is always safe to call.
    let uid = unsafe { libc::geteuid() };
    format!("/wright-sde-shm-{uid}")
}

#[inline]
pub fn cpu_pause() {
    #[cfg(target_arch = "x86_64")]
    core::arch::x86_64::_mm_pause();
    #[cfg(not(target_arch = "x86_64"))]
    std::hint::spin_loop();
}

#[inline]
pub fn futex_wait(word: &AtomicU32, expected: u32) {
    // SAFETY: `word` points to a valid 32-bit aligned atomic in mapped memory.
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            word as *const AtomicU32 as *const u32,
            libc::FUTEX_WAIT,
            expected,
            ptr::null::<libc::timespec>(),
            ptr::null::<u32>(),
            0u32,
        );
    }
}

#[inline]
pub fn futex_wake(word: &AtomicU32, count: i32) {
    // SAFETY: `word` points to a valid 32-bit aligned atomic in mapped memory.
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            word as *const AtomicU32 as *const u32,
            libc::FUTEX_WAKE,
            count,
            ptr::null::<libc::timespec>(),
            ptr::null::<u32>(),
            0u32,
        );
    }
}

/// Owns a shared-memory ring arena backed by an anonymous, size-sealed Linux `memfd`
/// (`MFD_CLOEXEC | MFD_ALLOW_SEALING` sealed with `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`)
/// authenticated with a 192-bit keyed BLAKE3 frame MAC. No filesystem-visible segment is ever
/// created; descriptors are handed to clients exclusively over `SCM_RIGHTS` on the
/// already-authenticated `0600` UDS connection.
///
/// `open_client` resolves only arenas created by the *same process* through a process-local
/// registry (used by in-process tests and same-process tooling). A same-UID peer process can
/// never resolve a label: there is no `/dev/shm` object to open.
pub struct ShmArena {
    name: String,
    fd: RawFd,
    ptr: *mut u8,
    len: usize,
    owner: bool,
    is_memfd: bool,
    mac_key: Arc<Mutex<Option<[u8; 32]>>>,
    registry_generation: Option<u64>,
    ring_epoch: AtomicU64,
    shm_crc32c_errors: AtomicU64,
    shm_mac_errors: AtomicU64,
    slot_io_lock: Mutex<()>,
}

struct RegistryEntry {
    fd: OwnedFd,
    mac_key: Arc<Mutex<Option<[u8; 32]>>>,
    generation: u64,
}

static SHM_REGISTRY: LazyLock<Mutex<HashMap<String, RegistryEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static SHM_REGISTRY_GENERATION: AtomicU64 = AtomicU64::new(1);

fn registry_insert(name: &str, fd: RawFd, mac_key: &Arc<Mutex<Option<[u8; 32]>>>) -> Option<u64> {
    // SAFETY: `fd` is owned and open for the caller's lifetime; the duplicate is independent.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return None;
    }
    // SAFETY: `dup` is a fresh valid descriptor owned by the registry from here on.
    let owned = unsafe { OwnedFd::from_raw_fd(dup) };
    let generation = SHM_REGISTRY_GENERATION.fetch_add(1, Ordering::Relaxed);
    let mut reg = SHM_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    reg.insert(
        name.to_string(),
        RegistryEntry {
            fd: owned,
            mac_key: Arc::clone(mac_key),
            generation,
        },
    );
    Some(generation)
}

fn registry_remove(name: &str, generation: u64) {
    let mut reg = SHM_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    if reg.get(name).is_some_and(|e| e.generation == generation) {
        reg.remove(name);
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SlotWait {
    Ready(u64),
    Reset(u64),
    Shutdown,
}

// SAFETY: `ShmArena` serializes in-process non-atomic slot header/payload mutations and ring
// resets through `self.slot_io_lock`, while cross-process handoff uses Acquire/Release atomic
// sequence counters and Linux `SYS_futex`.
unsafe impl Send for ShmArena {}
unsafe impl Sync for ShmArena {}

impl ShmArena {
    /// Create an anonymous, size-sealed Linux `memfd` arena under `label`.
    ///
    /// `MFD_CLOEXEC | MFD_ALLOW_SEALING` -> `ftruncate(SHM_ARENA_BYTES)` -> `mmap` -> init header
    /// -> `F_ADD_SEALS(F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)` (`F_SEAL_WRITE` is deliberately
    /// never added: the ring must stay writable). Zero `/dev/shm` entry is created; the descriptor
    /// travels to clients only via `SCM_RIGHTS`.
    fn create_memfd(label: &str, mac_key: Option<[u8; 32]>) -> Result<Self, ShmError> {
        let safe_label = if label.is_empty() { "wright-shm" } else { label };
        let clabel = CString::new(safe_label).map_err(|_| ShmError::InvalidName)?;
        // SAFETY: `memfd_create` + `ftruncate` + `mmap` + `F_ADD_SEALS` follow Linux memfd invariants.
        unsafe {
            let fd = libc::memfd_create(
                clabel.as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            );
            if fd < 0 {
                return Err(ShmError::Io(std::io::Error::last_os_error()));
            }
            if libc::ftruncate(fd, SHM_ARENA_BYTES as libc::off_t) != 0 {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(ShmError::Io(err));
            }
            let mapped = libc::mmap(
                ptr::null_mut(),
                SHM_ARENA_BYTES,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            );
            if mapped == libc::MAP_FAILED {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(ShmError::Io(err));
            }
            ptr::write_bytes(mapped.cast::<u8>(), 0, SHM_ARENA_BYTES);
            let hdr = mapped.cast::<ShmGlobalHeader>();
            (*hdr).magic = SHM_MAGIC;
            (*hdr).version = SHM_VERSION;
            (*hdr).slot_payload_cap = SHM_SLOT_PAYLOAD_CAP as u32;
            (*hdr).req_offset = SHM_REQ_OFFSET as u32;
            (*hdr).resp_offset = SHM_RESP_OFFSET as u32;
            (*hdr).shutdown_flag.store(0, Ordering::Release);

            // Seal size + seals immutably (NOT F_SEAL_WRITE so the ring remains writable).
            if libc::fcntl(fd, libc::F_ADD_SEALS, SHM_REQUIRED_SEALS) != 0 {
                let err = std::io::Error::last_os_error();
                libc::munmap(mapped, SHM_ARENA_BYTES);
                libc::close(fd);
                return Err(ShmError::Io(err));
            }
            let seals = libc::fcntl(fd, libc::F_GET_SEALS);
            if seals < 0 || (seals & SHM_REQUIRED_SEALS) != SHM_REQUIRED_SEALS {
                libc::munmap(mapped, SHM_ARENA_BYTES);
                libc::close(fd);
                return Err(ShmError::InvalidSeals(seals));
            }

            let mac_key = Arc::new(Mutex::new(mac_key));
            let registry_generation = registry_insert(safe_label, fd, &mac_key);
            Ok(Self {
                name: label.to_string(),
                fd,
                ptr: mapped.cast::<u8>(),
                len: SHM_ARENA_BYTES,
                owner: true,
                is_memfd: true,
                mac_key,
                registry_generation,
                ring_epoch: AtomicU64::new(1),
                shm_crc32c_errors: AtomicU64::new(0),
                shm_mac_errors: AtomicU64::new(0),
                slot_io_lock: Mutex::new(()),
            })
        }
    }

    pub fn create_server(name: &str) -> Result<Self, ShmError> {
        Self::create_memfd(name, None)
    }

    /// Create an anonymous, size-sealed Linux `memfd` SHM arena (`MFD_CLOEXEC | MFD_ALLOW_SEALING`
    /// -> `ftruncate` -> `mmap` -> init header -> `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`)
    /// bound to a 256-bit per-session keyed BLAKE3 MAC key. Zero `/dev/shm` entry is created.
    pub fn create_sealed_memfd(label: &str, mac_key: [u8; 32]) -> Result<Self, ShmError> {
        Self::create_memfd(label, Some(mac_key))
    }

    /// Attach as a client to an `SCM_RIGHTS`-received sealed `memfd` descriptor.
    /// Takes ownership of `fd` (closes on any error). Enforces `FD_CLOEXEC`, UID parity,
    /// exact size `SHM_ARENA_BYTES`, required seals (`F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_SEAL`),
    /// and `ShmGlobalHeader` geometry before returning.
    pub fn open_sealed_memfd_client(fd: RawFd, mac_key: [u8; 32]) -> Result<Self, ShmError> {
        if fd < 0 {
            return Err(ShmError::InvalidLayout);
        }
        // SAFETY: Validates descriptor flags, ownership, size, seals, and mapped header.
        unsafe {
            let fd_flags = libc::fcntl(fd, libc::F_GETFD);
            if fd_flags < 0 || (fd_flags & libc::FD_CLOEXEC) == 0 {
                libc::close(fd);
                return Err(ShmError::InvalidOwnership);
            }
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstat(fd, &mut st) != 0 {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(ShmError::Io(err));
            }
            if st.st_uid != libc::geteuid() {
                libc::close(fd);
                return Err(ShmError::InvalidOwnership);
            }
            if st.st_size != (SHM_ARENA_BYTES as libc::off_t) {
                libc::close(fd);
                return Err(ShmError::InvalidLayout);
            }
            let seals = libc::fcntl(fd, libc::F_GET_SEALS);
            if seals < 0 || (seals & SHM_REQUIRED_SEALS) != SHM_REQUIRED_SEALS {
                libc::close(fd);
                return Err(ShmError::InvalidSeals(seals));
            }
            let mapped = libc::mmap(
                ptr::null_mut(),
                SHM_ARENA_BYTES,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            );
            if mapped == libc::MAP_FAILED {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(ShmError::Io(err));
            }
            let hdr = &*mapped.cast::<ShmGlobalHeader>();
            if hdr.magic != SHM_MAGIC
                || hdr.version != SHM_VERSION
                || hdr.slot_payload_cap != SHM_SLOT_PAYLOAD_CAP as u32
                || hdr.req_offset != SHM_REQ_OFFSET as u32
                || hdr.resp_offset != SHM_RESP_OFFSET as u32
            {
                libc::munmap(mapped, SHM_ARENA_BYTES);
                libc::close(fd);
                return Err(ShmError::InvalidLayout);
            }
            Ok(Self {
                name: String::new(),
                fd,
                ptr: mapped.cast::<u8>(),
                len: SHM_ARENA_BYTES,
                owner: false,
                is_memfd: true,
                mac_key: Arc::new(Mutex::new(Some(mac_key))),
                registry_generation: None,
                ring_epoch: AtomicU64::new(1),
                shm_crc32c_errors: AtomicU64::new(0),
                shm_mac_errors: AtomicU64::new(0),
                slot_io_lock: std::sync::Mutex::new(()),
            })
        }
    }

    /// Resolve a same-process arena label through the process-local memfd registry.
    ///
    /// There is no filesystem fallback: a caller in another process (even with the same UID)
    /// receives `ENOENT`, because sealed anonymous `memfd` arenas have no name to open.
    /// The returned arena shares the creator's MAC-key state.
    pub fn open_client(name: &str) -> Result<Self, ShmError> {
        let (dup, mac_key) = {
            let reg = SHM_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            match reg.get(name) {
                // SAFETY: `entry.fd` is owned and open while the registry lock is held.
                Some(entry) => {
                    let dup = unsafe { libc::fcntl(entry.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
                    if dup < 0 {
                        return Err(ShmError::Io(std::io::Error::last_os_error()));
                    }
                    (dup, Arc::clone(&entry.mac_key))
                }
                None => {
                    return Err(ShmError::Io(std::io::Error::from_raw_os_error(libc::ENOENT)));
                }
            }
        };
        // SAFETY: `dup` is a fresh descriptor owned by this arena; size/seals/header are validated.
        unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstat(dup, &mut st) != 0 || st.st_size != (SHM_ARENA_BYTES as libc::off_t) {
                libc::close(dup);
                return Err(ShmError::InvalidLayout);
            }
            let seals = libc::fcntl(dup, libc::F_GET_SEALS);
            if seals < 0 || (seals & SHM_REQUIRED_SEALS) != SHM_REQUIRED_SEALS {
                libc::close(dup);
                return Err(ShmError::InvalidSeals(seals));
            }
            let mapped = libc::mmap(
                ptr::null_mut(),
                SHM_ARENA_BYTES,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                dup,
                0,
            );
            if mapped == libc::MAP_FAILED {
                let err = std::io::Error::last_os_error();
                libc::close(dup);
                return Err(ShmError::Io(err));
            }
            let hdr = &*mapped.cast::<ShmGlobalHeader>();
            if hdr.magic != SHM_MAGIC
                || hdr.version != SHM_VERSION
                || hdr.slot_payload_cap != SHM_SLOT_PAYLOAD_CAP as u32
                || hdr.req_offset != SHM_REQ_OFFSET as u32
                || hdr.resp_offset != SHM_RESP_OFFSET as u32
            {
                libc::munmap(mapped, SHM_ARENA_BYTES);
                libc::close(dup);
                return Err(ShmError::InvalidLayout);
            }
            Ok(Self {
                name: name.to_string(),
                fd: dup,
                ptr: mapped.cast::<u8>(),
                len: SHM_ARENA_BYTES,
                owner: false,
                is_memfd: true,
                mac_key,
                registry_generation: None,
                ring_epoch: AtomicU64::new(1),
                shm_crc32c_errors: AtomicU64::new(0),
                shm_mac_errors: AtomicU64::new(0),
                slot_io_lock: Mutex::new(()),
            })
        }
    }

    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[inline]
    pub fn is_memfd(&self) -> bool {
        self.is_memfd
    }

    #[inline]
    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }

    /// Duplicate the underlying arena descriptor with `FD_CLOEXEC` for `SCM_RIGHTS` handoff.
    pub fn dup_fd_cloexec(&self) -> Result<OwnedFd, ShmError> {
        // SAFETY: `self.fd` is owned and open for the lifetime of `self`.
        let dup = unsafe { libc::fcntl(self.fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(ShmError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: `dup` is a freshly duplicated valid file descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(dup) })
    }

    #[inline]
    pub fn mac_key(&self) -> Option<[u8; 32]> {
        *self.mac_key.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Rotate the active MAC key (used on global SHM lease acquire/release to cryptographically
    /// invalidate prior lease holders even if they retain an `mmap`).
    pub fn set_mac_key(&self, key: Option<[u8; 32]>) {
        let mut guard = self.mac_key.lock().unwrap_or_else(|e| e.into_inner());
        *guard = key;
    }

    #[inline]
    pub fn mac_errors(&self) -> u64 {
        self.shm_mac_errors.load(Ordering::Acquire)
    }

    #[inline]
    pub fn record_mac_error(&self) -> u64 {
        self.shm_mac_errors.fetch_add(1, Ordering::AcqRel) + 1
    }

    #[inline]
    pub fn header(&self) -> &ShmGlobalHeader {
        // SAFETY: `self.ptr` is 4 MiB aligned and initialized with `ShmGlobalHeader`.
        unsafe { &*self.ptr.cast::<ShmGlobalHeader>() }
    }

    #[inline]
    pub fn req_slot(&self) -> &ShmSlotHeader {
        // SAFETY: `SHM_REQ_OFFSET` is 64-byte aligned within the 4 MiB arena.
        unsafe { &*self.ptr.add(SHM_REQ_OFFSET).cast::<ShmSlotHeader>() }
    }

    #[inline]
    pub fn resp_slot(&self) -> &ShmSlotHeader {
        // SAFETY: `SHM_RESP_OFFSET` is 64-byte aligned within the 4 MiB arena.
        unsafe { &*self.ptr.add(SHM_RESP_OFFSET).cast::<ShmSlotHeader>() }
    }

    #[inline]
    pub fn req_payload(&self, len: usize) -> &[u8] {
        let clamped = len.min(SHM_SLOT_PAYLOAD_CAP);
        // SAFETY: Payload region lies strictly inside `[SHM_REQ_OFFSET + 64 .. SHM_RESP_OFFSET)`.
        unsafe {
            std::slice::from_raw_parts(self.ptr.add(SHM_REQ_OFFSET + SHM_SLOT_HEADER_BYTES), clamped)
        }
    }

    #[inline]
    pub fn write_req_payload(&self, data: &[u8]) -> Result<(), ShmError> {
        if data.len() > SHM_SLOT_PAYLOAD_CAP {
            return Err(ShmError::PayloadTooLarge(data.len()));
        }
        // SAFETY: Bounds checked above; destination lies inside request slot payload.
        unsafe {
            let dst = self.ptr.add(SHM_REQ_OFFSET + SHM_SLOT_HEADER_BYTES);
            ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
        }
        Ok(())
    }

    #[inline]
    pub fn resp_payload(&self, len: usize) -> &[u8] {
        let clamped = len.min(SHM_SLOT_PAYLOAD_CAP);
        // SAFETY: Payload region lies strictly inside `[SHM_RESP_OFFSET + 64 .. SHM_ARENA_BYTES)`.
        unsafe {
            std::slice::from_raw_parts(
                self.ptr.add(SHM_RESP_OFFSET + SHM_SLOT_HEADER_BYTES),
                clamped,
            )
        }
    }

    #[inline]
    pub fn write_resp_payload(&self, data: &[u8]) -> Result<(), ShmError> {
        if data.len() > SHM_SLOT_PAYLOAD_CAP {
            return Err(ShmError::PayloadTooLarge(data.len()));
        }
        // SAFETY: Bounds checked above; destination lies inside response slot payload.
        unsafe {
            let dst = self.ptr.add(SHM_RESP_OFFSET + SHM_SLOT_HEADER_BYTES);
            ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
        }
        Ok(())
    }

    #[inline]
    pub fn ring_epoch(&self) -> u64 {
        self.ring_epoch.load(Ordering::Acquire)
    }

    #[inline]
    pub fn crc32c_errors(&self) -> u64 {
        self.shm_crc32c_errors.load(Ordering::Acquire)
    }

    #[inline]
    pub fn record_crc32c_error(&self) -> u64 {
        self.shm_crc32c_errors.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Resets request/response ring sequence numbers & lengths cleanly after client disconnect/crash.
    pub fn reset_ring(&self) {
        let _io_guard = self.slot_io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let req = self.req_slot();
        let resp = self.resp_slot();

        req.seq.store(0, Ordering::Release);
        req.ack_seq.store(0, Ordering::Release);
        // SAFETY: Exclusive ring reset while no valid active client holds the SHM lease.
        unsafe {
            let rp = ptr::addr_of!(*req) as *mut ShmSlotHeader;
            (*rp).payload_len = 0;
            (*rp).kernel_ns = 0;
            (*rp).payload_crc32c = 0;
            (*rp).frame_mac = [0u8; 24];
        }

        resp.seq.store(0, Ordering::Release);
        resp.ack_seq.store(0, Ordering::Release);
        // SAFETY: Same as above for response slot.
        unsafe {
            let rp = ptr::addr_of!(*resp) as *mut ShmSlotHeader;
            (*rp).payload_len = 0;
            (*rp).kernel_ns = 0;
            (*rp).payload_crc32c = 0;
            (*rp).frame_mac = [0u8; 24];
        }
        resp.futex_word.fetch_add(1, Ordering::Release);

        self.ring_epoch.fetch_add(1, Ordering::SeqCst);
        req.futex_word.fetch_add(1, Ordering::SeqCst);
        futex_wake(&req.futex_word, i32::MAX);
        futex_wake(&resp.futex_word, i32::MAX);
    }

    /// Waits on `slot.seq >= expected` or a ring reset/shutdown event.
    pub fn wait_slot_epoch(&self, slot: &ShmSlotHeader, expected_seq: u64, seen_epoch: u64) -> SlotWait {
        let hdr = self.header();
        for _ in 0..HYBRID_SPIN_ITERS {
            let ep = self.ring_epoch.load(Ordering::Acquire);
            if ep != seen_epoch {
                return SlotWait::Reset(ep);
            }
            let cur = slot.seq.load(Ordering::Acquire);
            if cur >= expected_seq {
                return SlotWait::Ready(cur);
            }
            if hdr.shutdown_flag.load(Ordering::Acquire) != 0 {
                return SlotWait::Shutdown;
            }
            cpu_pause();
        }
        loop {
            let ep = self.ring_epoch.load(Ordering::Acquire);
            if ep != seen_epoch {
                slot.waiters.store(0, Ordering::Release);
                return SlotWait::Reset(ep);
            }
            let cur = slot.seq.load(Ordering::Acquire);
            if cur >= expected_seq {
                slot.waiters.store(0, Ordering::Release);
                return SlotWait::Ready(cur);
            }
            if hdr.shutdown_flag.load(Ordering::Acquire) != 0 {
                slot.waiters.store(0, Ordering::Release);
                return SlotWait::Shutdown;
            }
            slot.waiters.store(1, Ordering::SeqCst);
            let fw = slot.futex_word.load(Ordering::SeqCst);
            let ep2 = self.ring_epoch.load(Ordering::Acquire);
            if ep2 != seen_epoch {
                slot.waiters.store(0, Ordering::Release);
                return SlotWait::Reset(ep2);
            }
            let cur2 = slot.seq.load(Ordering::Acquire);
            if cur2 >= expected_seq {
                slot.waiters.store(0, Ordering::Release);
                return SlotWait::Ready(cur2);
            }
            if hdr.shutdown_flag.load(Ordering::Acquire) != 0 {
                slot.waiters.store(0, Ordering::Release);
                return SlotWait::Shutdown;
            }
            futex_wait(&slot.futex_word, fw);
            slot.waiters.store(0, Ordering::Release);
        }
    }

    /// Waits on `slot.seq >= expected` using 1,000 `_mm_pause()` spins before futex sleep.
    pub fn wait_slot(&self, slot: &ShmSlotHeader, expected_seq: u64) -> Option<u64> {
        let ep = self.ring_epoch();
        match self.wait_slot_epoch(slot, expected_seq, ep) {
            SlotWait::Ready(s) => Some(s),
            SlotWait::Reset(_) | SlotWait::Shutdown => None,
        }
    }

    pub fn publish_resp(&self, seq: u64, payload: &[u8], kernel_ns: u64) -> Result<(), ShmError> {
        let _io_guard = self.slot_io_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.publish_resp_locked(seq, payload, kernel_ns)
    }

    /// Atomically verifies `ring_epoch == expected_epoch` under `slot_io_lock` before publishing
    /// a response, eliminating the disconnect/reset race between worker completion and `reset_ring`.
    pub fn publish_resp_if_epoch(
        &self,
        expected_epoch: u64,
        seq: u64,
        payload: &[u8],
        kernel_ns: u64,
    ) -> Result<bool, ShmError> {
        let _io_guard = self.slot_io_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.ring_epoch.load(Ordering::Acquire) != expected_epoch {
            return Ok(false);
        }
        self.publish_resp_locked(seq, payload, kernel_ns)?;
        Ok(true)
    }

    fn publish_resp_locked(&self, seq: u64, payload: &[u8], kernel_ns: u64) -> Result<(), ShmError> {
        self.write_resp_payload(payload)?;
        let crc = crate::integrity::crc32c_hw(payload);
        let mac = match self.mac_key() {
            Some(key) => compute_shm_frame_mac(
                &key,
                SHM_MAC_DIR_RESP,
                seq,
                payload.len() as u32,
                kernel_ns,
                crc,
                payload,
            ),
            None => [0u8; 24],
        };
        let resp = self.resp_slot();
        // SAFETY: Serialized by `slot_io_lock`; response slot write synchronized by Release store on `seq`.
        unsafe {
            let p = ptr::addr_of!(*resp) as *mut ShmSlotHeader;
            (*p).payload_len = payload.len() as u32;
            (*p).kernel_ns = kernel_ns;
            (*p).payload_crc32c = crc;
            (*p).frame_mac = mac;
        }
        resp.futex_word.store(seq as u32, Ordering::Release);
        resp.seq.store(seq, Ordering::SeqCst);
        if resp.waiters.load(Ordering::SeqCst) != 0 {
            futex_wake(&resp.futex_word, 1);
        }
        Ok(())
    }

    pub fn client_call(
        &self,
        seq: u64,
        req_payload: &[u8],
    ) -> Result<(Vec<u8>, u64), ShmError> {
        self.write_req_payload(req_payload)?;
        let req_crc = crate::integrity::crc32c_hw(req_payload);
        let req_mac = match self.mac_key() {
            Some(key) => compute_shm_frame_mac(
                &key,
                SHM_MAC_DIR_REQ,
                seq,
                req_payload.len() as u32,
                0,
                req_crc,
                req_payload,
            ),
            None => [0u8; 24],
        };
        let req = self.req_slot();
        // SAFETY: Single-producer request slot write synchronized by Release store on `seq`.
        unsafe {
            let p = ptr::addr_of!(*req) as *mut ShmSlotHeader;
            (*p).payload_len = req_payload.len() as u32;
            (*p).kernel_ns = 0;
            (*p).payload_crc32c = req_crc;
            (*p).frame_mac = req_mac;
        }
        req.futex_word.store(seq as u32, Ordering::Release);
        req.seq.store(seq, Ordering::SeqCst);
        if req.waiters.load(Ordering::SeqCst) != 0 {
            futex_wake(&req.futex_word, 1);
        }

        let resp = self.resp_slot();
        self.wait_slot(resp, seq).ok_or(ShmError::InvalidLayout)?;
        let len = resp.payload_len as usize;
        let kns = resp.kernel_ns;
        let expected_crc = resp.payload_crc32c;
        let expected_mac = resp.frame_mac;
        let out = self.resp_payload(len).to_vec();
        resp.ack_seq.store(seq, Ordering::Release);
        let actual_crc = crate::integrity::crc32c_hw(&out);
        if actual_crc != expected_crc {
            self.record_crc32c_error();
            return Err(ShmError::CrcMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }
        if let Some(key) = self.mac_key() {
            let actual_mac = compute_shm_frame_mac(
                &key,
                SHM_MAC_DIR_RESP,
                seq,
                out.len() as u32,
                kns,
                expected_crc,
                &out,
            );
            if !ct_eq_24(&expected_mac, &actual_mac) {
                self.record_mac_error();
                return Err(ShmError::MacMismatch);
            }
        }
        Ok((out, kns))
    }

    pub fn signal_shutdown(&self) {
        self.header().shutdown_flag.store(1, Ordering::Release);
        let req = self.req_slot();
        req.futex_word.fetch_add(1, Ordering::Release);
        futex_wake(&req.futex_word, i32::MAX);
    }
}

impl Drop for ShmArena {
    fn drop(&mut self) {
        if self.owner
            && let Some(generation) = self.registry_generation
        {
            registry_remove(&self.name, generation);
        }
        // SAFETY: `self.ptr` and `self.fd` are validly mapped/opened for the lifetime of `self`.
        unsafe {
            if !self.ptr.is_null() {
                libc::munmap(self.ptr.cast::<libc::c_void>(), self.len);
            }
            if self.fd >= 0 {
                libc::close(self.fd);
            }
        }
    }
}

/// Indexes all `\n` newline byte offsets using runtime-checked x86_64 AVX2 256-bit SIMD.
pub fn avx2_line_offsets(buf: &[u8]) -> Vec<u32> {
    #[cfg(target_arch = "x86_64")]
    {
        if is_x86_feature_detected!("avx2") {
            // SAFETY: Runtime check above guarantees AVX2 support on this CPU.
            return unsafe { avx2_line_offsets_impl(buf) };
        }
    }
    scalar_line_offsets(buf)
}

pub fn scalar_line_offsets(buf: &[u8]) -> Vec<u32> {
    let mut out = Vec::with_capacity((buf.len() / 48).max(16));
    for (i, &b) in buf.iter().enumerate() {
        if b == b'\n' {
            out.push(i as u32);
        }
    }
    out
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn avx2_line_offsets_impl(buf: &[u8]) -> Vec<u32> {
    use core::arch::x86_64::*;

    let mut out = Vec::with_capacity((buf.len() / 48).max(16));
    let nl = _mm256_set1_epi8(b'\n' as i8);
    let len = buf.len();
    let mut i = 0usize;

    while i + 32 <= len {
        // SAFETY: `i + 32 <= len` ensures unaligned 32-byte load is strictly in-bounds.
        let chunk = unsafe { _mm256_loadu_si256(buf.as_ptr().add(i).cast::<__m256i>()) };
        let eq = _mm256_cmpeq_epi8(chunk, nl);
        let mut mask = _mm256_movemask_epi8(eq) as u32;
        while mask != 0 {
            let tz = mask.trailing_zeros() as usize;
            out.push((i + tz) as u32);
            mask &= mask - 1;
        }
        i += 32;
    }

    while i < len {
        if buf[i] == b'\n' {
            out.push(i as u32);
        }
        i += 1;
    }
    out
}

/// Fast subslice search using runtime-checked AVX2 first/last-byte broadcast filter.
pub fn avx2_contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if is_x86_feature_detected!("avx2") && haystack.len() >= 32 {
            // SAFETY: Runtime check above guarantees AVX2 support on this CPU.
            return unsafe { avx2_contains_subslice_impl(haystack, needle) };
        }
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn avx2_contains_subslice_impl(haystack: &[u8], needle: &[u8]) -> bool {
    use core::arch::x86_64::*;

    let n = needle.len();
    let h_len = haystack.len();
    let first = _mm256_set1_epi8(needle[0] as i8);
    let last = _mm256_set1_epi8(needle[n - 1] as i8);

    let limit = h_len - n + 1;
    let mut i = 0usize;
    while i + 32 <= limit {
        // SAFETY: `i + 32 <= h_len - n + 1` guarantees `i + n - 1 + 32 <= h_len`.
        let block_first = unsafe { _mm256_loadu_si256(haystack.as_ptr().add(i).cast::<__m256i>()) };
        let block_last = unsafe {
            _mm256_loadu_si256(haystack.as_ptr().add(i + n - 1).cast::<__m256i>())
        };
        let eq_first = _mm256_cmpeq_epi8(block_first, first);
        let eq_last = _mm256_cmpeq_epi8(block_last, last);
        let mut mask = _mm256_movemask_epi8(_mm256_and_si256(eq_first, eq_last)) as u32;
        while mask != 0 {
            let off = mask.trailing_zeros() as usize;
            let pos = i + off;
            if &haystack[pos..pos + n] == needle {
                return true;
            }
            mask &= mask - 1;
        }
        i += 32;
    }

    while i < limit {
        if &haystack[i..i + n] == needle {
            return true;
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod h11_tests {
    use super::*;

    fn hex24(v: &[u8; 24]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(48);
        for &b in v {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
    }

    fn fixed_key() -> [u8; 32] {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = i as u8;
        }
        k
    }

    /// Cross-language drift guard: this exact hex constant is asserted byte-for-byte by the
    /// C++ self-contained BLAKE3 in `ui/src/kernel_client.cpp` (`wright-ipc-test`).
    #[test]
    fn test_h11_golden_vector_mac24() {
        let payload = b"wright-sde golden shm frame v1";
        let crc = crate::integrity::crc32c_hw(payload);
        assert_eq!(crc, 0xa6bd_ca22);
        let mac = compute_shm_frame_mac(
            &fixed_key(),
            SHM_MAC_DIR_REQ,
            7,
            payload.len() as u32,
            123_456_789,
            crc,
            payload,
        );
        assert_eq!(hex24(&mac), "2a460c8a7cfde79f5ce55e8d5415730ea10badc276a606da");

        let empty = compute_shm_frame_mac(&fixed_key(), SHM_MAC_DIR_RESP, 0, 0, 0, 0, b"");
        assert_eq!(hex24(&empty), "2e1c5304338795e77a8bd02252ab2a379b25b3cf0570a305");
    }

    #[test]
    fn test_h11_memfd_sealed_readonly_by_name_denied() {
        let label = format!("/wright-h11-seg-{}", std::process::id());
        let arena = ShmArena::create_sealed_memfd(&label, fixed_key()).expect("sealed memfd");

        // Required seals present; F_SEAL_WRITE deliberately absent (ring stays writable).
        // SAFETY: `arena.fd` is an open descriptor owned by `arena`.
        let seals = unsafe { libc::fcntl(arena.fd, libc::F_GET_SEALS) };
        assert!(seals >= 0);
        assert_eq!(seals & SHM_REQUIRED_SEALS, SHM_REQUIRED_SEALS);
        assert_eq!(seals & libc::F_SEAL_WRITE, 0, "F_SEAL_WRITE must never be added");
        assert!(arena.is_memfd());

        // The descriptor is an anonymous memfd, not a filesystem-backed shm object.
        let fd_path = format!("/proc/self/fd/{}", arena.fd);
        let target = std::fs::read_link(&fd_path).expect("fd link");
        assert!(
            target.to_string_lossy().starts_with("/memfd:"),
            "expected anonymous memfd, got {target:?}"
        );

        // No /dev/shm entry exists: open-by-name fails even for the same UID.
        let cname = std::ffi::CString::new(label.as_str()).unwrap();
        // SAFETY: plain shm_open probe with O_RDWR on a non-existent object.
        let probe = unsafe { libc::shm_open(cname.as_ptr(), libc::O_RDWR, 0o600) };
        let errno = std::io::Error::last_os_error();
        if probe >= 0 {
            // SAFETY: probe is a valid fd if open succeeded.
            unsafe { libc::close(probe) };
            panic!("named segment unexpectedly openable");
        }
        assert_eq!(errno.raw_os_error(), Some(libc::ENOENT));

        // A same-UID process (simulated by a label the registry never saw) cannot resolve it.
        let denied = ShmArena::open_client("/wright-h11-nonexistent-label");
        assert!(denied.is_err(), "unregistered label must not resolve");
    }

    #[test]
    fn test_h11_tampered_mac_rejected_by_client() {
        let arena = Arc::new(ShmArena::create_sealed_memfd("/wright-h11-tamper", fixed_key()).expect("arena"));
        let server = Arc::clone(&arena);
        let server_thread = std::thread::spawn(move || {
            let req = server.req_slot();
            let mut seen = 1u64;
            loop {
                match server.wait_slot(req, seen) {
                    Some(seq) => {
                        let len = req.payload_len as usize;
                        let payload = server.req_payload(len).to_vec();
                        // The genuine request MAC must verify...
                        let key = server.mac_key().unwrap();
                        let genuine = compute_shm_frame_mac(
                            &key, SHM_MAC_DIR_REQ, seq, len as u32, 0, crate::integrity::crc32c_hw(&payload), &payload,
                        );
                        assert!(ct_eq_24(&req.frame_mac, &genuine));
                        // ...but a MAC over a tampered payload must not.
                        let mut tampered = payload.clone();
                        if let Some(b) = tampered.first_mut() {
                            *b ^= 0x80;
                        }
                        let forged = compute_shm_frame_mac(
                            &key, SHM_MAC_DIR_REQ, seq, len as u32, 0, crate::integrity::crc32c_hw(&payload), &tampered,
                        );
                        assert!(!ct_eq_24(&req.frame_mac, &forged));

                        // Publish a response whose payload is intact but whose MAC is forged.
                        server.write_resp_payload(b"resp").unwrap();
                        let crc = crate::integrity::crc32c_hw(b"resp");
                        let resp = server.resp_slot();
                        // SAFETY: serialized single-writer test; seq is the release fence.
                        unsafe {
                            let p = ptr::addr_of!(*resp) as *mut ShmSlotHeader;
                            (*p).payload_len = 4;
                            (*p).kernel_ns = 0;
                            (*p).payload_crc32c = crc;
                            (*p).frame_mac = [0xAA; 24];
                        }
                        resp.futex_word.store(seq as u32, Ordering::Release);
                        resp.seq.store(seq, Ordering::SeqCst);
                        if resp.waiters.load(Ordering::SeqCst) != 0 {
                            futex_wake(&resp.futex_word, 1);
                        }
                        seen = seq + 1;
                    }
                    None => break,
                }
            }
        });

        let err = arena.client_call(1, b"req").expect_err("forged response MAC must be rejected");
        assert!(matches!(err, ShmError::MacMismatch), "got {err:?}");
        arena.signal_shutdown();
        let _ = server_thread.join();
    }

    #[test]
    fn test_h11_shared_key_state_across_in_process_attach() {
        let label = format!("/wright-h11-share-{}", std::process::id());
        let server = ShmArena::create_server(&label).expect("server");
        let client = ShmArena::open_client(&label).expect("client");
        let key = [0x5Au8; 32];
        server.set_mac_key(Some(key));
        // The in-process client observes key rotations through the shared state.
        assert_eq!(client.mac_key(), Some(key));
        assert!(client.is_memfd() && server.is_memfd());
    }
}
