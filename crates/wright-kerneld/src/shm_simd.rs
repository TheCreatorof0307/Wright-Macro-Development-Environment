use std::ffi::CString;
use std::fmt;
use std::os::fd::RawFd;
use std::ptr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const SHM_ARENA_BYTES: usize = 4 * 1024 * 1024;
pub const SHM_MAGIC: u64 = 0x5752_4947_4854_5348; // "WRIGHTSH"
pub const SHM_VERSION: u32 = 2;
pub const SHM_REQ_OFFSET: usize = 4096;
pub const SHM_RESP_OFFSET: usize = 2 * 1024 * 1024;
pub const SHM_SLOT_HEADER_BYTES: usize = 64;
pub const SHM_SLOT_PAYLOAD_CAP: usize = SHM_RESP_OFFSET - SHM_REQ_OFFSET - SHM_SLOT_HEADER_BYTES;
pub const HYBRID_SPIN_ITERS: u32 = 1000;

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
    pub _pad: [u8; 24],
}

const _: () = assert!(std::mem::size_of::<ShmGlobalHeader>() == 64);
const _: () = assert!(std::mem::size_of::<ShmSlotHeader>() == 64);

#[derive(Debug)]
pub enum ShmError {
    Io(std::io::Error),
    InvalidName,
    InvalidLayout,
    PayloadTooLarge(usize),
    CrcMismatch { expected: u32, actual: u32 },
}

impl fmt::Display for ShmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "SHM I/O error: {e}"),
            Self::InvalidName => write!(f, "invalid POSIX SHM name"),
            Self::InvalidLayout => write!(f, "invalid SHM header magic/version"),
            Self::PayloadTooLarge(n) => write!(f, "SHM payload too large: {n}"),
            Self::CrcMismatch { expected, actual } => {
                write!(f, "SHM_CRC32C_MISMATCH: expected=0x{expected:08x}, actual=0x{actual:08x}")
            }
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

/// Owns a `0600` POSIX shared-memory arena (`shm_open` + `ftruncate` + `mmap`).
pub struct ShmArena {
    name: String,
    fd: RawFd,
    ptr: *mut u8,
    len: usize,
    owner: bool,
    ring_epoch: AtomicU64,
    shm_crc32c_errors: AtomicU64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SlotWait {
    Ready(u64),
    Reset(u64),
    Shutdown,
}

// SAFETY: Access across threads/processes is synchronized through atomic `ShmSlotHeader`
// Acquire/Release sequence counters and Linux `SYS_futex` operations.
unsafe impl Send for ShmArena {}
unsafe impl Sync for ShmArena {}

impl ShmArena {
    pub fn create_server(name: &str) -> Result<Self, ShmError> {
        let cname = CString::new(name).map_err(|_| ShmError::InvalidName)?;
        // SAFETY: POSIX shm setup with strict `0600` mode, sized to `SHM_ARENA_BYTES`.
        unsafe {
            let _ = libc::shm_unlink(cname.as_ptr());
            let fd = libc::shm_open(
                cname.as_ptr(),
                libc::O_CREAT | libc::O_RDWR | libc::O_EXCL,
                0o600,
            );
            if fd < 0 {
                return Err(ShmError::Io(std::io::Error::last_os_error()));
            }
            if libc::fchmod(fd, 0o600) != 0 {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                let _ = libc::shm_unlink(cname.as_ptr());
                return Err(ShmError::Io(err));
            }
            if libc::ftruncate(fd, SHM_ARENA_BYTES as libc::off_t) != 0 {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                let _ = libc::shm_unlink(cname.as_ptr());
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
                let _ = libc::shm_unlink(cname.as_ptr());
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

            Ok(Self {
                name: name.to_string(),
                fd,
                ptr: mapped.cast::<u8>(),
                len: SHM_ARENA_BYTES,
                owner: true,
                ring_epoch: AtomicU64::new(1),
                shm_crc32c_errors: AtomicU64::new(0),
            })
        }
    }

    pub fn open_client(name: &str) -> Result<Self, ShmError> {
        let cname = CString::new(name).map_err(|_| ShmError::InvalidName)?;
        // SAFETY: Opens existing POSIX SHM segment and validates magic/version header.
        unsafe {
            let fd = libc::shm_open(cname.as_ptr(), libc::O_RDWR, 0o600);
            if fd < 0 {
                return Err(ShmError::Io(std::io::Error::last_os_error()));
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
            if hdr.magic != SHM_MAGIC || hdr.version != SHM_VERSION {
                libc::munmap(mapped, SHM_ARENA_BYTES);
                libc::close(fd);
                return Err(ShmError::InvalidLayout);
            }
            Ok(Self {
                name: name.to_string(),
                fd,
                ptr: mapped.cast::<u8>(),
                len: SHM_ARENA_BYTES,
                owner: false,
                ring_epoch: AtomicU64::new(1),
                shm_crc32c_errors: AtomicU64::new(0),
            })
        }
    }

    #[inline]
    pub fn name(&self) -> &str {
        &self.name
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
        }

        resp.seq.store(0, Ordering::Release);
        resp.ack_seq.store(0, Ordering::Release);
        // SAFETY: Same as above for response slot.
        unsafe {
            let rp = ptr::addr_of!(*resp) as *mut ShmSlotHeader;
            (*rp).payload_len = 0;
            (*rp).kernel_ns = 0;
            (*rp).payload_crc32c = 0;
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
        self.write_resp_payload(payload)?;
        let crc = crate::integrity::crc32c_hw(payload);
        let resp = self.resp_slot();
        // SAFETY: Single-producer response slot write synchronized by Release store on `seq`.
        unsafe {
            let p = ptr::addr_of!(*resp) as *mut ShmSlotHeader;
            (*p).payload_len = payload.len() as u32;
            (*p).kernel_ns = kernel_ns;
            (*p).payload_crc32c = crc;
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
        let req = self.req_slot();
        // SAFETY: Single-producer request slot write synchronized by Release store on `seq`.
        unsafe {
            let p = ptr::addr_of!(*req) as *mut ShmSlotHeader;
            (*p).payload_len = req_payload.len() as u32;
            (*p).payload_crc32c = req_crc;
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
        // SAFETY: `self.ptr` and `self.fd` were validly opened in `create_server`/`open_client`.
        unsafe {
            if !self.ptr.is_null() {
                libc::munmap(self.ptr.cast::<libc::c_void>(), self.len);
            }
            if self.fd >= 0 {
                libc::close(self.fd);
            }
            if self.owner
                && let Ok(cname) = CString::new(self.name.as_bytes())
            {
                let _ = libc::shm_unlink(cname.as_ptr());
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
