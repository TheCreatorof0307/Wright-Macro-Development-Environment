//! Bounded K=16 SHM Arena Multiplexer (M21 v2.1.0, H11 sealed-memfd).
//!
//! Upgrades single-lease SHM into `MAX_SHM_SLOTS` isolated per-session rings.
//! Production slots (`allocate_memfd_slot`) are anonymous, size-sealed Linux
//! `memfd`s carrying a per-slot keyed BLAKE3 frame-MAC key; their descriptors
//! travel to clients exclusively via `SCM_RIGHTS` over the authenticated UDS
//! connection. Each slot owns an independent `ShmArena` with its own CRC32C and
//! MAC frame/error telemetry. Closing a slot drops its `ShmArena` (which
//! `munmap`s and closes the descriptor) and frees exactly that slot; all other
//! slots are unaffected. Zero busy-spin idle; no extra threads; no network.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::shm_simd::{SHM_ARENA_BYTES, ShmArena, generate_shm_mac_key};

pub const MAX_SHM_SLOTS: usize = 16;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShmSlotState {
    Free,
    Leased,
    Revoked,
}

impl ShmSlotState {
    pub fn as_str(self) -> &'static str {
        match self {
            ShmSlotState::Free => "FREE",
            ShmSlotState::Leased => "LEASED",
            ShmSlotState::Revoked => "REVOKED",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShmSlotTelemetry {
    pub frames_tx: u64,
    pub frames_rx: u64,
    pub crc_frames_checked: u64,
    pub crc_errors: u64,
    pub mac_errors: u64,
}

pub struct ShmSlot {
    pub slot_id: u16,
    pub state: ShmSlotState,
    pub session_id: Option<String>,
    pub actor_id: Option<String>,
    pub session_token_hash: Option<String>,
    pub bound_session_token: Option<String>,
    pub mac_key: Option<[u8; 32]>,
    pub client_pid: Option<u32>,
    /// Peer credentials captured from `SO_PEERCRED` at the authenticated
    /// `SCM_RIGHTS` descriptor handoff.
    pub peer_pid: Option<u32>,
    pub peer_uid: Option<u32>,
    /// Set once the owning client has received the arena descriptor over
    /// `SCM_RIGHTS`; only then is slot-bound identity injected into frames.
    pub client_attached: bool,
    pub shm_name: Option<String>,
    pub telemetry: ShmSlotTelemetry,
    pub last_active_epoch_ms: u64,
    arena: Option<Arc<ShmArena>>,
}

impl ShmSlot {
    fn empty(slot_id: u16) -> Self {
        Self {
            slot_id,
            state: ShmSlotState::Free,
            session_id: None,
            actor_id: None,
            session_token_hash: None,
            bound_session_token: None,
            mac_key: None,
            client_pid: None,
            peer_pid: None,
            peer_uid: None,
            client_attached: false,
            shm_name: None,
            telemetry: ShmSlotTelemetry::default(),
            last_active_epoch_ms: 0,
            arena: None,
        }
    }

    pub fn arena(&self) -> Option<&Arc<ShmArena>> {
        self.arena.as_ref()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShmMuxError {
    Saturated,
    NotFound,
    InvalidName,
    SpawnFailed(String),
    AlreadyLeased,
}

impl std::fmt::Display for ShmMuxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ShmMuxError::Saturated => write!(f, "all {MAX_SHM_SLOTS} SHM slots occupied; UDS fallback"),
            ShmMuxError::NotFound => write!(f, "SHM slot not found"),
            ShmMuxError::InvalidName => write!(f, "invalid SHM name"),
            ShmMuxError::SpawnFailed(e) => write!(f, "SHM ring create failed: {e}"),
            ShmMuxError::AlreadyLeased => write!(f, "SHM slot already leased"),
        }
    }
}

impl std::error::Error for ShmMuxError {}

fn epoch_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

pub struct ShmMux {
    shm_prefix: String,
    slots: Vec<ShmSlot>,
    nonce: u64,
    active: usize,
    revoked_transitions: u64,
    /// When `Some(1)`, only a single SHM slot is available (legacy F2 contention mode).
    max_slots: usize,
}

impl ShmMux {
    pub fn new(shm_prefix: impl Into<String>) -> Self {
        let mut slots = Vec::with_capacity(MAX_SHM_SLOTS);
        for id in 0..MAX_SHM_SLOTS {
            slots.push(ShmSlot::empty(id as u16));
        }
        Self {
            shm_prefix: shm_prefix.into(),
            slots,
            nonce: 0,
            active: 0,
            revoked_transitions: 0,
            max_slots: MAX_SHM_SLOTS,
        }
    }

    pub fn with_max_slots(mut self, max_slots: usize) -> Self {
        self.max_slots = max_slots.clamp(1, MAX_SHM_SLOTS);
        self
    }

    pub fn capacity(&self) -> usize {
        self.max_slots
    }

    pub fn active_count(&self) -> usize {
        self.active
    }

    pub fn shm_prefix(&self) -> &str {
        &self.shm_prefix
    }

    fn next_nonce(&mut self) -> u64 {
        self.nonce = self.nonce.wrapping_add(1);
        self.nonce
    }

    /// Allocate lowest FREE slot, create+attach its dedicated SHM ring, bind session/actor/token_hash/pid.
    /// On saturation returns `ShmMuxError::Saturated` so caller can fall back to UDS.
    pub fn allocate_slot_with_token(
        &mut self,
        session_id: impl Into<String>,
        actor_id: impl Into<String>,
        session_token_hash: Option<String>,
        client_pid: Option<u32>,
    ) -> Result<u16, ShmMuxError> {
        if self.active >= self.max_slots {
            return Err(ShmMuxError::Saturated);
        }
        let session_id = session_id.into();
        let actor_id = actor_id.into();
        let slot_pos = (0..self.max_slots).find(|&i| self.slots[i].state == ShmSlotState::Free);
        let Some(slot_pos) = slot_pos else { return Err(ShmMuxError::Saturated) };

        let nonce = self.next_nonce();
        let shm_name = format!("{}-s{}-{nonce}", self.shm_prefix, slot_pos);
        let arena = ShmArena::create_server(&shm_name)
            .map_err(|e| ShmMuxError::SpawnFailed(e.to_string()))?;
        let arena = Arc::new(arena);

        let slot = &mut self.slots[slot_pos];
        slot.state = ShmSlotState::Leased;
        slot.session_id = Some(session_id);
        slot.actor_id = Some(actor_id);
        slot.session_token_hash = session_token_hash;
        slot.bound_session_token = None;
        slot.mac_key = None;
        slot.client_pid = client_pid;
        slot.peer_pid = None;
        slot.peer_uid = None;
        slot.client_attached = false;
        slot.shm_name = Some(shm_name);
        slot.telemetry = ShmSlotTelemetry::default();
        slot.last_active_epoch_ms = epoch_ms();
        slot.arena = Some(arena);
        self.active += 1;
        Ok(slot.slot_id)
    }

    /// Wave C H11: Allocate lowest FREE slot backed by an anonymous sealed Linux `memfd`
    /// (`MFD_CLOEXEC | MFD_ALLOW_SEALING` + `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`)
    /// with a fresh 256-bit per-session keyed BLAKE3 frame MAC key. Zero `/dev/shm` files created.
    pub fn allocate_memfd_slot(
        &mut self,
        session_id: impl Into<String>,
        actor_id: impl Into<String>,
        bound_session_token: String,
        session_token_hash: String,
        client_pid: Option<u32>,
    ) -> Result<(u16, [u8; 32]), ShmMuxError> {
        if self.active >= self.max_slots {
            return Err(ShmMuxError::Saturated);
        }
        let session_id = session_id.into();
        let actor_id = actor_id.into();
        let slot_pos = (0..self.max_slots).find(|&i| self.slots[i].state == ShmSlotState::Free);
        let Some(slot_pos) = slot_pos else {
            return Err(ShmMuxError::Saturated);
        };

        let nonce = self.next_nonce();
        let mac_key = generate_shm_mac_key()
            .map_err(|e| ShmMuxError::SpawnFailed(e.to_string()))?;
        // Globally unique within the process so the in-process descriptor registry can never
        // alias two independently created arenas.
        static ARENA_LABEL_GENERATION: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let generation = ARENA_LABEL_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let label = format!("{}-s{slot_pos}-{nonce}-{generation}", self.shm_prefix);
        let arena = ShmArena::create_sealed_memfd(&label, mac_key)
            .map_err(|e| ShmMuxError::SpawnFailed(e.to_string()))?;
        let arena = Arc::new(arena);

        let slot = &mut self.slots[slot_pos];
        slot.state = ShmSlotState::Leased;
        slot.session_id = Some(session_id);
        slot.actor_id = Some(actor_id);
        slot.session_token_hash = Some(session_token_hash);
        slot.bound_session_token = Some(bound_session_token);
        slot.mac_key = Some(mac_key);
        slot.client_pid = client_pid;
        slot.peer_pid = None;
        slot.peer_uid = None;
        slot.client_attached = false;
        slot.shm_name = Some(label);
        slot.telemetry = ShmSlotTelemetry::default();
        slot.last_active_epoch_ms = epoch_ms();
        slot.arena = Some(arena);
        self.active += 1;
        Ok((slot.slot_id, mac_key))
    }

    pub fn bound_session_token(&self, slot_id: u16) -> Option<&str> {
        self.slots
            .get(slot_id as usize)
            .and_then(|s| s.bound_session_token.as_deref())
    }

    pub fn mac_key(&self, slot_id: u16) -> Option<[u8; 32]> {
        self.slots
            .get(slot_id as usize)
            .and_then(|s| s.mac_key)
    }

    /// Bind the authenticated peer identity (`SO_PEERCRED`) at descriptor handoff.
    pub fn bind_peer_identity(&mut self, slot_id: u16, peer_pid: u32, peer_uid: u32) -> bool {
        let Some(slot) = self.slots.get_mut(slot_id as usize) else { return false };
        slot.peer_pid = Some(peer_pid);
        slot.peer_uid = Some(peer_uid);
        true
    }

    /// Marks that the owning client received the arena descriptor over `SCM_RIGHTS`.
    pub fn mark_client_attached(&mut self, slot_id: u16) -> bool {
        let Some(slot) = self.slots.get_mut(slot_id as usize) else { return false };
        slot.client_attached = true;
        true
    }

    pub fn client_attached(&self, slot_id: u16) -> bool {
        self.slots.get(slot_id as usize).is_some_and(|s| s.client_attached)
    }

    pub fn peer_uid(&self, slot_id: u16) -> Option<u32> {
        self.slots.get(slot_id as usize).and_then(|s| s.peer_uid)
    }

    pub fn allocate_slot(
        &mut self,
        session_id: impl Into<String>,
        actor_id: impl Into<String>,
        client_pid: Option<u32>,
    ) -> Result<u16, ShmMuxError> {
        self.allocate_slot_with_token(session_id, actor_id, None, client_pid)
    }

    pub fn slot_token_hash(&self, slot_id: u16) -> Option<&str> {
        self.slots
            .get(slot_id as usize)
            .and_then(|s| s.session_token_hash.as_deref())
    }

    pub fn revoked_transitions(&self) -> u64 {
        self.revoked_transitions
    }

    /// Release a slot: drop its `ShmArena` (munmap + close descriptor), reset to FREE, clear bindings.
    pub fn release_slot(&mut self, slot_id: u16) -> bool {
        let Some(slot) = self.slots.get_mut(slot_id as usize) else { return false };
        let was_active = matches!(slot.state, ShmSlotState::Leased | ShmSlotState::Revoked);
        // Listener shutdown is coordinated by SharedKernelContext before reclamation. Do not
        // signal here: a listener may still need to publish its final close/revoke response.
        slot.arena.take(); // drops ShmArena -> munmap + close exactly this ring
        slot.state = ShmSlotState::Free;
        slot.session_id = None;
        slot.actor_id = None;
        slot.session_token_hash = None;
        slot.bound_session_token = None;
        slot.mac_key = None;
        slot.client_pid = None;
        slot.peer_pid = None;
        slot.peer_uid = None;
        slot.client_attached = false;
        slot.shm_name = None;
        slot.telemetry = ShmSlotTelemetry::default();
        slot.last_active_epoch_ms = epoch_ms();
        if was_active {
            self.active = self.active.saturating_sub(1);
        }
        true
    }

    /// Transitions a leased slot through explicit `ShmSlotState::Revoked` before reclaiming to `Free`.
    pub fn revoke_slot(&mut self, slot_id: u16) -> bool {
        let Some(slot) = self.slots.get_mut(slot_id as usize) else { return false };
        if slot.state == ShmSlotState::Leased {
            slot.state = ShmSlotState::Revoked;
            self.revoked_transitions += 1;
        }
        self.release_slot(slot_id)
    }

    pub fn stop_all(&mut self) {
        self.clear();
    }

    /// Release every slot bound to `session_id`. Returns count released.
    pub fn release_session(&mut self, session_id: &str) -> usize {
        let ids: Vec<u16> = self.slots.iter()
            .filter(|s| s.session_id.as_deref() == Some(session_id) && s.state == ShmSlotState::Leased)
            .map(|s| s.slot_id)
            .collect();
        let n = ids.len();
        for id in ids { self.release_slot(id); }
        n
    }

    /// Release slot(s) bound to a client fd/pid. Returns count released.
    pub fn release_pid(&mut self, pid: u32) -> usize {
        let ids: Vec<u16> = self.slots.iter()
            .filter(|s| s.client_pid == Some(pid) && s.state == ShmSlotState::Leased)
            .map(|s| s.slot_id)
            .collect();
        let n = ids.len();
        for id in ids { self.release_slot(id); }
        n
    }

    pub fn slot(&self, slot_id: u16) -> Option<&ShmSlot> {
        self.slots.get(slot_id as usize)
    }

    pub fn shm_name(&self, slot_id: u16) -> Option<&str> {
        self.slots.get(slot_id as usize).and_then(|s| s.shm_name.as_deref())
    }

    pub fn arena(&self, slot_id: u16) -> Option<&Arc<ShmArena>> {
        self.slots.get(slot_id as usize).and_then(|s| s.arena.as_ref())
    }

    pub fn slot_for_session(&self, session_id: &str) -> Option<u16> {
        self.slots.iter().find(|s| s.session_id.as_deref() == Some(session_id)).map(|s| s.slot_id)
    }

    pub fn touch(&mut self, slot_id: u16) { if let Some(s) = self.slots.get_mut(slot_id as usize) { s.last_active_epoch_ms = epoch_ms(); } }
    pub fn record_tx(&mut self, slot_id: u16, n: u64) { if let Some(s) = self.slots.get_mut(slot_id as usize) { s.telemetry.frames_tx += n; s.last_active_epoch_ms = epoch_ms(); } }
    pub fn record_rx(&mut self, slot_id: u16, n: u64) { if let Some(s) = self.slots.get_mut(slot_id as usize) { s.telemetry.frames_rx += n; s.last_active_epoch_ms = epoch_ms(); } }
    pub fn record_crc_checked(&mut self, slot_id: u16, n: u64) { if let Some(s) = self.slots.get_mut(slot_id as usize) { s.telemetry.crc_frames_checked += n; } }
    pub fn record_crc_error(&mut self, slot_id: u16) { if let Some(s) = self.slots.get_mut(slot_id as usize) { s.telemetry.crc_errors += 1; } }
    pub fn record_mac_error(&mut self, slot_id: u16) { if let Some(s) = self.slots.get_mut(slot_id as usize) { s.telemetry.mac_errors += 1; } }

    /// Revoke everything (daemon shutdown / drop safety).
    pub fn clear(&mut self) {
        let n = self.slots.len();
        for i in 0..n { self.release_slot(i as u16); }
    }
}

impl Drop for ShmMux {
    fn drop(&mut self) { self.clear(); }
}

pub fn shm_ring_bytes() -> usize { SHM_ARENA_BYTES }

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> String { format!("/wright-m21-mux-{}-{tag}", std::process::id()) }

    #[test]
    fn test_m21_shm_mux_16_slots_isolation_saturation_and_reclaim() {
        let mut mux = ShmMux::new(tmp("k16"));
        assert_eq!(mux.capacity(), MAX_SHM_SLOTS);
        for i in 0..MAX_SHM_SLOTS {
            let id = mux.allocate_slot(format!("s{i}"), format!("a{i}"), Some(1000 + i as u32)).expect("allocate");
            assert_eq!(id as usize, i);
        }
        assert_eq!(mux.active_count(), MAX_SHM_SLOTS);
        // 17th is saturated; caller falls back to UDS.
        assert!(matches!(mux.allocate_slot("s16", "a16", None), Err(ShmMuxError::Saturated)));
        // per-slot names are isolated
        assert_ne!(mux.shm_name(0).unwrap(), mux.shm_name(1).unwrap());
        assert!(mux.shm_name(0).unwrap().contains("-s0-"));
        assert!(mux.shm_name(15).unwrap().contains("-s15-"));
        // releasing one slot leaves others untouched
        assert!(mux.release_slot(3));
        assert_eq!(mux.active_count(), MAX_SHM_SLOTS - 1);
        assert!(mux.shm_name(3).is_none());
        assert!(mux.shm_name(2).is_some() && mux.shm_name(4).is_some());
        // reuse lowest free slot
        let id = mux.allocate_slot("s3b", "a3b", None).unwrap();
        assert_eq!(id, 3);
        // revoke session releases its slot only
        assert!(mux.revoke_slot(0));
        assert!(mux.shm_name(0).is_none());
        assert_eq!(mux.active_count(), MAX_SHM_SLOTS - 1);
        // cleanup all; no stray
        mux.clear();
        assert_eq!(mux.active_count(), 0);
    }

    /// H11: memfd slots are anonymous + sealed, carry a per-slot MAC key, bind the
    /// authenticated peer identity, and never create a /dev/shm entry.
    #[test]
    fn test_h11_memfd_slot_identity_mac_and_no_named_segment() {
        let mut mux = ShmMux::new(format!("/wright-h11-mux-{}", std::process::id()));
        let token = "h11-test-session-token";
        let token_hash = crate::vcs::blake3_hex(token.as_bytes());
        let (id, key) = mux
            .allocate_memfd_slot("sess-h11", "actor-h11", token.to_string(), token_hash, Some(4242))
            .expect("allocate memfd slot");
        assert_eq!(id, 0);

        let label = mux.shm_name(id).expect("in-process label").to_string();
        assert!(label.contains("-s0-"), "label {label}");
        let arena = mux.arena(id).expect("arena");
        assert!(arena.is_memfd());
        assert_eq!(arena.mac_key(), Some(key));
        assert_eq!(mux.bound_session_token(id), Some(token));
        assert!(!mux.client_attached(id));

        // No filesystem-visible segment: same-UID open-by-name is ENOENT.
        let cname = std::ffi::CString::new(label.as_str()).unwrap();
        // SAFETY: plain shm_open probe against a non-existent object.
        let probe = unsafe { libc::shm_open(cname.as_ptr(), libc::O_RDWR, 0o600) };
        if probe >= 0 {
            // SAFETY: valid fd on unexpected success.
            unsafe { libc::close(probe) };
            panic!("named segment unexpectedly exists");
        }
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::ENOENT));

        // In-process attach shares the same key state (registry, not a named segment).
        let in_process = ShmArena::open_client(&label).expect("registry attach");
        assert_eq!(in_process.mac_key(), Some(key));

        // SO_PEERCRED identity binding at SCM_RIGHTS handoff.
        // SAFETY: `geteuid` is always safe.
        let uid = unsafe { libc::geteuid() };
        assert!(mux.bind_peer_identity(id, 4242, uid));
        assert_eq!(mux.peer_uid(id), Some(uid));
        assert!(mux.mark_client_attached(id));
        assert!(mux.client_attached(id));

        assert!(mux.release_slot(id));
        assert!(mux.shm_name(id).is_none());
        assert!(ShmArena::open_client(&label).is_err(), "released slot must unregister");
    }
}
