//! Unified Vertical Control Bus with Zero-Poll `eventfd` + `SCM_RIGHTS` Push Wake-Up (M23 v2.3.0).
//!
//! Single monotonically ordered Ring 0 control/telemetry plane uniting bare-metal hardware pressure,
//! surface lifecycle, transactional CRUD, CI/CD stages, RBAC denials, Swarm Merkle-AST overlays,
//! and Ring 1 Co-Processor signals. Subscribers wake via `EFD_NONBLOCK | EFD_CLOEXEC` eventfds
//! delivered over UDS `SCM_RIGHTS` (`IDLE_CPU_TICKS_DELTA = 0`), while slow consumers never block
//! Ring 0 publishers.

use crate::wire::MsgValue;
use std::collections::{HashMap, VecDeque};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

pub const BUS_RING_CAPACITY: usize = 512;
pub const BUS_MAX_SUBSCRIBERS: usize = 32;
pub const BUS_MAX_POLL_EVENTS: usize = 128;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum BusTopic {
    HardwareTelemetry,
    LeaseUpdated,
    QueuePressure,
    SurfaceEvent,
    CrudMutated,
    CiCdEvent,
    JobEvent,
    EditorFocus,
    SwarmOverlayEvent,
    PolicyBlocked,
    Ring1CacheWarmed,
    AnomalyAlert,
}

impl BusTopic {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HardwareTelemetry => "HardwareTelemetry",
            Self::LeaseUpdated => "LeaseUpdated",
            Self::QueuePressure => "QueuePressure",
            Self::SurfaceEvent => "SurfaceEvent",
            Self::CrudMutated => "CrudMutated",
            Self::CiCdEvent => "CiCdEvent",
            Self::JobEvent => "JobEvent",
            Self::EditorFocus => "EditorFocus",
            Self::SwarmOverlayEvent => "SwarmOverlayEvent",
            Self::PolicyBlocked => "PolicyBlocked",
            Self::Ring1CacheWarmed => "Ring1CacheWarmed",
            Self::AnomalyAlert => "AnomalyAlert",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "HardwareTelemetry" => Some(Self::HardwareTelemetry),
            "LeaseUpdated" => Some(Self::LeaseUpdated),
            "QueuePressure" => Some(Self::QueuePressure),
            "SurfaceEvent" => Some(Self::SurfaceEvent),
            "CrudMutated" => Some(Self::CrudMutated),
            "CiCdEvent" => Some(Self::CiCdEvent),
            "JobEvent" => Some(Self::JobEvent),
            "EditorFocus" => Some(Self::EditorFocus),
            "SwarmOverlayEvent" => Some(Self::SwarmOverlayEvent),
            "PolicyBlocked" => Some(Self::PolicyBlocked),
            "Ring1CacheWarmed" => Some(Self::Ring1CacheWarmed),
            "AnomalyAlert" => Some(Self::AnomalyAlert),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct BusEnvelope {
    pub bus_seq: u64,
    pub mono_ns: u64,
    pub topic: BusTopic,
    pub actor_id: String,
    pub summary: String,
    pub payload: MsgValue,
}

#[derive(Clone, Debug)]
pub struct BusPollResult {
    pub latest_seq: u64,
    pub oldest_seq: u64,
    pub dropped_events: u64,
    pub active_subscribers: usize,
    pub events: Vec<BusEnvelope>,
}

struct BusSubscriber {
    wake_fd: RawFd,
    topic_filter: Option<Vec<BusTopic>>,
    cursor_seq: u64,
    dropped_events: u64,
}

impl BusSubscriber {
    fn matches(&self, topic: BusTopic) -> bool {
        match &self.topic_filter {
            None => true,
            Some(list) => list.is_empty() || list.contains(&topic),
        }
    }

    fn signal_wake(&self) {
        if self.wake_fd >= 0 {
            let val: u64 = 1;
            // SAFETY: `self.wake_fd` is a valid non-blocking `eventfd` owned by `BusSubscriber`.
            // Ignoring EAGAIN ensures a saturated or stalled subscriber never blocks Ring 0.
            unsafe {
                let _ = libc::write(
                    self.wake_fd,
                    (&val as *const u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                );
            }
        }
    }
}

impl Drop for BusSubscriber {
    fn drop(&mut self) {
        if self.wake_fd >= 0 {
            // SAFETY: `self.wake_fd` is exclusively owned by this `BusSubscriber`.
            unsafe { libc::close(self.wake_fd) };
            self.wake_fd = -1;
        }
    }
}

struct BusState {
    ring: VecDeque<BusEnvelope>,
    latest_seq: u64,
    subscribers: HashMap<u64, BusSubscriber>,
}

/// Monotonic `CLOCK_MONOTONIC` timestamp in nanoseconds.
pub fn clock_monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid stack `timespec`.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

pub struct WrightBus {
    state: Mutex<BusState>,
    next_sub_id: AtomicU64,
    published_total: AtomicU64,
    lock_poison_recoveries: AtomicU64,
}

impl Default for WrightBus {
    fn default() -> Self {
        Self::new()
    }
}

impl WrightBus {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(BusState {
                ring: VecDeque::with_capacity(BUS_RING_CAPACITY),
                latest_seq: 0,
                subscribers: HashMap::new(),
            }),
            next_sub_id: AtomicU64::new(1),
            published_total: AtomicU64::new(0),
            lock_poison_recoveries: AtomicU64::new(0),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, BusState> {
        self.state.lock().unwrap_or_else(|e| {
            self.lock_poison_recoveries.fetch_add(1, Ordering::Relaxed);
            e.into_inner()
        })
    }

    /// Publishes an event onto the Ring 0 bus, returning its strictly monotonic `bus_seq`.
    /// Never blocks on slow or disconnected subscribers.
    pub fn publish(
        &self,
        topic: BusTopic,
        actor_id: impl Into<String>,
        summary: impl Into<String>,
        payload: MsgValue,
    ) -> u64 {
        let actor_id = actor_id.into();
        let summary = summary.into();
        let mono_ns = clock_monotonic_ns();

        let mut g = self.lock_state();
        g.latest_seq = g.latest_seq.saturating_add(1);
        let seq = g.latest_seq;

        let evicted_seq = if g.ring.len() >= BUS_RING_CAPACITY {
            g.ring.pop_front().map(|e| e.bus_seq)
        } else {
            None
        };

        g.ring.push_back(BusEnvelope {
            bus_seq: seq,
            mono_ns,
            topic,
            actor_id,
            summary,
            payload,
        });
        self.published_total.fetch_add(1, Ordering::Relaxed);

        for sub in g.subscribers.values_mut() {
            if let Some(ev_seq) = evicted_seq
                && sub.cursor_seq < ev_seq
            {
                sub.dropped_events = sub.dropped_events.saturating_add(1);
                sub.cursor_seq = ev_seq;
            }
            if sub.matches(topic) {
                sub.signal_wake();
            }
        }
        seq
    }

    /// Registers a bounded wake subscriber and returns `(sub_id, latest_seq, dup_wake_fd)`.
    pub fn subscribe(
        &self,
        topic_filter: Option<Vec<BusTopic>>,
    ) -> Result<(u64, u64, OwnedFd), String> {
        let mut g = self.lock_state();
        if g.subscribers.len() >= BUS_MAX_SUBSCRIBERS {
            return Err(format!(
                "BUS_SUBSCRIBER_LIMIT_REACHED: max {BUS_MAX_SUBSCRIBERS} subscribers"
            ));
        }

        // SAFETY: Creates a non-blocking close-on-exec eventfd.
        let wake_fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if wake_fd < 0 {
            return Err(format!(
                "eventfd creation failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `wake_fd` is valid; `F_DUPFD_CLOEXEC` creates a unique duplicate for the caller.
        let dup_fd = unsafe { libc::fcntl(wake_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: closing newly created fd on failure.
            unsafe { libc::close(wake_fd) };
            return Err(format!("F_DUPFD_CLOEXEC failed: {err}"));
        }

        let sub_id = self.next_sub_id.fetch_add(1, Ordering::AcqRel);
        let latest_seq = g.latest_seq;
        g.subscribers.insert(
            sub_id,
            BusSubscriber {
                wake_fd,
                topic_filter,
                cursor_seq: latest_seq,
                dropped_events: 0,
            },
        );
        // SAFETY: `dup_fd` is a newly created descriptor owned exclusively by the caller.
        let owned = unsafe { OwnedFd::from_raw_fd(dup_fd) };
        Ok((sub_id, latest_seq, owned))
    }

    /// Duplicates an existing subscriber's `eventfd` via `F_DUPFD_CLOEXEC`.
    pub fn dup_subscriber_wake_fd(&self, sub_id: u64) -> Result<OwnedFd, String> {
        let g = self.lock_state();
        let sub = g
            .subscribers
            .get(&sub_id)
            .ok_or_else(|| format!("bus subscriber not found: {sub_id}"))?;
        if sub.wake_fd < 0 {
            return Err(format!("bus subscriber {sub_id} wake_fd closed"));
        }
        // SAFETY: `sub.wake_fd` is valid while `g` holds the state lock.
        let dup_fd = unsafe { libc::fcntl(sub.wake_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(format!(
                "F_DUPFD_CLOEXEC failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `dup_fd` is a newly created owned descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(dup_fd) })
    }

    /// Removes a subscriber and closes its kernel `eventfd`.
    pub fn unsubscribe(&self, sub_id: u64) -> bool {
        let mut g = self.lock_state();
        g.subscribers.remove(&sub_id).is_some()
    }

    /// Returns a subscriber's accumulated dropped-event counter.
    pub fn subscriber_dropped_events(&self, sub_id: u64) -> u64 {
        let g = self.lock_state();
        g.subscribers
            .get(&sub_id)
            .map_or(0, |s| s.dropped_events)
    }

    /// Drains new `BusEnvelope`s strictly after `cursor_seq` in O(returned).
    pub fn poll_since(
        &self,
        cursor_seq: u64,
        max_events: usize,
        topic_filter: Option<&[BusTopic]>,
        sub_id: Option<u64>,
    ) -> BusPollResult {
        let cap = max_events.clamp(1, BUS_MAX_POLL_EVENTS);
        let mut g = self.lock_state();
        let latest_seq = g.latest_seq;
        let oldest_seq = g.ring.front().map_or(0, |e| e.bus_seq);

        let mut dropped_events = if oldest_seq > 0 && cursor_seq + 1 < oldest_seq {
            oldest_seq - cursor_seq - 1
        } else {
            0
        };

        let mut events = Vec::new();
        for env in &g.ring {
            if env.bus_seq <= cursor_seq {
                continue;
            }
            if let Some(tf) = topic_filter
                && !tf.is_empty()
                && !tf.contains(&env.topic)
            {
                continue;
            }
            events.push(env.clone());
            if events.len() >= cap {
                break;
            }
        }

        let new_cursor = events
            .last()
            .map_or(latest_seq.max(cursor_seq), |e| e.bus_seq);
        if let Some(sid) = sub_id
            && let Some(sub) = g.subscribers.get_mut(&sid)
        {
            dropped_events = dropped_events.max(sub.dropped_events);
            if new_cursor > sub.cursor_seq {
                sub.cursor_seq = new_cursor;
            }
        }

        BusPollResult {
            latest_seq,
            oldest_seq,
            dropped_events,
            active_subscribers: g.subscribers.len(),
            events,
        }
    }

    pub fn latest_seq(&self) -> u64 {
        self.lock_state().latest_seq
    }

    pub fn active_subscribers(&self) -> usize {
        self.lock_state().subscribers.len()
    }

    pub fn published_total(&self) -> u64 {
        self.published_total.load(Ordering::Relaxed)
    }

    /// Signals all subscribers and tears down every kernel `eventfd` cleanly on daemon exit.
    pub fn shutdown_all(&self) {
        let mut g = self.lock_state();
        for sub in g.subscribers.values() {
            sub.signal_wake();
        }
        g.subscribers.clear();
    }
}
