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
    QuorumEvent,
    SwarmPipelineEvent,
    OptimizerPlanUpdated,
    MaiaIrUpdated,
    ModalitySwitched,
    SyncMeshEvent,
    FlightRecorderEvent,
    SuperSystemHandoff,
    MdeFederationEvent,
    MdeTwinSimulated,
    MdePolicyEvaluated,
    ArtifactUpdated,
    PolicyOverrideUpdated,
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
            Self::QuorumEvent => "QuorumEvent",
            Self::SwarmPipelineEvent => "SwarmPipelineEvent",
            Self::OptimizerPlanUpdated => "OptimizerPlanUpdated",
            Self::MaiaIrUpdated => "MaiaIrUpdated",
            Self::ModalitySwitched => "ModalitySwitched",
            Self::SyncMeshEvent => "SyncMeshEvent",
            Self::FlightRecorderEvent => "FlightRecorderEvent",
            Self::SuperSystemHandoff => "SuperSystemHandoff",
            Self::MdeFederationEvent => "MdeFederationEvent",
            Self::MdeTwinSimulated => "MdeTwinSimulated",
            Self::MdePolicyEvaluated => "MdePolicyEvaluated",
            Self::ArtifactUpdated => "ArtifactUpdated",
            Self::PolicyOverrideUpdated => "PolicyOverrideUpdated",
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
            "QuorumEvent" => Some(Self::QuorumEvent),
            "SwarmPipelineEvent" => Some(Self::SwarmPipelineEvent),
            "OptimizerPlanUpdated" => Some(Self::OptimizerPlanUpdated),
            "MaiaIrUpdated" => Some(Self::MaiaIrUpdated),
            "ModalitySwitched" => Some(Self::ModalitySwitched),
            "SyncMeshEvent" => Some(Self::SyncMeshEvent),
            "FlightRecorderEvent" => Some(Self::FlightRecorderEvent),
            "SuperSystemHandoff" => Some(Self::SuperSystemHandoff),
            "MdeFederationEvent" => Some(Self::MdeFederationEvent),
            "MdeTwinSimulated" => Some(Self::MdeTwinSimulated),
            "MdePolicyEvaluated" => Some(Self::MdePolicyEvaluated),
            "ArtifactUpdated" => Some(Self::ArtifactUpdated),
            "PolicyOverrideUpdated" => Some(Self::PolicyOverrideUpdated),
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
    /// Exact topic-filter-aware count when `sub_id` is supplied; a ring-derived
    /// upper bound for stateless polls, because evicted envelopes are gone and
    /// their topics can no longer be inspected.
    pub dropped_events: u64,
    pub active_subscribers: usize,
    pub events: Vec<BusEnvelope>,
}

/// One unreported loss window for a single subscriber.
///
/// `take_drop_gap` hands out each drop exactly once, so a caller that reacts to
/// a positive `dropped_events` can never journal the same loss twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DropGap {
    pub sub_id: u64,
    /// Ring front when the gap was taken: everything at or before this is gone,
    /// so the lost window is `(caller's since_seq, oldest_seq)`.
    pub oldest_seq: u64,
    /// Evictions attributable to this subscriber since its previous gap record.
    pub dropped_delta: u64,
}

/// Loss accounting identity for the bus.
///
/// Every eviction attributable to a subscriber sits in exactly one of three
/// places: already journaled, orphaned by its subscriber departing, or still
/// pending inside a live subscriber. `is_consistent()` is the runtime check that
/// no loss was silently forgotten.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LossLedger {
    pub attributed_drops_total: u64,
    pub journaled_total: u64,
    pub orphaned_unjournaled_total: u64,
    pub pending_live: u64,
}

impl LossLedger {
    pub fn is_consistent(&self) -> bool {
        self.attributed_drops_total
            == self.journaled_total + self.orphaned_unjournaled_total + self.pending_live
    }
}

struct BusSubscriber {
    wake_fd: RawFd,
    topic_filter: Option<Vec<BusTopic>>,
    cursor_seq: u64,
    dropped_events: u64,
    /// Drops already handed out through a `DropGap`. Never re-reported, so a
    /// caller that polls on `dropped_events > 0` cannot double-journal the same
    /// loss and flood the audit ring.
    journaled_drops: u64,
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
    evicted_total: AtomicU64,
    /// Evictions that were counted as a loss for at least one subscriber.
    attributed_drops_total: AtomicU64,
    /// Attributed drops already converted into a `DropGap` for a caller.
    journaled_total: AtomicU64,
    /// Attributed drops whose subscriber departed before they were journaled.
    orphaned_unjournaled_total: AtomicU64,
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
            evicted_total: AtomicU64::new(0),
            attributed_drops_total: AtomicU64::new(0),
            journaled_total: AtomicU64::new(0),
            orphaned_unjournaled_total: AtomicU64::new(0),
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

        let evicted = if g.ring.len() >= BUS_RING_CAPACITY {
            g.ring.pop_front()
        } else {
            None
        };
        if evicted.is_some() {
            self.evicted_total.fetch_add(1, Ordering::Relaxed);
        }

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
            if let Some(ev) = &evicted
                && sub.cursor_seq < ev.bus_seq
            {
                // Only evictions the subscriber's filter would have delivered count
                // as drops for that subscriber. Filter-blind counting turns an
                // unrelated topic flood into audit false positives.
                if sub.matches(ev.topic) {
                    sub.dropped_events = sub.dropped_events.saturating_add(1);
                    self.attributed_drops_total.fetch_add(1, Ordering::Relaxed);
                }
                sub.cursor_seq = ev.bus_seq;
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
                journaled_drops: 0,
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
        match g.subscribers.remove(&sub_id) {
            Some(sub) => {
                // Loss a departing subscriber never had journaled is still loss:
                // move it to the orphan counter so the ledger stays exact.
                self.orphaned_unjournaled_total.fetch_add(
                    sub.dropped_events.saturating_sub(sub.journaled_drops),
                    Ordering::Relaxed,
                );
                true
            }
            None => false,
        }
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

        // A registered subscriber carries an exact, topic-filter-aware eviction
        // counter maintained at publish time. The ring-derived estimate is only
        // truthful for stateless polls (no `sub_id`), where it is an upper bound.
        let mut dropped_events = match sub_id.and_then(|sid| g.subscribers.get(&sid)) {
            Some(sub) => sub.dropped_events,
            None => {
                if oldest_seq > 0 && cursor_seq + 1 < oldest_seq {
                    oldest_seq - cursor_seq - 1
                } else {
                    0
                }
            }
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

    /// Monotonic count of ring evictions since bus creation. This survives the
    /// lifetime of individual subscribers, so an auditor can prove that the
    /// audit plane dropped events even after the affected waker is gone.
    pub fn evicted_total(&self) -> u64 {
        self.evicted_total.load(Ordering::Relaxed)
    }

    /// Takes the loss window for `sub_id` exactly once.
    ///
    /// Returns `None` when no new loss has been attributed since the previous
    /// call. That makes every caller idempotent: a poll handler keyed on
    /// `dropped_events > 0` writes one gap record per loss burst, not one per
    /// poll, so the audit ring cannot be flooded by a cumulative counter.
    pub fn take_drop_gap(&self, sub_id: u64) -> Option<DropGap> {
        let mut g = self.lock_state();
        let oldest_seq = g.ring.front().map_or(0, |e| e.bus_seq);
        let sub = g.subscribers.get_mut(&sub_id)?;
        let delta = sub.dropped_events.saturating_sub(sub.journaled_drops);
        if delta == 0 {
            return None;
        }
        sub.journaled_drops = sub.dropped_events;
        self.journaled_total.fetch_add(delta, Ordering::Relaxed);
        Some(DropGap {
            sub_id,
            oldest_seq,
            dropped_delta: delta,
        })
    }

    /// Snapshot of the loss accounting identity, taken under the state lock so
    /// the four terms cannot be observed mid-update.
    pub fn loss_ledger(&self) -> LossLedger {
        let g = self.lock_state();
        let pending_live = g
            .subscribers
            .values()
            .map(|s| s.dropped_events.saturating_sub(s.journaled_drops))
            .fold(0u64, u64::saturating_add);
        LossLedger {
            attributed_drops_total: self.attributed_drops_total.load(Ordering::Relaxed),
            journaled_total: self.journaled_total.load(Ordering::Relaxed),
            orphaned_unjournaled_total: self.orphaned_unjournaled_total.load(Ordering::Relaxed),
            pending_live,
        }
    }

    /// Signals all subscribers and tears down every kernel `eventfd` cleanly on daemon exit.
    pub fn shutdown_all(&self) {
        let mut g = self.lock_state();
        for sub in g.subscribers.values() {
            sub.signal_wake();
            self.orphaned_unjournaled_total.fetch_add(
                sub.dropped_events.saturating_sub(sub.journaled_drops),
                Ordering::Relaxed,
            );
        }
        g.subscribers.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::MsgValue;

    fn publish_n(bus: &WrightBus, topic: BusTopic, n: usize) {
        for i in 0..n {
            bus.publish(topic, "kernel", format!("test-{i}"), MsgValue::Nil);
        }
    }

    #[test]
    fn unrelated_topic_flood_does_not_count_as_subscriber_drops() {
        let bus = WrightBus::new();
        let (sub, _, _wake) = bus
            .subscribe(Some(vec![BusTopic::PolicyBlocked]))
            .expect("subscribe");
        publish_n(&bus, BusTopic::HardwareTelemetry, BUS_RING_CAPACITY * 2);

        assert_eq!(bus.subscriber_dropped_events(sub), 0);
        let poll = bus.poll_since(0, 64, Some(&[BusTopic::PolicyBlocked]), Some(sub));
        assert_eq!(poll.dropped_events, 0);
        assert!(poll.events.is_empty());
        bus.shutdown_all();
    }

    #[test]
    fn matching_evictions_are_counted_exactly() {
        let bus = WrightBus::new();
        let (sub, _, _wake) = bus
            .subscribe(Some(vec![BusTopic::PolicyBlocked]))
            .expect("subscribe");
        publish_n(&bus, BusTopic::PolicyBlocked, 8);
        publish_n(&bus, BusTopic::HardwareTelemetry, BUS_RING_CAPACITY + 8);

        assert_eq!(bus.subscriber_dropped_events(sub), 8);
        let poll = bus.poll_since(0, 64, Some(&[BusTopic::PolicyBlocked]), Some(sub));
        assert_eq!(poll.dropped_events, 8);
        bus.shutdown_all();
    }

    #[test]
    fn stateless_poll_reports_ring_gap_upper_bound() {
        let bus = WrightBus::new();
        publish_n(&bus, BusTopic::JobEvent, BUS_RING_CAPACITY + 40);

        let poll = bus.poll_since(0, 64, None, None);
        assert_eq!(poll.latest_seq, (BUS_RING_CAPACITY + 40) as u64);
        assert_eq!(poll.oldest_seq, 41);
        assert_eq!(poll.dropped_events, 40);
        assert_eq!(bus.evicted_total(), 40);
        bus.shutdown_all();
    }

    #[test]
    fn drop_gap_is_reported_once_and_ledger_balances() {
        let bus = WrightBus::new();
        let (sub, _, _wake) = bus
            .subscribe(Some(vec![BusTopic::PolicyBlocked]))
            .expect("subscribe");
        publish_n(&bus, BusTopic::PolicyBlocked, 5);
        publish_n(&bus, BusTopic::HardwareTelemetry, BUS_RING_CAPACITY + 5);

        assert_eq!(bus.subscriber_dropped_events(sub), 5);
        let gap = bus.take_drop_gap(sub).expect("first gap");
        assert_eq!(gap.sub_id, sub);
        assert_eq!(gap.dropped_delta, 5);
        // The loss is already reported, so a poll handler that fires on
        // `dropped_events > 0` must not journal it a second time.
        assert!(bus.take_drop_gap(sub).is_none());

        let led = bus.loss_ledger();
        assert!(led.is_consistent(), "ledger unbalanced: {led:?}");
        assert_eq!(led.journaled_total, 5);
        assert_eq!(led.orphaned_unjournaled_total, 0);
        assert_eq!(led.pending_live, 0);
        bus.shutdown_all();
    }

    #[test]
    fn unrelated_flood_records_no_gap_and_no_orphan() {
        let bus = WrightBus::new();
        let (sub, _, _wake) = bus
            .subscribe(Some(vec![BusTopic::PolicyBlocked]))
            .expect("subscribe");
        publish_n(&bus, BusTopic::HardwareTelemetry, BUS_RING_CAPACITY * 2);

        assert!(bus.take_drop_gap(sub).is_none());
        assert!(bus.unsubscribe(sub));
        let led = bus.loss_ledger();
        assert_eq!(led.attributed_drops_total, 0);
        assert!(led.is_consistent(), "ledger unbalanced: {led:?}");
        bus.shutdown_all();
    }

    #[test]
    fn unjournaled_loss_becomes_orphaned_when_subscriber_departs() {
        let bus = WrightBus::new();
        let (sub, _, _wake) = bus
            .subscribe(Some(vec![BusTopic::PolicyBlocked]))
            .expect("subscribe");
        publish_n(&bus, BusTopic::PolicyBlocked, 3);
        publish_n(&bus, BusTopic::HardwareTelemetry, BUS_RING_CAPACITY + 3);

        // Depart without journaling: the loss must still be accounted for.
        assert!(bus.unsubscribe(sub));
        let led = bus.loss_ledger();
        assert_eq!(led.orphaned_unjournaled_total, 3);
        assert_eq!(led.journaled_total, 0);
        assert!(led.is_consistent(), "ledger unbalanced: {led:?}");
        bus.shutdown_all();
    }
}
