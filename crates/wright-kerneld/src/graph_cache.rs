//! Shared, workload-leased semantic-graph cache.
//!
//! Heavy worker lanes previously each owned an independent semantic-graph
//! cache, so every worker that served a graph request repeated the cold index
//! (~5.5-8.1 s and ~127-143 MiB measured on this repository). This cache keeps
//! one shared `Arc<SemanticGraph>` per workspace generation and charges each
//! resident graph to the workload interconnect as a `semantic-graph` lease.
//! Admission is bounded by the active Effort Profile's workload budget and
//! cache slots; idle entries are evicted least-recently-used and their leases
//! released, so lower profiles queue or evict instead of duplicating memory.
//!
//! Pinned entries (a query currently holds a `GraphHandle`) are never evicted
//! or mutated in place; generation refreshes either refresh unpinned entries
//! incrementally or drop affected pinned entries so a later query rebuilds
//! them. This module is never on the inline `ping` fast path.

use crate::effort::EffortKnobs;
use crate::semantic::{AstQueryEngine, SemanticGraph};
use crate::workload_interconnect::WorkloadInterconnect;
use std::collections::{BTreeSet, HashMap};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Conservative per-resident-graph accounting unit. Measured cold graph
/// worker growth on the PolyARCH reference repository is 127-143 MiB, so
/// 128 MiB is the lease size admitted against `workload_budget_bytes`.
pub const SEMANTIC_GRAPH_LEASE_BYTES: u64 = 128 * 1024 * 1024;
/// Upper bound on queueing for a graph lease/slot before returning an error.
pub const GRAPH_ADMIT_WAIT_MS: u64 = 30_000;
const ALLOC_WAIT_MS: u64 = 250;
const MAX_REFRESH_DELTAS: usize = 32;

struct CacheEntry {
    graph: Arc<SemanticGraph>,
    lease_id: String,
    bytes: u64,
    generation: u64,
    last_used: u64,
    pins: usize,
}

struct CacheState {
    entries: HashMap<PathBuf, CacheEntry>,
    tick: u64,
    applied_generation: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
    refreshes: u64,
    refresh_failures: u64,
    release_failures: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraphCacheStats {
    pub entries: usize,
    pub resident_bytes: u64,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub refreshes: u64,
    pub refresh_failures: u64,
    pub release_failures: u64,
    pub applied_generation: u64,
    pub lease_bytes_per_graph: u64,
}

/// A pinned reference to a cached semantic graph. Dropping it releases the pin
/// so LRU eviction/refresh can proceed.
pub struct GraphHandle {
    cache: Arc<SharedGraphCache>,
    root: PathBuf,
    graph: Arc<SemanticGraph>,
}

impl Deref for GraphHandle {
    type Target = SemanticGraph;
    fn deref(&self) -> &Self::Target {
        &self.graph
    }
}

impl Drop for GraphHandle {
    fn drop(&mut self) {
        self.cache.unpin(&self.root, &self.graph);
    }
}

pub struct SharedGraphCache {
    inner: Mutex<CacheState>,
    cond: Condvar,
    workload: Arc<WorkloadInterconnect>,
}

impl SharedGraphCache {
    pub fn new(workload: Arc<WorkloadInterconnect>) -> Self {
        Self {
            inner: Mutex::new(CacheState {
                entries: HashMap::new(),
                tick: 0,
                applied_generation: 0,
                hits: 0,
                misses: 0,
                evictions: 0,
                refreshes: 0,
                refresh_failures: 0,
                release_failures: 0,
            }),
            cond: Condvar::new(),
            workload,
        }
    }

    fn lock(&self) -> MutexGuard<'_, CacheState> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn entry_count(&self) -> usize {
        self.lock().entries.len()
    }

    pub fn stats(&self) -> GraphCacheStats {
        let st = self.lock();
        GraphCacheStats {
            entries: st.entries.len(),
            resident_bytes: st.entries.values().map(|e| e.bytes).sum(),
            hits: st.hits,
            misses: st.misses,
            evictions: st.evictions,
            refreshes: st.refreshes,
            refresh_failures: st.refresh_failures,
            release_failures: st.release_failures,
            applied_generation: st.applied_generation,
            lease_bytes_per_graph: SEMANTIC_GRAPH_LEASE_BYTES,
        }
    }

    fn take_lru_unpinned(st: &mut CacheState) -> Option<(PathBuf, String)> {
        let victim = st
            .entries
            .iter()
            .filter(|(_, e)| e.pins == 0)
            .min_by_key(|(_, e)| (e.last_used, e.generation))
            .map(|(root, _)| root.clone())?;
        let entry = st.entries.remove(&victim)?;
        st.evictions = st.evictions.saturating_add(1);
        Some((victim, entry.lease_id))
    }

    fn release_lease(&self, lease_id: &str) {
        if self.workload.release(lease_id).is_err() {
            let mut st = self.lock();
            st.release_failures = st.release_failures.saturating_add(1);
        }
    }

    fn pin_matching(
        st: &mut CacheState,
        root: &Path,
        generation: u64,
    ) -> Option<Arc<SemanticGraph>> {
        if !st
            .entries
            .get(root)
            .is_some_and(|entry| entry.generation == generation)
        {
            return None;
        }
        st.tick = st.tick.saturating_add(1);
        let tick = st.tick;
        st.hits = st.hits.saturating_add(1);
        let entry = st.entries.get_mut(root).expect("checked present");
        entry.last_used = tick;
        entry.pins = entry.pins.saturating_add(1);
        Some(Arc::clone(&entry.graph))
    }

    /// Pin and return a cached graph if it exists for `generation`.
    pub fn lookup(self: &Arc<Self>, root: &Path, generation: u64) -> Option<GraphHandle> {
        let mut st = self.lock();
        if let Some(graph) = Self::pin_matching(&mut st, root, generation) {
            return Some(GraphHandle {
                cache: Arc::clone(self),
                root: root.to_path_buf(),
                graph,
            });
        }
        st.misses = st.misses.saturating_add(1);
        None
    }

    fn unpin(&self, root: &Path, graph: &Arc<SemanticGraph>) {
        let mut st = self.lock();
        if let Some(entry) = st.entries.get_mut(root)
            && Arc::ptr_eq(&entry.graph, graph)
        {
            entry.pins = entry.pins.saturating_sub(1);
            drop(st);
            self.cond.notify_all();
        }
    }

    /// Admit a freshly built graph under the active profile's workload budget
    /// and slot cap. If another worker already admitted the same root and
    /// generation while this worker was indexing, the duplicate is discarded
    /// and the existing cached graph is returned.
    pub fn insert_built(
        self: &Arc<Self>,
        root: PathBuf,
        generation: u64,
        graph: SemanticGraph,
        profile: &str,
        knobs: EffortKnobs,
    ) -> Result<GraphHandle, String> {
        let budget = knobs.workload_budget_bytes.max(SEMANTIC_GRAPH_LEASE_BYTES);
        let max_leases = knobs.workload_max_leases.max(1);
        let budget_slots = (budget / SEMANTIC_GRAPH_LEASE_BYTES).max(1) as usize;
        let slots = budget_slots.min(knobs.semantic_graph_cache_slots.max(1));
        let deadline = Instant::now() + Duration::from_millis(GRAPH_ADMIT_WAIT_MS);
        let mut graph = Some(graph);

        loop {
            if Instant::now() >= deadline {
                return Err(format!(
                    "WORKLOAD_QUEUE_TIMEOUT: semantic-graph admission queued {} ms (slots={slots}, budget_bytes={budget})",
                    GRAPH_ADMIT_WAIT_MS
                ));
            }
            // Consume any unpinned entries when the slot cap is full.
            let mut releases: Vec<String> = Vec::new();
            let mut wait_ms = 0u64;
            {
                let mut st = self.lock();
                // Another worker may have populated the same root while we built.
                if let Some(g) = Self::pin_matching(&mut st, &root, generation) {
                    return Ok(GraphHandle {
                        cache: Arc::clone(self),
                        root,
                        graph: g,
                    });
                }
                if let Some(pins) = st.entries.get(&root).map(|entry| entry.pins) {
                    if pins == 0 {
                        let old = st.entries.remove(&root).expect("present");
                        st.evictions = st.evictions.saturating_add(1);
                        releases.push(old.lease_id);
                    } else {
                        wait_ms = 5;
                    }
                }
                while wait_ms == 0 && st.entries.len() >= slots {
                    if let Some((_, lease)) = Self::take_lru_unpinned(&mut st) {
                        releases.push(lease);
                    } else {
                        wait_ms = 5;
                    }
                }
                if wait_ms > 0 {
                    let _ = self
                        .cond
                        .wait_timeout(st, Duration::from_millis(wait_ms))
                        .unwrap_or_else(|e| e.into_inner());
                }
            }
            for lease in releases {
                self.release_lease(&lease);
            }
            if wait_ms > 0 {
                continue;
            }

            // Ask the workload interconnect for a ledger-committed lease.
            let grant = match self.workload.allocate(
                profile,
                "kernel",
                "semantic-graph",
                SEMANTIC_GRAPH_LEASE_BYTES,
                10,
                budget,
                max_leases,
                ALLOC_WAIT_MS,
            ) {
                Ok(grant) => grant,
                Err(err) if err.code == "WORKLOAD_QUEUE_TIMEOUT" => {
                    // Budget is held (possibly by other cached graphs): evict one.
                    let victim = {
                        let mut st = self.lock();
                        Self::take_lru_unpinned(&mut st)
                    };
                    if let Some((_, lease)) = victim {
                        self.release_lease(&lease);
                    } else {
                        let st = self.lock();
                        let _ = self
                            .cond
                            .wait_timeout(st, Duration::from_millis(10))
                            .unwrap_or_else(|e| e.into_inner());
                    }
                    continue;
                }
                Err(err) => {
                    return Err(format!("{}: {}", err.code, err.message));
                }
            };

            let raced = {
                let mut st = self.lock();
                if let Some(g) = Self::pin_matching(&mut st, &root, generation) {
                    Some(g)
                } else if st.entries.len() < slots {
                    st.tick = st.tick.saturating_add(1);
                    let tick = st.tick;
                    let built = graph.take().expect("built graph available");
                    let arc = Arc::new(built);
                    st.applied_generation = st.applied_generation.max(generation);
                    st.entries.insert(
                        root.clone(),
                        CacheEntry {
                            graph: Arc::clone(&arc),
                            lease_id: grant.lease_id.clone(),
                            bytes: grant.bytes,
                            generation,
                            last_used: tick,
                            pins: 1,
                        },
                    );
                    return Ok(GraphHandle {
                        cache: Arc::clone(self),
                        root,
                        graph: arc,
                    });
                } else {
                    None
                }
            };
            self.release_lease(&grant.lease_id);
            if let Some(g) = raced {
                return Ok(GraphHandle {
                    cache: Arc::clone(self),
                    root,
                    graph: g,
                });
            }
        }
    }

    /// True when this worker must initialize its AST engine before syncing
    /// shared graphs to `generation`.
    pub fn needs_refresh_engine(&self, generation: u64) -> bool {
        let st = self.lock();
        st.applied_generation != generation && !st.entries.is_empty()
    }

    /// Advance the shared cache to `generation`.
    ///
    /// When the generation advances by one with a small inotify delta set and
    /// an AST engine is available, unpinned graphs are refreshed incrementally;
    /// otherwise (overflow, unexplained generation bump, missing engine, or
    /// multi-generation jump) entries are evicted conservatively and rebuilt on
    /// demand. The caller's `pending` set is drained once per generation.
    pub fn sync_generation(
        &self,
        generation: u64,
        pending: &Mutex<(BTreeSet<PathBuf>, bool)>,
        mut ast_engine: Option<&mut AstQueryEngine>,
    ) {
        let mut st = self.lock();
        if st.applied_generation == generation {
            return;
        }
        let (deltas, overflow) = {
            let mut g = pending.lock().unwrap_or_else(|e| e.into_inner());
            let ov = g.1;
            let paths: Vec<PathBuf> = std::mem::take(&mut g.0).into_iter().collect();
            g.1 = false;
            (paths, ov)
        };
        let can_refresh = generation == st.applied_generation.saturating_add(1)
            && !overflow
            && !deltas.is_empty()
            && deltas.len() <= MAX_REFRESH_DELTAS
            && ast_engine.is_some();
        let mut releases: Vec<String> = Vec::new();
        let mut local_evictions = 0u64;
        let mut local_refreshes = 0u64;
        let mut local_failures = 0u64;
        if !can_refresh {
            for (_, entry) in st.entries.drain() {
                releases.push(entry.lease_id);
                local_evictions = local_evictions.saturating_add(1);
            }
        } else {
            let eng = ast_engine.as_mut().expect("checked");
            let mut stale_roots: Vec<PathBuf> = Vec::new();
            for (root, entry) in st.entries.iter_mut() {
                let matching: Vec<PathBuf> = deltas
                    .iter()
                    .filter(|p| p.starts_with(root))
                    .cloned()
                    .collect();
                if matching.is_empty() {
                    entry.generation = generation;
                    continue;
                }
                if entry.pins > 0 {
                    stale_roots.push(root.clone());
                    continue;
                }
                match Arc::get_mut(&mut entry.graph) {
                    Some(graph) => match graph.refresh_changed_files(&matching, eng, None) {
                        Ok(()) => {
                            entry.generation = generation;
                            local_refreshes = local_refreshes.saturating_add(1);
                        }
                        Err(_) => {
                            local_failures = local_failures.saturating_add(1);
                            stale_roots.push(root.clone());
                        }
                    },
                    None => stale_roots.push(root.clone()),
                }
            }
            for root in stale_roots {
                if let Some(old) = st.entries.remove(&root) {
                    releases.push(old.lease_id);
                    local_evictions = local_evictions.saturating_add(1);
                }
            }
        }
        st.applied_generation = generation;
        st.evictions = st.evictions.saturating_add(local_evictions);
        st.refreshes = st.refreshes.saturating_add(local_refreshes);
        st.refresh_failures = st.refresh_failures.saturating_add(local_failures);
        drop(st);
        for lease in releases {
            self.release_lease(&lease);
        }
    }
}
