// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

// ---------------------------------------------------------------------------
// #968 (Wave-2 Tier-C3) — async rebuild + double-buffering.
//
// Prior to #968 every HNSW rebuild ran SYNCHRONOUSLY on the request thread:
// `Self::build_hnsw(&state.all_entries)` is CPU-bound (graph construction
// is O(N log N) with constant factors that put 100k vectors at ~3-10s on
// commodity hardware) and the producer's `insert()` call simply blocked
// until the new graph was ready. Search callers contending for the same
// `inner` mutex blocked too — recall p95 spiked from <20 ms to multi-second.
//
// The fix is a double-buffer pattern with background-task swap-in:
//   • The `active` slot (inside `IndexState`) is the index that serves
//     reads. Search holds the inner lock only long enough to clone the
//     overflow + collect valid IDs; the HNSW search itself runs against
//     the active graph held under the same lock (instant-distance's
//     `Search::default()` is per-call scratch, no shared state).
//   • The `warming` slot is `Arc<Mutex<Option<HnswMap>>>`. A background
//     thread (`std::thread::spawn` — HNSW build is CPU-bound; no tokio
//     runtime needed) builds the new graph from a snapshot of
//     `all_entries`, then drops it into `warming`. On the next
//     `try_swap_warming()` (called from search + insert + explicit poll)
//     the warmed graph atomically replaces `active`. The mutex hold
//     spans only the std::mem::swap — microseconds.
//   • Concurrent writes during rebuild: writes flow into `overflow` and
//     `all_entries` normally while the background task is building from
//     the snapshot. On swap, we trim `overflow` of the entries already
//     captured in the snapshot (the snapshot length is recorded when the
//     job kicks off). Entries inserted AFTER the snapshot remain in
//     overflow and are searched linearly until the next rebuild captures
//     them. No write is ever dropped.
//   • Rebuild failures: a panicking build-thread leaves `warming`
//     untouched (`None`); `active` is unchanged. The `JoinHandle` exposes
//     the panic to the caller via `JoinHandle::join()`. The
//     `rebuild_in_flight` atomic flips back to `false` whether the
//     thread succeeded or panicked (via a drop-guard `RebuildGuard`).
// ---------------------------------------------------------------------------

/// Snapshot-bound rebuild job. Carries the captured `all_entries` plus
/// the highest `seq_id` covered by the snapshot so the post-swap overflow
/// trim drops ONLY entries with `seq_id <= snapshot_max_seq_id`. Entries
/// inserted AFTER the snapshot carry strictly larger `seq_id`s and remain
/// in overflow untouched even if concurrent evictions or `remove()` calls
/// occurred mid-rebuild (PERF-P0-1, #10830).
pub(super) struct RebuildSnapshot {
    pub(super) entries: Vec<(String, Vec<f32>)>,
    /// Highest `seq_id` present in `all_entries` when the snapshot was captured
    /// (`0` if empty). On swap, `try_swap_warming` pops `overflow` entries from
    /// the front while `entry.seq_id <= snapshot_max_seq_id`.
    pub(super) snapshot_max_seq_id: u64,
    /// PERF-P0-1 (#10830) — `IndexState::seq_epoch` at snapshot time. Only
    /// mismatches if `u64::MAX` `seq_id` compaction happened mid-rebuild.
    pub(super) seq_epoch: u64,
    /// Monotonic rebuild sequence allocated under `IndexState` lock so an
    /// older rebuild can never overwrite a newer active graph on swap.
    pub(super) rebuild_seq: u64,
}

/// Drop-guard that clears the `rebuild_in_flight` flag even if the
/// background build panics. Without this, a panic in `build_hnsw` (e.g.
/// OOM in `instant_distance::Builder::build`) would leave the flag
/// stuck-on and prevent any future rebuild from being scheduled.
pub(super) struct RebuildGuard {
    pub(super) flag: Arc<AtomicBool>,
}

impl Drop for RebuildGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

/// #968 / PERF-P0-1 (#10830) — payload the rebuild thread parks in the
/// `warming` slot when the build completes. Carries the new graph plus the
/// highest `seq_id` covered by the snapshot and its `seq_epoch`, so the swap
/// path trims `overflow` by monotonic `seq_id` rather than positional count.
pub(super) struct RebuildResult {
    pub(super) hnsw: Option<HnswMap<EmbeddingPoint, String>>,
    /// Highest `seq_id` captured in the snapshot this graph was built from.
    pub(super) snapshot_max_seq_id: u64,
    /// `IndexState::seq_epoch` when the snapshot was captured.
    pub(super) seq_epoch: u64,
    /// Monotonic rebuild sequence from the originating [`RebuildSnapshot`].
    pub(super) rebuild_seq: u64,
}

/// A search result from the vector index.
#[derive(Debug, Clone)]
pub struct VectorHit {
    pub id: String,
    pub distance: f32,
}

/// v0.9 #1005 — the swappable vector-search seam.
///
/// Named `VectorSearchIndex` (NOT `VectorIndex` — that name is the
/// concrete HNSW struct below, with 23+ callers). The existing
/// [`VectorIndex`] implements this trait verbatim as the inert
/// default backend; the shared daemon state holds
/// `Arc<tokio::sync::Mutex<Option<Box<dyn VectorSearchIndex>>>>`
/// (previously `Option<VectorIndex>`), so an alternative backend
/// (the deferred #1860 v1.0 substrate) can slot in without touching
/// the recall/write pipelines. Signatures are matched to the live
/// reality: `&self` + interior mutability (the callers share the
/// index across threads behind non-exclusive refs) and `String`
/// memory-id keys (the live cid shape).
///
/// `Send + Sync` supertraits (M-TYPES-SEND): every holder shares the
/// boxed index across the tokio runtime and the #968 rebuild thread.
///
/// Dyn-dispatch cost note (M-DI-HIERARCHY / trait-dyn-vs-generic):
/// each trait method is called at most a handful of times per
/// request (one `search` per recall, one `insert` per write), and
/// every method body is milliseconds-scale (ANN walk, lock
/// acquisition), so the vtable hop is noise. The hot inner loops
/// (`cosine_distance`, the graph walk) remain static calls inside
/// the concrete impl.
pub trait VectorSearchIndex: Send + Sync {
    /// Add a new entry to the index (goes to overflow until the next
    /// rebuild). See [`VectorIndex::insert`] for the default
    /// backend's eviction / strict-dim semantics.
    fn insert(&self, id: String, embedding: Vec<f32>);

    /// Search for the `k` nearest neighbors, optionally restricted to
    /// an id `allowlist` (the §5.2 lazy walk). `None` = the legacy
    /// unfiltered global-cutoff search, byte-identical to pre-#1005.
    /// Results are sorted by ascending distance (closest first).
    fn search(&self, query: &[f32], k: usize, allowlist: Option<&[String]>) -> Vec<VectorHit>;

    /// Remove an entry by id (excluded from results immediately;
    /// physically dropped on the next rebuild).
    fn remove(&self, id: &str);

    /// Total number of live entries (graph + overflow).
    fn len(&self) -> usize;

    /// `true` when the index holds no live entries.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `true` when a search can observe every live entry (#1579
    /// async-boot coverage accounting).
    fn is_fully_searchable(&self) -> bool;

    /// Schedule a full background rebuild; returns the build thread's
    /// handle (#968 double-buffer contract).
    fn rebuild_async(&self) -> JoinHandle<()>;

    /// Bulk-seed boot entries and schedule the graph build (#1579 B3
    /// async-boot path).
    fn seed_and_rebuild_async(&self, entries: Vec<(String, Vec<f32>)>) -> JoinHandle<()>;

    /// Blocking boot warm-up: seed + drive rebuild→swap to
    /// completion; returns the number of entries seeded (#1579 B3).
    fn warm_boot(&self, entries: Vec<(String, Vec<f32>)>) -> usize;

    /// Wire the eviction-event sink (v0.7.0 R3-S1 hook plumbing).
    fn set_eviction_sink(&self, sink: Sender<EvictionEvent>);
}

/// v0.9 #1005 — the inert default backend: the existing HNSW
/// [`VectorIndex`] implements the seam verbatim. Every method
/// forwards to the pre-existing inherent method; behavior through the
/// trait is byte-identical to a direct call.
impl VectorSearchIndex for VectorIndex {
    fn insert(&self, id: String, embedding: Vec<f32>) {
        VectorIndex::insert(self, id, embedding);
    }

    fn search(&self, query: &[f32], k: usize, allowlist: Option<&[String]>) -> Vec<VectorHit> {
        self.search_filtered(query, k, allowlist)
    }

    fn remove(&self, id: &str) {
        VectorIndex::remove(self, id);
    }

    fn len(&self) -> usize {
        VectorIndex::len(self)
    }

    fn is_empty(&self) -> bool {
        VectorIndex::is_empty(self)
    }

    fn is_fully_searchable(&self) -> bool {
        VectorIndex::is_fully_searchable(self)
    }

    fn rebuild_async(&self) -> JoinHandle<()> {
        VectorIndex::rebuild_async(self)
    }

    fn seed_and_rebuild_async(&self, entries: Vec<(String, Vec<f32>)>) -> JoinHandle<()> {
        VectorIndex::seed_and_rebuild_async(self, entries)
    }

    fn warm_boot(&self, entries: Vec<(String, Vec<f32>)>) -> usize {
        VectorIndex::warm_boot(self, entries)
    }

    fn set_eviction_sink(&self, sink: Sender<EvictionEvent>) {
        VectorIndex::set_eviction_sink(self, sink);
    }
}

/// v0.9 #1005 (G2) — construct the default backend as a boxed seam
/// object with the operator-resolved capacity + hard-fail mode. The
/// single funnel the daemon boot path uses, so the knob wiring cannot
/// drift between surfaces.
#[must_use]
pub fn boxed_default_index(capacity: usize, hard_fail_at_cap: bool) -> Box<dyn VectorSearchIndex> {
    Box::new(VectorIndex::empty_with_capacity(capacity, hard_fail_at_cap))
}

/// v1.0.0 #1860 — backend-RESOLVING funnel: the single seam the daemon
/// boot path calls. Default build: identical to
/// [`boxed_default_index`]. Under the OFF-by-default `vectorlite`
/// feature it first offers the boot to the opt-in vectorlite backend
/// ([`crate::vectorlite::boxed_from_env`]), which selects itself ONLY
/// when the operator set `AI_MEMORY_VECTORLITE_EXTENSION` AND the
/// extension loads + smoke-verifies — any failure falls closed to the
/// default backend here (degrade, never corrupt; the ANN index is a
/// derived artifact either way).
#[must_use]
pub fn boxed_configured_index(
    capacity: usize,
    hard_fail_at_cap: bool,
) -> Box<dyn VectorSearchIndex> {
    #[cfg(feature = "vectorlite")]
    if let Some(idx) = crate::vectorlite::boxed_from_env(capacity, hard_fail_at_cap) {
        return idx;
    }
    boxed_default_index(capacity, hard_fail_at_cap)
}

/// v1.0.0 #1860 — the `Arc`-shaped twin of [`boxed_configured_index`]
/// for the MCP stdio boot path (which shares its index with the warm
/// thread via `Arc<dyn VectorSearchIndex>`). Same resolution + same
/// fail-closed fallback; both funnels share
/// `crate::vectorlite::from_env` so the semantics cannot drift.
#[must_use]
pub fn arc_configured_index(
    capacity: usize,
    hard_fail_at_cap: bool,
) -> std::sync::Arc<dyn VectorSearchIndex> {
    #[cfg(feature = "vectorlite")]
    if let Some(idx) = crate::vectorlite::from_env(capacity, hard_fail_at_cap) {
        return std::sync::Arc::new(idx);
    }
    std::sync::Arc::new(VectorIndex::empty_with_capacity(capacity, hard_fail_at_cap))
}

impl VectorIndex {
    /// Shared constructor body — every public constructor funnels
    /// through here so the `IndexState` field set cannot drift
    /// between them (v0.9 #1005 G2 refactor; behavior-identical).
    fn new_with(
        entries: Vec<(String, Vec<f32>)>,
        max_entries: usize,
        hard_fail_at_cap: bool,
    ) -> Self {
        let hnsw = Self::build_hnsw(&entries);
        let mut all_entries = std::collections::VecDeque::with_capacity(entries.len());
        let mut next_seq_id = 1_u64;
        for (id, embedding) in entries {
            let seq_id = next_seq_id;
            next_seq_id = next_seq_id.saturating_add(1);
            all_entries.push_back(IndexedEntry {
                seq_id,
                id,
                embedding,
            });
        }
        let initial_len = all_entries.len();
        let graph_max_seq_id = if hnsw.is_some() {
            all_entries.back().map_or(0, |e| e.seq_id)
        } else {
            0
        };
        set_hnsw_size_gauge(initial_len);
        VectorIndex {
            inner: RwLock::new(IndexState {
                hnsw,
                overflow: std::collections::VecDeque::new(),
                all_entries,
                max_entries,
                hard_fail_at_cap,
                next_seq_id,
                seq_epoch: 0,
                valid_ids_cache: None,
                graph_max_seq_id,
                next_rebuild_seq: 1,
                active_rebuild_seq: 0,
            }),
            eviction_sink: Mutex::new(None),
            warming: Arc::new(Mutex::new(None)),
            warming_ready: Arc::new(AtomicBool::new(false)),
            rebuild_in_flight: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Build a new index from a list of (`memory_id`, embedding) pairs.
    pub fn build(entries: Vec<(String, Vec<f32>)>) -> Self {
        Self::new_with(entries, DEFAULT_MAX_ENTRIES, false)
    }

    /// Build an empty index.
    pub fn empty() -> Self {
        Self::new_with(Vec::new(), DEFAULT_MAX_ENTRIES, false)
    }

    /// v0.9 #1005 (G2) — build an index from entries with an
    /// operator-resolved eviction cap + hard-fail mode (the
    /// `[limits].vector_index_capacity` /
    /// [`crate::config::ENV_VECTOR_INDEX_HARD_FAIL`] wiring). `capacity` of `0` is
    /// treated as "unset" and falls back to [`DEFAULT_MAX_ENTRIES`]
    /// (matching the resolver's non-positive-is-unset ladder rule).
    #[must_use]
    pub fn build_with_capacity(
        entries: Vec<(String, Vec<f32>)>,
        capacity: usize,
        hard_fail_at_cap: bool,
    ) -> Self {
        let cap = if capacity == 0 {
            DEFAULT_MAX_ENTRIES
        } else {
            capacity
        };
        Self::new_with(entries, cap, hard_fail_at_cap)
    }

    /// v0.9 #1005 (G2) — empty-index variant of
    /// [`Self::build_with_capacity`]. Used by the daemon / MCP boot
    /// paths, which bind an empty index and warm it asynchronously.
    #[must_use]
    pub fn empty_with_capacity(capacity: usize, hard_fail_at_cap: bool) -> Self {
        Self::build_with_capacity(Vec::new(), capacity, hard_fail_at_cap)
    }

    /// v0.7.0 R3-S1 — Build an empty index with a custom eviction
    /// cap. Test-only: lets a 5-entry insert sequence exercise the
    /// eviction edge in milliseconds (vs. the ~minute-scale cost of
    /// inserting 100k vectors at the production cap). The knob is
    /// stored per-instance so concurrent tests using the default
    /// cap are unaffected.
    #[doc(hidden)]
    #[must_use]
    pub fn with_max_entries_for_test(max_entries: usize) -> Self {
        Self::new_with(Vec::new(), max_entries, false)
    }

    /// v0.7.0 (R3-S1) — wire the eviction sink.
    ///
    /// The daemon calls this once at startup with the send-half of an
    /// mpsc channel; a hook-aware observer task drains the recv-half
    /// off the hot path and fires the `on_index_eviction` chain
    /// (`fire_on_index_eviction` in `src/hooks/chain.rs`). Replacing
    /// an existing sink is allowed — useful when the daemon
    /// reconfigures the hook chain at runtime — and drops the prior
    /// sender, which terminates the prior observer cleanly.
    ///
    /// Build-time / CLI / test builds that never wire a sink retain
    /// the `None` default; the eviction path's `try_send` then
    /// becomes a no-op short-circuit so there is no measurable cost
    /// to leaving the sink unset.
    pub fn set_eviction_sink(&self, sink: Sender<EvictionEvent>) {
        if let Ok(mut guard) = self.eviction_sink.lock() {
            *guard = Some(sink);
        }
    }

    pub(super) fn build_hnsw(
        entries: &[(String, Vec<f32>)],
    ) -> Option<HnswMap<EmbeddingPoint, String>> {
        if entries.is_empty() {
            return None;
        }
        let points: Vec<EmbeddingPoint> = entries
            .iter()
            .map(|(_, emb)| EmbeddingPoint(emb.clone()))
            .collect();
        let values: Vec<String> = entries.iter().map(|(id, _)| id.clone()).collect();
        Some(Builder::default().build(points, values))
    }

    /// Return the total number of indexed entries (HNSW + overflow).
    pub fn len(&self) -> usize {
        let state = match self.inner.read() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.all_entries.len()
    }

    /// `true` when the index holds no live entries at all.
    ///
    /// #1579 QC — load-bearing for the proactive-conflict dispatch:
    /// an EMPTY index is *vacuously* [`Self::is_fully_searchable`]
    /// (`0 + 0 >= 0`), but during the async-boot LOAD phase — after
    /// the daemon binds with `VectorIndex::empty()` and before the
    /// boot loader's `seed_entries` lands (the `get_all_embeddings`
    /// read is the long pole at 100k rows) — emptiness says nothing
    /// about what the DB holds. Callers that would otherwise trust a
    /// fully-searchable index (the #519 conflict check) must ALSO
    /// require non-emptiness, so that window routes to the bounded
    /// recency-scan fallback instead of consulting an index that
    /// cannot return anything.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// #968 — Schedule a full HNSW rebuild on a background thread and
    /// return the [`JoinHandle`] for callers that want to observe
    /// completion. The build does NOT hold the inner mutex; readers
    /// and writers continue to operate against `active` + `overflow`
    /// while the new graph warms up. On success, the warmed graph
    /// lands in the `warming` slot and is swapped into `active` by
    /// the next reader/writer (or by the foreground `rebuild` shim's
    /// post-join `try_swap_warming` call).
    ///
    /// Concurrency contract:
    /// - At most one rebuild runs at a time (gated by the
    ///   `rebuild_in_flight` atomic). A second `rebuild_async` call
    ///   while a build is in flight returns a no-op handle (the
    ///   spawned closure short-circuits if the CAS fails — the in-
    ///   flight build will pick up the latest entries via the next
    ///   trigger).
    /// - Writes during the build flow into `overflow` and
    ///   `all_entries` normally. The swap path uses the snapshot
    ///   length captured at spawn time to trim only the overflow
    ///   entries that are now in the new graph; entries inserted
    ///   AFTER the snapshot remain in overflow for the next cycle.
    /// - Search is unaffected: it reads `active` + `overflow` under
    ///   the inner mutex, both of which remain coherent throughout.
    ///
    /// Failure: a panic inside the build thread is observable via
    /// `JoinHandle::join()`; `active` is unchanged. The
    /// `rebuild_in_flight` flag is cleared by the `RebuildGuard`
    /// drop-guard whether the build succeeded or panicked.
    pub fn rebuild_async(&self) -> JoinHandle<()> {
        // Snapshot under the inner lock so we capture a consistent
        // entries list. Read-only; we do not mutate `all_entries`
        // here. If a rebuild is already in flight, return a no-op
        // handle (a thread that joins instantly).
        let snapshot = {
            let mut state = match self.inner.write() {
                Ok(s) => s,
                Err(poisoned) => poisoned.into_inner(),
            };
            if self
                .rebuild_in_flight
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                // Already running — return an instantly-completing
                // handle. The caller's `join()` returns `Ok(())`.
                return std::thread::spawn(|| {});
            }
            let snapshot_max_seq_id = state.all_entries.back().map_or(0, |e| e.seq_id);
            let rebuild_seq = state.next_rebuild_seq;
            state.next_rebuild_seq = state.next_rebuild_seq.saturating_add(1);
            let entries: Vec<(String, Vec<f32>)> = state
                .all_entries
                .iter()
                .map(|e| (e.id.clone(), e.embedding.clone()))
                .collect();
            RebuildSnapshot {
                entries,
                snapshot_max_seq_id,
                seq_epoch: state.seq_epoch,
                rebuild_seq,
            }
        };
        self.spawn_rebuild(snapshot)
    }

    /// #968 — internal: spawn the rebuild thread for a captured
    /// snapshot. The caller is expected to have flipped
    /// `rebuild_in_flight` to `true` already (via CAS). The drop-guard
    /// inside the thread clears the flag whether the build succeeds
    /// or panics.
    pub(super) fn spawn_rebuild(&self, snapshot: RebuildSnapshot) -> JoinHandle<()> {
        let warming = Arc::clone(&self.warming);
        let warming_ready = Arc::clone(&self.warming_ready);
        let in_flight = Arc::clone(&self.rebuild_in_flight);
        std::thread::spawn(move || {
            // RAII clears `rebuild_in_flight` even on panic.
            let _guard = RebuildGuard { flag: in_flight };
            // CPU-bound graph build runs OUTSIDE the inner lock.
            // This is the load-bearing change for #968: readers and
            // writers continue to make progress while this runs.
            let hnsw = VectorIndex::build_hnsw(&snapshot.entries);
            let result = RebuildResult {
                hnsw,
                snapshot_max_seq_id: snapshot.snapshot_max_seq_id,
                seq_epoch: snapshot.seq_epoch,
                rebuild_seq: snapshot.rebuild_seq,
            };
            // Park the result in the warming slot. The next caller
            // through `try_swap_warming` will move it into `active`.
            // Holding the warming mutex here is microseconds.
            if let Ok(mut slot) = warming.lock() {
                // Overwrite any older warmed result that was never
                // swapped (e.g. two rebuilds completed before any
                // reader ran). The newer build is by definition a
                // superset of the older one's entries, so dropping
                // the older result is correct.
                *slot = Some(result);
                warming_ready.store(true, Ordering::Release);
            }
        })
    }

    #[cfg(test)]
    pub(super) fn park_warming_for_test(&self, result: RebuildResult) {
        let mut slot = self.warming.lock().unwrap();
        *slot = Some(result);
        self.warming_ready.store(true, Ordering::Release);
    }

    /// #968 / PERF-P0-1 / PERF-P1-4 (#10830) — Swap the warming slot into
    /// active if a warmed graph is ready. Uses a lock-free `Acquire`/`Release`
    /// atomic fast-path (`warming_ready`) so normal searches never acquire any
    /// lock when no rebuild is pending, preserving global lock order
    /// `inner -> warming`.
    ///
    /// Returns `true` if a swap occurred, `false` otherwise.
    pub fn try_swap_warming(&self) -> bool {
        if !self.warming_ready.load(Ordering::Acquire) {
            return false;
        }
        // Acquire `inner` BEFORE popping `warming` (global lock order:
        // `inner -> warming`; `spawn_rebuild` takes only `warming`) so a
        // preempted thread holding an older `RebuildResult` can NEVER swap it
        // after a newer rebuild already installed into `state`.
        let mut state = match self.inner.write() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        let Some(result) = self.warming.lock().ok().and_then(|mut g| {
            let taken = g.take();
            self.warming_ready.store(false, Ordering::Release);
            taken
        }) else {
            return false;
        };
        // PERF-P0-1 (#10830) — epoch check protects against the theoretical
        // `u64::MAX` `seq_id` compaction mid-rebuild. Normal evictions and
        // `remove()` calls do NOT bump `seq_epoch`, so in-flight rebuilds are
        // no longer discarded at capacity (fixing the rebuild livelock).
        if result.seq_epoch != state.seq_epoch {
            const T: &str = "hnsw.rebuild";
            const M_STALE_EPOCH: &str =
                "dropping stale warming result (seq_id compaction occurred mid-rebuild, PERF-P0-1)";
            let (se, ce) = (result.seq_epoch, state.seq_epoch);
            tracing::warn!(target: T, snapshot_epoch = se, current_epoch = ce, "{M_STALE_EPOCH}");
            return false;
        }
        // Reject any stale rebuild whose sequence does not strictly advance
        // `active_rebuild_seq` so `graph_max_seq_id` can never regress.
        if result.rebuild_seq <= state.active_rebuild_seq {
            const T: &str = "hnsw.rebuild";
            const M_STALE_SEQ: &str =
                "dropping stale warming result (rebuild_seq <= active_rebuild_seq, PERF-P0-1)";
            let (rs, cs) = (result.rebuild_seq, state.active_rebuild_seq);
            tracing::warn!(target: T, rebuild_seq = rs, active_rebuild_seq = cs, "{M_STALE_SEQ}");
            return false;
        }
        state.hnsw = result.hnsw;
        state.active_rebuild_seq = result.rebuild_seq;
        state.graph_max_seq_id = if state.hnsw.is_some() {
            result.snapshot_max_seq_id
        } else {
            0
        };
        // Trim overflow by monotonic `seq_id`: pop ONLY entries already
        // captured in the rebuilt graph (`seq_id <= snapshot_max_seq_id`).
        // Post-snapshot inserts carry `seq_id > snapshot_max_seq_id` and
        // remain in overflow untouched even if earlier entries were evicted
        // or removed mid-rebuild.
        while state
            .overflow
            .front()
            .is_some_and(|e| e.seq_id <= result.snapshot_max_seq_id)
        {
            state.overflow.pop_front();
        }
        let current_len = state.all_entries.len();
        drop(state);
        set_hnsw_size_gauge(current_len);
        true
    }

    /// #1579 / PERF-P0-1 (#10830) — `true` when a search against this index
    /// can observe every live entry: the entries in `all_entries` covered by
    /// the active graph (`seq_id <= graph_max_seq_id`) plus the linearly-scanned
    /// `overflow` cover `all_entries`. `false` during the async-boot warm
    /// window when [`Self::seed_entries`] has parked DB-loaded entries in
    /// `all_entries` that are in neither the active graph nor `overflow`.
    pub fn is_fully_searchable(&self) -> bool {
        // Opportunistically land any warmed graph first so a caller
        // probing right after a rebuild finished sees the swapped
        // state (mirrors `search`/`insert`).
        self.try_swap_warming();
        let state = match self.inner.read() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        let covered_in_graph = if state.hnsw.is_some() {
            state
                .all_entries
                .partition_point(|e| e.seq_id <= state.graph_max_seq_id)
        } else {
            0
        };
        covered_in_graph + state.overflow.len() >= state.all_entries.len()
    }

    /// #1579 B3 — bulk-load DB-resident entries into the index
    /// WITHOUT building the graph (the async-boot path). Entries land
    /// in `all_entries` only; they become searchable when the
    /// follow-up rebuild (see [`Self::seed_and_rebuild_async`]) swaps
    /// its graph in. Ids already present (e.g. a row written through
    /// `insert()` between the caller's DB snapshot and this call) are
    /// skipped so the index never double-counts. Returns the number of
    /// entries actually seeded.
    ///
    /// Deliberately does NOT enforce `max_entries` eviction here —
    /// the legacy synchronous boot path (`VectorIndex::build` over
    /// `get_all_embeddings`) never evicted at boot either, and the
    /// first post-boot `insert()` applies the cap exactly as before.
    pub fn seed_entries(&self, entries: Vec<(String, Vec<f32>)>) -> usize {
        let mut state = match self.inner.write() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        let existing: std::collections::HashSet<std::sync::Arc<str>> = state
            .all_entries
            .iter()
            .map(|entry| std::sync::Arc::<str>::from(entry.id.as_str()))
            .collect();
        let mut seeded = 0usize;
        for (id, embedding) in entries {
            if existing.contains(id.as_str()) {
                continue;
            }
            let seq_id = state.alloc_seq_id();
            if let Some(ref mut cache) = state.valid_ids_cache {
                cache.insert(std::sync::Arc::<str>::from(id.as_str()));
            }
            state.all_entries.push_back(IndexedEntry {
                seq_id,
                id,
                embedding,
            });
            seeded += 1;
        }
        let current_len = state.all_entries.len();
        drop(state);
        set_hnsw_size_gauge(current_len);
        seeded
    }

    /// #1579 B3 — async-boot warm-up: seed DB-loaded entries (see
    /// [`Self::seed_entries`]) and schedule the graph build on the
    /// existing #968 double-buffer rebuild machinery. Returns the
    /// rebuild thread's [`JoinHandle`]; the caller (the boot loader)
    /// joins it off the request path and then calls
    /// [`Self::try_swap_warming`] + emits the operator-visible
    /// "index warm" line.
    ///
    /// If a routine rebuild is already in flight (its snapshot
    /// predates the seed), `rebuild_async` returns a no-op handle and
    /// the seeded entries stay graph-invisible until a later rebuild;
    /// the boot loader detects that via [`Self::is_fully_searchable`]
    /// and issues a make-up `rebuild`.
    pub fn seed_and_rebuild_async(&self, entries: Vec<(String, Vec<f32>)>) -> JoinHandle<()> {
        self.seed_entries(entries);
        self.rebuild_async()
    }

    /// #1579 B3 — blocking boot warm-up for callers that hold the
    /// index directly (the MCP stdio boot thread; tests). Seeds the
    /// DB-loaded entries and drives rebuild→swap to completion,
    /// returning the number of entries seeded. Each step takes the
    /// inner mutex only briefly (the graph build itself runs on the
    /// #968 background thread against a snapshot), so concurrent
    /// readers/writers on other threads keep making progress — the
    /// CALLING thread is the only one parked.
    ///
    /// The retry loop covers the rebuild-CAS race: if a routine
    /// 200-overflow rebuild was already in flight when our seed
    /// landed, `rebuild_async` short-circuits to a no-op handle and
    /// the in-flight build's pre-seed snapshot cannot cover the
    /// seeded rows — `is_fully_searchable` stays `false` and the loop
    /// schedules a make-up rebuild once the CAS frees up.
    pub fn warm_boot(&self, entries: Vec<(String, Vec<f32>)>) -> usize {
        let seeded = self.seed_entries(entries);
        loop {
            let handle = self.rebuild_async();
            let _ = handle.join();
            // `is_fully_searchable` opportunistically swaps any warmed
            // graph before evaluating coverage.
            if self.is_fully_searchable() {
                return seeded;
            }
            std::thread::sleep(REBUILD_WAIT_POLL_INTERVAL);
        }
    }
}
