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
/// the overflow length at snapshot time so the post-swap overflow trim
/// is deterministic. The trim must use the overflow length specifically
/// (NOT `all_entries.len()`) because writes between snapshot and swap
/// extend overflow; only the overflow PREFIX whose entries are now in
/// the new graph is safe to drop.
pub(super) struct RebuildSnapshot {
    pub(super) entries: Vec<(String, Vec<f32>)>,
    /// Length of `overflow` at the moment the snapshot was taken. The
    /// swap path drains the first `overflow_at_snapshot` entries from
    /// `state.overflow` — those entries are now in the new graph.
    /// Anything inserted AFTER the snapshot remains in overflow for
    /// the next rebuild cycle. Capturing the OVERFLOW length (not the
    /// all-entries length) is load-bearing for correctness under
    /// concurrent writes during rebuild.
    pub(super) overflow_at_snapshot: usize,
    /// v0.7.0 #1074 (SR-2 #2, HIGH) — generation counter snapshot.
    /// The eviction path bumps `state.overflow_generation` and
    /// `state.clear()`s `overflow`. If a rebuild snapshot was
    /// captured BEFORE the eviction, its `overflow_generation` will
    /// not match the post-eviction `state.overflow_generation`, and
    /// the swap path knows the snapshot is stale: it must NOT drain
    /// overflow entries (those entries are post-eviction inserts not
    /// in the snapshot's `entries`), and the warmed graph itself is
    /// stale (it was built from pre-eviction `all_entries` that have
    /// since been shrunk). The safe action is to drop the warmed
    /// result without swapping AND without draining, then let the
    /// next rebuild capture the current state.
    pub(super) overflow_generation: u64,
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

/// #968 — payload the rebuild thread parks in the `warming` slot when
/// the build completes. Carries the new graph PLUS the overflow length
/// at snapshot time so the swap path can trim `overflow` deterministically:
/// the prefix `..overflow_at_snapshot` is now in the graph; entries
/// inserted AFTER the snapshot (the suffix) remain in `overflow` for
/// the next cycle.
pub(super) struct RebuildResult {
    pub(super) hnsw: Option<HnswMap<EmbeddingPoint, String>>,
    pub(super) overflow_at_snapshot: usize,
    /// v0.7.0 #1074 — propagated from the snapshot so the swap path
    /// can detect a stale-by-eviction warming result.
    pub(super) overflow_generation: u64,
    /// #1579 — number of entries captured in the snapshot this graph
    /// was built from. On swap it becomes the new
    /// `IndexState::graph_entry_count`, the coverage accounting behind
    /// [`VectorIndex::is_fully_searchable`].
    pub(super) entries_in_graph: usize,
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
        let graph_entry_count = entries.len();
        VectorIndex {
            inner: Mutex::new(IndexState {
                hnsw,
                overflow: Vec::new(),
                all_entries: entries,
                max_entries,
                hard_fail_at_cap,
                overflow_generation: 0,
                valid_ids_cache: None,
                graph_entry_count,
            }),
            eviction_sink: Mutex::new(None),
            warming: Arc::new(Mutex::new(None)),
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

    fn build_hnsw(entries: &[(String, Vec<f32>)]) -> Option<HnswMap<EmbeddingPoint, String>> {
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
        let state = match self.inner.lock() {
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
            let state = match self.inner.lock() {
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
            RebuildSnapshot {
                entries: state.all_entries.clone(),
                overflow_at_snapshot: state.overflow.len(),
                overflow_generation: state.overflow_generation,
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
        let in_flight = Arc::clone(&self.rebuild_in_flight);
        std::thread::spawn(move || {
            // RAII clears `rebuild_in_flight` even on panic.
            let _guard = RebuildGuard { flag: in_flight };
            // CPU-bound graph build runs OUTSIDE the inner mutex.
            // This is the load-bearing change for #968: readers and
            // writers continue to make progress while this runs.
            let hnsw = VectorIndex::build_hnsw(&snapshot.entries);
            let result = RebuildResult {
                hnsw,
                overflow_at_snapshot: snapshot.overflow_at_snapshot,
                overflow_generation: snapshot.overflow_generation,
                entries_in_graph: snapshot.entries.len(),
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
            }
        })
    }

    /// #968 — Swap the warming slot into active if a warmed graph is
    /// ready. Called opportunistically from `search`, `insert`, and
    /// the post-join path of the sync `rebuild` shim. The swap holds
    /// the inner mutex for microseconds — just long enough to
    /// `std::mem::replace` the graph and trim the overflow.
    ///
    /// Returns `true` if a swap occurred, `false` otherwise. Test
    /// code uses the return value to verify the swap landed before
    /// asserting post-rebuild state.
    pub fn try_swap_warming(&self) -> bool {
        // Pop the warmed result FIRST so we hold the warming mutex
        // only long enough to take ownership. We then re-acquire the
        // inner mutex to swap it in. The two-mutex sequence is safe
        // (no ordering hazard with any other path that takes both).
        let Some(result) = self.warming.lock().ok().and_then(|mut g| g.take()) else {
            return false;
        };
        let mut state = match self.inner.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        // v0.7.0 #1074 (SR-2 #2, HIGH) — generation check. If the
        // overflow generation has bumped since the rebuild captured
        // its snapshot, the warming graph was built from pre-eviction
        // all_entries and the current overflow contains post-eviction
        // inserts that are NOT in that graph. Drop the warming result
        // entirely without swapping (the next rebuild captures the
        // current state cleanly). Pre-#1074 the swap would have
        // overwritten the live graph with a stale one AND drained
        // the post-eviction inserts from overflow — silently losing
        // them until the next rebuild.
        if result.overflow_generation != state.overflow_generation {
            tracing::warn!(
                target: "hnsw.rebuild",
                snapshot_gen = result.overflow_generation,
                current_gen = state.overflow_generation,
                "dropping stale warming result (eviction occurred mid-rebuild, #1074)"
            );
            return false;
        }
        state.hnsw = result.hnsw;
        // #1579 — coverage accounting for `is_fully_searchable`.
        state.graph_entry_count = result.entries_in_graph;
        // Trim overflow: the first `overflow_at_snapshot` entries are
        // now in the graph; entries inserted AFTER the snapshot
        // remain. Defensive `min` in case `remove` or eviction
        // shortened overflow while the build was running.
        let to_drain = result.overflow_at_snapshot.min(state.overflow.len());
        state.overflow.drain(..to_drain);
        true
    }

    /// #1579 — `true` when a search against this index can observe
    /// every live entry: the active graph (its build-time snapshot
    /// length) plus the linearly-scanned `overflow` cover
    /// `all_entries`. `false` exactly during the async-boot warm
    /// window, when [`Self::seed_entries`] has parked DB-loaded
    /// entries in `all_entries` but the background graph build has
    /// not swapped in yet — sequenced writes flow through `insert()`
    /// (graph- or overflow-visible) so they never break coverage, and
    /// removals/evictions only shrink `all_entries` (stale graph ids
    /// are filtered at search time), so the inequality is conservative
    /// in the safe direction.
    ///
    /// Consumers: the #519 proactive conflict check routes to its
    /// bounded-scan fallback while this is `false`; the boot loader
    /// uses it to decide whether a make-up rebuild is needed after a
    /// racing routine rebuild swallowed its CAS.
    pub fn is_fully_searchable(&self) -> bool {
        // Opportunistically land any warmed graph first so a caller
        // probing right after a rebuild finished sees the swapped
        // state (mirrors `search`/`insert`).
        self.try_swap_warming();
        let state = match self.inner.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.graph_entry_count + state.overflow.len() >= state.all_entries.len()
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
        let mut state = match self.inner.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        let existing: std::collections::HashSet<std::sync::Arc<str>> = state
            .all_entries
            .iter()
            .map(|(id, _)| std::sync::Arc::<str>::from(id.as_str()))
            .collect();
        let mut seeded = 0usize;
        for (id, emb) in entries {
            if existing.contains(id.as_str()) {
                continue;
            }
            state.all_entries.push((id, emb));
            seeded += 1;
        }
        if seeded > 0 {
            state.valid_ids_cache = None;
        }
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
