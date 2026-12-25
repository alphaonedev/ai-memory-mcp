// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HNSW (Hierarchical Navigable Small World) vector index for fast approximate
//! nearest-neighbor search over memory embeddings.
//!
//! Built on `instant-distance`. The index is constructed at startup from all
//! stored embeddings. New memories added during the session go into an overflow
//! list that is scanned linearly alongside the HNSW results — the index is
//! rebuilt lazily once the overflow exceeds a threshold.

use instant_distance::{Builder, HnswMap, Search};
// `instant_distance::Point` is the trait that supplies the
// `EmbeddingPoint::distance` method; it has to be in scope for the
// in-module tests (`embedding_point_distance_*`) to call it as a
// method. The lib code itself goes through the slice-borrow
// `cosine_distance` helper post-#1087 so the `Point` impl is the
// only consumer of the trait at the bare-name level.
#[cfg(test)]
use instant_distance::Point;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread::JoinHandle;

use crate::models::eviction_event::EvictionEvent;

/// Tracing target for the HNSW eviction worker (#1558 tracing-target SSOT).
const EVICTION_TRACE_TARGET: &str = "hnsw.eviction";

/// Machine-tag for capacity evictions (`EvictionEvent.reason`) — the
/// SSOT shared by every `VectorSearchIndex` backend (the default
/// index here + the #1860 vectorlite backend) so hook consumers see
/// one vocabulary regardless of the active backend.
pub const EVICTION_REASON_MAX_ENTRIES: &str = "max_entries_reached";

/// Maximum overflow entries before triggering a rebuild.
const REBUILD_THRESHOLD: usize = 200;

/// #1037 (2026-05-21) — bounded spin-wait window for [`VectorIndex::rebuild`]
/// (the sync shim) when [`VectorIndex::rebuild_async`] short-circuited to
/// a no-op handle because a prior async rebuild was still in flight.
/// 1 second is well under any sensible sync-rebuild expectation
/// (production callers use `rebuild_async`); the budget exists only
/// to convert "silently return stale graph" → "bounded timeout, then
/// best-effort swap".
const REBUILD_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
/// Poll cadence for bounded waits on an in-flight rebuild. Shared by
/// the [`VectorIndex::rebuild`] sync shim (#1037) and the #1579 B3
/// boot warm-up retry loops (`warm_boot`,
/// `daemon_runtime::spawn_vector_index_boot_load`).
pub const REBUILD_WAIT_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);

mod config;
mod eviction;
mod lifecycle;

pub use config::{
    CLI_HNSW_BUILD_MIN_ENTRIES, DEFAULT_MAX_ENTRIES, ENV_REQUIRE_DIM_MATCH,
    ENV_REQUIRE_EMBED_MODEL_MATCH, ENV_VECTOR_NS_ALLOWLIST, EmbeddingDimMismatch,
    set_strict_dim_for_test, set_strict_embed_model_match_for_test, strict_dim_enabled,
    strict_embed_model_match_enabled, vector_ns_allowlist_enabled,
};
pub use eviction::{evicted_recently, index_evictions_total, reset_eviction_counters_for_test};
use lifecycle::{RebuildResult, RebuildSnapshot};
pub use lifecycle::{
    VectorHit, VectorSearchIndex, arc_configured_index, boxed_configured_index, boxed_default_index,
};

// ---------------------------------------------------------------------------
// M8 (v0.7.0 round-2) — eviction-rate observability.
//
// Operators who hit the 100k cap need two signals:
//
//   1. Per-eviction WARN — surface every eviction event so operators
//      see drift before recall quality has noticeably degraded.
//   2. Rolling-rate ERROR — when the trailing-hour eviction rate
//      exceeds the M8 ceiling, escalate to ERROR so the ops dashboard
//      raises a page. The escalation message names the operator
//      knobs (`vector_index_capacity` / "move to dedicated vector DB")
//      so the on-call has the remediation in the log line.
//
// Implementation: a small fixed-size ring buffer of UNIX-nanosecond
// timestamps. Each eviction `push`es a stamp; the rolling-rate check
// counts how many stamps sit inside the trailing-hour window. The
// ring is locked behind a `Mutex` for write-coherent visibility; the
// path runs only on the eviction edge so the lock cost is negligible.
// ---------------------------------------------------------------------------

/// M8 eviction-rate ceiling: events / hour past which the rolling
/// observer escalates from WARN to ERROR.
const EVICTION_RATE_CEILING_PER_HOUR: usize = 10;

/// Rolling-hour ring buffer capacity. Chosen so the ring can hold the
/// ceiling plus headroom for burstiness; older entries are
/// transparently evicted on push.
const EVICTION_RATE_RING_CAP: usize = 64;

/// v0.7.0 #1093 — eviction-rate ring buffer. Switched from
/// `Mutex<Vec<u64>>` to `Mutex<VecDeque<u64>>` so the cap-eviction
/// path is O(1) `pop_front` instead of O(N) `Vec::remove(0)`.
static EVICTION_RATE_RING: Mutex<std::collections::VecDeque<u64>> =
    Mutex::new(std::collections::VecDeque::new());

/// M8 (v0.7.0 round-2) — push the latest eviction timestamp into the
/// rolling-hour ring and return how many stamps now sit inside the
/// trailing hour. Producers call this once per eviction event;
/// the caller branches on the returned count to escalate from WARN
/// (already emitted) to ERROR.
fn record_eviction_and_count_recent(now_nanos: u64) -> usize {
    const ONE_HOUR_NANOS: u64 = crate::SECS_PER_HOUR as u64 * 1_000_000_000;
    let cutoff = now_nanos.saturating_sub(ONE_HOUR_NANOS);
    let Ok(mut ring) = EVICTION_RATE_RING.lock() else {
        // Poisoned lock — observability is best-effort, return 0 so
        // the caller does not over-escalate.
        return 0;
    };
    // Drop stale entries first so the ring stays bounded and the
    // count reflects the trailing hour.
    ring.retain(|t| *t >= cutoff);
    if ring.len() >= EVICTION_RATE_RING_CAP {
        // v0.7.0 #1093 — VecDeque::pop_front is O(1); pre-#1093
        // Vec::remove(0) was O(N) (backing-buffer shift).
        ring.pop_front();
    }
    ring.push_back(now_nanos);
    ring.len()
}

/// #10830 (`SRE-P1-2`) — keep the Prometheus `ai_memory_hnsw_size` gauge
/// synchronized on construction, boot seeding, rebuild swap, insert, and remove.
pub(super) fn set_hnsw_size_gauge(len: usize) {
    crate::metrics::registry()
        .hnsw_size_gauge
        .set(i64::try_from(len).unwrap_or(i64::MAX));
}

/// A point in the HNSW index — wraps a dense embedding vector.
#[derive(Clone, Debug)]
pub struct EmbeddingPoint(pub Vec<f32>);

/// v0.7.0 #1087 — slice-borrow cosine-distance helper used by the
/// overflow scan in [`VectorIndex::search`] to compute distances
/// against the stored `Vec<f32>` without cloning each overflow
/// embedding into a fresh `EmbeddingPoint`. Embeddings are
/// L2-normalised so dot product = cosine similarity.
/// v0.9 #1005 (G4): under [`ENV_REQUIRE_DIM_MATCH`] strict mode a
/// dimension mismatch no longer silently compares the zip-truncated
/// shared prefix — the pair is collapsed to `f32::MAX` (ranks LAST,
/// and the recall pipeline's cosine gate drops it), with a one-shot
/// WARN carrying the typed [`EmbeddingDimMismatch`]. Tolerant default
/// (flag unset) keeps the legacy truncating comparison byte-identical.
#[inline]
fn cosine_distance(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() && strict_dim_enabled() {
        // #1005 G4 — WARN once per process, not once per pair: this
        // helper runs O(N log N) times per rebuild, and a per-call
        // WARN would flood the daemon log during one poisoned build.
        static WARN_ONCE: std::sync::Once = std::sync::Once::new();
        let mismatch = EmbeddingDimMismatch {
            expected: a.len(),
            actual: b.len(),
        };
        WARN_ONCE.call_once(|| {
            tracing::warn!(
                expected_dim = mismatch.expected,
                actual_dim = mismatch.actual,
                flag = ENV_REQUIRE_DIM_MATCH,
                "strict-dim mode: {mismatch}; ranking mismatched pair last \
                 instead of comparing the zip-truncated prefix (#1005 G4)"
            );
        });
        return f32::MAX;
    }
    let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    let dist = 1.0 - dot;
    // #1684 — a NaN/±Inf component (local seed/insert paths bypass
    // `federation::sanitize_shipped_vector`) makes `dist` non-finite; NaN is
    // UNORDERED under `partial_cmp`, which previously aborted the sort via
    // `.unwrap()` on `None` and killed the single-threaded MCP process.
    // Collapse non-finite to `f32::MAX` so a poisoned row ranks LAST instead of
    // corrupting (or crashing) the candidate set. Mirrors the finite-or-floor
    // defense in `Embedder::cosine_similarity` (src/embeddings.rs).
    if dist.is_finite() { dist } else { f32::MAX }
}

impl instant_distance::Point for EmbeddingPoint {
    fn distance(&self, other: &Self) -> f32 {
        cosine_distance(&self.0, &other.0)
    }
}

/// Thread-safe HNSW index over memory embeddings.
///
/// `#10830` (`PERF-P1-4`): `inner` is a [`RwLock`] and `warming_ready` is an
/// `Acquire`/`Release` atomic fast-path so `try_swap_warming()` is lock-free
/// when no rebuild is pending and concurrent `search()` calls acquire shared
/// read locks in parallel.
pub struct VectorIndex {
    /// The built HNSW index — maps embedding points to memory IDs.
    inner: RwLock<IndexState>,
    /// #968 — warming slot for the double-buffer pattern. The background
    /// rebuild thread parks the freshly-built graph here; readers/writers
    /// observe it via [`Self::try_swap_warming`] on their next inner-lock
    /// acquisition. `Some` means a rebuild has finished and is awaiting
    /// swap-in; `None` means no warmed graph is ready.
    warming: Arc<Mutex<Option<RebuildResult>>>,
    /// `#10830` (`PERF-P1-4`) — lock-free atomic fast-path indicating whether
    /// `warming` holds a freshly-built graph awaiting swap-in.
    warming_ready: Arc<AtomicBool>,
    /// #968 — coordinator flag. `true` while a background rebuild is in
    /// flight; prevents the auto-rebuild path in `insert()` from
    /// spawning a second concurrent build (one CPU-bound build at a
    /// time is enough — successive rebuilds chase the same target).
    /// Cleared by the rebuild thread's drop-guard whether the build
    /// succeeded or panicked.
    rebuild_in_flight: Arc<AtomicBool>,
    /// v0.7.0 (R3-S1) — eviction sink. The `MAX_ENTRIES`-triggered
    /// drain in `insert()` pushes an [`EvictionEvent`] onto this
    /// channel for each evicted id; a hook-aware observer above this
    /// layer drains the channel and fires the `on_index_eviction`
    /// chain off the hot path. Production wiring is the vectorlite
    /// adapter (`vectorlite.rs` forwards onto the inner index via
    /// [`Self::set_eviction_sink`]); `spawn_eviction_observer` is
    /// test-only. `daemon_runtime` does **not** populate this sink —
    /// a prior comment that claimed it did was the stale other half of
    /// the "never connected" claims-audit finding. Optional — CLI
    /// builds that never bring up the hooks pipeline leave it `None`
    /// and the sink-push is a no-op so eviction throughput is
    /// unaffected.
    ///
    /// `Mutex` (not `RwLock`) because writes happen exactly twice in
    /// the process lifetime (`set_eviction_sink` at startup and
    /// `Drop`) and reads happen only on the eviction edge which is
    /// itself already serialized through `inner`. The non-blocking
    /// `try_send` semantics on the channel make sink-push safe to
    /// hold across the inner-state lock without risk of deadlock.
    eviction_sink: Mutex<Option<Sender<EvictionEvent>>>,
}

struct IndexState {
    hnsw: Option<HnswMap<EmbeddingPoint, String>>,
    /// Entries added after the last rebuild. Searched linearly and keyed by
    /// monotonic `seq_id` so eviction and rebuild swaps preserve non-evicted /
    /// post-snapshot rows without clearing or discarding in-flight rebuilds.
    overflow: std::collections::VecDeque<IndexedEntry>,
    /// All live entries (for rebuild and FIFO eviction). Stored in a `VecDeque`
    /// so batch eviction from the front is O(excess) instead of O(N) shifting.
    all_entries: std::collections::VecDeque<IndexedEntry>,
    /// v0.7.0 R3-S1 — per-instance eviction cap. Defaults to
    /// [`DEFAULT_MAX_ENTRIES`] (the production 100k). Tests construct an
    /// index with a smaller cap via
    /// [`VectorIndex::with_max_entries_for_test`] so the eviction
    /// edge can be exercised without inserting 100k vectors. Storing
    /// the cap per-instance (rather than as a process-wide atomic)
    /// keeps concurrent tests independent.
    ///
    /// v0.9 #1005 (G2) — production caps now flow from
    /// `[limits].vector_index_capacity` /
    /// `AI_MEMORY_VECTOR_INDEX_CAPACITY` through
    /// [`VectorIndex::empty_with_capacity`] /
    /// [`VectorIndex::build_with_capacity`]; the compiled default
    /// stays [`DEFAULT_MAX_ENTRIES`].
    max_entries: usize,
    /// v0.9 #1005 (G2) — opt-in hard-fail-at-cap mode
    /// ([`crate::config::ENV_VECTOR_INDEX_HARD_FAIL`]). `true` ⇒ an
    /// insert arriving at capacity is REJECTED (ERROR log, index
    /// unchanged) instead
    /// of evicting the oldest entries. `false` (default) preserves
    /// the legacy evict-oldest behavior byte-identically.
    hard_fail_at_cap: bool,
    /// PERF-P0-1 (#10830) — next monotonic sequence ID assigned to entries
    /// pushed into `all_entries` (and `overflow`). Starts at 1 so `0` is the
    /// "no entries" sentinel. If `next_seq_id` ever reaches `u64::MAX`,
    /// [`IndexState::compact_seq_ids`] renumbers live entries in O(N) time and
    /// bumps `seq_epoch`.
    next_seq_id: u64,
    /// PERF-P0-1 (#10830) — epoch counter bumped ONLY on `u64::MAX` `seq_id`
    /// compaction. Normal evictions and `remove()` calls no longer discard
    /// in-flight rebuilds because `try_swap_warming` trims `overflow` by
    /// `seq_id <= snapshot_max_seq_id` instead of positional count.
    seq_epoch: u64,
    /// v0.7.0 #1087 / PERF-P0-1 (#10830) — cached HashSet view of `all_entries`
    /// ids used by [`VectorIndex::search`] as the stale-id filter. Built lazily
    /// on the first search, then maintained incrementally in O(1) on `insert` /
    /// `remove` and O(excess) on batch eviction (falling back to lazy rebuild
    /// only if duplicate IDs exist in `all_entries`).
    ///
    /// PERF-7 (FX-C4-batch2, 2026-05-26): the cache stores `Arc<str>` per id
    /// instead of `String`. HashSet lookup against `&str` works through the
    /// `Borrow<str>` impl.
    valid_ids_cache: Option<std::collections::HashSet<std::sync::Arc<str>>>,
    /// #1579 / PERF-P0-1 (#10830) — highest `seq_id` baked into the ACTIVE
    /// graph (`0` when `hnsw` is `None`). Together with `overflow.len()` and
    /// `all_entries.partition_point`, this gives exact coverage accounting for
    /// [`VectorIndex::is_fully_searchable`] even across concurrent removes,
    /// evictions, and async-boot seeds.
    graph_max_seq_id: u64,
    /// PERF-P0-1 (#10830, R1 fix) — monotonic counter stamped onto each
    /// [`RebuildSnapshot`]. Prevents a preempted older rebuild from
    /// overwriting a newer active graph or regressing `graph_max_seq_id`.
    next_rebuild_seq: u64,
    /// Highest `rebuild_seq` currently installed in `hnsw`.
    active_rebuild_seq: u64,
}

/// One live entry stored in `IndexState::all_entries` / `overflow`, tagged with
/// its monotonically increasing `seq_id` (PERF-P0-1, #10830).
#[derive(Clone, Debug)]
pub(super) struct IndexedEntry {
    pub(super) seq_id: u64,
    pub(super) id: String,
    pub(super) embedding: Vec<f32>,
}

/// PERF-P0-1 (#10830) — 5% hysteresis band above `max_entries` (`1.05 * cap`)
/// before batch eviction fires, preventing per-insert rebuild livelock once
/// the index reaches capacity. Small caps (`< 20`) yield `headroom = 0` so
/// exact-cap unit tests keep firing immediately at `max_entries + 1`.
const EVICTION_HYSTERESIS_DIVISOR: usize = 20;

#[must_use]
const fn eviction_high_water(max_entries: usize) -> usize {
    max_entries.saturating_add(max_entries / EVICTION_HYSTERESIS_DIVISOR)
}

impl IndexState {
    /// Allocate the next monotonic `seq_id`, compacting live sequence numbers
    /// in O(N) time if `next_seq_id` would overflow `u64::MAX`.
    pub(super) fn alloc_seq_id(&mut self) -> u64 {
        if self.next_seq_id == u64::MAX {
            self.compact_seq_ids();
        }
        let seq = self.next_seq_id;
        self.next_seq_id = self.next_seq_id.saturating_add(1);
        seq
    }

    /// Renumber `all_entries` and `overflow` contiguously starting at `1` in
    /// linear O(N) time and O(1) extra memory, updating `graph_max_seq_id` and
    /// bumping `seq_epoch` so any pre-compaction in-flight snapshot is safely
    /// dropped at swap time.
    pub(super) fn compact_seq_ids(&mut self) {
        let old_graph_max = self.graph_max_seq_id;
        let mut new_graph_max = 0_u64;
        let mut next_seq = 1_u64;
        let mut overflow_idx = 0_usize;

        for entry in &mut self.all_entries {
            let old_seq = entry.seq_id;
            let assigned = next_seq;
            next_seq = next_seq.saturating_add(1);
            entry.seq_id = assigned;
            if old_seq <= old_graph_max {
                new_graph_max = assigned;
            }
            while overflow_idx < self.overflow.len() && self.overflow[overflow_idx].seq_id < old_seq
            {
                overflow_idx += 1;
            }
            if overflow_idx < self.overflow.len() && self.overflow[overflow_idx].seq_id == old_seq {
                self.overflow[overflow_idx].seq_id = assigned;
                overflow_idx += 1;
            }
        }
        self.graph_max_seq_id = new_graph_max;
        self.next_seq_id = next_seq;
        self.seq_epoch = self.seq_epoch.wrapping_add(1);
    }
}

impl VectorIndex {
    /// Add a new entry to the index (goes to overflow until next rebuild).
    pub fn insert(&self, id: String, embedding: Vec<f32>) {
        // #968 — opportunistically swap any warmed graph BEFORE taking the
        // write path. This lets the auto-rebuild scheduled by a previous
        // insert land cleanly even if no search call has run between
        // inserts. Cheap: the warming-mutex contention is microseconds.
        self.try_swap_warming();

        // #968 / PERF-P0-1 (#10830) — mutate state, apply hysteresis batch
        // eviction if `len > 1.05 * max_entries`, and capture any rebuild
        // snapshot under ONE lock acquisition. Eviction warning logs, hook
        // sink emission, and rate metrics run AFTER releasing `self.inner` so
        // concurrent searches/writes never block behind 5,000+ tracing/sink
        // calls.
        let (snapshot_for_rebuild, evicted_ids, evicted_max_entries, current_len): (
            Option<RebuildSnapshot>,
            Vec<String>,
            usize,
            usize,
        ) = {
            let mut state = match self.inner.write() {
                Ok(s) => s,
                Err(poisoned) => poisoned.into_inner(),
            };
            // v0.9 #1005 (G4) — strict-dim write boundary. Under
            // AI_MEMORY_REQUIRE_DIM_MATCH an embedding whose
            // dimensionality disagrees with the index's established
            // dimension is REJECTED here instead of poisoning the
            // graph (where every distance against it would silently
            // zip-truncate). Tolerant default: no check, legacy
            // byte-identical.
            if strict_dim_enabled()
                && let Some(first) = state.all_entries.front()
                && first.embedding.len() != embedding.len()
            {
                let mismatch = EmbeddingDimMismatch {
                    expected: first.embedding.len(),
                    actual: embedding.len(),
                };
                tracing::error!(
                    memory_id = %id,
                    expected_dim = mismatch.expected,
                    actual_dim = mismatch.actual,
                    flag = ENV_REQUIRE_DIM_MATCH,
                    "strict-dim mode: rejecting vector-index insert — {mismatch} (#1005 G4)"
                );
                return;
            }
            // v0.9 #1005 (G2) — opt-in hard-fail-at-cap. When the
            // operator turned AI_MEMORY_VECTOR_INDEX_HARD_FAIL on,
            // an index AT capacity rejects the NEW insert (index
            // unchanged) instead of silently evicting the oldest
            // entries. Legacy default: fall through to the
            // hysteresis batch-evict edge below.
            if state.hard_fail_at_cap && state.all_entries.len() >= state.max_entries {
                tracing::error!(
                    target: EVICTION_TRACE_TARGET,
                    memory_id = %id,
                    max_entries = state.max_entries,
                    "vector index at capacity: rejecting insert (hard-fail-at-cap mode); \
                     increase vector_index_capacity or move to dedicated vector DB (#1005 G2)"
                );
                return;
            }

            let seq_id = state.alloc_seq_id();
            // Maintain `valid_ids_cache` incrementally in O(1) when already populated.
            if let Some(ref mut cache) = state.valid_ids_cache {
                cache.insert(std::sync::Arc::<str>::from(id.as_str()));
            }
            state.all_entries.push_back(IndexedEntry {
                seq_id,
                id: id.clone(),
                embedding: embedding.clone(),
            });
            state.overflow.push_back(IndexedEntry {
                seq_id,
                id,
                embedding,
            });

            // PERF-P0-1 (#10830) — hysteresis batch eviction (`1.05 * max_entries`
            // -> `max_entries`). Evicts from the front of `VecDeque` in O(excess),
            // preserves non-evicted overflow rows by monotonic `seq_id`, and
            // updates `valid_ids_cache` incrementally without discarding in-flight
            // rebuilds.
            let max_entries = state.max_entries;
            let high_water = eviction_high_water(max_entries);
            let mut evicted_ids = Vec::new();
            if state.all_entries.len() > high_water {
                let excess = state.all_entries.len() - max_entries;
                // By pigeonhole principle, if `all_entries.len() == cache.len()`
                // every entry has a unique ID so removing drained IDs from the
                // cache cannot hide a surviving duplicate. Otherwise fall back
                // to lazy cache rebuild on next search.
                let had_duplicates = state
                    .valid_ids_cache
                    .as_ref()
                    .is_some_and(|cache| state.all_entries.len() > cache.len());
                let mut max_evicted_seq = 0_u64;
                evicted_ids.reserve(excess);
                for entry in state.all_entries.drain(..excess) {
                    max_evicted_seq = entry.seq_id;
                    evicted_ids.push(entry.id);
                }

                // Drop ONLY overflow entries that were actually evicted (whose
                // `seq_id <= max_evicted_seq`). Newer, non-evicted overflow rows
                // stay searchable immediately — no `overflow.clear()` visibility gap.
                while state
                    .overflow
                    .front()
                    .is_some_and(|e| e.seq_id <= max_evicted_seq)
                {
                    state.overflow.pop_front();
                }

                if had_duplicates {
                    state.valid_ids_cache = None;
                } else if let Some(ref mut cache) = state.valid_ids_cache {
                    for evicted_id in &evicted_ids {
                        cache.remove(evicted_id.as_str());
                    }
                }
            }

            // #968 — async auto-rebuild when overflow reaches threshold OR a
            // batch eviction just dropped stale vectors. Only one background
            // build runs at a time (`rebuild_in_flight` CAS).
            let should_rebuild =
                !evicted_ids.is_empty() || state.overflow.len() >= REBUILD_THRESHOLD;
            let snap = if should_rebuild
                && self
                    .rebuild_in_flight
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                let snapshot_max_seq_id = state.all_entries.back().map_or(0, |e| e.seq_id);
                let rebuild_seq = state.next_rebuild_seq;
                state.next_rebuild_seq = state.next_rebuild_seq.saturating_add(1);
                let entries: Vec<(String, Vec<f32>)> = state
                    .all_entries
                    .iter()
                    .map(|e| (e.id.clone(), e.embedding.clone()))
                    .collect();
                Some(RebuildSnapshot {
                    entries,
                    snapshot_max_seq_id,
                    seq_epoch: state.seq_epoch,
                    rebuild_seq,
                })
            } else {
                None
            };
            let current_len = state.all_entries.len();
            (snap, evicted_ids, max_entries, current_len)
        };
        // #10830 (SRE-P1-2) — wire `ai_memory_hnsw_size` gauge on insert/evict.
        set_hnsw_size_gauge(current_len);
        if let Some(snap) = snapshot_for_rebuild {
            // Spawn-and-forget. The handle is consumed inside the thread
            // via `RebuildGuard` so it doesn't dangle. Callers that want
            // a handle should use [`Self::rebuild_async`].
            let _ = self.spawn_rebuild(snap);
        }
        if !evicted_ids.is_empty() {
            // Emit warnings/hook events and update rolling metrics OUTSIDE
            // `self.inner` so readers/writers never stall behind batch logging.
            self.emit_eviction_warnings_and_events(&evicted_ids, evicted_max_entries);
            let evicted_count = u64::try_from(evicted_ids.len()).unwrap_or(u64::MAX);
            eviction::record_eviction_metrics_and_rate(evicted_count);
        }
    }

    /// Remove an entry by ID (marks for exclusion; cleaned up on rebuild).
    pub fn remove(&self, id: &str) {
        let mut state = match self.inner.write() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.all_entries.retain(|e| e.id != id);
        state.overflow.retain(|e| e.id != id);
        // PERF-P0-1 (#10830) — update `valid_ids_cache` incrementally in O(1)
        // instead of forcing a full O(N) rebuild on the next search. Because
        // `try_swap_warming` trims `overflow` by monotonic `seq_id` rather than
        // positional count, removing from `overflow` preserves post-snapshot
        // inserts without discarding an in-flight rebuild (FBL-05 solved by
        // construction).
        if let Some(ref mut cache) = state.valid_ids_cache {
            cache.remove(id);
        }
        let current_len = state.all_entries.len();
        drop(state);
        // #10830 (SRE-P1-2) — keep `ai_memory_hnsw_size` synchronized on remove.
        set_hnsw_size_gauge(current_len);
        // Note: the HNSW index itself is immutable — removed IDs are filtered
        // from search results. A rebuild will fully remove them.
    }

    /// Search for the `k` nearest neighbors to the query embedding.
    ///
    /// Combines HNSW approximate search with linear scan of overflow entries.
    /// Returns results sorted by ascending distance (closest first).
    ///
    /// Legacy 2-arg entry — byte-identical to the pre-#1005 search.
    /// The allowlist-aware variant is [`Self::search_filtered`].
    pub fn search(&self, query: &[f32], k: usize) -> Vec<VectorHit> {
        self.search_filtered(query, k, None)
    }

    /// v0.9 #1005 (§5.2) — allowlist-aware nearest-neighbor search.
    ///
    /// * `allowlist = None` — EXACTLY today's behavior: the graph walk
    ///   collects the first `k * 2` live hits (the legacy global
    ///   cutoff), merges the full overflow scan, dedupes, sorts by
    ///   ascending distance, truncates to `k`.
    /// * `allowlist = Some(ids)` — the §5.2 namespace-starvation fix:
    ///   the `hnsw.search` iterator (nearest-first) is consumed
    ///   LAZILY, skipping out-of-allowlist candidates, until `k`
    ///   in-allowlist hits are collected **or the iterator is
    ///   exhausted** (the walk is bounded by the library's search
    ///   beam, so termination is guaranteed — no fixed global cutoff
    ///   can starve a small namespace behind `k * 2` foreign
    ///   neighbors any more). The overflow linear scan applies the
    ///   same membership filter. Ranking order (nearest-first) is
    ///   preserved on both paths.
    pub fn search_filtered(
        &self,
        query: &[f32],
        k: usize,
        allowlist: Option<&[String]>,
    ) -> Vec<VectorHit> {
        // #968 / PERF-P1-4 (#10830) — opportunistic swap-on-read (lock-free
        // atomic fast-path when no rebuild is pending), then shared RwLock
        // read guard so concurrent recalls search in parallel.
        self.try_swap_warming();

        // Populate `valid_ids_cache` under a brief write lock if missing, and
        // loop until `valid_ids_cache.is_some()` holds under the acquired read
        // guard so a concurrent duplicate-id eviction (`valid_ids_cache = None`)
        // between dropping `write_guard` and re-acquiring `read()` can never
        // cause a TOCTOU panic.
        let state = loop {
            let read_guard = match self.inner.read() {
                Ok(s) => s,
                Err(poisoned) => poisoned.into_inner(),
            };
            if read_guard.valid_ids_cache.is_some() {
                break read_guard;
            }
            drop(read_guard);
            let mut write_guard = match self.inner.write() {
                Ok(s) => s,
                Err(poisoned) => poisoned.into_inner(),
            };
            if write_guard.valid_ids_cache.is_none() {
                // PERF-7 — collect to HashSet<Arc<str>> instead of
                // HashSet<String>. Arc<str> is a 16-byte fat pointer
                // vs String's 24-byte (ptr/len/cap) struct; the
                // backing bytes are shared with no spare capacity
                // overhead. HashSet::contains accepts `&str` via the
                // `Borrow<str>` impl on `Arc<str>`.
                let set: std::collections::HashSet<std::sync::Arc<str>> = write_guard
                    .all_entries
                    .iter()
                    .map(|entry| std::sync::Arc::<str>::from(entry.id.as_str()))
                    .collect();
                write_guard.valid_ids_cache = Some(set);
            }
            drop(write_guard);
        };
        let query_point = EmbeddingPoint(query.to_vec());

        let mut results: Vec<VectorHit> = Vec::with_capacity(k * 2);

        let valid_ids = state
            .valid_ids_cache
            .as_ref()
            .expect("valid_ids_cache populated above");

        // v0.9 #1005 (§5.2) — O(1)-membership view of the allowlist
        // (coll-set-membership; the slice shape is the accepted seam
        // signature, the set is a per-call internal detail).
        let allow: Option<std::collections::HashSet<&str>> =
            allowlist.map(|ids| ids.iter().map(String::as_str).collect());

        // Search the HNSW index
        if let Some(ref hnsw) = state.hnsw {
            let mut search = Search::default();
            match allow.as_ref() {
                // LEGACY path (allowlist unset) — byte-identical: first
                // k*2 live hits, nearest-first.
                None => {
                    for item in hnsw.search(&query_point, &mut search) {
                        if !valid_ids.contains(item.value.as_str()) {
                            continue; // Removed entry
                        }
                        results.push(VectorHit {
                            id: item.value.clone(),
                            distance: item.distance,
                        });
                        if results.len() >= k * 2 {
                            break;
                        }
                    }
                }
                // §5.2 lazy walk — consume the nearest-first iterator
                // until k IN-ALLOWLIST hits or iterator exhaustion.
                // Out-of-allowlist candidates no longer consume cutoff
                // slots, so a small namespace's members surface even
                // when thousands of foreign neighbors rank closer.
                Some(allow) => {
                    for item in hnsw.search(&query_point, &mut search) {
                        if !valid_ids.contains(item.value.as_str()) {
                            continue; // Removed entry
                        }
                        if !allow.contains(item.value.as_str()) {
                            continue; // Out of scope for this recall
                        }
                        results.push(VectorHit {
                            id: item.value.clone(),
                            distance: item.distance,
                        });
                        if results.len() >= k {
                            break;
                        }
                    }
                }
            }
        }

        // v0.7.0 #1087 — linear scan of overflow entries WITHOUT
        // cloning the embedding vec. Pre-#1087 this constructed
        // `EmbeddingPoint(emb.clone())` per overflow entry (~200 ×
        // 1536 bytes = 300 KB of clone per search at the cap); the
        // cosine-distance helper takes `&[f32]` so we inline against
        // the stored slice instead.
        let mut overflow_hits: Vec<VectorHit> = Vec::with_capacity(state.overflow.len());
        for IndexedEntry {
            id, embedding: emb, ..
        } in &state.overflow
        {
            // v0.9 #1005 (§5.2) — the overflow scan is already
            // exhaustive (no cutoff), so the allowlist is a pure
            // membership filter here.
            if let Some(allow) = allow.as_ref()
                && !allow.contains(id.as_str())
            {
                continue;
            }
            overflow_hits.push(VectorHit {
                id: id.clone(),
                distance: cosine_distance(&query_point.0, emb),
            });
        }
        // #1684 — total_cmp is total over f32 (no panic even if a NaN slips
        // past the cosine_distance floor); deterministic ordering.
        overflow_hits.sort_by(|a, b| a.distance.total_cmp(&b.distance));

        results.extend(overflow_hits);

        // Deduplicate by ID (prefer lower distance)
        let mut seen = std::collections::HashSet::new();
        results.retain(|hit| seen.insert(hit.id.clone()));

        // Sort by distance and truncate (#1684 — total_cmp, panic-free)
        results.sort_by(|a, b| a.distance.total_cmp(&b.distance));
        results.truncate(k);
        results
    }

    /// #968 — Force a full rebuild of the HNSW index from all entries,
    /// SYNCHRONOUSLY. Preserved for tests + emergency paths; production
    /// code should call [`Self::rebuild_async`] so the multi-second
    /// graph build does not block the calling thread.
    ///
    /// Implementation: delegates to `rebuild_async` and `join`s the
    /// resulting handle so callers retain the v0.6 semantics ("the
    /// graph is rebuilt by the time this returns"). Tests rely on this
    /// blocking behavior to assert post-rebuild invariants without
    /// adding a yield/poll loop.
    pub fn rebuild(&self) {
        // #1037 (MEDIUM, 2026-05-21): defend the sync-rebuild contract
        // against the `rebuild_async()` no-op-handle short-circuit.
        // Pre-#1037 if a previous async rebuild was still in flight
        // (`rebuild_in_flight==true`), `rebuild_async` returned a
        // no-op `std::thread::spawn(|| {})` handle that joined
        // instantly — `try_swap_warming()` then ran against a warming
        // slot that the IN-FLIGHT build hadn't populated yet, so the
        // sync contract ("graph is rebuilt by the time this returns")
        // was silently violated. The caller observed the pre-rebuild
        // state.
        //
        // Fix: after the initial `join()`, spin-wait on
        // `rebuild_in_flight` for up to REBUILD_WAIT_TIMEOUT so the
        // in-flight build has a bounded window to complete its
        // warming-slot insert. Then run `try_swap_warming()`. If the
        // in-flight build genuinely hangs (test-fixture corner case),
        // surface that as a clean timeout rather than silently
        // returning a stale graph.
        let handle = self.rebuild_async();
        let _ = handle.join();
        // Bounded spin-wait for any concurrently-running rebuild to
        // populate `warming`. Cheap CAS read; total budget is
        // REBUILD_WAIT_TIMEOUT * REBUILD_WAIT_POLL_INTERVAL =
        // ~10ms × 100 = 1 second worst-case (well under any sensible
        // sync-rebuild expectation; production callers are async).
        let start = std::time::Instant::now();
        while self.rebuild_in_flight.load(Ordering::SeqCst)
            && start.elapsed() < REBUILD_WAIT_TIMEOUT
        {
            std::thread::sleep(REBUILD_WAIT_POLL_INTERVAL);
        }
        self.try_swap_warming();
    }
}

#[cfg(test)]
pub(super) static EVICTION_COUNTER_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod core_tests;
#[cfg(test)]
mod d1_968_tests;
#[cfg(test)]
mod v1005_tests;
