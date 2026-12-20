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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread::JoinHandle;

use crate::models::EvictionEvent;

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
pub(crate) const REBUILD_WAIT_POLL_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(10);

mod config;
mod lifecycle;

pub use config::{
    CLI_HNSW_BUILD_MIN_ENTRIES, DEFAULT_MAX_ENTRIES, ENV_REQUIRE_DIM_MATCH,
    ENV_REQUIRE_EMBED_MODEL_MATCH, ENV_VECTOR_NS_ALLOWLIST, EmbeddingDimMismatch,
    set_strict_dim_for_test, set_strict_embed_model_match_for_test, strict_dim_enabled,
    strict_embed_model_match_enabled, vector_ns_allowlist_enabled,
};
use lifecycle::{RebuildResult, RebuildSnapshot};
pub use lifecycle::{
    VectorHit, VectorSearchIndex, arc_configured_index, boxed_configured_index, boxed_default_index,
};

// ---------------------------------------------------------------------------
// v0.6.3.1 (P3, G2): eviction observability
//
// `MAX_ENTRIES`-triggered eviction in `insert()` previously dropped the
// oldest embeddings silently — operators near the cap lost recall quality
// invisibly. The two counters below + the structured `hnsw.eviction`
// tracing event close that gap:
//
//   - eviction count — cumulative count surfaced via
//     `db::stats().index_evictions_total` (and capabilities) AND at
//     `/metrics` as `ai_memory_hnsw_evictions_total`.
//   - last-eviction wall clock — UNIX nanoseconds of the most recent
//     eviction; capabilities derive `hnsw.evicted_recently` from this
//     with a 60 s rolling window.
//
// **pm-v3.1 PR8 (issue #1174).** Pre-PR8 the counters were two free
// `static AtomicU64`s at the top of this file. PR8 sank both into the
// metrics registry (`src/metrics.rs::HNSW_EVICTIONS_TOTAL` +
// `HNSW_LAST_EVICTION_AT_NANOS`, plus matching Prometheus
// `IntCounter` / `IntGauge` handles on `Metrics`) so the eviction
// signal is `/metrics`-scrape-visible without a separate observer
// thread. The accessor signatures here are preserved verbatim for
// call-site backward compat.
//
// Process-local. The counters reset on restart because the index itself
// resets on restart. Both atomics are touched only on the eviction edge
// (rare: requires >100k vectors), so there is no measurable hot-path cost.
// ---------------------------------------------------------------------------

/// Cumulative HNSW oldest-eviction count since process start.
///
/// Surfaces in `memory_stats`. Non-zero indicates the in-memory vector
/// index has hit `MAX_ENTRIES` and dropped older embeddings; recall
/// quality may have degraded for evicted ids until they are re-inserted
/// (e.g. on next access via `recall` touch path).
///
/// pm-v3.1 PR8: thin shim over `crate::metrics::hnsw_evictions_total()`.
#[must_use]
pub fn index_evictions_total() -> u64 {
    crate::metrics::hnsw_evictions_total()
}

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

/// Whether an eviction occurred within the trailing `window_secs`.
///
/// Used by capabilities (P1) to set `hnsw.evicted_recently` so operators
/// can see ongoing pressure on the cap, not just the cumulative count.
/// Returns `false` when no evictions have ever happened in this process.
#[must_use]
pub fn evicted_recently(window_secs: u64) -> bool {
    let last = crate::metrics::hnsw_last_eviction_at_nanos();
    if last == 0 {
        return false;
    }
    let now_nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    // Saturating math: clock can move backwards on some VMs.
    let elapsed_nanos = u128::from(u64::MAX).min(now_nanos.saturating_sub(u128::from(last)));
    elapsed_nanos < u128::from(window_secs).saturating_mul(1_000_000_000)
}

/// Reset the eviction counters. Test-only — production callers must not
/// reach into the counter directly. The function is `pub` (rather than
/// `pub(crate)`) so the integration-test crate at `tests/` can drive it
/// alongside the public `index_evictions_total()` accessor; renaming
/// keeps the intent obvious at every call site.
///
/// pm-v3.1 PR8: thin shim over
/// `crate::metrics::reset_hnsw_eviction_counters_for_test()`.
#[doc(hidden)]
pub fn reset_eviction_counters_for_test() {
    crate::metrics::reset_hnsw_eviction_counters_for_test();
    if let Ok(mut g) = EVICTION_RATE_RING.lock() {
        g.clear();
    }
}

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
pub struct VectorIndex {
    /// The built HNSW index — maps embedding points to memory IDs.
    inner: Mutex<IndexState>,
    /// #968 — warming slot for the double-buffer pattern. The background
    /// rebuild thread parks the freshly-built graph here; readers/writers
    /// observe it via [`Self::try_swap_warming`] on their next inner-lock
    /// acquisition. `Some` means a rebuild has finished and is awaiting
    /// swap-in; `None` means no warmed graph is ready.
    warming: Arc<Mutex<Option<RebuildResult>>>,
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
    /// Entries added after the last rebuild. Searched linearly.
    overflow: Vec<(String, Vec<f32>)>,
    /// All entries (for rebuild). Kept in sync with the index + overflow.
    all_entries: Vec<(String, Vec<f32>)>,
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
    /// v0.7.0 #1074 (SR-2 #2, HIGH) — generation counter bumped on
    /// every `overflow.clear()` (eviction-edge path). Snapshots
    /// captured before a clear carry the old generation; the swap
    /// path compares against the current generation and drops the
    /// warming result without swapping when they don't match. Closes
    /// the gap where an entry inserted between a snapshot capture
    /// and the eviction-clear was incorrectly drained by the swap.
    overflow_generation: u64,
    /// v0.7.0 #1087 — cached HashSet view of `all_entries` ids used
    /// by [`VectorIndex::search`] as the stale-id filter. Built
    /// lazily on the first search after a mutation; invalidated to
    /// `None` on insert push, eviction drain, and remove retain.
    /// Pre-#1087 this set was rebuilt on EVERY recall.
    ///
    /// PERF-7 (FX-C4-batch2, 2026-05-26): the cache stores
    /// `Arc<str>` per id instead of `String`. UUID strings are 36
    /// bytes; `Arc<str>` is a 16-byte fat pointer with the bytes
    /// heap-allocated once, whereas a `String` is a 24-byte
    /// (ptr/len/cap) struct with the bytes heap-allocated PLUS the
    /// 24 bytes inline. On a 100 000-entry warm-up the change
    /// halves the per-rebuild allocator pressure (16 vs 24+ bytes
    /// per entry plus the no-spare-capacity heap-side). HashSet
    /// lookup against `&str` works through the `Borrow<str>` impl.
    valid_ids_cache: Option<std::collections::HashSet<std::sync::Arc<str>>>,
    /// #1579 — number of entries baked into the ACTIVE graph (the
    /// snapshot length at its build time; 0 when `hnsw` is `None`).
    /// Together with `overflow.len()` this tells whether a search can
    /// see every live entry: entries seeded into `all_entries` by the
    /// async-boot loader ([`VectorIndex::seed_entries`]) are in
    /// NEITHER the graph NOR `overflow` until the boot rebuild swaps
    /// in, and [`VectorIndex::is_fully_searchable`] reports `false`
    /// for that window so callers (the #519 proactive conflict check)
    /// can route to their non-index fallback instead of silently
    /// searching an index that cannot return the seeded rows.
    graph_entry_count: usize,
}

impl VectorIndex {
    /// Add a new entry to the index (goes to overflow until next rebuild).
    pub fn insert(&self, id: String, embedding: Vec<f32>) {
        // #968 — opportunistically swap any warmed graph BEFORE taking the
        // write path. This lets the auto-rebuild scheduled by a previous
        // insert land cleanly even if no search call has run between
        // inserts. Cheap: the warming-mutex contention is microseconds.
        self.try_swap_warming();

        // #968 — capture the snapshot for a potential auto-rebuild OUTSIDE
        // the inner lock so the build thread can be spawned without
        // holding the writers' mutex.
        let snapshot_for_rebuild: Option<RebuildSnapshot> = {
            let mut state = match self.inner.lock() {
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
                && let Some((_, first)) = state.all_entries.first()
                && first.len() != embedding.len()
            {
                let mismatch = EmbeddingDimMismatch {
                    expected: first.len(),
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
            // evict-oldest edge below, byte-identical.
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
            state.all_entries.push((id.clone(), embedding.clone()));
            state.overflow.push((id, embedding));
            // v0.7.0 #1087 — invalidate cached valid_ids set; rebuilt
            // lazily on the next search.
            state.valid_ids_cache = None;

            // #968 — async auto-rebuild: when overflow crosses the
            // threshold, snapshot the entries and let the caller (below,
            // outside the lock) spawn the background build. We do NOT
            // build the graph synchronously here anymore; that was the
            // multi-second request-thread block #968 fixes. The
            // `rebuild_in_flight` CAS prevents the same `insert` call
            // from racing a previously-scheduled rebuild — only one
            // background build runs at a time; the next snapshot is
            // captured after the current build's swap lands.
            if state.overflow.len() >= REBUILD_THRESHOLD
                && self
                    .rebuild_in_flight
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                Some(RebuildSnapshot {
                    entries: state.all_entries.clone(),
                    overflow_at_snapshot: state.overflow.len(),
                    overflow_generation: state.overflow_generation,
                })
            } else {
                None
            }
        };
        if let Some(snap) = snapshot_for_rebuild {
            // Spawn-and-forget. The handle is consumed inside the thread
            // via `RebuildGuard` so it doesn't dangle. Callers that want
            // a handle should use [`Self::rebuild_async`].
            let _ = self.spawn_rebuild(snap);
        }

        // Evict oldest entries if over capacity
        let mut state = match self.inner.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        let max_entries = state.max_entries;
        if state.all_entries.len() > max_entries {
            let excess = state.all_entries.len() - max_entries;
            // M8 (v0.7.0 round-2) — emit ONE summary WARN per eviction
            // event so the operator sees the batch drop in the daemon
            // log without scrolling past N per-id lines first. The
            // per-id WARNs (below) still fire for post-mortem
            // attribution; this one is the high-level "the index
            // dropped N oldest embeddings" signal operators alert on.
            tracing::warn!(
                target: EVICTION_TRACE_TARGET,
                dropped = excess,
                max_entries = max_entries,
                "HNSW eviction: dropped {} oldest embeddings to make room",
                excess,
            );
            // v0.7.0 (R3-S1) — fire the `on_index_eviction` hook event
            // for each evicted id BEFORE we drop the rows. The sink
            // is a non-blocking `try_send` (see below); a downstream
            // hook-aware observer drains the channel off the hot path
            // and invokes `crate::hooks::fire_on_index_eviction` per
            // event. This closes the G2/G8 "fire site exists but not
            // wired" gap that the prior `tracing::warn!`-only
            // implementation left open.
            //
            // The sink push happens INSIDE the inner-state lock — the
            // channel is unbounded so `try_send`-equivalent `send`
            // never blocks (unbounded mpsc has no backpressure). The
            // sink lock is independent of the inner lock so there is
            // no ordering hazard.
            //
            // The hook subscriber (if any) is responsible for its own
            // logging; the warn-level tracing event is preserved here
            // as a no-op-when-no-subscriber fallback so operators
            // without hooks configured still see eviction pressure in
            // daemon logs, matching the v0.6.3.1 observability contract.
            let sink_guard = self.eviction_sink.lock().ok();
            for (evicted_id, _) in state.all_entries.iter().take(excess) {
                tracing::warn!(
                    target: EVICTION_TRACE_TARGET,
                    evicted_id = %evicted_id,
                    reason = EVICTION_REASON_MAX_ENTRIES,
                    max_entries = max_entries,
                    "hnsw index evicting oldest entry: cap reached"
                );
                if let Some(sink) = sink_guard.as_ref().and_then(|g| g.as_ref()) {
                    // mpsc::Sender::send is non-blocking on an unbounded
                    // channel (it only blocks on bounded). Errors mean the
                    // receiver dropped — observability is best-effort, no
                    // recovery action needed.
                    let payload = EvictionEvent::new(
                        evicted_id.clone(),
                        String::new(), // namespace not in scope at hnsw layer
                        EVICTION_REASON_MAX_ENTRIES,
                    );
                    let _ = sink.send(payload);
                }
            }
            drop(sink_guard);
            #[allow(clippy::cast_possible_truncation)]
            let evicted = excess as u64;
            // pm-v3.1 PR8 (issue #1174): counter sink moved to the
            // metrics registry. We defer the actual `record_hnsw_eviction`
            // call until `now_nanos_u64` is computed below so the
            // counter and last-eviction timestamp move in lockstep.
            let evicted_count_to_record = evicted;

            state.all_entries.drain(..excess);
            // v0.7.0 #1087 — invalidate cached valid_ids set after the
            // eviction drain.
            state.valid_ids_cache = None;
            // #968 — defer the post-eviction graph rebuild to the async
            // path. Correctness is preserved by the `valid_ids` filter
            // in `search()` — evicted IDs are scrubbed from results
            // immediately, even though the underlying HNSW graph still
            // contains them until the next swap. Clearing `overflow`
            // here was the v0.6 behavior tied to the synchronous
            // rebuild; we preserve it so the linear-scan path doesn't
            // re-surface evicted IDs. The next `insert()` past
            // `REBUILD_THRESHOLD` (or an explicit `rebuild_async()`
            // call) schedules the actual graph rebuild off-thread.
            state.overflow.clear();
            // v0.7.0 #1074 (SR-2 #2, HIGH) — bump the generation
            // counter on every overflow.clear(). Any in-flight rebuild
            // snapshot captured BEFORE this bump now carries a stale
            // generation; the swap path detects the mismatch and
            // drops the warming result without draining overflow,
            // preventing the lose-an-insert race where an entry
            // landed between snapshot and clear() was incorrectly
            // drained by the eventual swap.
            state.overflow_generation = state.overflow_generation.wrapping_add(1);
            // Schedule the rebuild via the async path so the eviction
            // edge no longer blocks the writer for the multi-second
            // `build_hnsw` cost at 100k cap. The CAS skips if a
            // previously-scheduled rebuild is still in flight; the
            // next insert past threshold picks up the post-eviction
            // state.
            if self
                .rebuild_in_flight
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                let snap = RebuildSnapshot {
                    entries: state.all_entries.clone(),
                    // overflow was just cleared above so the snapshot
                    // captures an empty overflow window — anything
                    // inserted post-eviction will be a fresh suffix.
                    overflow_at_snapshot: state.overflow.len(),
                    overflow_generation: state.overflow_generation,
                };
                // Release the inner lock before spawning so the
                // background thread can take it on swap. The
                // observability path below only reads counters /
                // statics, not `state`, so we do not need to
                // re-acquire.
                drop(state);
                let _ = self.spawn_rebuild(snap);
            }

            // Record completion time AFTER the rebuild. `evicted_recently` is
            // a "did we evict in the trailing N seconds" check; an operator
            // asking that wants the operation completion time, not the
            // start. At v0.6 the in-line `build_hnsw` dominated wall time
            // here (~minutes at 100k entries) — using the start would
            // make evicted_recently misreport even immediately after
            // insert returns. Post-#968 the build runs off-thread so
            // the gap shrinks to microseconds, but the
            // completion-time-after-rebuild semantics are preserved.
            let now_nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let now_nanos_u64 = u64::try_from(now_nanos).unwrap_or(u64::MAX);
            // pm-v3.1 PR8 (issue #1174): single sink call covers both
            // the cumulative counter and the last-eviction timestamp,
            // mirroring both onto the Prometheus handles so `/metrics`
            // scrapes see the eviction event without polling
            // `memory_stats`.
            crate::metrics::record_hnsw_eviction(evicted_count_to_record, now_nanos_u64);

            // M8 (v0.7.0 round-2) — rolling-hour rate observer. Push
            // a stamp on this eviction, then count stamps in the
            // trailing hour. If the rate clears the M8 ceiling,
            // escalate to ERROR so the dashboard pages the on-call.
            let recent = record_eviction_and_count_recent(now_nanos_u64);
            if recent > EVICTION_RATE_CEILING_PER_HOUR {
                tracing::error!(
                    target: EVICTION_TRACE_TARGET,
                    rate_per_hour = recent,
                    ceiling = EVICTION_RATE_CEILING_PER_HOUR,
                    "HNSW eviction rate exceeded {}/hour — recall quality is degrading; \
                     increase vector_index_capacity or move to dedicated vector DB",
                    EVICTION_RATE_CEILING_PER_HOUR,
                );
            }
        }
    }

    /// Remove an entry by ID (marks for exclusion; cleaned up on rebuild).
    pub fn remove(&self, id: &str) {
        let mut state = match self.inner.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.all_entries.retain(|(eid, _)| eid != id);
        let overflow_len_before = state.overflow.len();
        state.overflow.retain(|(eid, _)| eid != id);
        // v1.0.0 FBL-05 — bump the overflow generation whenever a remove
        // actually drops an entry from `overflow`. `try_swap_warming` trims
        // overflow by COUNT (`drain(..overflow_at_snapshot)`), assuming the
        // first N entries are exactly the snapshot-covered ones now in the
        // rebuilt graph. A `retain` that removes an entry from within that
        // covered prefix SHIFTS every later overflow entry left by one, so a
        // positional drain would reap a post-snapshot insert that is NOT in
        // the new graph — silently dropping it from BOTH overflow and the
        // graph (a searchability data-loss), while `is_fully_searchable`
        // still reads true because `graph_entry_count` counts the
        // removed-but-in-graph entry. Bumping the generation makes the
        // in-flight rebuild's snapshot detected as stale at swap time
        // (`result.overflow_generation != state.overflow_generation`), so the
        // warming result is DROPPED without draining and the next rebuild
        // captures the post-remove state cleanly — mirroring the eviction
        // `overflow.clear()` guard (#1074). Only bump when overflow actually
        // shrank: a remove that touched only `all_entries` (id absent from
        // overflow) leaves overflow positions intact and must not needlessly
        // discard a valid in-flight rebuild.
        if state.overflow.len() != overflow_len_before {
            state.overflow_generation = state.overflow_generation.wrapping_add(1);
        }
        // v0.7.0 #1087 — invalidate cached valid_ids set after remove.
        state.valid_ids_cache = None;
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
        // #968 — opportunistic swap-on-read. If a background rebuild has
        // parked a warmed graph in the `warming` slot, swap it into
        // `active` BEFORE we serve this search. The swap is a single
        // `std::mem::swap` under the inner mutex held for microseconds;
        // search itself never blocks on graph construction.
        self.try_swap_warming();

        let mut state = match self.inner.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        let query_point = EmbeddingPoint(query.to_vec());

        let mut results: Vec<VectorHit> = Vec::with_capacity(k * 2);

        // v0.7.0 #1087 — populate the cached valid_ids set on the
        // first search after any mutation; reuse it across recalls.
        // Pre-#1087 this set was rebuilt on EVERY recall (iterating
        // up to 100k strings + a fresh HashSet allocation per call).
        if state.valid_ids_cache.is_none() {
            // PERF-7 — collect to HashSet<Arc<str>> instead of
            // HashSet<String>. Arc<str> is a 16-byte fat pointer
            // vs String's 24-byte (ptr/len/cap) struct; the
            // backing bytes are shared with no spare capacity
            // overhead. HashSet::contains accepts `&str` via the
            // `Borrow<str>` impl on `Arc<str>`.
            let set: std::collections::HashSet<std::sync::Arc<str>> = state
                .all_entries
                .iter()
                .map(|(id, _)| std::sync::Arc::<str>::from(id.as_str()))
                .collect();
            state.valid_ids_cache = Some(set);
        }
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
        for (id, emb) in &state.overflow {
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
mod core_tests;
#[cfg(test)]
mod d1_968_tests;
#[cfg(test)]
mod v1005_tests;
