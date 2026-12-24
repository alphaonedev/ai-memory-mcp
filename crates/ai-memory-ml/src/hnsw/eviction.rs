// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Eviction observability, hook-sink emission, and rolling-rate escalation
//! helpers for [`VectorIndex`].
//!
//! Extracted from `src/hnsw.rs` to keep the root module below 800 LOC while
//! leaving `EVICTION_RATE_RING` and `record_eviction_and_count_recent` pinned
//! in `src/hnsw.rs` (referenced by source-level regression pins).

use super::{
    EVICTION_RATE_CEILING_PER_HOUR, EVICTION_RATE_RING, EVICTION_REASON_MAX_ENTRIES,
    EVICTION_TRACE_TARGET, EvictionEvent, VectorIndex, record_eviction_and_count_recent,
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

impl VectorIndex {
    /// Emit the M8 summary WARN, per-id eviction WARNs, and non-blocking
    /// [`EvictionEvent`] hook notifications for the `evicted` prefix about
    /// to be drained from `all_entries`.
    pub(super) fn emit_eviction_warnings_and_events(
        &self,
        evicted: &[super::IndexedEntry],
        max_entries: usize,
    ) {
        let excess = evicted.len();
        // M8 (v0.7.0 round-2) — emit ONE summary WARN per eviction
        // event so the operator sees the batch drop in the daemon
        // log without scrolling past N per-id lines first. The
        // per-id WARNs (below) still fire for post-mortem
        // attribution; this one is the high-level "the index
        // dropped N oldest embeddings" signal operators alert on.
        const T: &str = EVICTION_TRACE_TARGET;
        const M_EVICT_ID: &str = "hnsw index evicting oldest entry: cap reached";
        let sum_msg = format!("HNSW eviction: dropped {excess} oldest embeddings to make room");
        tracing::warn!(target: T, dropped = excess, max_entries, "{sum_msg}");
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
        for entry in evicted {
            let evicted_id = &entry.id;
            let reason = EVICTION_REASON_MAX_ENTRIES;
            tracing::warn!(target: T, evicted_id = %evicted_id, reason, max_entries, "{M_EVICT_ID}");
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
    }
}

/// Record eviction metrics and rolling-hour rate escalation after the
/// post-eviction rebuild has been scheduled.
pub(super) fn record_eviction_metrics_and_rate(evicted_count_to_record: u64) {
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
        const T: &str = EVICTION_TRACE_TARGET;
        let ceiling = EVICTION_RATE_CEILING_PER_HOUR;
        let rate_msg = format!(
            "HNSW eviction rate exceeded {ceiling}/hour — recall quality is degrading; \
             increase vector_index_capacity or move to dedicated vector DB"
        );
        tracing::error!(target: T, rate_per_hour = recent, ceiling, "{rate_msg}");
    }
}
