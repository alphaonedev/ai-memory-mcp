// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

// ---------------------------------------------------------------------------
// v0.7 G9 — concurrent rerank coalescer
// ---------------------------------------------------------------------------

/// Default upper bound on how many requests we coalesce per BERT call.
pub const DEFAULT_MAX_BATCH: usize = 32;

/// PERF-P0-3 (#10830) — default bounded queue capacity for the coalescer
/// worker channel (`sync_channel`). Prevents unbounded in-memory queue OOM
/// under traffic spikes when neural BERT forwards saturate the worker pool;
/// callers hitting a full queue degrade gracefully to pre-rerank hybrid order.
pub const DEFAULT_RERANK_QUEUE_CAP: usize = 64;

/// Default flush latency (ms) — how long the worker waits for more requests
/// before processing a non-full batch. 5ms keeps single-request latency
/// negligible while still benefiting parallel callers.
pub const DEFAULT_MAX_WAIT_MS: u64 = 5;

/// #1579 B10 — minimum number of in-flight rerank requests (including
/// the current one) before [`BatchedReranker::rerank`] routes through
/// the coalescing worker on a *neural* encoder. Below this threshold
/// there is nothing to coalesce WITH: the lone caller pays the worker
/// channel round-trip plus up to [`DEFAULT_MAX_WAIT_MS`] of flush-window
/// wait for zero amortisation gain.
///
/// **Criterion evidence (perf-audit P1, 2026-06, `cargo bench --bench
/// reranker_throughput`, lexical default):** at N=8 concurrent queries
/// × 10 candidates the batched path measured ~7.6 ms vs ~0.65 ms direct
/// — 12× SLOWER, because the per-batch flush window (5 ms) dwarfs the
/// sub-millisecond lexical compute. The lexical variant therefore NEVER
/// routes through the worker (it holds no shared-model mutex, so
/// coalescing has nothing to amortise at ANY N — see
/// [`BatchedReranker::rerank`]); the neural variant keeps the batched
/// path at concurrency ≥ this threshold, where the G9 measurement
/// showed ~3× throughput gain from holding the BERT mutex once per
/// batch instead of once per (query, candidate).
pub const BATCHED_RERANK_MIN_CONCURRENCY: usize = 2;

/// #1579 B10 — the auto-select predicate, extracted as a free function
/// so the threshold arithmetic is unit-testable without standing up a
/// worker thread or downloading model weights. `true` ⇒ route through
/// the coalescing worker; `false` ⇒ direct encoder call.
#[must_use]
pub const fn use_batched_rerank_path(encoder_is_neural: bool, inflight_now: usize) -> bool {
    encoder_is_neural && inflight_now >= BATCHED_RERANK_MIN_CONCURRENCY
}

/// Job submitted to the coalescer worker.
pub(super) struct RerankJob {
    query: String,
    candidates: Arc<Vec<(Memory, f64)>>,
    reply: std::sync::mpsc::SyncSender<Vec<(Memory, f64)>>,
    /// Flipped to `true` when the waiting caller times out, disconnects, or
    /// panics so workers skip zombie inference work (PERF-P0-3, #10830).
    cancelled: Arc<AtomicBool>,
    /// Optional caller deadline derived from `rerank_budget()`.
    deadline: Option<Instant>,
}

impl RerankJob {
    fn is_abandoned(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
            || self.deadline.is_some_and(|dl| Instant::now() >= dl)
    }
}

#[cfg(test)]
impl RerankJob {
    pub(super) fn new_for_test(
        query: String,
        candidates: Vec<(Memory, f64)>,
        reply: std::sync::mpsc::SyncSender<Vec<(Memory, f64)>>,
    ) -> Self {
        Self {
            query,
            candidates: Arc::new(candidates),
            reply,
            cancelled: Arc::new(AtomicBool::new(false)),
            deadline: None,
        }
    }

    pub(super) fn new_abandoned_for_test(
        query: String,
        candidates: Vec<(Memory, f64)>,
        reply: std::sync::mpsc::SyncSender<Vec<(Memory, f64)>>,
        cancelled: bool,
        deadline: Option<Instant>,
    ) -> Self {
        Self {
            query,
            candidates: Arc::new(candidates),
            reply,
            cancelled: Arc::new(AtomicBool::new(cancelled)),
            deadline,
        }
    }
}

/// Concurrent rerank coalescer.
///
/// Wraps a `CrossEncoder` and serializes concurrent recall reranks through
/// a single worker thread. The worker buffers up to `max_batch` requests
/// or waits up to `max_wait_ms` (whichever first), then issues one
/// `rerank_batch` call. The Mutex around the BERT model is held for the
/// whole batch instead of once per (query, candidate) — the throughput
/// fix mandated by G9.
///
/// **Single-request latency**: the worker flushes immediately when the
/// queue is empty after pulling the first job, so a lone request only
/// pays one `recv_timeout(0)` round-trip — no artificial waiting.
pub struct BatchedReranker {
    pub(super) sender: Option<SyncSender<RerankJob>>,
    /// H2 (v0.7.0 round-2) + #1867 B7-RR-2 — shared shutdown flag. Every
    /// worker in the pool observes this at the top of its loop and on
    /// each `recv_timeout` wake, so it exits deterministically even when
    /// a holder of `sender` outlives `Drop` (e.g. a test harness stashed
    /// a `Sender` clone). `Drop` sets this BEFORE dropping `sender`, so a
    /// worker blocked in `rx.recv_timeout(..)` wakes on either the flag
    /// poll (≤ `SHUTDOWN_POLL`) or the work-channel disconnect, whichever
    /// fires first. Replaces the pre-#1867 single one-shot shutdown
    /// channel, which could not broadcast to N workers.
    pub(super) stop: Arc<AtomicBool>,
    /// #1867 B7-RR-2 (G7-step2) — the neural cross-encoder batcher
    /// worker pool, sized to the physical CPU count (bounded by
    /// [`RERANK_POOL_MAX`]) via [`resolve_reranker_pool_size`]. Every
    /// worker pulls jobs from a shared receiver and runs BERT forward
    /// passes over the ONE shared `Arc<BertModel>` (no per-worker model
    /// copy — the #1084 no-mutex `forward(&self)` is concurrency-safe),
    /// so concurrent rerank calls no longer serialise on a single
    /// handle. Pre-#1867 this was a single worker regardless of core
    /// count. Empty only in the degenerate "no worker could spawn" case,
    /// which the `rerank_coalesced_unfloored` fallback handles.
    pub(super) workers: Vec<JoinHandle<()>>,
    /// Direct handle to the underlying encoder, used for the single-query
    /// short-circuit and for callers that explicitly want non-batched
    /// behavior (tests, benchmarks).
    encoder: Arc<CrossEncoder>,
    /// #2608 — test-only [`PairScorer`] override. `None` in EVERY production
    /// constructor (production always scores through `encoder`), so the
    /// resolved scorer is byte-identical to pre-#2608. When `Some` (built via
    /// [`Self::with_scorer`]) the direct rerank path scores through this stub
    /// instead of the real cross-encoder, so CI can drive the neural-rerank
    /// blend + the pre-flight budget-degrade branch without a BERT model.
    scorer_override: Option<Arc<dyn PairScorer>>,
    /// v0.7.0 L2-8 — reflection-aware boost config the worker hands
    /// down to every batched `rerank` call.  Defaults to
    /// [`ReflectionBoostConfig::default`] (boost = 1.2) so the daemon
    /// flow ships the boost; explicit configuration goes through
    /// [`Self::with_reflection_boost`] before the worker starts taking
    /// jobs.
    reflection_boost: ReflectionBoostConfig,
    /// v0.7.0 #1319 — opt-in noise floor applied AFTER the blend
    /// (`0.6 * original + 0.4 * ce_score`) and AFTER the reflection
    /// boost. Default is [`RerankerScoreFloor::Off`] so existing
    /// callers see byte-identical output to pre-#1319. Operators that
    /// observed the cross-encoder false-positive ordering on
    /// disjoint-vocab paraphrase queries (the v1 P5 probe — an Apollo
    /// 11 row at 0.479 surfacing above a substantively-relevant hit at
    /// 0.363) opt in via [`Self::with_score_floor`] to drop the
    /// low-confidence tail entirely.
    score_floor: RerankerScoreFloor,
    /// #1579 B10 — number of rerank requests currently inside
    /// [`Self::rerank`] (incremented on entry, decremented on exit).
    /// Drives the auto-select between the direct encoder call and the
    /// coalescing worker; see [`use_batched_rerank_path`].
    inflight: AtomicUsize,
    /// #1579 B10 — observability counter: how many jobs this wrapper
    /// has submitted to the coalescing worker over its lifetime. The
    /// auto-select regression tests pin "lexical / lone-caller traffic
    /// never reaches the worker" on this counter.
    worker_submissions: AtomicUsize,
}

pub use crate::models::config_section_types::RerankerScoreFloor;

impl BatchedReranker {
    /// Wrap an existing `CrossEncoder` with the default batching parameters
    /// (`max_batch = 32`, `max_wait_ms = 5`).
    pub fn new(encoder: CrossEncoder) -> Self {
        Self::with_params(encoder, DEFAULT_MAX_BATCH, DEFAULT_MAX_WAIT_MS)
    }

    /// Wrap an existing `CrossEncoder` with custom batching parameters.
    pub fn with_params(encoder: CrossEncoder, max_batch: usize, max_wait_ms: u64) -> Self {
        Self::with_full_params(
            encoder,
            max_batch,
            max_wait_ms,
            max_batch.saturating_mul(2).max(1),
            ReflectionBoostConfig::default(),
            RerankerScoreFloor::Off,
        )
    }

    /// PERF-P0-3 (#10830) — test constructor with explicit bounded channel
    /// capacity so tests can deterministically exercise `TrySendError::Full`
    /// backpressure and `recv_timeout` budget enforcement.
    #[doc(hidden)]
    #[must_use]
    pub fn with_queue_cap_for_test(
        encoder: CrossEncoder,
        max_batch: usize,
        max_wait_ms: u64,
        queue_cap: usize,
    ) -> Self {
        Self::with_full_params(
            encoder,
            max_batch,
            max_wait_ms,
            queue_cap.max(1),
            ReflectionBoostConfig::default(),
            RerankerScoreFloor::Off,
        )
    }

    /// v0.7.0 L2-8 — wrap an existing `CrossEncoder` with a custom
    /// reflection-boost config alongside default batching parameters.
    /// Used by the recall integration tests to pin specific boost shapes
    /// (e.g. `disabled()` for the regression test).
    pub fn with_reflection_boost(encoder: CrossEncoder, boost: ReflectionBoostConfig) -> Self {
        Self::with_full_params(
            encoder,
            DEFAULT_MAX_BATCH,
            DEFAULT_MAX_WAIT_MS,
            DEFAULT_RERANK_QUEUE_CAP,
            boost,
            RerankerScoreFloor::Off,
        )
    }

    /// v0.7.0 #1319 — wrap a `CrossEncoder` with a post-blend score
    /// floor. The reflection-boost knob is left at the daemon default
    /// (`1.2`); use [`Self::with_full_params`] to set both at once.
    /// **Default constructors leave the floor `Off`** — flipping it on
    /// here is an explicit operator-opt-in.
    #[must_use]
    pub fn with_score_floor(encoder: CrossEncoder, floor: RerankerScoreFloor) -> Self {
        Self::with_full_params(
            encoder,
            DEFAULT_MAX_BATCH,
            DEFAULT_MAX_WAIT_MS,
            DEFAULT_RERANK_QUEUE_CAP,
            ReflectionBoostConfig::default(),
            floor,
        )
    }

    /// Internal constructor — all knobs visible.
    fn with_full_params(
        encoder: CrossEncoder,
        max_batch: usize,
        max_wait_ms: u64,
        queue_cap: usize,
        reflection_boost: ReflectionBoostConfig,
        score_floor: RerankerScoreFloor,
    ) -> Self {
        let encoder = Arc::new(encoder);
        let (tx, rx) = sync_channel::<RerankJob>(queue_cap.max(1));
        // #1867 B7-RR-2 — the receiver is shared across the whole worker
        // pool behind a Mutex (std `Receiver` is `!Sync`). A worker holds
        // the lock only while accepting + coalescing a batch; it releases
        // BEFORE the forward pass, so sibling workers run their forwards
        // concurrently and overlapping rerank calls no longer serialise
        // on a single handle.
        let shared_rx = Arc::new(Mutex::new(rx));
        // #1867 B7-RR-2 — shared shutdown flag (replaces the pre-#1867
        // one-shot channel, which could signal only one worker).
        let stop = Arc::new(AtomicBool::new(false));
        let max_wait = Duration::from_millis(max_wait_ms);

        let pool_size = resolve_reranker_pool_size();
        let mut workers = Vec::with_capacity(pool_size);
        let mut spawn_failed = false;
        for _ in 0..pool_size {
            let worker_encoder = Arc::clone(&encoder);
            let worker_rx = Arc::clone(&shared_rx);
            let worker_stop = Arc::clone(&stop);
            let worker_boost = reflection_boost;
            match thread::Builder::new()
                .name("ai-memory-reranker-batcher".into())
                .spawn(move || {
                    run_reranker_worker(
                        &worker_rx,
                        &worker_encoder,
                        &worker_boost,
                        &worker_stop,
                        max_batch,
                        max_wait,
                    );
                }) {
                Ok(handle) => workers.push(handle),
                Err(e) => {
                    // #1908 — a thread-spawn failure at daemon startup (rlimit /
                    // OOM) previously `.expect()`-panicked and took the whole
                    // process down, an inconsistent resilience posture next to
                    // the sibling neural-model-load failure at the same call
                    // site (which degrades to a lexical fallback, no panic).
                    // Degrade the SAME way: fall back to a pool-less
                    // "direct-only" mode (`sender: None` routes every `rerank`
                    // through `rerank_direct_unfloored` on the caller's thread —
                    // no coalescing pool, no round-trip), rather than aborting.
                    tracing::warn!(
                        target: "reranker",
                        error = %e,
                        "failed to spawn rerank batcher worker — falling back to \
                         direct-only mode (no coalescing pool); rerank still \
                         functions, without cross-request batching"
                    );
                    spawn_failed = true;
                    break;
                }
            }
        }

        if spawn_failed {
            // Tear down any workers that DID spawn, then return the degraded
            // direct-only reranker (empty pool, no sender). `rerank_coalesced_
            // unfloored` sees `sender: None` and dispatches directly.
            stop.store(true, Ordering::Release);
            drop(tx);
            for handle in workers.drain(..) {
                let _ = handle.join();
            }
            return Self {
                sender: None,
                stop,
                workers,
                encoder,
                scorer_override: None,
                reflection_boost,
                score_floor,
                inflight: AtomicUsize::new(0),
                worker_submissions: AtomicUsize::new(0),
            };
        }

        Self {
            sender: Some(tx),
            stop,
            workers,
            encoder,
            scorer_override: None,
            reflection_boost,
            score_floor,
            inflight: AtomicUsize::new(0),
            worker_submissions: AtomicUsize::new(0),
        }
    }

    /// #2608 — build a worker-less [`BatchedReranker`] that scores through
    /// an arbitrary [`PairScorer`], for CI coverage of the neural-rerank
    /// blend + the pre-flight budget-degrade branch WITHOUT a BERT model
    /// (on a CI host [`CrossEncoder::new_neural`] always degrades to lexical,
    /// so the real neural path is unreachable). Not a production constructor:
    /// no coalescing pool, no worker threads — the direct path scores through
    /// the injected scorer. `rerank` still applies the configured
    /// [`RerankerScoreFloor`], so the degrade-honours-the-floor invariant is
    /// exercised end-to-end.
    #[doc(hidden)]
    #[must_use]
    pub fn with_scorer(scorer: Arc<dyn PairScorer>, score_floor: RerankerScoreFloor) -> Self {
        Self {
            sender: None,
            stop: Arc::new(AtomicBool::new(false)),
            workers: Vec::new(),
            encoder: Arc::new(CrossEncoder::new()),
            scorer_override: Some(scorer),
            reflection_boost: ReflectionBoostConfig::disabled(),
            score_floor,
            inflight: AtomicUsize::new(0),
            worker_submissions: AtomicUsize::new(0),
        }
    }

    /// #1867 B7-RR-2 (G7-step2) — number of live batcher workers in the
    /// pool (sized to the physical CPU count, bounded by
    /// [`RERANK_POOL_MAX`]). Exposed for the sizing test and operator
    /// diagnostics.
    #[must_use]
    pub fn pool_size(&self) -> usize {
        self.workers.len()
    }

    /// Submit a single rerank request. Blocks until the result is
    /// available.
    ///
    /// #1579 B10 — **auto-select.** The wrapper keeps BOTH execution
    /// paths and picks per call via [`use_batched_rerank_path`]:
    ///
    /// - **Direct** (no worker round-trip) when the encoder is
    ///   lexical / degraded-lexical (no shared-model mutex to
    ///   amortise — criterion proved the coalescing flush window made
    ///   the batched path 12× slower at N=8: ~7.6 ms vs ~0.65 ms), or
    ///   when fewer than [`BATCHED_RERANK_MIN_CONCURRENCY`] requests
    ///   are in flight (nothing to coalesce with).
    /// - **Coalesced** (worker thread, one `rerank_batch` per flush)
    ///   for neural encoders under real concurrency — the G9 win
    ///   (~3× at N=8 neural) is preserved.
    ///
    /// If the worker is unavailable for any reason (channel closed),
    /// falls back to a direct `rerank` call on the underlying encoder
    /// (with the wrapper's configured reflection boost applied).
    pub fn rerank(&self, query: &str, candidates: Vec<(Memory, f64)>) -> Vec<(Memory, f64)> {
        let mut scored = self.rerank_unfloored(query, candidates);
        // v0.7.0 #1319 — post-blend score floor (default Off; opt-in
        // via `with_score_floor`). Applies to the already-sorted
        // descending vector returned by the encoder/worker.
        self.score_floor.apply(&mut scored);
        scored
    }

    /// #1579 B10 — force the COALESCED (worker) path regardless of the
    /// auto-select. Kept public so the throughput bench
    /// (`benches/reranker_throughput.rs`) and regression tests can keep
    /// measuring the raw batched machinery after `rerank` started
    /// auto-selecting away from it at small N. Applies the same
    /// post-blend score floor as [`Self::rerank`].
    #[must_use]
    pub fn rerank_coalesced(
        &self,
        query: &str,
        candidates: Vec<(Memory, f64)>,
    ) -> Vec<(Memory, f64)> {
        let mut scored = self.rerank_coalesced_unfloored(query, candidates);
        self.score_floor.apply(&mut scored);
        scored
    }

    /// Internal — same shape as [`Self::rerank`] but skips the
    /// post-blend score floor. Pre-#1319 callsites that explicitly
    /// want the raw blended output (regression tests, the byte-equal
    /// pin in `g9_batched_reranker_serial_calls_match_rerank`) call
    /// this directly.
    fn rerank_unfloored(&self, query: &str, candidates: Vec<(Memory, f64)>) -> Vec<(Memory, f64)> {
        // #2608 — resolve the scorer (production `encoder`, or a test-only
        // override). This is the ONE production dispatch chokepoint the recall
        // path crosses (`rerank` → `rerank_unfloored`), so the pre-flight
        // budget gate here covers BOTH the direct and coalesced paths
        // uniformly (5-agent vote `4d3ea1c5`) — a `recv_timeout` on the worker
        // reply could only budget the coalesced path, leaving the synchronous
        // direct path uncontrolled.
        let default_scorer: &dyn PairScorer = self.encoder.as_ref();
        let scorer: &dyn PairScorer = self.scorer_override.as_deref().unwrap_or(default_scorer);

        // #2608 — PRE-FLIGHT budget admission. Only the neural forward is
        // costly enough to budget; lexical scoring is CPU-trivial and never
        // gated. When the estimated forward would exceed the wall-clock
        // budget, SKIP it and ship the pre-rerank hybrid ordering (the outer
        // `rerank` / `rerank_coalesced` still applies the score floor, so the
        // degrade honours `AI_MEMORY_RERANK_SCORE_FLOOR`). A candle BERT
        // forward has no cancellation point, so admission is decided BEFORE
        // the forward starts — deterministic, and it never burns a core on
        // work it will discard.
        if scorer.scorer_is_neural()
            && let Some(budget_ms) = rerank_budget_ms()
        {
            let estimate_ms = estimate_rerank_forward_ms(query, &candidates);
            if estimate_ms > budget_ms {
                tracing::warn!(
                    target: "rerank.budget.degraded",
                    estimate_ms,
                    budget_ms,
                    candidates = candidates.len(),
                    "cross-encoder rerank estimated over budget; degrading to the \
                     pre-rerank hybrid ordering (#2608). Results are FEWER (no neural \
                     re-ranking) and stay hybrid-ranked, never wrong — the score floor \
                     still applies."
                );
                crate::metrics::inc_rerank_budget_degraded();
                return degrade_to_hybrid_ordering(candidates);
            }
        }

        // #2608 — test-injected stub scorer: score through the pure core
        // (no coalescing pool exists on a `with_scorer` reranker), so CI can
        // exercise the neural blend deterministically.
        if let Some(stub) = self.scorer_override.as_deref() {
            return rerank_pairs_core(stub, query, candidates, &self.reflection_boost);
        }

        // #1579 B10 — RAII in-flight guard so a panicking encoder call
        // can't leak the counter and wedge the auto-select high.
        struct InflightGuard<'a>(&'a AtomicUsize);
        impl Drop for InflightGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Relaxed);
            }
        }
        let inflight_now = self.inflight.fetch_add(1, Ordering::Relaxed) + 1;
        let _guard = InflightGuard(&self.inflight);

        if use_batched_rerank_path(self.encoder.is_neural(), inflight_now) {
            self.rerank_coalesced_unfloored(query, candidates)
        } else {
            self.rerank_direct_unfloored(query, candidates)
        }
    }

    /// #1579 B10 — the DIRECT path: one synchronous encoder call on the
    /// caller's thread, no worker round-trip, no flush-window wait.
    fn rerank_direct_unfloored(
        &self,
        query: &str,
        candidates: Vec<(Memory, f64)>,
    ) -> Vec<(Memory, f64)> {
        self.encoder
            .rerank_with_reflection_boost(query, candidates, &self.reflection_boost)
    }

    /// The COALESCED path: submit to the bounded worker channel via `try_send`
    /// and wait up to `rerank_budget()` for the reply (PERF-P0-3, #10830).
    ///
    /// - If the bounded queue is full (`TrySendError::Full`), applies immediate
    ///   backpressure and degrades to pre-rerank hybrid ordering (preserving
    ///   all candidates instead of growing an unbounded queue to OOM).
    /// - If the worker pool is disconnected (`TrySendError::Disconnected`),
    ///   falls back directly to the underlying encoder with all candidates
    ///   intact.
    /// - If the worker reply exceeds `rerank_budget()` (`RecvTimeoutError::Timeout`),
    ///   degrades cleanly to pre-rerank hybrid ordering instead of blocking
    ///   indefinitely.
    fn rerank_coalesced_unfloored(
        &self,
        query: &str,
        candidates: Vec<(Memory, f64)>,
    ) -> Vec<(Memory, f64)> {
        let Some(sender) = self.sender.as_ref() else {
            return self.rerank_direct_unfloored(query, candidates);
        };
        let budget = rerank_budget();
        let deadline = budget.and_then(|d| Instant::now().checked_add(d));
        let shared_candidates = Arc::new(candidates);
        let cancelled = Arc::new(AtomicBool::new(false));
        let (reply_tx, reply_rx) = sync_channel::<Vec<(Memory, f64)>>(1);
        let job = RerankJob {
            query: query.to_string(),
            candidates: Arc::clone(&shared_candidates),
            reply: reply_tx,
            cancelled: Arc::clone(&cancelled),
            deadline,
        };
        match sender.try_send(job) {
            Ok(()) => {}
            Err(TrySendError::Full(rejected)) => {
                const T: &str = "rerank.budget.degraded";
                const M_QFULL: &str = "rerank coalescer queue full; applying backpressure and degrading to pre-rerank hybrid ordering (PERF-P0-3)";
                drop(rejected);
                let recovered =
                    Arc::try_unwrap(shared_candidates).unwrap_or_else(|arc| (*arc).clone());
                let candidates = recovered.len();
                tracing::warn!(target: T, candidates, "{M_QFULL}");
                crate::metrics::inc_rerank_budget_degraded();
                return degrade_to_hybrid_ordering(recovered);
            }
            Err(TrySendError::Disconnected(rejected)) => {
                drop(rejected);
                let recovered =
                    Arc::try_unwrap(shared_candidates).unwrap_or_else(|arc| (*arc).clone());
                return self.rerank_direct_unfloored(query, recovered);
            }
        }

        // Flip `cancelled` on ANY non-success exit (timeout, disconnect, or
        // panic unwind) so queued jobs are skipped by workers without running
        // zombie BERT inference passes.
        struct CancelOnDrop<'a>(&'a AtomicBool);
        impl Drop for CancelOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let _cancel_guard = CancelOnDrop(&cancelled);

        self.worker_submissions.fetch_add(1, Ordering::Relaxed);
        let reply: Option<Vec<(Memory, f64)>> = match budget {
            Some(timeout) => match reply_rx.recv_timeout(timeout) {
                Ok(out) => Some(out),
                Err(RecvTimeoutError::Timeout) => {
                    const T: &str = "rerank.budget.degraded";
                    const M_TIMEOUT: &str = "rerank coalescer worker reply timed out; degrading to pre-rerank hybrid ordering (PERF-P0-3)";
                    let budget_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
                    let candidates = shared_candidates.len();
                    tracing::warn!(target: T, budget_ms, candidates, "{M_TIMEOUT}");
                    crate::metrics::inc_rerank_budget_degraded();
                    None
                }
                Err(RecvTimeoutError::Disconnected) => None,
            },
            None => reply_rx.recv().ok(),
        };
        reply.unwrap_or_else(|| {
            cancelled.store(true, Ordering::Release);
            let recovered = Arc::try_unwrap(shared_candidates).unwrap_or_else(|arc| (*arc).clone());
            degrade_to_hybrid_ordering(recovered)
        })
    }

    /// #1579 B10 — lifetime count of jobs submitted to the coalescing
    /// worker. Observability hook for the auto-select regression tests
    /// ("lexical traffic never reaches the worker") and operator
    /// diagnostics.
    #[must_use]
    pub fn worker_submissions(&self) -> usize {
        self.worker_submissions.load(Ordering::Relaxed)
    }

    /// v0.7.0 #1319 — accessor for the configured score floor, used by
    /// operator-facing diagnostics. NOTE (n22): the `memory_capabilities`
    /// envelope does not currently surface this value; wiring the floor
    /// through config and exposing it in capabilities is tracked under
    /// #1319 / n14.
    #[must_use]
    pub fn score_floor(&self) -> RerankerScoreFloor {
        self.score_floor
    }

    /// v0.7.0 L2-8 — expose the configured boost for the
    /// `memory_capabilities` reporter.
    #[must_use]
    pub fn reflection_boost(&self) -> &ReflectionBoostConfig {
        &self.reflection_boost
    }

    /// Direct access to the wrapped encoder. Useful for callers that
    /// want to bypass the coalescer (tests, benchmarks).
    pub fn encoder(&self) -> &CrossEncoder {
        &self.encoder
    }

    /// v1.0.0 #2576 — an owned handle to the wrapped encoder, so a boot
    /// site can hand it to a detached warm-up thread
    /// ([`CrossEncoder::warm_up`]) without keeping the whole
    /// [`BatchedReranker`] alive on that thread.
    #[must_use]
    pub fn encoder_arc(&self) -> Arc<CrossEncoder> {
        Arc::clone(&self.encoder)
    }

    /// Convenience shortcut for `self.encoder().is_neural()`. Most
    /// callers in the recall pipeline only need to check the variant
    /// for capability reporting.
    pub fn is_neural(&self) -> bool {
        self.encoder.is_neural()
    }

    /// v0.7.0 R3-S2 — shortcut for `self.encoder().is_degraded_lexical()`.
    /// The recall path reads this to drive the in-band `reranker_used`
    /// signal exposed via `RecallMeta`.
    #[must_use]
    pub fn is_degraded_lexical(&self) -> bool {
        self.encoder.is_degraded_lexical()
    }
}

impl Drop for BatchedReranker {
    fn drop(&mut self) {
        // H2 (v0.7.0 round-2) + #1867 B7-RR-2: two-step termination for
        // the whole worker pool.
        //
        //   1. Raise the shared `stop` flag FIRST so every worker
        //      observes it even when another holder of `Sender`
        //      (e.g. a test that cloned the work channel) would
        //      otherwise keep the work channel alive.
        //   2. Then drop the work-channel sender — a worker blocked in
        //      `rx.recv_timeout(...)` wakes via either the flag poll
        //      (≤ SHUTDOWN_POLL) or the disconnect, whichever fires
        //      first; the disconnect then cascades instantly across the
        //      remaining workers as each acquires the shared receiver.
        //
        // Joining every worker after BOTH signals fire bounds shutdown
        // by the SHUTDOWN_POLL cadence (100ms) in the absolute worst
        // case, well inside the 500ms budget exercised by
        // `h2_drop_terminates_worker_within_500ms`.
        self.stop.store(true, Ordering::Release);
        self.sender.take();
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

/// #1867 B7-RR-2 (G7-step2) — one batcher worker's run loop, shared by
/// every thread in the pool.
///
/// Each iteration: (1) re-checks the shared `stop` flag; (2) acquires
/// the shared receiver, blocks for the first job (waking every
/// `SHUTDOWN_POLL` to re-check `stop`), and coalesces additional queued
/// jobs into a batch up to `max_batch`/`max_wait`; (3) RELEASES the
/// receiver lock and runs the (expensive) forward pass via
/// [`process_batch`]. Releasing before the forward is what lets sibling
/// workers run their own forwards over the shared `Arc<BertModel>`
/// concurrently — the B7-RR-2 "do not serialise on a single handle"
/// acceptance.
fn run_reranker_worker(
    shared_rx: &Mutex<Receiver<RerankJob>>,
    encoder: &CrossEncoder,
    boost_config: &ReflectionBoostConfig,
    stop: &AtomicBool,
    max_batch: usize,
    max_wait: Duration,
) {
    use std::sync::mpsc::RecvTimeoutError;
    // Poll cadence for the shutdown flag while idle-waiting for the
    // first job of a batch. 100ms keeps `h2_drop_terminates_worker_*`
    // comfortably inside its 500ms budget while staying well below the
    // 5ms intra-batch coalescing window (no cost to the hot path).
    const SHUTDOWN_POLL: Duration = Duration::from_millis(100);

    loop {
        if stop.load(Ordering::Acquire) {
            return;
        }
        // Accept + coalesce a batch while holding the shared-receiver
        // lock, then release it (end of this block) BEFORE the forward.
        let batch: Vec<RerankJob> = {
            let Ok(rx) = shared_rx.lock() else {
                // Poisoned receiver mutex (a sibling worker panicked
                // mid-accept). Nothing left to serve safely — exit.
                return;
            };
            // Block for the first job, waking periodically to observe
            // `stop` and the work-channel disconnect.
            let first = loop {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                match rx.recv_timeout(SHUTDOWN_POLL) {
                    Ok(job) if job.is_abandoned() => continue,
                    Ok(job) => break job,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => return,
                }
            };

            let mut batch = Vec::with_capacity(max_batch);
            batch.push(first);
            // Coalesce additional live jobs that arrive within the window,
            // skipping any already-cancelled or past-deadline requests.
            let deadline = Instant::now() + max_wait;
            while batch.len() < max_batch {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                match rx.recv_timeout(deadline - now) {
                    Ok(j) if j.is_abandoned() => continue,
                    Ok(j) => batch.push(j),
                    Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
                }
            }
            batch
        };

        process_batch(encoder, batch, boost_config);
    }
}

pub(super) fn process_batch(
    encoder: &CrossEncoder,
    mut batch: Vec<RerankJob>,
    boost_config: &ReflectionBoostConfig,
) {
    // Re-check abandonment right before launching BERT inference so jobs
    // whose callers timed out during the coalescing wait are never scored.
    batch.retain(|job| !job.is_abandoned());
    if batch.is_empty() {
        return;
    }

    // Single-request fast path: bypass the batched API to avoid the
    // padding overhead and any latency regression on lone callers.
    if batch.len() == 1 {
        let mut iter = batch.into_iter();
        let job = iter.next().expect("len == 1");
        let candidates = Arc::try_unwrap(job.candidates).unwrap_or_else(|arc| (*arc).clone());
        let result = encoder.rerank_with_reflection_boost(&job.query, candidates, boost_config);
        let _ = job.reply.send(result);
        return;
    }

    // Build the input vector for the batched call.
    let mut queries: Vec<(String, Vec<(Memory, f64)>)> = Vec::with_capacity(batch.len());
    let mut replies: Vec<std::sync::mpsc::SyncSender<Vec<(Memory, f64)>>> =
        Vec::with_capacity(batch.len());
    for job in batch {
        let candidates = Arc::try_unwrap(job.candidates).unwrap_or_else(|arc| (*arc).clone());
        queries.push((job.query, candidates));
        replies.push(job.reply);
    }

    let outputs = encoder.rerank_batch_with_reflection_boost(queries, boost_config);
    for (out, reply) in outputs.into_iter().zip(replies.into_iter()) {
        let _ = reply.send(out);
    }
}
