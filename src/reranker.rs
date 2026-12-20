// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Cross-encoder reranking for search results.
//!
//! A cross-encoder takes a (query, document) pair and produces a relevance
//! score. This is more accurate than cosine similarity of independent
//! embeddings but slower since it must run for each candidate.
//!
//! **Two implementations:**
//! - `CrossEncoder::Lexical` — lightweight term-overlap scorer (default).
//! - `CrossEncoder::Neural` — BERT-based cross-encoder loaded via candle
//!   from `cross-encoder/ms-marco-MiniLM-L-6-v2` (~80 MB, ONNX-free).
//!
//! **Offline / air-gapped installs (#2086).** `AI_MEMORY_EMBED_OFFLINE` /
//! `HF_HUB_OFFLINE` (the same knob the embedder honors, #1501) makes
//! [`CrossEncoder::new_neural`] skip the network entirely and resolve the
//! model files from the hf-hub cache under `$HF_HOME/hub` (else
//! `$HOME/.cache/huggingface/hub`, the embedder's resolver, #9509). Pre-stage
//! the three `cross-encoder/ms-marco-MiniLM-L-6-v2` artifacts (`config.json`,
//! `tokenizer.json`, `model.safetensors`) there for a fully air-gapped
//! neural-reranker install (see [`CrossEncoder::load_cross_encoder_from_fallback`]
//! for the exact recipe); an absent file under offline mode bails LOUD and `new_neural`
//! degrades to `reranker_used = "degraded_lexical"` rather than making a
//! futile or silent network attempt.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use candle_core::{Device, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::bert::{BertModel, Config as BertConfig};
use hf_hub::{Repo, RepoType, api::sync::Api};
use tokenizers::Tokenizer;

use crate::models::Memory;

mod batched;
mod cross_encoder;
mod scoring;
mod session_tracker;

pub use batched::{
    BATCHED_RERANK_MIN_CONCURRENCY, BatchedReranker, DEFAULT_MAX_BATCH, DEFAULT_MAX_WAIT_MS,
    RerankerScoreFloor, use_batched_rerank_path,
};
pub use scoring::{
    DEFAULT_REFLECTION_BOOST, DEFAULT_REFLECTION_MAX_DEPTH_CAP,
    DEFAULT_REFLECTION_PER_DEPTH_INCREMENT, ReflectionBoostConfig, should_build_cross_encoder,
};
#[cfg(test)]
use scoring::{bigrams, tfidf_score, tokenize};
use scoring::{
    build_batch_tokenizer, degrade_to_hybrid_ordering, lexical_score, rerank_pairs_core,
};
pub use session_tracker::{
    DEFAULT_MAX_TRACKED_SESSIONS, DEFAULT_SESSION_TTL, MAX_SESSION_ID_BYTES, SESSION_RECENCY_BOOST,
    SESSION_RECENT_CAP,
};
use session_tracker::{TrackerState, is_session_expired, session_key};

/// v0.7.0 (issue #518) / v1.0.2 (#10749) — process-global bounded LRU + TTL
/// tracker mapping `session_id` to its FIFO ring buffer of recently-accessed
/// memory ids.
///
/// The tracker is consulted by [`apply_session_recency_boost`] after
/// the rerank stage of `handle_recall` (MCP) and `recall_response`
/// (HTTP). Each call:
///
/// 1. Reads the per-session set BEFORE assembling the boost so the
///    candidates already touched in this session lift in rank.
/// 2. Appends every recall hit's id INTO the per-session ring (FIFO
///    eviction past [`SESSION_RECENT_CAP`]) so subsequent recalls in
///    the same session reuse the new context.
///
/// Both the number of tracked sessions (`max_sessions`, defaulting to
/// [`DEFAULT_MAX_TRACKED_SESSIONS`]) and idle session lifetime (`ttl`,
/// defaulting to [`DEFAULT_SESSION_TTL`]) are hard-bounded with O(1)
/// LRU + TTL eviction so ephemeral agent sessions cannot leak daemon RSS.
/// Session identifiers longer than [`MAX_SESSION_ID_BYTES`] (or empty) are
/// rejected as untracked no-ops in O(1) before locking, and accepted keys are
/// stored as fixed 32-byte SHA-256 digests computed outside the lock.
///
/// The tracker uses a single `Mutex` because contention is dominated
/// by the per-recall work itself (FTS + semantic + rerank), making
/// the lock-acquire/-release cost noise; the implementation can swap
/// to per-shard locking if a future profile shows otherwise.
#[derive(Debug)]
pub struct SessionRecallTracker {
    inner: Mutex<TrackerState>,
    max_sessions: usize,
    ttl: Duration,
}

impl SessionRecallTracker {
    /// v0.7.0 #1091 — allocation-free per-id membership lookup against
    /// the per-session ring. Used by [`apply_session_recency_boost`]
    /// to apply the +0.05 boost without cloning the 50-deep ring into
    /// a fresh `HashSet<String>` on every recall.
    ///
    /// The callback is invoked once with a membership predicate that
    /// owns the inner mutex guard for its lifetime on a live hit (on a
    /// miss, expired entry, or invalid `session_id` exceeding
    /// [`MAX_SESSION_ID_BYTES`], the lock is not held when invoking `f`).
    /// A live hit refreshes the session's LRU recency and TTL timestamp.
    pub fn with_recent_ids<R>(
        &self,
        session_id: &str,
        f: impl FnOnce(&dyn Fn(&str) -> bool) -> R,
    ) -> R {
        self.with_recent_ids_with_clock(session_id, Instant::now, f)
    }

    #[cfg(test)]
    fn with_recent_ids_at<R>(
        &self,
        session_id: &str,
        now: Instant,
        f: impl FnOnce(&dyn Fn(&str) -> bool) -> R,
    ) -> R {
        self.with_recent_ids_with_clock(session_id, || now, f)
    }

    fn with_recent_ids_with_clock<R>(
        &self,
        session_id: &str,
        now_fn: impl FnOnce() -> Instant,
        f: impl FnOnce(&dyn Fn(&str) -> bool) -> R,
    ) -> R {
        if self.max_sessions == 0 || self.ttl.is_zero() {
            return f(&|_id: &str| false);
        }
        let Some(key) = session_key(session_id) else {
            return f(&|_id: &str| false);
        };
        let Ok(mut guard) = self.inner.lock() else {
            // Poisoned mutex: every id misses the boost. Same
            // posture as the empty-set fallback above.
            return f(&|_id: &str| false);
        };
        let now = now_fn();
        let Some(&idx) = guard.index.get(&key) else {
            drop(guard);
            return f(&|_id: &str| false);
        };
        let expired = guard
            .slots
            .get(idx)
            .and_then(Option::as_ref)
            .is_some_and(|slot| is_session_expired(slot.last_touched, now, self.ttl));
        if expired {
            guard.remove_slot(idx);
            drop(guard);
            return f(&|_id: &str| false);
        }
        guard.touch(idx, now);
        match guard.slots.get(idx).and_then(Option::as_ref) {
            None => {
                drop(guard);
                f(&|_id: &str| false)
            }
            Some(slot) => f(&|id: &str| slot.ring.iter().any(|existing| existing == id)),
        }
    }
}

/// Process-global [`SessionRecallTracker`] used by every recall hot
/// path. Lazily initialised on first access; never reset within a
/// process lifetime (per-process state by design — operator restart
/// clears every session's recent set).
///
/// v0.7.x (issue #1174 follow-up #1196) — the tracker lives on
/// [`crate::runtime_context::RuntimeContext::recall_tracker`]. The
/// returned `&'static` reference is stable because
/// `RuntimeContext::global()` itself is a `OnceLock`-backed
/// process-wide singleton; the `Arc<SessionRecallTracker>` inside it
/// is allocated once and outlives every caller.
#[must_use]
pub fn global_session_recall_tracker() -> &'static SessionRecallTracker {
    &crate::runtime_context::RuntimeContext::global().recall_tracker
}

/// v0.7.0 (issue #518) — apply the per-session recently-accessed boost
/// to a scored recall result vector AND record the post-boost hit set
/// back into the session's ring buffer.
///
/// `session_id` is the caller-supplied per-session identifier. When
/// `None` or empty, the function is a no-op (returns the input
/// unchanged). When set:
///
/// 1. Every candidate whose id is in the tracker's per-session set
///    gets `SESSION_RECENCY_BOOST` ADDED to its score.
/// 2. The vector is re-sorted descending by the boosted score.
/// 3. The post-boost id list is appended into the session ring (FIFO
///    eviction past [`SESSION_RECENT_CAP`]).
///
/// The boost is *additive* (not multiplicative) so its effect is
/// independent of the absolute score magnitude — the +0.05 always
/// breaks ties at the same delta regardless of whether scores are on
/// the 0..1 cosine band or the 0..2 blended hybrid band.
pub fn apply_session_recency_boost(
    results: Vec<(Memory, f64)>,
    session_id: Option<&str>,
    tracker: &SessionRecallTracker,
) -> Vec<(Memory, f64)> {
    apply_session_recency_boost_with_min_score(results, session_id, tracker, None)
}

/// Filter scored recall candidates by an optional finite non-negative floor
/// without depending upward on `cli::recall::filters::apply_min_score_filter`.
/// Token-for-token parity with `src/cli/recall/filters.rs::apply_min_score_filter`.
fn apply_min_score_filter(
    results: Vec<(Memory, f64)>,
    min_score: Option<f64>,
) -> Vec<(Memory, f64)> {
    let Some(threshold) = min_score else {
        return results;
    };
    if !threshold.is_finite() || threshold.is_sign_negative() {
        return Vec::new();
    }
    results
        .into_iter()
        .filter(|(_, score)| score.is_finite() && *score >= threshold)
        .collect()
}

/// v1.0.1 #10741 — apply the #518 session-recency boost, filter by the
/// optional `min_score` relevance floor, and record **only** the surviving
/// candidates into the session ring so dropped low-score filler rows cannot
/// accumulate `+0.05` boosts on subsequent turns.
#[must_use]
pub fn apply_session_recency_boost_with_min_score(
    results: Vec<(Memory, f64)>,
    session_id: Option<&str>,
    tracker: &SessionRecallTracker,
    min_score: Option<f64>,
) -> Vec<(Memory, f64)> {
    let Some(sid) = session_id.filter(|s| !s.is_empty() && s.len() <= MAX_SESSION_ID_BYTES) else {
        return apply_min_score_filter(results, min_score);
    };
    let mut boosted: Vec<(Memory, f64)> = tracker.with_recent_ids(sid, |is_recent| {
        results
            .into_iter()
            .map(|(mem, score)| {
                let bumped = if is_recent(&mem.id) {
                    score + SESSION_RECENCY_BOOST
                } else {
                    score
                };
                (mem, bumped)
            })
            .collect()
    });
    boosted.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    let surviving = apply_min_score_filter(boosted, min_score);
    tracker.record(sid, surviving.iter().map(|(m, _)| m.id.clone()));
    surviving
}

/// Blend weight applied to the original (embedding/FTS) score.
const ORIGINAL_WEIGHT: f64 = 0.6;
/// Blend weight applied to the cross-encoder score.
const CROSS_ENCODER_WEIGHT: f64 = 0.4;

/// #1531 M13 — clamp a non-finite blended score to the ranking floor.
///
/// The rerank sort uses `partial_cmp(..).unwrap_or(Equal)`; a NaN
/// final score (poisoned caller `original_score`, or a corrupt model
/// weights file producing a NaN logit) compares `Equal` to EVERYTHING,
/// so the stable sort left the NaN-scored candidate wherever it sat in
/// the input — a corrupt candidate could nondeterministically hold the
/// top rank. Mapping non-finite scores to `f64::MIN` deterministically
/// sinks them to the bottom of the ranking instead. Finite scores pass
/// through untouched, so ordinary ranking is byte-identical.
fn finite_or_floor(score: f64) -> f64 {
    if score.is_finite() { score } else { f64::MIN }
}

/// #1597 — split a candidate pool into `(head, tail)` at
/// [`RERANK_POOL_MAX`].
///
/// Pools at or under the cap come back whole (`tail` empty, input order
/// preserved — the degenerate full-rerank case). Larger pools are
/// sorted by the incoming blended score descending (total order via
/// [`f64::total_cmp`] so a NaN-poisoned score cannot destabilise the
/// sort; NaN sorts into the head, is cross-encoded, and then sinks via
/// [`finite_or_floor`] exactly as pre-#1597) and split after the cap,
/// so both halves come back internally sorted descending.
fn split_rerank_pool(
    mut candidates: Vec<(Memory, f64)>,
) -> (Vec<(Memory, f64)>, Vec<(Memory, f64)>) {
    let tail = if candidates.len() > RERANK_POOL_MAX {
        candidates.sort_by(|a, b| b.1.total_cmp(&a.1));
        candidates.split_off(RERANK_POOL_MAX)
    } else {
        Vec::new()
    };
    (candidates, tail)
}

/// #1597 — hard cap on how many candidates receive a cross-encoder
/// score per rerank call.
///
/// The Phase-3 dogfood run measured autonomous-tier recall at
/// 2823-7737 ms/call on CPU vs 14-32 ms at the semantic tier: the
/// pre-#1597 [`CrossEncoder::rerank`] ran one full BERT forward pass
/// per (query, candidate) pair, sequentially, over the entire
/// post-blend candidate pool (up to 50 rows from the recall SQL cap).
/// Only the strongest `RERANK_POOL_MAX` candidates by incoming blended
/// score are cross-encoded (in ONE batched forward pass); the
/// remainder keep their blended scores and sort below the reranked
/// head. 20 keeps the cross-encoder's precision win where it matters
/// (the head the caller actually reads) while bounding the worst-case
/// forward-pass cost at ~40% of the pre-fix pool.
pub const RERANK_POOL_MAX: usize = 20;

/// #1867 B7-RR-2 (G7-step2) — resolve the neural cross-encoder batcher
/// worker-pool size.
///
/// Ladder (highest precedence first):
/// 1. `AI_MEMORY_RERANK_POOL_SIZE` ([`crate::config::ENV_RERANK_POOL_SIZE`])
///    when it parses to a positive integer.
/// 2. the detected available parallelism
///    ([`std::thread::available_parallelism`]).
///
/// The resolved value is clamped to `1..=RERANK_POOL_MAX`: at least one
/// worker always exists, and the pool never exceeds the per-call
/// candidate cap (`RERANK_POOL_MAX` — more workers than the maximum
/// number of candidates cross-encoded per call would idle, and the
/// bound also caps the thread footprint on many-core hosts, per the
/// B7-RR-2 "bounded pool" acceptance).
///
/// Because every worker shares the single `Arc<BertModel>` (the #1084
/// no-mutex `forward(&self)` is concurrency-safe), pool size scales
/// concurrency WITHOUT multiplying model RAM — see PERFORMANCE.md.
///
/// `available_parallelism` reports the parallelism available to the
/// process (which honours cgroup/affinity limits), used here as the
/// portable stand-in for the physical CPU count without pulling in a
/// `num_cpus`-style dependency; operators who want an exact physical
/// count on a hyperthreaded host set the env override.
#[must_use]
pub fn resolve_reranker_pool_size() -> usize {
    let detected = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .ok();
    reranker_pool_size_from(
        std::env::var(crate::config::ENV_RERANK_POOL_SIZE)
            .ok()
            .as_deref(),
        detected,
    )
}

/// #1867 B7-RR-2 — pure resolver behind [`resolve_reranker_pool_size`],
/// split out so the ladder + clamp are unit-testable without touching
/// process env or the host core count. `env_override` is the raw
/// `AI_MEMORY_RERANK_POOL_SIZE` value (if set); `detected` is the
/// available parallelism (`None` when the platform query failed).
fn reranker_pool_size_from(env_override: Option<&str>, detected: Option<usize>) -> usize {
    // A positive, parseable env override wins; zero / negative /
    // unparseable falls through to the detected default (mirrors the
    // fall-through posture of the other `AI_MEMORY_RERANK_*` knobs).
    if let Some(raw) = env_override {
        if let Ok(n) = raw.trim().parse::<usize>() {
            if n >= 1 {
                return n.clamp(1, RERANK_POOL_MAX);
            }
        }
    }
    // `available_parallelism` failure (rare) falls back to a single
    // worker — the pre-#1867 behaviour — never zero.
    detected.unwrap_or(1).clamp(1, RERANK_POOL_MAX)
}

const CROSS_ENCODER_MODEL_ID: &str = "cross-encoder/ms-marco-MiniLM-L-6-v2";
/// Bare configured-model spelling for the default reranker — shared with
/// the `ai-memory config migrate` template (#1558 batch 6).
pub(crate) const DEFAULT_RERANKER_MODEL: &str = "ms-marco-MiniLM-L-6-v2";

/// Model-architecture ceiling on the cross-encoder input sequence.
/// Per-consumer truncation (e.g. the #1604 rerank cap below) may go
/// tighter, never looser — the resolver clamps against this value.
pub use crate::models::config_defaults::CROSS_ENCODER_MAX_SEQ;
const CROSS_ENCODER_HIDDEN_DIM: usize = 384;

/// #1604 — compiled default for the tokenized length of **rerank**
/// inputs, applied in [`CrossEncoder::neural_score_pairs`] (the #1597
/// batched-forward path) instead of the architecture-ceiling
/// [`CROSS_ENCODER_MAX_SEQ`].
///
/// The #1588 dogfood RE-RUN measured the residual #1597 latency:
/// warm autonomous-tier recall was ~4,013 ms on a real (long-content)
/// corpus vs ~533 ms on short-content rows — the [batch=20, seq=512]
/// candle CPU forward, not pool size or batching, was the cost. BERT
/// attention is O(n²) in sequence length, so halving the cap to 256
/// cuts the forward ~4× while keeping the title + lead content that
/// carries the relevance signal for memory rows. Other cross-encoder
/// consumers (the single-pair [`CrossEncoder::score`]) keep the full
/// [`CROSS_ENCODER_MAX_SEQ`].
///
/// Operator override ladder (resolved by
/// `AppConfig::resolve_reranker()` at boot and seeded here via
/// [`set_rerank_max_seq`]): `AI_MEMORY_RERANK_MAX_SEQ` env >
/// `[reranker].max_seq_tokens` config > this compiled default. Values
/// that are zero, unparseable, or above [`CROSS_ENCODER_MAX_SEQ`]
/// fall through to the next ladder layer.
pub use crate::models::config_defaults::RERANK_MAX_SEQ_DEFAULT;

/// Process-wide resolved rerank sequence cap, seeded once at boot from
/// `AppConfig::resolve_reranker()` (the `crate::storage::set_db_mmap_size`
/// OnceLock precedent — the scoring paths run deep in the recall
/// pipeline where no `AppConfig` is in scope). Unseeded processes
/// (unit tests, library embedders that bypass the CLI boot path) fall
/// through to [`RERANK_MAX_SEQ_DEFAULT`].
static RERANK_MAX_SEQ: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// Seed the process-wide rerank sequence cap for every subsequent
/// batched rerank forward. Idempotent — first writer wins; later calls
/// are no-ops (matches `crate::storage::set_db_mmap_size`).
pub fn set_rerank_max_seq(tokens: usize) {
    let _ = RERANK_MAX_SEQ.set(tokens);
}

/// The effective rerank sequence cap for this process.
fn rerank_max_seq() -> usize {
    *RERANK_MAX_SEQ.get().unwrap_or(&RERANK_MAX_SEQ_DEFAULT)
}

// ---------------------------------------------------------------------------
// v1.0.0 #2608 — wall-clock budget for the autonomous-tier neural rerank
// ---------------------------------------------------------------------------

/// #2608 — wall-clock budget for the cross-encoder rerank stage, in
/// milliseconds. The DATA-lane sibling of the #2577 recall-embed budget
/// (`AI_MEMORY_RECALL_EMBED_BUDGET_MS`).
///
/// **Why the rerank needs its own budget.** On the reference corpus the
/// cross-encoder forward is the LARGER read-path term (~1,063 ms of a
/// ~1,290 ms autonomous p50); a long-content corpus pushed warm autonomous
/// recall to ~4 s (#1588). Left unbounded that is an AVAILABILITY defect,
/// not merely a latency one, exactly as #2577 documents for the query
/// embed: on MCP stdio the single-threaded JSON-RPC loop (the #965 audit)
/// stalls EVERY subsequent tool call, and on the HTTP daemon each recall
/// holds an admission permit (#2032 M3), so sustained rerank latency sheds
/// HEALTHY traffic — including durable-truth writes — with 503s.
///
/// **Why PRE-FLIGHT admission, not a mid-flight abort.** A candle BERT
/// forward is a synchronous CPU call with NO yield/cancellation point, and
/// the pool cap ([`RERANK_POOL_MAX`]) makes each rerank ONE forward over
/// ≤ 20 candidates (no mid-flight checkpoint). A wall-clock timeout could
/// only abandon the waiting thread while the forward keeps burning a core —
/// strictly worse at fleet scale (it converts a latency problem into
/// CPU-exhaustion, firing hardest when the fleet is busiest). So the budget
/// is enforced as a PRE-FLIGHT decision: estimate the forward's cost BEFORE
/// it starts (from candidate count × padded token length, both known up
/// front) and, when the estimate exceeds the budget, SKIP the neural stage
/// and ship the pre-rerank hybrid ordering. This is deterministic given the
/// same inputs (no load-dependent ordering) and never starts an over-budget
/// forward. The budget GRAMMAR is copied verbatim from #2577; the
/// ENFORCEMENT differs by necessity — resolved by the 5-agent vote
/// (`4d3ea1c5`), 4-1 for pre-flight admission over a measured
/// `recv_timeout` degrade.
///
/// On a degrade the recall **stays hybrid** (fewer, FTS/semantic-ranked
/// results, NOT cross-encoded) and the operator's configured
/// [`RerankerScoreFloor`] is still applied (the floor lives in the outer
/// [`BatchedReranker::rerank`], so a skip cannot silently return rows the
/// operator configured to be dropped). That is a DEGRADE, never a wrong
/// result — the durable memory text is untouched and recall is pure.
///
/// Tri-state, mirroring [`crate::embeddings::ENV_RECALL_EMBED_BUDGET_MS`]:
/// unset ⇒ [`RERANK_BUDGET_MS_DEFAULT`]; an explicit `0` ⇒ DISABLED (the
/// pre-#2608 unbounded behaviour); unparseable ⇒ the default + a WARN (an
/// unrecognised token must never silently WIDEN the failure window — the
/// #131/FBL-14 rule).
pub const ENV_RERANK_BUDGET_MS: &str = "AI_MEMORY_RERANK_BUDGET_MS";

/// #2608 — compiled default for [`ENV_RERANK_BUDGET_MS`].
///
/// 2000 ms is the substrate's declared read-class ceiling
/// (`crate::hooks::timeouts::READ_CLASS_DEADLINE_MS`), the same value
/// #2577 uses for the query-embed budget, so the codebase holds ONE answer
/// to "how long may a read spend on an out-of-process side quest". On the
/// #2576 reference corpus (≤ 20 pairs × ~135 padded tokens) the estimate is
/// ~1,080 ms — comfortably under 2,000 ms — so under the measured
/// distribution the gate fires on approximately nothing. It is a TAIL
/// cutter aimed at pathological long-content batches (the #1588 ~4 s case),
/// not a throughput governor.
pub const RERANK_BUDGET_MS_DEFAULT: u64 = 2_000;

/// Cached resolution of [`ENV_RERANK_BUDGET_MS`]. Read on the rerank hot
/// path, so resolved once and cached — the `recall_embed_budget` /
/// `strict_dim_enabled` direct-read pattern.
///
/// Deliberately NOT a boot-seeded `OnceLock`: a seed-based knob is inert in
/// any process that does not cross the seeding funnel (the #2233
/// "defaults lie" class). A direct cached read is correct in every process,
/// including CLI one-shots and library callers.
///
/// `u64::MAX` is the uninitialised sentinel (an unreachable budget value).
static RERANK_BUDGET_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MAX);

/// Pure tri-state resolution of the rerank budget (`0` = disabled) from an
/// already-read env value, so the grammar is testable without touching the
/// process env (the #2115/#2146 env-lock hazard). Mirrors #2577: `None`
/// (unset) ⇒ default; explicit `0` ⇒ disabled; a parseable value wins;
/// unparseable ⇒ default + a WARN (never silently WIDEN the failure window,
/// the #131/FBL-14 rule).
fn resolve_rerank_budget_ms(var: Option<&str>) -> u64 {
    match var {
        None => RERANK_BUDGET_MS_DEFAULT,
        Some(raw) => match raw.trim().parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                tracing::warn!(
                    target: "rerank.budget",
                    value = %raw,
                    default_ms = RERANK_BUDGET_MS_DEFAULT,
                    "unparseable {ENV_RERANK_BUDGET_MS}; falling back to the \
                     compiled default (an unrecognised token must never widen the \
                     failure window)"
                );
                RERANK_BUDGET_MS_DEFAULT
            }
        },
    }
}

/// Resolve the raw configured rerank budget in ms (`0` = disabled),
/// caching the first read. Tri-state per [`ENV_RERANK_BUDGET_MS`].
fn rerank_budget_ms_resolved() -> u64 {
    let cached = RERANK_BUDGET_MS.load(Ordering::Relaxed);
    if cached != u64::MAX {
        return cached;
    }
    let resolved = resolve_rerank_budget_ms(std::env::var(ENV_RERANK_BUDGET_MS).ok().as_deref());
    RERANK_BUDGET_MS.store(resolved, Ordering::Relaxed);
    resolved
}

/// The effective rerank budget for this process, in ms. `None` when the
/// operator explicitly disabled it with `0`.
fn rerank_budget_ms() -> Option<u64> {
    match rerank_budget_ms_resolved() {
        0 => None,
        ms => Some(ms),
    }
}

/// The effective rerank budget for this process. `None` when disabled.
/// Public companion of [`rerank_budget_ms`] for operator diagnostics /
/// capability reporting, mirroring [`crate::embeddings::recall_embed_budget`].
#[must_use]
pub fn rerank_budget() -> Option<std::time::Duration> {
    rerank_budget_ms().map(std::time::Duration::from_millis)
}

/// Test-only override for the #2608 budget cache (the
/// [`crate::embeddings::set_recall_embed_budget_for_test`] twin — avoids
/// the #2115/#2146 env-lock hazard). `None` re-reads the env on the next
/// call. Process-global: restore `None` before returning.
#[doc(hidden)]
pub fn set_rerank_budget_for_test(forced: Option<u64>) {
    RERANK_BUDGET_MS.store(forced.unwrap_or(u64::MAX), Ordering::Relaxed);
}

/// #2608 — WordPiece byte→token proxy divisor. English WordPiece averages
/// ~4 bytes per token; used to estimate a tokenized length WITHOUT running
/// a real tokenizer, so the pre-flight cost estimate is a pure, model-free
/// function (the property the pre-flight budget requires over an
/// un-cancellable forward).
const RERANK_EST_BYTES_PER_TOKEN: usize = 4;

/// #2608 — BERT structural tokens per (query, document) pair
/// (`[CLS] query [SEP] document [SEP]`).
const RERANK_EST_STRUCTURAL_TOKENS: usize = 3;

/// #2608 — estimated wall-clock cost of the batched cross-encoder forward,
/// in nanoseconds per (pair × padded-token). Grounded in the #2608
/// reference measurement — a ~20-pair × ~135-padded-token rerank measured
/// ~1,063 ms ⇒ ~0.39 ms per pair-token, rounded UP to 0.4 ms so the
/// admission gate errs toward protecting availability. This is an ESTIMATE,
/// not a measured guarantee: CI cannot run the candle forward (no weights),
/// so the wall-clock budget is a ceiling and this coefficient is the
/// admission proxy the un-cancellable synchronous forward forces. A named
/// `const` (not a scattered literal) so it is a single audited, calibratable
/// knob.
const RERANK_FORWARD_NANOS_PER_PAIR_TOKEN: u64 = 400_000;

/// #2608 — cheap, deterministic, tokenizer-free proxy for the WordPiece
/// token length of a string (byte length / [`RERANK_EST_BYTES_PER_TOKEN`],
/// rounded up).
fn est_token_len(s: &str) -> usize {
    s.len().div_ceil(RERANK_EST_BYTES_PER_TOKEN)
}

/// #2608 — estimate the wall-clock cost (ms) of the batched neural
/// cross-encoder forward for `candidates`, BEFORE the (synchronous,
/// un-cancellable) forward runs.
///
/// The batched forward pads every row to the LONGEST tokenized length
/// present in the pooled head (`BatchLongest`, #2576) and truncates at
/// [`rerank_max_seq`], so cost ≈ pooled_count × padded_seq_len. The padded
/// length is proxied from byte length via [`est_token_len`] (no real
/// tokenizer needed). The longest length is taken over ALL candidates
/// rather than only the top-[`RERANK_POOL_MAX`] scored head: the head is
/// selected by SCORE and token length is uncorrelated with score, so the
/// longest doc may sit in the tail — using the corpus-max UPPER-BOUNDS the
/// true batch-longest of the scored head, which is deliberately CONSERVATIVE
/// (biases toward degrading, i.e. toward protecting availability; a degrade
/// is fewer/hybrid results, never a wrong result).
fn estimate_rerank_forward_ms(query: &str, candidates: &[(Memory, f64)]) -> u64 {
    if candidates.is_empty() {
        return 0;
    }
    let max_seq = rerank_max_seq();
    let query_tokens = est_token_len(query);
    let longest_padded = candidates
        .iter()
        .map(|(mem, _)| {
            // document = "{title} {content}" (embedding_document).
            let doc_tokens = est_token_len(&mem.title) + est_token_len(&mem.content);
            (query_tokens + doc_tokens + RERANK_EST_STRUCTURAL_TOKENS).min(max_seq)
        })
        .max()
        .unwrap_or(0);
    let pooled = candidates.len().min(RERANK_POOL_MAX);
    let pooled_u64 = u64::try_from(pooled).unwrap_or(u64::MAX);
    let longest_u64 = u64::try_from(longest_padded).unwrap_or(u64::MAX);
    let work = pooled_u64.saturating_mul(longest_u64);
    work.saturating_mul(RERANK_FORWARD_NANOS_PER_PAIR_TOKEN) / 1_000_000
}

/// #2608 — the pluggable (query, document) relevance scorer seam.
///
/// The production neural cross-encoder ([`CrossEncoder`]) implements it, so
/// its behaviour is byte-identical. A test double implements it to drive the
/// neural-rerank blend + the budget-degrade branch in CI WITHOUT downloading
/// the BERT model — on a CI host [`CrossEncoder::new_neural`] always returns
/// the lexical fallback, so [`CrossEncoder::neural_score_pairs`] would
/// otherwise have zero coverage. Mirrors the shipped
/// [`crate::embeddings::Embed`] trait / [`crate::embeddings::Embedder`] enum
/// swappable-for-tests pattern.
pub trait PairScorer: Send + Sync {
    /// Cross-encoder relevance scores for a (already pool-capped) candidate
    /// slice, one score in `[0, 1]` per candidate in input order.
    fn score_pairs(&self, query: &str, candidates: &[(Memory, f64)]) -> Vec<f32>;

    /// Whether this scorer runs the (costly, budget-gated) neural forward.
    /// The pre-flight rerank budget only gates neural scorers — lexical
    /// scoring is CPU-trivial and never budgeted.
    fn scorer_is_neural(&self) -> bool;
}

impl PairScorer for CrossEncoder {
    fn score_pairs(&self, query: &str, candidates: &[(Memory, f64)]) -> Vec<f32> {
        self.pair_scores(query, candidates)
    }

    fn scorer_is_neural(&self) -> bool {
        self.is_neural()
    }
}

/// Cross-encoder for (query, document) relevance scoring.
pub enum CrossEncoder {
    /// Lightweight lexical cross-encoder using term overlap signals.
    ///
    /// `degraded` is `true` when this variant exists because a
    /// configured neural cross-encoder failed to initialise (HF Hub
    /// unreachable, model checksum mismatch, etc.) and the runtime
    /// fell back. `false` is the originally-configured lexical tier
    /// (operator opted in to keyword-tier or smart-tier without
    /// cross-encoder reranking).
    ///
    /// v0.7.0 R3-S2 — the distinction surfaces in the recall
    /// response's `meta.reranker_used` field as
    /// `"degraded_lexical"` vs `"lexical"`, so an in-band signal
    /// tells clients (MCP + HTTP) when their reranker downgraded.
    /// The original G8 fix landed `tracing::warn!` only; G8 closure
    /// per the playbook required an in-response field, which the
    /// prior implementation overstated.
    Lexical { degraded: bool },
    /// Neural BERT-based cross-encoder (ms-marco-MiniLM-L-6-v2).
    ///
    /// v0.7.0 #1084 — `model` is `Arc<BertModel>` (no mutex), same
    /// pattern as `Embedder::Local`. The pre-#1084 design held an
    /// `Arc<Mutex<BertModel>>` and locked across the full neural
    /// rerank forward pass, serialising every rerank-tier recall on
    /// a single global mutex. Candle's `BertModel::forward` takes
    /// `&self` (inference-only; weights are read-only) so the
    /// mutex was unnecessary.
    Neural {
        model: Arc<BertModel>,
        tokenizer: Arc<Tokenizer>,
        /// v1.0.0 #2576 — the padding+truncation-configured tokenizer used
        /// by the batched forward, built at most ONCE per encoder.
        ///
        /// Pre-#2576 [`Self::neural_score_pairs`] did
        /// `tokenizer.clone()` on EVERY rerank call and re-applied
        /// `with_padding` + `with_truncation` each time — a deep clone of
        /// the 30k-entry WordPiece vocabulary per recall. The configured
        /// tokenizer is invariant after boot because [`rerank_max_seq`]
        /// reads a process-wide `OnceLock`, so the clone is pure waste.
        ///
        /// This is a `OnceLock` populated at FIRST USE, deliberately NOT
        /// at construction: `rerank_max_seq()` is seeded by
        /// `set_rerank_max_seq` during boot, and building the tokenizer
        /// eagerly in the constructor would bake whatever value was
        /// resolved at construction time. Baking it would silently turn
        /// an operator's `AI_MEMORY_RERANK_MAX_SEQ` into a no-op if a
        /// future refactor ever moved encoder construction ahead of the
        /// seed — the "defaults lie" class of #2233. First-use
        /// initialisation preserves the pre-#2576 read timing exactly.
        batch_tokenizer: Arc<std::sync::OnceLock<Tokenizer>>,
        classifier_weight: Tensor,
        classifier_bias: Tensor,
        device: Device,
    },
}

impl CrossEncoder {
    /// Build the neural encoder from resolved model files.
    fn load_neural_from(
        (config_path, tokenizer_path, weights_path): (
            std::path::PathBuf,
            std::path::PathBuf,
            std::path::PathBuf,
        ),
    ) -> Result<Self> {
        let device = Device::Cpu;

        // Load BERT config
        let config_data = std::fs::read_to_string(&config_path)
            .context("failed to read cross-encoder config.json")?;
        let config: BertConfig = serde_json::from_str(&config_data)
            .context("failed to parse cross-encoder config.json")?;

        // Load tokenizer
        let mut tokenizer = Tokenizer::from_file(&tokenizer_path)
            .map_err(|e| anyhow::anyhow!("failed to load cross-encoder tokenizer: {e}"))?;
        let truncation = tokenizers::TruncationParams {
            max_length: CROSS_ENCODER_MAX_SEQ,
            ..Default::default()
        };
        tokenizer
            .with_truncation(Some(truncation))
            .map_err(|e| anyhow::anyhow!("failed to set truncation: {e}"))?;
        tokenizer.with_padding(None);

        // Load model weights.
        //
        // SAFETY (#1456): `from_mmaped_safetensors` memory-maps the
        // weights file. The mmap is unsound only if the backing file is
        // mutated or truncated by another process while it is mapped.
        // `weights_path` resolves to a trusted, immutable safetensors
        // artifact in the daemon-owned HuggingFace cache (downloaded and
        // not subsequently written by us); it is never a caller-supplied
        // path at request time. The mapping lives only for the duration
        // of weight loading below.
        let vb = unsafe {
            VarBuilder::from_mmaped_safetensors(&[weights_path], candle_core::DType::F32, &device)
                .context("failed to load cross-encoder weights")?
        };

        let model = BertModel::load(vb.clone(), &config)
            .context("failed to build cross-encoder BertModel")?;

        // Load the classification head: classifier.weight [1, hidden_dim] and classifier.bias [1]
        let classifier_weight = vb
            .get((1, CROSS_ENCODER_HIDDEN_DIM), "classifier.weight")
            .context("failed to load classifier.weight")?;
        let classifier_bias = vb
            .get(1, "classifier.bias")
            .context("failed to load classifier.bias")?;

        Ok(Self::Neural {
            model: Arc::new(model),
            tokenizer: Arc::new(tokenizer),
            batch_tokenizer: Arc::new(std::sync::OnceLock::new()),
            classifier_weight,
            classifier_bias,
            device,
        })
    }
}

#[cfg(test)]
static BUDGET_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod core_tests;
#[cfg(test)]
mod hf_home_9509_tests;
#[cfg(test)]
mod test_support_tests;
#[cfg(test)]
pub mod test_support {
    pub use super::test_support_tests::*;
}
#[cfg(test)]
mod issue_1597_tests;
#[cfg(test)]
mod mock_tests;
#[cfg(test)]
mod reranker_budget_seam_2608_tests;
#[cfg(test)]
mod session_recall_tracker_tests;
