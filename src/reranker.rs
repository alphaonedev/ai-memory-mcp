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

// ---------------------------------------------------------------------------
// v0.7.0 (issue #518) — session-aware recall recency boost
// ---------------------------------------------------------------------------

/// Additive boost applied to a recall candidate that appears in the
/// session's recently-accessed set. Sits at +0.05 — small enough that
/// a low-relevance candidate cannot leapfrog a substantially-better
/// match, large enough to break ties in favour of memories the agent
/// just touched in the same session.
pub const SESSION_RECENCY_BOOST: f64 = 0.05;

/// Per-session cap on the recently-accessed ring buffer. When the
/// buffer is at the cap, the oldest entry is evicted (FIFO) before the
/// newest entry is appended. Paired with [`DEFAULT_MAX_TRACKED_SESSIONS`]
/// and [`DEFAULT_SESSION_TTL`], this bounds total tracker memory at
/// `O(max_sessions * SESSION_RECENT_CAP)` ids regardless of recall traffic.
pub const SESSION_RECENT_CAP: usize = 50;

/// Default hard cap on distinct sessions retained by [`SessionRecallTracker`].
///
/// At [`SESSION_RECENT_CAP`] (50) IDs per session (~2.5 KB/session), 4,096
/// sessions caps tracker RSS at ~10 MB even under unbounded ephemeral
/// agent-session churn.
pub const DEFAULT_MAX_TRACKED_SESSIONS: usize = 4_096;

/// Default idle TTL for tracked sessions in [`SessionRecallTracker`].
///
/// Sessions untouched for at least this duration expire lazily on lookup
/// and eagerly from the LRU tail during inserts, ensuring idle ephemeral
/// sessions do not retain memory indefinitely.
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(crate::SECS_PER_HOUR as u64);

/// Maximum accepted byte length for a `session_id` key in [`SessionRecallTracker`].
///
/// Callers passing an empty `session_id` or one exceeding `MAX_SESSION_ID_BYTES`
/// are treated as untracked no-ops in O(1) before acquiring the mutex or hashing,
/// preventing unbounded key allocations or multi-megabyte key hashing under the
/// global tracker lock. Accepted keys are digested to a fixed 32-byte SHA-256
/// key outside the lock so per-slot key storage is strictly O(1).
pub const MAX_SESSION_ID_BYTES: usize = 256;

#[inline]
fn session_key(session_id: &str) -> Option<[u8; 32]> {
    if session_id.is_empty() || session_id.len() > MAX_SESSION_ID_BYTES {
        return None;
    }
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(session_id.as_bytes());
    Some(hasher.finalize().into())
}

#[inline]
fn is_session_expired(last_touched: Instant, now: Instant, ttl: Duration) -> bool {
    now.saturating_duration_since(last_touched) >= ttl
}

fn append_ids_to_ring(ring: &mut VecDeque<String>, ids: impl IntoIterator<Item = String>) {
    for id in ids {
        // De-dupe by removing any existing occurrence so the
        // newest landing position wins.
        ring.retain(|existing| existing != &id);
        ring.push_back(id);
        while ring.len() > SESSION_RECENT_CAP {
            ring.pop_front();
        }
    }
}

#[derive(Debug)]
struct SessionSlot {
    session_key: [u8; 32],
    ring: VecDeque<String>,
    last_touched: Instant,
    /// More-recently-used neighbor (towards `head`).
    prev: Option<usize>,
    /// Less-recently-used neighbor (towards `tail`).
    next: Option<usize>,
}

/// Arena-backed O(1) LRU + TTL state for [`SessionRecallTracker`].
///
/// `head` is the most-recently-used (MRU) slot and `tail` is the
/// least-recently-used (LRU) slot. Production paths sample `Instant::now()`
/// strictly inside the mutex critical section, and `touch`/`insert_new_slot`
/// clamp against the current `head`'s `last_touched` so `head >= ... >= tail`
/// monotonicity always holds and expired sessions accumulate contiguously at
/// `tail` for O(1) amortized eviction.
#[derive(Debug, Default)]
struct TrackerState {
    index: HashMap<[u8; 32], usize>,
    slots: Vec<Option<SessionSlot>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl TrackerState {
    fn monotonic_now(&self, now: Instant) -> Instant {
        self.head
            .and_then(|h| self.slots.get(h).and_then(Option::as_ref))
            .map_or(now, |head_slot| head_slot.last_touched.max(now))
    }

    fn unlink(&mut self, idx: usize) {
        let Some(slot) = self.slots.get_mut(idx).and_then(Option::as_mut) else {
            return;
        };
        let prev = slot.prev.take();
        let next = slot.next.take();

        match prev {
            Some(p) => {
                if let Some(prev_slot) = self.slots.get_mut(p).and_then(Option::as_mut) {
                    prev_slot.next = next;
                }
            }
            None => {
                if self.head == Some(idx) {
                    self.head = next;
                }
            }
        }

        match next {
            Some(n) => {
                if let Some(next_slot) = self.slots.get_mut(n).and_then(Option::as_mut) {
                    next_slot.prev = prev;
                }
            }
            None => {
                if self.tail == Some(idx) {
                    self.tail = prev;
                }
            }
        }
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        let Some(slot) = self.slots.get_mut(idx).and_then(Option::as_mut) else {
            return;
        };
        slot.prev = None;
        slot.next = old_head;

        match old_head {
            Some(h) => {
                if let Some(head_slot) = self.slots.get_mut(h).and_then(Option::as_mut) {
                    head_slot.prev = Some(idx);
                }
            }
            None => {
                self.tail = Some(idx);
            }
        }
        self.head = Some(idx);
    }

    fn touch(&mut self, idx: usize, now: Instant) {
        let effective_now = self.monotonic_now(now);
        let Some(slot) = self.slots.get_mut(idx).and_then(Option::as_mut) else {
            return;
        };
        slot.last_touched = slot.last_touched.max(effective_now);
        if self.head != Some(idx) {
            self.unlink(idx);
            self.push_front(idx);
        }
    }

    fn remove_slot(&mut self, idx: usize) {
        self.unlink(idx);
        if let Some(slot) = self.slots.get_mut(idx).and_then(Option::take) {
            self.index.remove(&slot.session_key);
            self.free.push(idx);
        }
    }

    fn evict_expired(&mut self, now: Instant, ttl: Duration) {
        while let Some(tail_idx) = self.tail {
            let expired = self
                .slots
                .get(tail_idx)
                .and_then(Option::as_ref)
                .is_some_and(|slot| is_session_expired(slot.last_touched, now, ttl));
            if expired {
                self.remove_slot(tail_idx);
            } else {
                break;
            }
        }
    }

    fn insert_new_slot(&mut self, key: [u8; 32], ring: VecDeque<String>, now: Instant) {
        let effective_now = self.monotonic_now(now);
        let slot = SessionSlot {
            session_key: key,
            ring,
            last_touched: effective_now,
            prev: None,
            next: None,
        };
        let idx = if let Some(reused) = self.free.pop() {
            if let Some(cell) = self.slots.get_mut(reused) {
                *cell = Some(slot);
                reused
            } else {
                let new_idx = self.slots.len();
                self.slots.push(Some(slot));
                new_idx
            }
        } else {
            let new_idx = self.slots.len();
            self.slots.push(Some(slot));
            new_idx
        };
        self.index.insert(key, idx);
        self.push_front(idx);
    }
}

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

impl Default for SessionRecallTracker {
    fn default() -> Self {
        Self::with_limits(DEFAULT_MAX_TRACKED_SESSIONS, DEFAULT_SESSION_TTL)
    }
}

impl SessionRecallTracker {
    /// Construct an empty tracker using [`DEFAULT_MAX_TRACKED_SESSIONS`]
    /// and [`DEFAULT_SESSION_TTL`]. Test code uses this directly; the
    /// production code path goes through the process-global
    /// [`global_session_recall_tracker`] accessor below.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct an empty tracker with explicit session capacity and idle TTL.
    ///
    /// Passing `max_sessions == 0` or `ttl == Duration::ZERO` disables
    /// session retention cleanly (all lookups miss and inserts are no-ops).
    #[must_use]
    pub fn with_limits(max_sessions: usize, ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(TrackerState::default()),
            max_sessions,
            ttl,
        }
    }

    /// Configured hard ceiling on simultaneously tracked sessions.
    #[must_use]
    pub const fn max_sessions(&self) -> usize {
        self.max_sessions
    }

    /// Configured idle TTL for tracked sessions.
    #[must_use]
    pub const fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Return the set of recently-accessed memory ids for `session_id`,
    /// or an empty set if the session is unknown, expired, empty, or exceeds
    /// [`MAX_SESSION_ID_BYTES`]. A live hit refreshes the session's LRU
    /// recency and TTL timestamp.
    ///
    /// v0.7.0 #1091 — kept for the public API contract (test code +
    /// callers outside the hot path use it). The boost site
    /// [`apply_session_recency_boost`] now uses
    /// [`SessionRecallTracker::with_recent_ids`] to avoid the
    /// per-recall `HashSet` allocation.
    #[must_use]
    pub fn recent_ids(&self, session_id: &str) -> HashSet<String> {
        self.recent_ids_with_clock(session_id, Instant::now)
    }

    #[cfg(test)]
    fn recent_ids_at(&self, session_id: &str, now: Instant) -> HashSet<String> {
        self.recent_ids_with_clock(session_id, || now)
    }

    fn recent_ids_with_clock(
        &self,
        session_id: &str,
        now_fn: impl FnOnce() -> Instant,
    ) -> HashSet<String> {
        if self.max_sessions == 0 || self.ttl.is_zero() {
            return HashSet::new();
        }
        let Some(key) = session_key(session_id) else {
            return HashSet::new();
        };
        let Ok(mut guard) = self.inner.lock() else {
            // Poisoned mutex (a panic happened while the lock was
            // held by another thread). Surface an empty set so the
            // recall path stays infallible — the boost just doesn't
            // fire this call.
            return HashSet::new();
        };
        let now = now_fn();
        let Some(&idx) = guard.index.get(&key) else {
            return HashSet::new();
        };
        let expired = guard
            .slots
            .get(idx)
            .and_then(Option::as_ref)
            .is_some_and(|slot| is_session_expired(slot.last_touched, now, self.ttl));
        if expired {
            guard.remove_slot(idx);
            return HashSet::new();
        }
        guard.touch(idx, now);
        guard
            .slots
            .get(idx)
            .and_then(Option::as_ref)
            .map(|slot| slot.ring.iter().cloned().collect())
            .unwrap_or_default()
    }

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

    /// Record the ids of memories returned by the just-completed
    /// recall into the per-session ring. FIFO eviction past
    /// [`SESSION_RECENT_CAP`] keeps each per-session ring bounded, while
    /// TTL expiration and LRU tail eviction keep the outer session map
    /// bounded at `max_sessions`. Empty or oversize (`> MAX_SESSION_ID_BYTES`)
    /// `session_id` values are ignored as O(1) no-ops before locking.
    ///
    /// Duplicate ids (a memory recalled twice in the same session)
    /// move to the front of the ring so the eviction rule keeps the
    /// most-recently-touched ids in the set.
    pub fn record(&self, session_id: &str, ids: impl IntoIterator<Item = String>) {
        self.record_with_clock(session_id, ids, Instant::now);
    }

    #[cfg(test)]
    fn record_at(&self, session_id: &str, ids: impl IntoIterator<Item = String>, now: Instant) {
        self.record_with_clock(session_id, ids, || now);
    }

    fn record_with_clock(
        &self,
        session_id: &str,
        ids: impl IntoIterator<Item = String>,
        now_fn: impl FnOnce() -> Instant,
    ) {
        if self.max_sessions == 0 || self.ttl.is_zero() {
            return;
        }
        let Some(key) = session_key(session_id) else {
            return;
        };
        let mut iter = ids.into_iter().peekable();
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let now = now_fn();
        if let Some(&idx) = guard.index.get(&key) {
            let expired = guard
                .slots
                .get(idx)
                .and_then(Option::as_ref)
                .is_some_and(|slot| is_session_expired(slot.last_touched, now, self.ttl));
            if expired {
                guard.remove_slot(idx);
            } else {
                guard.touch(idx, now);
                if let Some(slot) = guard.slots.get_mut(idx).and_then(Option::as_mut) {
                    append_ids_to_ring(&mut slot.ring, iter);
                }
                return;
            }
        }
        if iter.peek().is_none() {
            return;
        }
        guard.evict_expired(now, self.ttl);
        while guard.index.len() >= self.max_sessions {
            let Some(victim) = guard.tail else {
                break;
            };
            guard.remove_slot(victim);
        }
        let mut ring = VecDeque::new();
        append_ids_to_ring(&mut ring, iter);
        guard.insert_new_slot(key, ring, now);
    }

    /// Diagnostic: number of live (non-expired) tracked sessions. Used by
    /// tests and the `/metrics` surface (future).
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.session_count_with_clock(Instant::now)
    }

    #[cfg(test)]
    fn session_count_at(&self, now: Instant) -> usize {
        self.session_count_with_clock(|| now)
    }

    fn session_count_with_clock(&self, now_fn: impl FnOnce() -> Instant) -> usize {
        if self.max_sessions == 0 || self.ttl.is_zero() {
            return 0;
        }
        let Ok(mut guard) = self.inner.lock() else {
            return 0;
        };
        let now = now_fn();
        guard.evict_expired(now, self.ttl);
        guard.index.len()
    }

    #[cfg(test)]
    fn slot_vec_len(&self) -> usize {
        self.inner.lock().map_or(0, |g| g.slots.len())
    }

    #[cfg(test)]
    fn is_head_to_tail_monotonic(&self) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return false;
        };
        let mut cursor = guard.head;
        let mut prev_ts: Option<Instant> = None;
        let mut visited = 0usize;
        while let Some(idx) = cursor {
            visited += 1;
            if visited > guard.index.len() {
                return false;
            }
            let Some(slot) = guard.slots.get(idx).and_then(Option::as_ref) else {
                return false;
            };
            if let Some(prev) = prev_ts
                && prev < slot.last_touched
            {
                return false;
            }
            prev_ts = Some(slot.last_touched);
            cursor = slot.next;
        }
        visited == guard.index.len()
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
        return crate::cli::recall::apply_min_score_filter(results, min_score);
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
    let surviving = crate::cli::recall::apply_min_score_filter(boosted, min_score);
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
pub const CROSS_ENCODER_MAX_SEQ: usize = 512;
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
pub const RERANK_MAX_SEQ_DEFAULT: usize = 256;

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

/// #2608 — the single-query rerank blend, parameterised over a
/// [`PairScorer`] so a test double can drive it without a BERT model.
///
/// Byte-identical to the pre-#2608 body of
/// [`CrossEncoder::rerank_with_reflection_boost`] (which now delegates
/// here) — the L2-8 boost-free equivalence pin
/// (`rerank == rerank_with_reflection_boost(.., disabled())`) still holds.
/// The pre-flight budget gate lives in [`BatchedReranker::rerank_unfloored`]
/// (the production dispatch chokepoint), NOT here, so this core stays a pure
/// blend usable by both the direct path and the coalesced worker.
fn rerank_pairs_core(
    scorer: &dyn PairScorer,
    query: &str,
    candidates: Vec<(Memory, f64)>,
    boost_config: &ReflectionBoostConfig,
) -> Vec<(Memory, f64)> {
    let (head, tail) = split_rerank_pool(candidates);
    let ce_scores = scorer.score_pairs(query, &head);
    let mut scored: Vec<(Memory, f64)> = head
        .into_iter()
        .zip(ce_scores)
        .map(|((mem, original_score), ce_score)| {
            let blended =
                ORIGINAL_WEIGHT * original_score + CROSS_ENCODER_WEIGHT * f64::from(ce_score);
            let factor = boost_config.factor_for(&mem);
            (mem, finite_or_floor(blended * factor))
        })
        .collect();
    scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    scored.extend(tail);
    scored
}

/// #2608 — the pre-flight budget DEGRADE result: the pre-rerank hybrid
/// ordering (candidates sorted by their incoming hybrid score descending),
/// with NO neural forward. The caller ([`BatchedReranker::rerank`]) applies
/// the operator's [`RerankerScoreFloor`] to this, so the degrade honours
/// `AI_MEMORY_RERANK_SCORE_FLOOR` exactly as the cross-encoded path does.
///
/// Note the floor was calibrated against the BLENDED post-rerank score
/// (`0.6·original + 0.4·ce`); on the hybrid degrade scale it compares
/// against the raw incoming score. [`RerankerScoreFloor::RelativeToTop`] is
/// scale-invariant (safe); [`RerankerScoreFloor::Absolute`] is
/// scale-sensitive — documented so an operator can reason about the degrade.
fn degrade_to_hybrid_ordering(mut candidates: Vec<(Memory, f64)>) -> Vec<(Memory, f64)> {
    candidates.sort_by(|a, b| b.1.total_cmp(&a.1));
    candidates
}

/// v1.0.0 #2576 — should this process construct the neural cross-encoder?
///
/// The rerank stage only runs when recall reached `mode == "hybrid"`, and
/// recall only reaches hybrid when a query embedding was produced. So with
/// no embedder the cross-encoder is UNREACHABLE — every recall returns
/// `mode:keyword` — yet pre-#2576 both boot sites decided on
/// `tier_config.cross_encoder` ALONE, so a deployment whose embedder failed
/// (#1593) or whose API embedder was refused by
/// `AI_MEMORY_INFERENCE_EGRESS` (env #131) still paid the ms-marco model
/// load and its resident memory for a stage that could never fire. On MCP
/// stdio it also paid that load before it could answer `initialize`.
///
/// Gate on the RESOLVED embedder, never on the tier: the tier still reads
/// "autonomous" when the embedder failed, which is precisely the bug.
///
/// Extracted as a pure predicate so the decision is assertable in CI
/// without model weights: whether `new_neural()` yields the neural or the
/// degraded lexical variant depends on the cache the host has staged
/// (#9509), so a test that asserted the resulting VARIANT would test the
/// host, not this decision.
#[must_use]
pub fn should_build_cross_encoder(
    tier_enables_cross_encoder: bool,
    embedder_present: bool,
) -> bool {
    tier_enables_cross_encoder && embedder_present
}

/// v1.0.0 #2576 — build the padding + truncation configured tokenizer the
/// batched cross-encoder forward consumes.
///
/// Extracted as a pure function of `(source tokenizer, max_seq)` so the
/// configuration is assertable in CI without model weights: the neural
/// forward itself is unreachable on a CI host (no HF cache, no egress), but
/// the tokenizer configuration that governs its input shape is not.
///
/// **Padding is [`tokenizers::PaddingStrategy::BatchLongest`], NOT a fixed
/// pad to `max_seq`.** This distinction is load-bearing and was mis-stated
/// in the #1604 rationale: the batch is padded to the longest sequence
/// *present in that batch*, so a corpus of short memories never pays for
/// the cap. `max_seq` is a TRUNCATION bound — it only binds when a pair
/// actually tokenizes longer than the cap, and when it binds it DISCARDS
/// document tokens the cross-encoder would otherwise have scored.
///
/// # Errors
///
/// Propagates a tokenizer error from `with_truncation`.
fn build_batch_tokenizer(source: &Tokenizer, max_seq: usize) -> Result<Tokenizer> {
    let mut configured = source.clone();
    let padding = tokenizers::PaddingParams {
        strategy: tokenizers::PaddingStrategy::BatchLongest,
        direction: tokenizers::PaddingDirection::Right,
        pad_id: 0,
        pad_type_id: 0,
        pad_token: "[PAD]".to_string(),
        ..Default::default()
    };
    configured.with_padding(Some(padding));
    let truncation = tokenizers::TruncationParams {
        max_length: max_seq,
        ..Default::default()
    };
    configured
        .with_truncation(Some(truncation))
        .map_err(|e| anyhow::anyhow!("failed to set rerank truncation: {e}"))?;
    Ok(configured)
}

/// v0.7.0 L2-8 — default multiplicative boost applied to `Reflection`-kind
/// memories AFTER cross-encoder reranking. Reflections summarise multiple
/// observations, so abstraction-shaped queries ("what patterns...",
/// "what are recurring themes...") should preferentially surface them.
/// Default value `1.2` sits in the band where a reflection with a base
/// score equal to its source observations consistently lifts into the
/// top-5 without dragging mediocre reflections above well-matched
/// observations.
pub const DEFAULT_REFLECTION_BOOST: f32 = 1.2;

/// v0.7.0 L2-8 — default per-depth additional multiplier increment.
/// `per_depth_factor = 1.0 + per_depth_increment * reflection_depth`.
/// Deeper reflections (reflections-on-reflections) compress more
/// observations, so a small per-depth bump is justified.
pub const DEFAULT_REFLECTION_PER_DEPTH_INCREMENT: f32 = 0.05;

// v0.7.0 L2-8 — default depth cap. Past this depth the per-depth
// multiplier stops growing; reflections deeper than the cap still receive
// the cap-evaluated boost (operator policy may refuse the write entirely,
// but the reranker side never produces an unbounded multiplier). #1680 —
// re-exported from the crate root so this reranker cap and the governance
// default (`GovernancePolicy::effective_max_reflection_depth`) share ONE
// definition and can never drift.
pub use crate::DEFAULT_REFLECTION_MAX_DEPTH_CAP;

/// v0.7.0 L2-8 — configuration for the reflection-aware reranker boost.
///
/// The boost is applied AFTER the cross-encoder blend (i.e. it does NOT
/// participate in the `0.6 * original + 0.4 * cross_encoder` scoring
/// formula). Boost shape:
///
/// ```text
/// per_depth_factor = 1.0 + per_depth_increment * min(reflection_depth, max_depth_cap)
/// final_score      = base_score * (kind == Reflection ? boost * per_depth_factor : 1.0)
/// ```
///
/// Default factor = `1.2` (see [`DEFAULT_REFLECTION_BOOST`]). Setting
/// `boost = 1.0` makes the reranker reproduce its pre-L2-8 behavior
/// exactly — a deliberate kill-switch for the recall regression suite.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReflectionBoostConfig {
    /// Multiplicative boost applied to `Reflection`-kind memories.
    /// Default `1.2`. `1.0` disables the boost.
    pub boost: f32,
    /// Per-depth additional multiplier increment. Default `0.05`.
    pub per_depth_increment: f32,
    /// Depth cap for the per-depth multiplier. Default `3` (mirrors
    /// the compiled-in default of
    /// `GovernancePolicy::effective_max_reflection_depth`). Larger
    /// `reflection_depth` values are clamped to this cap so the
    /// reranker never produces an unbounded multiplier.
    pub max_depth_cap: u32,
}

impl Default for ReflectionBoostConfig {
    fn default() -> Self {
        Self {
            boost: DEFAULT_REFLECTION_BOOST,
            per_depth_increment: DEFAULT_REFLECTION_PER_DEPTH_INCREMENT,
            max_depth_cap: DEFAULT_REFLECTION_MAX_DEPTH_CAP,
        }
    }
}

impl ReflectionBoostConfig {
    /// Pin to pre-L2-8 behavior: `boost = 1.0` ⇒ multiplier is always
    /// `1.0` regardless of memory kind or depth. Used by the regression
    /// test that proves the new pathway is a *pure addition* over the RC
    /// behavior.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            boost: 1.0,
            per_depth_increment: 0.0,
            max_depth_cap: 0,
        }
    }

    /// Compute the multiplicative factor for a given memory. Returns
    /// `1.0` for non-reflections; `boost * per_depth_factor` for
    /// reflections (with `reflection_depth` clamped to `max_depth_cap`).
    ///
    /// Pulled out so the same arithmetic is shared by both the per-query
    /// `rerank` and the G9 batched `rerank_batch` codepaths — there is
    /// exactly one place to audit the multiplier shape.
    #[must_use]
    pub fn factor_for(&self, mem: &Memory) -> f64 {
        if !matches!(mem.memory_kind, crate::models::MemoryKind::Reflection) {
            return 1.0;
        }
        // `reflection_depth` is stored as i32 (SQL signed) but the
        // governance accessor returns u32; the column DEFAULT is 0 and
        // negative values would already have been rejected by the
        // `memory_reflect` write path. Clamp to non-negative defensively
        // so a bad write upstream can't produce a negative multiplier.
        let depth = u32::try_from(mem.reflection_depth.max(0)).unwrap_or(0);
        let depth_clamped = depth.min(self.max_depth_cap);
        let per_depth_factor =
            f64::from(self.per_depth_increment).mul_add(f64::from(depth_clamped), 1.0);
        f64::from(self.boost) * per_depth_factor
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
    /// Create a new lexical cross-encoder (no model download required).
    ///
    /// This is the "originally lexical" path — the operator either
    /// chose keyword-/semantic-tier (no cross-encoder reranking) or
    /// explicitly opted into the lexical variant. Use
    /// [`Self::new_neural`] to attempt the neural path with
    /// fall-back-to-lexical semantics.
    pub fn new() -> Self {
        Self::Lexical { degraded: false }
    }

    /// Create a neural cross-encoder by downloading ms-marco-MiniLM-L-6-v2.
    ///
    /// Falls back to lexical if download or loading fails. The
    /// fallback is marked `degraded: true` so the recall response
    /// surfaces `reranker_used = "degraded_lexical"` per R3-S2 — an
    /// in-band signal that v0.7.0 promises but pre-R3 only emitted
    /// as a `tracing::warn!` (a tracing-event-only fallback is not
    /// the same as a per-response field operators can branch on).
    ///
    /// v0.6.3.1 (P3, G8): when the neural path fails (e.g. HF Hub
    /// unreachable, model checksum mismatch), emit a structured tracing
    /// event `reranker.fallback` so operators see the silent
    /// neural→lexical degrade. The eprintln remains for backward-compat
    /// startup logs.
    pub fn new_neural() -> Self {
        Self::degrade_on_err(Self::load_neural())
    }

    /// #9509/#9515 - the neural encoder built from the staged offline cache
    /// ONLY (the `$HF_HOME/hub` resolver of
    /// [`Self::load_cross_encoder_from_fallback`]). No network branch exists
    /// here, whatever the environment holds, so a test that needs the real
    /// model can never fetch it; a missing cache is the named offline error,
    /// never a silent lexical fallback. Hidden from the docs: it exists for
    /// the test suites.
    ///
    /// # Errors
    /// The offline cache-miss error, or a model build error.
    #[doc(hidden)]
    pub fn new_neural_staged() -> Result<Self> {
        Self::load_neural_from(Self::load_cross_encoder_from_fallback()?)
    }

    /// #9509/#9515 - [`Self::new_neural`] against the hf-hub cache rooted at
    /// `hub` only: never the network and never the environment, so a test
    /// over an empty `hub` has exactly one outcome (the degraded lexical
    /// encoder, through the same degrade path as `new_neural`). Hidden from
    /// the docs: it exists for the test suites.
    #[doc(hidden)]
    #[must_use]
    pub fn new_neural_in(hub: &std::path::Path) -> Self {
        let repo_dir = crate::embeddings::Embedder::hf_repo_dir(hub, CROSS_ENCODER_MODEL_ID);
        let files = Self::first_complete_snapshot(&repo_dir).ok_or_else(|| {
            anyhow::anyhow!(
                "cross-encoder model files not found in pre-stage dir: {}",
                repo_dir.display()
            )
        });
        Self::degrade_on_err(files.and_then(Self::load_neural_from))
    }

    /// The one neural-to-lexical degrade of every neural constructor: a
    /// load error becomes `Lexical { degraded: true }`, logged as the
    /// structured `reranker.fallback` event.
    fn degrade_on_err(loaded: Result<Self>) -> Self {
        match loaded {
            Ok(ce) => ce,
            Err(e) => {
                tracing::warn!(
                    target: "reranker.fallback",
                    from = "neural",
                    to = "lexical",
                    reason = %e,
                    "cross-encoder fell back to lexical: neural init failed"
                );
                eprintln!("ai-memory: neural cross-encoder failed ({e}), using lexical fallback");
                Self::Lexical { degraded: true }
            }
        }
    }

    /// v1.0.0 #2576 — pay the cross-encoder's first-forward cost HERE
    /// instead of on the first user recall.
    ///
    /// The encoder is constructed at boot ("neural cross-encoder ready"),
    /// but construction only mmaps the safetensors; the FIRST forward pass
    /// is what faults the weight pages in and selects the gemm kernels for
    /// the batch shape. Measured on the #2576 corpus that made the first
    /// autonomous recall ~6.1 s against a ~1.3 s warm p50 — a 4-5x cold
    /// cliff paid by whichever caller happened to arrive first.
    ///
    /// Runs one tiny synthetic `[1, L]` forward over throwaway text. It
    /// also populates the `batch_tokenizer` `OnceLock`, so the first real
    /// recall pays neither the tokenizer build nor the cold forward.
    ///
    /// **Never call this on a request thread, and never let it gate a
    /// readiness signal** — on MCP stdio a multi-second inline warm-up
    /// before `initialize` answers would be strictly worse than one slow
    /// recall (a host that times out leaves the operator with no substrate
    /// at all). Both production call sites dispatch it onto a detached
    /// background thread.
    ///
    /// A no-op on the lexical variant. Failures are logged at debug and
    /// swallowed: warm-up is an optimisation, and a warm-up that could
    /// break recall would be a worse defect than the latency it removes.
    pub fn warm_up(&self) {
        let Self::Neural { .. } = self else {
            return;
        };
        let started = std::time::Instant::now();
        // One representative pair. Content length is irrelevant to the
        // kernels selected (BatchLongest pads to the batch, not to
        // max_seq), so a short synthetic pair is sufficient to fault in
        // the weights and warm the gemm path.
        let scores = self.pair_scores(
            "warm up query",
            &[(
                Memory {
                    title: "warm up".to_string(),
                    content: "cross encoder warm up document".to_string(),
                    ..Memory::default()
                },
                0.0,
            )],
        );
        tracing::debug!(
            target: "reranker.warmup",
            elapsed_ms = started.elapsed().as_millis() as u64,
            scored = scores.len(),
            "cross-encoder warm-up forward complete"
        );
    }

    /// #2086 (unlock condition (i) named by #1867/#1969) — resolve the
    /// cross-encoder's config/tokenizer/weights, honoring the substrate-wide
    /// offline guard ([`crate::embeddings::Embedder::remote_fetch_disabled`],
    /// `AI_MEMORY_EMBED_OFFLINE`/`HF_HUB_OFFLINE`).
    ///
    /// **Offline mode:** resolve from the hf-hub repo cache dir via a plain
    /// filesystem existence check — no hf-hub API, no network — mirroring
    /// [`crate::embeddings::Embedder::load_from_fallback`]'s pattern. #2114:
    /// the resolver scans EVERY `snapshots/*` leaf under the repo dir (not just
    /// the hand-staged `snapshots/main`), so a cache populated by an earlier
    /// online run — which hf-hub writes under `snapshots/<commit-hash>/` — is
    /// resolved as well as the air-gap hand-stage. No complete leaf found bails
    /// LOUD with an actionable message naming the repo dir + model id (no
    /// silent network attempt); `new_neural` then surfaces
    /// `reranker_used = "degraded_lexical"`.
    ///
    /// **Online mode:** unconditional hf-hub network fetch, byte-identical
    /// to the pre-#2086 behavior.
    fn resolve_cross_encoder_files()
    -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
        if crate::embeddings::Embedder::remote_fetch_disabled() {
            return Self::load_cross_encoder_from_fallback();
        }
        let api = Api::new().context("failed to init HuggingFace Hub API")?;
        let repo = api.repo(Repo::new(
            CROSS_ENCODER_MODEL_ID.to_string(),
            RepoType::Model,
        ));
        Ok((
            repo.get(crate::embeddings::HF_CONFIG_FILE)
                .context("failed to download config.json")?,
            repo.get(crate::embeddings::HF_TOKENIZER_FILE)
                .context("failed to download tokenizer.json")?,
            repo.get(crate::embeddings::HF_WEIGHTS_FILE)
                .context("failed to download model.safetensors")?,
        ))
    }

    /// #2086 — pure offline (cache-dir-only) assembly of the three
    /// cross-encoder file paths under the hf-hub repo cache dir. Bails LOUD
    /// naming the repo dir + the model id when no complete snapshot leaf is
    /// found — never a silent network attempt, never a silent lexical fallback
    /// (the caller, [`Self::resolve_cross_encoder_files`], only reaches this
    /// function when the offline knob is already set).
    ///
    /// #2114: resolves BOTH the hand-staged air-gap layout (`snapshots/main`)
    /// AND a cache populated by an earlier online `hf-hub` fetch
    /// (`snapshots/<commit-hash>`) by scanning every `snapshots/*` leaf under
    /// the repo dir, so the documented "ran online once, now offline" path no
    /// longer silently degrades to lexical.
    ///
    /// #9509: the repo dir is `models--cross-encoder--ms-marco-MiniLM-L-6-v2`
    /// under [`crate::embeddings::Embedder::hf_hub_root`], the resolver the
    /// embedder uses: `$HF_HOME/hub` when `HF_HOME` is set (the job-private
    /// home of the CI legs, vote D2-1/D2-3), else
    /// `$HOME/.cache/huggingface/hub`. A loader that read `HOME` alone would
    /// miss the staged cache or load the runner user's own one.
    ///
    /// **Pre-stage recipe for air-gapped operators / image builds** (with
    /// `HF_HOME` unset; under `HF_HOME` the hub is `$HF_HOME/hub`):
    ///
    /// ```text
    /// mkdir -p "$HOME/.cache/huggingface/hub/models--cross-encoder--ms-marco-MiniLM-L-6-v2/snapshots/main"
    /// cd "$HOME/.cache/huggingface/hub/models--cross-encoder--ms-marco-MiniLM-L-6-v2/snapshots/main"
    /// # From a networked host (or the vendor artifact mirror), download the
    /// # three cross-encoder/ms-marco-MiniLM-L-6-v2 files by name into this
    /// # directory: config.json, tokenizer.json, model.safetensors.
    /// ```
    fn load_cross_encoder_from_fallback()
    -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
        let repo_dir = crate::embeddings::Embedder::hf_repo_dir(
            &crate::embeddings::Embedder::hf_hub_root(),
            CROSS_ENCODER_MODEL_ID,
        );
        if let Some(files) = Self::first_complete_snapshot(&repo_dir) {
            return Ok(files);
        }
        anyhow::bail!(
            "offline (AI_MEMORY_EMBED_OFFLINE/HF_HUB_OFFLINE): cross-encoder model \
             files not found in pre-stage dir: {}. Pre-stage {CROSS_ENCODER_MODEL_ID}'s \
             config.json/tokenizer.json/model.safetensors under a snapshots/ leaf there \
             for air-gapped neural reranking, or unset the offline knob to allow a network \
             fetch (falls back to lexical reranking in the meantime).",
            repo_dir.display()
        )
    }

    /// #2114 — scan `<repo>/snapshots/*` for the first leaf carrying all three
    /// cross-encoder artifacts. Preference order (a cache may legitimately hold
    /// several snapshot leaves): the `refs/main`-pointed commit leaf (what an
    /// online `hf-hub` fetch resolves), then the hand-staged `snapshots/main`
    /// leaf, then any other complete leaf (sorted for determinism). Returns
    /// `None` when no leaf holds the full artifact set.
    fn first_complete_snapshot(
        repo_dir: &std::path::Path,
    ) -> Option<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
        let snapshots = repo_dir.join("snapshots");
        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        // 1. The ref-pointed commit leaf (online hf-hub layout): `refs/main`
        //    holds the commit hash naming the `snapshots/<hash>/` leaf.
        //    #9509: only a one-component alphanumeric commit counts, so a
        //    blank or traversing ref never names a dir outside `snapshots/`.
        if let Some(commit) = crate::embeddings::Embedder::ref_main_commit(repo_dir) {
            candidates.push(snapshots.join(commit));
        }
        // 2. The hand-staged air-gap leaf.
        candidates.push(snapshots.join("main"));
        // 3. Every other snapshot leaf, sorted for a deterministic pick.
        if let Ok(entries) = std::fs::read_dir(&snapshots) {
            let mut rest: Vec<std::path::PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            rest.sort();
            candidates.extend(rest);
        }
        candidates.into_iter().find_map(|dir| {
            let config = dir.join(crate::embeddings::HF_CONFIG_FILE);
            let tokenizer = dir.join(crate::embeddings::HF_TOKENIZER_FILE);
            let weights = dir.join(crate::embeddings::HF_WEIGHTS_FILE);
            (config.exists() && tokenizer.exists() && weights.exists())
                .then_some((config, tokenizer, weights))
        })
    }

    fn load_neural() -> Result<Self> {
        Self::load_neural_from(Self::resolve_cross_encoder_files()?)
    }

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

    /// Score a single (query, document) pair.
    ///
    /// Returns a relevance score in `0.0..=1.0`.
    pub fn score(&self, query: &str, title: &str, content: &str) -> f32 {
        match self {
            Self::Lexical { .. } => lexical_score(query, title, content),
            Self::Neural {
                model,
                tokenizer,
                classifier_weight,
                classifier_bias,
                device,
                ..
            } => {
                // v0.7.0 #1084 — no mutex acquisition: `Arc<BertModel>`
                // shared across threads; `BertModel::forward(&self, ...)`
                // is inference-only and safe to call concurrently.
                match Self::neural_score(
                    model,
                    tokenizer,
                    classifier_weight,
                    classifier_bias,
                    device,
                    query,
                    title,
                    content,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(
                            "neural cross-encoder score failed: {e}, using lexical fallback"
                        );
                        lexical_score(query, title, content)
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn neural_score(
        model: &BertModel,
        tokenizer: &Tokenizer,
        classifier_weight: &Tensor,
        classifier_bias: &Tensor,
        device: &Device,
        query: &str,
        title: &str,
        content: &str,
    ) -> Result<f32> {
        // Cross-encoder input: "[CLS] query [SEP] title content [SEP]"
        let document = crate::embeddings::embedding_document(title, content);

        let encoding = tokenizer
            .encode((query, document.as_str()), true)
            .map_err(|e| anyhow::anyhow!("cross-encoder tokenization failed: {e}"))?;

        let input_ids = encoding.get_ids();
        let attention_mask = encoding.get_attention_mask();
        let token_type_ids = encoding.get_type_ids();
        let seq_len = input_ids.len();

        let input_ids = Tensor::new(input_ids, device)?.reshape((1, seq_len))?;
        let attention_mask = Tensor::new(attention_mask, device)?.reshape((1, seq_len))?;
        let token_type_ids = Tensor::new(token_type_ids, device)?.reshape((1, seq_len))?;

        // Forward pass through BERT → [1, seq_len, 384]
        let hidden = model.forward(&input_ids, &token_type_ids, Some(&attention_mask))?;

        // Take [CLS] token (first token) → [1, 384]
        let cls = hidden.narrow(1, 0, 1)?.squeeze(1)?;

        // Classification head: logit = cls @ weight^T + bias → [1, 1]
        let logit = cls
            .matmul(&classifier_weight.t()?)?
            .broadcast_add(classifier_bias)?;

        // Extract scalar logit and apply sigmoid to get [0, 1] score
        let logit_val: f32 = logit.squeeze(0)?.squeeze(0)?.to_scalar()?;
        let score = 1.0 / (1.0 + (-logit_val).exp());

        Ok(score)
    }

    /// Whether this is a neural cross-encoder.
    pub fn is_neural(&self) -> bool {
        matches!(self, Self::Neural { .. })
    }

    /// v0.7.0 R3-S2 — whether this cross-encoder is a *degraded*
    /// lexical fallback (i.e., a neural variant was attempted at
    /// startup or mid-flight and the runtime fell back). `false` for
    /// `Neural` and for the originally-configured `Lexical` (operator
    /// opted into keyword-/semantic-tier without cross-encoder
    /// reranking). The recall response surfaces this distinction as
    /// `meta.reranker_used = "degraded_lexical"` so clients can
    /// detect the silent downgrade in-band — closing the G8 closure
    /// claim that tracing-event-only signalling had overstated.
    #[must_use]
    pub fn is_degraded_lexical(&self) -> bool {
        matches!(self, Self::Lexical { degraded: true })
    }

    /// Rerank a set of candidates by blending their original scores with
    /// cross-encoder scores.
    ///
    /// **Blend formula:** `final = 0.6 * original + 0.4 * cross_encoder`
    ///
    /// **#1597 pool cap:** only the strongest [`RERANK_POOL_MAX`]
    /// candidates by incoming blended score are cross-encoded; the
    /// remainder keep their blended scores and rank below the reranked
    /// head (head sorted by `final_score` descending, tail sorted by
    /// blended score descending — no candidate is dropped). A pool at
    /// or under the cap is fully reranked and returned sorted by
    /// `final_score` descending, as before.
    ///
    /// **v0.7.0 L2-8 contract:** the bare `rerank` is the *pre-L2-8*
    /// behavior — no reflection boost is applied. Daemons that want
    /// the reflection-aware boost must call
    /// [`Self::rerank_with_reflection_boost`] (which is what
    /// [`BatchedReranker`] does by default with
    /// [`ReflectionBoostConfig::default`]). Keeping the bare method
    /// boost-free is a deliberate regression-pin discipline: the L2-8
    /// recall test for `boost = 1.0` uses
    /// `rerank_with_reflection_boost(.., &ReflectionBoostConfig::disabled())`
    /// and asserts byte-identical output to `rerank(..)`.
    pub fn rerank(&self, query: &str, candidates: Vec<(Memory, f64)>) -> Vec<(Memory, f64)> {
        // #1597 — delegate so the pool cap + batched forward pass live in
        // exactly one place. `ReflectionBoostConfig::disabled()` yields a
        // multiplier of exactly 1.0 for every candidate, so the output is
        // byte-identical to the historical boost-free blend (the L2-8
        // regression pin below asserts this equivalence directly).
        self.rerank_with_reflection_boost(query, candidates, &ReflectionBoostConfig::disabled())
    }

    /// v0.7.0 L2-8 — rerank with a post-step reflection-aware boost.
    ///
    /// 1. Same blend as [`Self::rerank`] (`0.6 * original + 0.4 * ce`).
    /// 2. **After** the blend, multiply each candidate's `final_score`
    ///    by [`ReflectionBoostConfig::factor_for`]. Observations get a
    ///    multiplier of `1.0` (unchanged); reflections get
    ///    `boost * (1.0 + per_depth_increment * clamp(depth, 0..=cap))`.
    /// 3. Sort descending after the boost so the output ordering
    ///    reflects the post-boost ranking.
    ///
    /// Operationally this means: a reflection that the cross-encoder
    /// scored at parity with its source observations *moves up*; the
    /// movement is bounded (capped per-depth multiplier, single global
    /// `boost` factor) so a mediocre reflection cannot leapfrog a
    /// well-matched observation — the boost is a thumb-on-the-scale,
    /// not a free pass.
    /// **#1597 pool cap + batched forward pass.** Only the strongest
    /// [`RERANK_POOL_MAX`] candidates by incoming blended score receive a
    /// cross-encoder score (in one batched forward pass on the Neural
    /// variant); the remainder keep their blended scores, internally
    /// sorted descending, appended after the reranked head. No candidate
    /// is ever dropped. A pool at or under the cap degenerates to the
    /// historical full rerank.
    pub fn rerank_with_reflection_boost(
        &self,
        query: &str,
        candidates: Vec<(Memory, f64)>,
        boost_config: &ReflectionBoostConfig,
    ) -> Vec<(Memory, f64)> {
        // #2608 — the blend lives in ONE place ([`rerank_pairs_core`]),
        // parameterised over the [`PairScorer`] seam so a test double can
        // exercise it without a BERT model. Byte-identical to the pre-#2608
        // inline body (the L2-8 boost-free equivalence pin still holds). The
        // pre-flight budget gate is applied by [`BatchedReranker`], not here,
        // so this stays a pure blend shared by the direct + coalesced paths.
        rerank_pairs_core(self, query, candidates, boost_config)
    }

    /// #1597 — cross-encoder scores for an (already capped) candidate
    /// slice, one score per candidate in input order.
    ///
    /// Neural variant: ONE batched tokenize + forward pass via
    /// [`Self::neural_score_pairs`] (the same machinery the G9
    /// [`Self::rerank_batch`] path uses) instead of a sequential
    /// per-pair forward — the second half of the #1597 fix. Falls back
    /// to per-pair lexical scoring if the batched forward fails.
    fn pair_scores(&self, query: &str, candidates: &[(Memory, f64)]) -> Vec<f32> {
        let lexical_fallback = |candidates: &[(Memory, f64)]| -> Vec<f32> {
            candidates
                .iter()
                .map(|(mem, _)| lexical_score(query, &mem.title, &mem.content))
                .collect()
        };
        match self {
            Self::Lexical { .. } => lexical_fallback(candidates),
            Self::Neural {
                model,
                tokenizer,
                batch_tokenizer,
                classifier_weight,
                classifier_bias,
                device,
            } => {
                let pairs: Vec<(&str, String)> = candidates
                    .iter()
                    .map(|(mem, _)| {
                        (
                            query,
                            crate::embeddings::embedding_document(&mem.title, &mem.content),
                        )
                    })
                    .collect();
                match Self::neural_score_pairs(
                    model,
                    tokenizer,
                    batch_tokenizer,
                    classifier_weight,
                    classifier_bias,
                    device,
                    pairs,
                ) {
                    Ok(scores) => scores,
                    Err(e) => {
                        tracing::warn!(
                            "neural cross-encoder batch score failed: {e}, using lexical fallback"
                        );
                        lexical_fallback(candidates)
                    }
                }
            }
        }
    }

    /// v0.7 G9 — batched rerank for concurrent recall.
    ///
    /// Process all `(query, candidates)` jobs in a single tokenize + single
    /// forward pass on the Neural variant, holding the BERT mutex once for
    /// the whole batch instead of once per (query, candidate) pair.
    ///
    /// **Throughput target**: ~3× for parallel recall vs. per-query
    /// `rerank()` calls.
    ///
    /// Output ordering: `result[i]` corresponds to `queries[i]`. Each
    /// inner vector is sorted by descending blended score, identical to
    /// `rerank()`. Lexical variant delegates per-query (no batching win
    /// since lexical scoring is already CPU-trivial).
    pub fn rerank_batch(
        &self,
        queries: Vec<(String, Vec<(Memory, f64)>)>,
    ) -> Vec<Vec<(Memory, f64)>> {
        // Boost-free legacy entry point — preserves the pre-L2-8 wire
        // shape for callers that haven't migrated to the boost-aware
        // variant.  See `rerank_batch_with_reflection_boost` for the
        // L2-8 path; here we delegate to it with the `disabled()`
        // config so the implementation lives in one place.
        self.rerank_batch_with_reflection_boost(queries, &ReflectionBoostConfig::disabled())
    }

    /// v0.7.0 L2-8 — batched rerank with a post-step reflection-aware
    /// boost applied per candidate. Same boost arithmetic as
    /// [`Self::rerank_with_reflection_boost`], factored so the boost
    /// shape lives in a single helper.
    pub fn rerank_batch_with_reflection_boost(
        &self,
        queries: Vec<(String, Vec<(Memory, f64)>)>,
        boost_config: &ReflectionBoostConfig,
    ) -> Vec<Vec<(Memory, f64)>> {
        // Single-query short-circuit: avoid any batching overhead.
        if queries.len() == 1 {
            let mut iter = queries.into_iter();
            let (q, cands) = iter.next().expect("len == 1");
            return vec![self.rerank_with_reflection_boost(&q, cands, boost_config)];
        }

        match self {
            Self::Lexical { .. } => queries
                .into_iter()
                .map(|(q, cands)| self.rerank_with_reflection_boost(&q, cands, boost_config))
                .collect(),
            Self::Neural {
                model,
                tokenizer,
                batch_tokenizer,
                classifier_weight,
                classifier_bias,
                device,
            } => {
                // #1597 — apply the per-query pool cap BEFORE the batched
                // forward pass so a coalesced flush pays for at most
                // `RERANK_POOL_MAX` forwards per job; each tail is
                // reattached below its reranked head afterwards.
                let mut tails: Vec<Vec<(Memory, f64)>> = Vec::with_capacity(queries.len());
                let queries: Vec<(String, Vec<(Memory, f64)>)> = queries
                    .into_iter()
                    .map(|(q, cands)| {
                        let (head, tail) = split_rerank_pool(cands);
                        tails.push(tail);
                        (q, head)
                    })
                    .collect();
                // v0.7.0 #1084 — no mutex acquisition: `Arc<BertModel>`
                // shared across threads; `BertModel::forward(&self, ...)`
                // is inference-only and safe to call concurrently. The
                // pre-#1084 poisoned-lock fallback is now unreachable
                // (no lock to poison); a runtime error in
                // `neural_rerank_batch` still falls through to the
                // lexical degrade via the `Err(_)` arm below.
                match Self::neural_rerank_batch(
                    model,
                    tokenizer,
                    batch_tokenizer,
                    classifier_weight,
                    classifier_bias,
                    device,
                    &queries,
                ) {
                    Ok(scores) => {
                        // scores is a flat Vec<f32>, one per (query_idx,
                        // candidate_idx) in row-major order matching
                        // queries.iter().flat_map(|(_, cs)| cs).
                        let mut out = Vec::with_capacity(queries.len());
                        let mut cursor = 0usize;
                        for ((_query, cands), tail) in queries.into_iter().zip(tails) {
                            let n = cands.len();
                            let mut scored: Vec<(Memory, f64)> = cands
                                .into_iter()
                                .enumerate()
                                .map(|(i, (mem, original))| {
                                    let ce = f64::from(scores[cursor + i]);
                                    let blended =
                                        ORIGINAL_WEIGHT * original + CROSS_ENCODER_WEIGHT * ce;
                                    let factor = boost_config.factor_for(&mem);
                                    (mem, finite_or_floor(blended * factor))
                                })
                                .collect();
                            cursor += n;
                            scored.sort_by(|a, b| {
                                b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal)
                            });
                            // #1597 — uncapped remainder ranks below the
                            // cross-encoded head, blended scores untouched.
                            scored.extend(tail);
                            out.push(scored);
                        }
                        out
                    }
                    Err(e) => {
                        tracing::warn!(
                            "neural rerank_batch failed: {e}, falling back to lexical per-query"
                        );
                        queries
                            .into_iter()
                            .zip(tails)
                            .map(|((q, cands), tail)| {
                                // Runtime degrade (forward-pass failure) —
                                // mark the variant degraded so the recall
                                // response can surface `degraded_lexical`.
                                let lex = Self::Lexical { degraded: true };
                                let mut scored =
                                    lex.rerank_with_reflection_boost(&q, cands, boost_config);
                                scored.extend(tail);
                                scored
                            })
                            .collect()
                    }
                }
            }
        }
    }

    /// One tokenize + one forward pass over a flat batch of (query, doc)
    /// pairs. Returns a flat `Vec<f32>` of sigmoided logits in the same
    /// row-major order the candidates appear in `queries`.
    fn neural_rerank_batch(
        model: &BertModel,
        tokenizer: &Tokenizer,
        batch_tokenizer: &std::sync::OnceLock<Tokenizer>,
        classifier_weight: &Tensor,
        classifier_bias: &Tensor,
        device: &Device,
        queries: &[(String, Vec<(Memory, f64)>)],
    ) -> Result<Vec<f32>> {
        // Build the flat (query, document) pair list.
        let mut pairs: Vec<(&str, String)> = Vec::new();
        for (q, cands) in queries {
            for (mem, _) in cands {
                let document = crate::embeddings::embedding_document(&mem.title, &mem.content);
                pairs.push((q.as_str(), document));
            }
        }
        Self::neural_score_pairs(
            model,
            tokenizer,
            batch_tokenizer,
            classifier_weight,
            classifier_bias,
            device,
            pairs,
        )
    }

    /// One tokenize + one forward pass over a flat list of
    /// (query, document) pairs — the shared batched-inference chokepoint
    /// (#1597) used by BOTH the G9 multi-query [`Self::neural_rerank_batch`]
    /// path and the per-call [`Self::pair_scores`] path. Returns one
    /// sigmoided logit per pair, in input order.
    fn neural_score_pairs(
        model: &BertModel,
        tokenizer: &Tokenizer,
        batch_tokenizer: &std::sync::OnceLock<Tokenizer>,
        classifier_weight: &Tensor,
        classifier_bias: &Tensor,
        device: &Device,
        pairs: Vec<(&str, String)>,
    ) -> Result<Vec<f32>> {
        if pairs.is_empty() {
            return Ok(Vec::new());
        }

        // v1.0.0 #2576 — build the padding+truncation-configured tokenizer
        // at most ONCE per encoder instead of deep-cloning the 30k-entry
        // WordPiece vocabulary on every rerank call. `rerank_max_seq()` is
        // read HERE, on first use, exactly as it was pre-#2576, so a boot
        // seed that lands after encoder construction is still honoured.
        let batch_tokenizer = match batch_tokenizer.get() {
            Some(t) => t,
            None => {
                let built = build_batch_tokenizer(tokenizer, rerank_max_seq())?;
                // Racing initialisers produce byte-identical tokenizers
                // (same source tokenizer, same process-wide max_seq), so
                // first-writer-wins is safe and the loser's value is
                // simply dropped.
                let _ = batch_tokenizer.set(built);
                batch_tokenizer
                    .get()
                    .expect("batch tokenizer initialised above")
            }
        };

        let encodings = batch_tokenizer
            .encode_batch(
                pairs
                    .into_iter()
                    .map(|(q, d)| tokenizers::EncodeInput::Dual(q.into(), d.into()))
                    .collect::<Vec<_>>(),
                true,
            )
            .map_err(|e| anyhow::anyhow!("cross-encoder batch tokenization failed: {e}"))?;

        let batch_size = encodings.len();
        let seq_len = encodings.first().map(|e| e.get_ids().len()).unwrap_or(0);

        let mut input_ids: Vec<u32> = Vec::with_capacity(batch_size * seq_len);
        let mut attn_mask: Vec<u32> = Vec::with_capacity(batch_size * seq_len);
        let mut token_types: Vec<u32> = Vec::with_capacity(batch_size * seq_len);
        for enc in &encodings {
            input_ids.extend_from_slice(enc.get_ids());
            attn_mask.extend_from_slice(enc.get_attention_mask());
            token_types.extend_from_slice(enc.get_type_ids());
        }

        let input_ids = Tensor::from_vec(input_ids, (batch_size, seq_len), device)?;
        let attention_mask = Tensor::from_vec(attn_mask, (batch_size, seq_len), device)?;
        let token_type_ids = Tensor::from_vec(token_types, (batch_size, seq_len), device)?;

        // Forward pass → [batch, seq, 384]
        let hidden = model.forward(&input_ids, &token_type_ids, Some(&attention_mask))?;

        // [CLS] token per row → [batch, 384]
        let cls = hidden.narrow(1, 0, 1)?.squeeze(1)?;

        // Classification head per row → [batch, 1]
        let logits = cls
            .matmul(&classifier_weight.t()?)?
            .broadcast_add(classifier_bias)?;

        let logits_vec: Vec<f32> = logits.squeeze(1)?.to_vec1()?;
        Ok(logits_vec
            .into_iter()
            .map(|l| 1.0 / (1.0 + (-l).exp()))
            .collect())
    }
}

impl Default for CrossEncoder {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Lexical cross-encoder (original implementation)
// ---------------------------------------------------------------------------

fn lexical_score(query: &str, title: &str, content: &str) -> f32 {
    let query_terms = tokenize(query);
    if query_terms.is_empty() {
        return 0.0;
    }

    let title_terms = tokenize(title);
    let content_terms = tokenize(content);

    let doc_terms: HashSet<&str> = title_terms
        .iter()
        .chain(content_terms.iter())
        .copied()
        .collect();
    let query_set: HashSet<&str> = query_terms.iter().copied().collect();

    // 1. Jaccard term overlap
    #[allow(clippy::cast_precision_loss)]
    let intersection = query_set.intersection(&doc_terms).count() as f32;
    #[allow(clippy::cast_precision_loss)]
    let union = query_set.union(&doc_terms).count() as f32;
    let jaccard = if union > 0.0 {
        intersection / union
    } else {
        0.0
    };

    // 2. TF-IDF-like term weighting
    let doc_all: Vec<&str> = title_terms
        .iter()
        .chain(content_terms.iter())
        .copied()
        .collect();
    let tf_idf = tfidf_score(&query_terms, &doc_all);

    // 3. Bigram overlap bonus
    let query_bigrams = bigrams(&query_terms);
    let doc_bigrams = bigrams(&doc_all);
    let bigram_overlap = if query_bigrams.is_empty() {
        0.0
    } else {
        let doc_bigram_set: HashSet<(&str, &str)> = doc_bigrams.into_iter().collect();
        #[allow(clippy::cast_precision_loss)]
        let hits = query_bigrams
            .iter()
            .filter(|b| doc_bigram_set.contains(b))
            .count() as f32;
        #[allow(clippy::cast_precision_loss)]
        let query_bigrams_len = query_bigrams.len() as f32;
        hits / query_bigrams_len
    };

    // 4. Title match bonus
    let title_set: HashSet<&str> = title_terms.iter().copied().collect();
    #[allow(clippy::cast_precision_loss)]
    let title_hits = query_set.intersection(&title_set).count() as f32;
    #[allow(clippy::cast_precision_loss)]
    let title_bonus = if query_set.is_empty() {
        0.0
    } else {
        title_hits / query_set.len() as f32
    };

    let raw = 0.30 * jaccard + 0.30 * tf_idf + 0.20 * bigram_overlap + 0.20 * title_bonus;
    raw.clamp(0.0, 1.0)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn tokenize(text: &str) -> Vec<&str> {
    text.split(|c: char| !c.is_alphanumeric() && c != '\'')
        .filter(|w| !w.is_empty())
        .collect()
}

fn tfidf_score(query_terms: &[&str], doc_tokens: &[&str]) -> f32 {
    if doc_tokens.is_empty() || query_terms.is_empty() {
        return 0.0;
    }

    let mut tf_map: HashMap<&str, usize> = HashMap::new();
    for &tok in doc_tokens {
        *tf_map.entry(tok).or_insert(0) += 1;
    }

    #[allow(clippy::cast_precision_loss)]
    let total = doc_tokens.len() as f32;
    #[allow(clippy::cast_precision_loss)]
    let unique = tf_map.len() as f32;

    let mut score_sum: f32 = 0.0;
    let query_lower: Vec<String> = query_terms.iter().map(|t| t.to_lowercase()).collect();

    for qt in &query_lower {
        #[allow(clippy::cast_precision_loss)]
        let tf = tf_map
            .iter()
            .filter(|(k, _)| k.to_lowercase() == *qt)
            .map(|(_, &v)| v)
            .sum::<usize>() as f32;

        if tf == 0.0 {
            continue;
        }

        let tf_norm = tf / total;
        #[allow(clippy::cast_precision_loss)]
        let doc_freq = tf_map.keys().filter(|k| k.to_lowercase() == *qt).count() as f32;
        let idf = (unique / (1.0 + doc_freq)).ln() + 1.0;

        score_sum += tf_norm * idf;
    }

    #[allow(clippy::cast_precision_loss)]
    let max_possible = query_lower.len() as f32;
    (score_sum / max_possible).clamp(0.0, 1.0)
}

fn bigrams<'a>(tokens: &'a [&str]) -> Vec<(&'a str, &'a str)> {
    tokens.windows(2).map(|w| (w[0], w[1])).collect()
}

// ---------------------------------------------------------------------------
// v0.7 G9 — concurrent rerank coalescer
// ---------------------------------------------------------------------------

/// Default upper bound on how many requests we coalesce per BERT call.
pub const DEFAULT_MAX_BATCH: usize = 32;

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
struct RerankJob {
    query: String,
    candidates: Vec<(Memory, f64)>,
    reply: std::sync::mpsc::SyncSender<Vec<(Memory, f64)>>,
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
    sender: Option<Sender<RerankJob>>,
    /// H2 (v0.7.0 round-2) + #1867 B7-RR-2 — shared shutdown flag. Every
    /// worker in the pool observes this at the top of its loop and on
    /// each `recv_timeout` wake, so it exits deterministically even when
    /// a holder of `sender` outlives `Drop` (e.g. a test harness stashed
    /// a `Sender` clone). `Drop` sets this BEFORE dropping `sender`, so a
    /// worker blocked in `rx.recv_timeout(..)` wakes on either the flag
    /// poll (≤ `SHUTDOWN_POLL`) or the work-channel disconnect, whichever
    /// fires first. Replaces the pre-#1867 single one-shot shutdown
    /// channel, which could not broadcast to N workers.
    stop: Arc<AtomicBool>,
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
    workers: Vec<JoinHandle<()>>,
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

/// v0.7.0 #1319 — post-blend score floor applied by [`BatchedReranker`].
///
/// **Default is [`Self::Off`]** — every existing caller observes
/// byte-identical pre-#1319 output. Operators who hit the
/// paraphrase / disjoint-vocab noise band turn it on via
/// [`BatchedReranker::with_score_floor`] (constructor knob) or
/// through the resolver-side `[reranker].score_floor*` config fields
/// once they land.
///
/// **Why two shapes.** [`Self::Absolute`] is the literal "drop
/// anything below 0.5" handle the recall caller's documentation
/// suggests. [`Self::RelativeToTop`] keeps the top-of-list always
/// available — useful when the corpus is small (a 3-row recall
/// shouldn't return zero results just because every row scored
/// `0.42`) and the operator just wants a "tail cleaner".
///
/// Both variants compare the **final blended score** (after the L2-8
/// reflection boost), not the raw cross-encoder logit, so the floor
/// is comparable to the values an operator reads off `recall.memories[].score`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RerankerScoreFloor {
    /// No floor — pre-#1319 behavior. Every blended candidate is kept,
    /// regardless of score. Default.
    Off,
    /// Drop every candidate whose final blended score falls strictly
    /// below the supplied absolute value. Clamped at runtime to
    /// `[0.0, 1.0]`.
    Absolute(f64),
    /// Drop every candidate whose final blended score falls strictly
    /// below `top_score * ratio` (where `top_score` is the first row
    /// after sorting). Clamped at runtime to `[0.0, 1.0]`. The top
    /// row itself is never dropped — operators get at least one
    /// result even when the entire ranked set is in the noise band.
    RelativeToTop(f64),
}

impl Default for RerankerScoreFloor {
    fn default() -> Self {
        Self::Off
    }
}

impl RerankerScoreFloor {
    /// #1691/n14 — parse an operator config / env string into a score
    /// floor so the (previously dead) [`BatchedReranker::with_score_floor`]
    /// capability is reachable from `[reranker].score_floor` and
    /// `AI_MEMORY_RERANK_SCORE_FLOOR`.
    ///
    /// Grammar (case-insensitive, whitespace-trimmed):
    /// - `off` → [`RerankerScoreFloor::Off`]
    /// - `absolute:<f>` (alias `abs:<f>`) → [`RerankerScoreFloor::Absolute`]
    /// - `relative:<f>` (aliases `rel:<f>`, `relative_to_top:<f>`) →
    ///   [`RerankerScoreFloor::RelativeToTop`]
    ///
    /// Returns `None` on any unparseable value so resolvers fall through
    /// to the next precedence layer. The numeric is clamped to
    /// `[0.0, 1.0]` at [`apply`](Self::apply) time, so an out-of-range
    /// value still parses (and is clamped on use) rather than erroring.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("off") {
            return Some(Self::Off);
        }
        let (kind, value) = s.split_once(':')?;
        let v: f64 = value.trim().parse().ok()?;
        if !v.is_finite() {
            return None;
        }
        match kind.trim().to_ascii_lowercase().as_str() {
            "absolute" | "abs" => Some(Self::Absolute(v)),
            "relative" | "rel" | "relative_to_top" => Some(Self::RelativeToTop(v)),
            _ => None,
        }
    }

    /// Apply the floor in-place to a pre-sorted (descending) vector
    /// of `(Memory, blended_score)` candidates. The implementation is
    /// extracted as a free helper so unit tests can pin the cutoff
    /// arithmetic without spinning up a [`BatchedReranker`].
    ///
    /// The top row is always preserved (so a tiny corpus never
    /// returns zero results) — see [`RerankerScoreFloor::RelativeToTop`]
    /// documentation for the rationale.
    fn apply(&self, scored: &mut Vec<(Memory, f64)>) {
        if scored.is_empty() {
            return;
        }
        let cutoff: f64 = match *self {
            Self::Off => return,
            Self::Absolute(v) => v.clamp(0.0, 1.0),
            Self::RelativeToTop(ratio) => {
                let top = scored.first().map(|(_, s)| *s).unwrap_or(0.0);
                top * ratio.clamp(0.0, 1.0)
            }
        };
        // Walk index-first so we can preserve the top row even when
        // its score sits below `cutoff` (small-corpus invariant: the
        // floor is a tail cleaner, not a "return nothing" knob).
        let mut keep = Vec::with_capacity(scored.len());
        for (idx, (_, score)) in scored.iter().enumerate() {
            if idx == 0 || *score >= cutoff {
                keep.push(idx);
            }
        }
        // `keep` is monotonically increasing; iterate in reverse and
        // remove dropped indices so the Vec retains the descending
        // sort order from the upstream rerank.
        let mut next_keep = keep.iter().rev().copied();
        let mut want = next_keep.next();
        let mut idx = scored.len();
        while idx > 0 {
            idx -= 1;
            match want {
                Some(k) if k == idx => {
                    want = next_keep.next();
                }
                _ => {
                    scored.remove(idx);
                }
            }
        }
    }
}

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
            ReflectionBoostConfig::default(),
            floor,
        )
    }

    /// Internal constructor — all knobs visible.
    fn with_full_params(
        encoder: CrossEncoder,
        max_batch: usize,
        max_wait_ms: u64,
        reflection_boost: ReflectionBoostConfig,
        score_floor: RerankerScoreFloor,
    ) -> Self {
        let encoder = Arc::new(encoder);
        let (tx, rx) = std::sync::mpsc::channel::<RerankJob>();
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

    /// The COALESCED path: submit to the worker thread and block for
    /// the reply. Concurrent callers are coalesced into a single
    /// `rerank_batch` call inside the worker. (Pre-#1579-B10 this was
    /// the body of `rerank_unfloored`.)
    fn rerank_coalesced_unfloored(
        &self,
        query: &str,
        candidates: Vec<(Memory, f64)>,
    ) -> Vec<(Memory, f64)> {
        let Some(sender) = self.sender.as_ref() else {
            return self.rerank_direct_unfloored(query, candidates);
        };
        let (reply_tx, reply_rx) = sync_channel::<Vec<(Memory, f64)>>(1);
        let job = RerankJob {
            query: query.to_string(),
            candidates,
            reply: reply_tx,
        };
        if sender.send(job).is_err() {
            return self.encoder.rerank_with_reflection_boost(
                query,
                Vec::new(),
                &self.reflection_boost,
            );
        }
        self.worker_submissions.fetch_add(1, Ordering::Relaxed);
        reply_rx.recv().unwrap_or_else(|_| {
            self.encoder
                .rerank_with_reflection_boost(query, Vec::new(), &self.reflection_boost)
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
                    Ok(job) => break job,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => return,
                }
            };

            let mut batch = Vec::with_capacity(max_batch);
            batch.push(first);
            // Coalesce additional jobs that arrive within the window,
            // up to the batch cap. A disconnect here still processes the
            // jobs already gathered (below) before the next iteration
            // observes the disconnect and exits.
            let deadline = Instant::now() + max_wait;
            while batch.len() < max_batch {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                match rx.recv_timeout(deadline - now) {
                    Ok(j) => batch.push(j),
                    Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
                }
            }
            batch
        };

        process_batch(encoder, batch, boost_config);
    }
}

fn process_batch(
    encoder: &CrossEncoder,
    batch: Vec<RerankJob>,
    boost_config: &ReflectionBoostConfig,
) {
    if batch.is_empty() {
        return;
    }

    // Single-request fast path: bypass the batched API to avoid the
    // padding overhead and any latency regression on lone callers.
    if batch.len() == 1 {
        let mut iter = batch.into_iter();
        let job = iter.next().expect("len == 1");
        let result = encoder.rerank_with_reflection_boost(&job.query, job.candidates, boost_config);
        let _ = job.reply.send(result);
        return;
    }

    // Build the input vector for the batched call. Use placeholder
    // `Memory` clones via `take` to avoid copying — we move out.
    let mut queries: Vec<(String, Vec<(Memory, f64)>)> = Vec::with_capacity(batch.len());
    let mut replies: Vec<std::sync::mpsc::SyncSender<Vec<(Memory, f64)>>> =
        Vec::with_capacity(batch.len());
    for job in batch {
        queries.push((job.query, job.candidates));
        replies.push(job.reply);
    }

    let outputs = encoder.rerank_batch_with_reflection_boost(queries, boost_config);
    for (out, reply) in outputs.into_iter().zip(replies.into_iter()) {
        let _ = reply.send(out);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod hf_home_9509_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Memory, Tier};

    /// #1604 — process-wide rerank sequence-cap seeding: the first
    /// [`set_rerank_max_seq`] writer wins and later writes are no-ops.
    ///
    /// Order-independent by construction: other tests in this binary
    /// may legitimately seed the process-wide `OnceLock` first (any
    /// test that walks the `daemon_runtime` boot ladder does), so this
    /// test asserts only the post-seed immutability contract — it
    /// seeds (or observes the earlier seed), then proves a second
    /// write cannot change the value. The unseeded-default fallback
    /// is pinned by `resolve_reranker_1604_max_seq_ladder` (resolver
    /// layer, no OnceLock) instead. The pre-fix form asserted the
    /// unseeded default first and was order-dependent — green locally,
    /// red under CI's impact-aware test ordering.
    #[test]
    fn rerank_max_seq_1604_seed_once_semantics() {
        set_rerank_max_seq(192);
        let settled = rerank_max_seq();
        assert!(
            settled > 0,
            "settled value must be a real cap (ours or an earlier boot seed), got {settled}"
        );
        set_rerank_max_seq(64);
        assert_eq!(
            rerank_max_seq(),
            settled,
            "first writer must win — a later set_rerank_max_seq call must be a no-op"
        );
    }

    fn make_memory(title: &str, content: &str) -> Memory {
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: "test-id".to_string(),
            tier: Tier::Mid,
            namespace: "test".to_string(),
            title: title.to_string(),
            content: content.to_string(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({}),
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
        }
    }

    /// #1531 M13 — a NaN original score must not nondeterministically
    /// hold the top rank. Pre-fix, the blended NaN compared `Equal` to
    /// every finite score under `partial_cmp(..).unwrap_or(Equal)`, so
    /// the stable sort left the poisoned candidate in its input
    /// position (here: first). Post-fix non-finite scores clamp to
    /// `f64::MIN` and sink to the bottom.
    #[test]
    fn nan_scored_candidate_sinks_to_bottom_m13() {
        let ce = CrossEncoder::Lexical { degraded: false };
        let poisoned = make_memory("poisoned", "irrelevant body");
        let good = make_memory("network configuration", "network configuration body");
        let out = ce.rerank(
            "network configuration",
            vec![(poisoned, f64::NAN), (good, 0.9)],
        );
        assert_eq!(
            out[0].0.title, "network configuration",
            "finite-scored candidate must outrank the NaN-poisoned one"
        );
        assert_eq!(out[1].0.title, "poisoned");
        assert_eq!(
            out[1].1,
            f64::MIN,
            "non-finite blended score must clamp to the ranking floor"
        );

        // Boost-aware path takes the same clamp.
        let poisoned = make_memory("poisoned", "irrelevant body");
        let good = make_memory("network configuration", "network configuration body");
        let out = ce.rerank_with_reflection_boost(
            "network configuration",
            vec![(poisoned, f64::NAN), (good, 0.9)],
            &ReflectionBoostConfig::disabled(),
        );
        assert_eq!(out[0].0.title, "network configuration");
        assert_eq!(out[1].1, f64::MIN);
    }

    #[test]
    fn lexical_score_returns_zero_for_empty_query() {
        assert_eq!(lexical_score("", "some title", "some content"), 0.0);
    }

    #[test]
    fn lexical_score_returns_zero_for_no_overlap() {
        let s = lexical_score("quantum physics", "grocery list", "milk eggs bread butter");
        assert!(s < 0.05, "expected near-zero, got {s}");
    }

    #[test]
    fn lexical_score_rewards_title_match() {
        let content = "This document discusses network configuration for LAN setups.";
        let s_title_match = lexical_score(
            "network configuration",
            "Network Configuration Guide",
            content,
        );
        let s_no_title = lexical_score("network configuration", "Unrelated Title", content);
        assert!(
            s_title_match > s_no_title,
            "title match ({s_title_match}) should beat no title match ({s_no_title})"
        );
    }

    #[test]
    fn lexical_score_is_bounded_zero_one() {
        let s = lexical_score(
            "the quick brown fox jumps over the lazy dog",
            "the quick brown fox",
            "the quick brown fox jumps over the lazy dog and more words",
        );
        assert!((0.0..=1.0).contains(&s), "score {s} out of bounds");
    }

    #[test]
    fn rerank_reorders_candidates() {
        let ce = CrossEncoder::new();
        let a = make_memory("Rust cross-encoder", "cross-encoder reranking for search");
        let b = make_memory("Grocery list", "milk eggs bread butter cheese");
        let candidates = vec![(b.clone(), 0.55), (a.clone(), 0.45)];
        let reranked = ce.rerank("cross-encoder reranking", candidates);
        assert_eq!(reranked[0].0.title, "Rust cross-encoder");
    }

    #[test]
    fn rerank_preserves_candidate_count() {
        let ce = CrossEncoder::new();
        let candidates = vec![
            (make_memory("A", "alpha"), 0.5),
            (make_memory("B", "beta"), 0.6),
            (make_memory("C", "gamma"), 0.7),
        ];
        let reranked = ce.rerank("alpha", candidates);
        assert_eq!(reranked.len(), 3);
    }

    #[test]
    fn bigram_overlap_boosts_phrase_match() {
        let s_phrase = lexical_score(
            "network adapter",
            "title",
            "the network adapter is connected to the LAN",
        );
        let s_scattered = lexical_score(
            "network adapter",
            "title",
            "the adapter handles the network traffic independently",
        );
        assert!(
            s_phrase > s_scattered,
            "phrase match ({s_phrase}) should beat scattered ({s_scattered})"
        );
    }

    // -----------------------------------------------------------------
    // W11/S11b — input-count invariants for the rerank() API
    // -----------------------------------------------------------------

    #[test]
    fn test_rerank_preserves_input_count_heuristic() {
        let ce = CrossEncoder::new();
        // Build 5 distinct candidates with varied original scores.
        let candidates: Vec<(Memory, f64)> = (0..5)
            .map(|i| {
                (
                    make_memory(
                        &format!("title {i}"),
                        &format!("content body number {i} with some words"),
                    ),
                    f64::from(i) * 0.1,
                )
            })
            .collect();
        let query = "title content body";
        let reranked = ce.rerank(query, candidates);
        assert_eq!(
            reranked.len(),
            5,
            "heuristic rerank must preserve candidate count, got {} = {:?}",
            reranked.len(),
            reranked
                .iter()
                .map(|(m, s)| (&m.title, *s))
                .collect::<Vec<_>>()
        );
        // Sorted descending by final score (rerank contract).
        for w in reranked.windows(2) {
            assert!(
                w[0].1 >= w[1].1,
                "rerank output must be descending by score: {} < {}",
                w[0].1,
                w[1].1
            );
        }
    }

    #[test]
    fn test_rerank_zero_candidates_returns_empty_heuristic() {
        let ce = CrossEncoder::new();
        let reranked = ce.rerank("query", Vec::new());
        assert!(reranked.is_empty());
    }

    // Neural variant: gated to avoid pulling 80MB BERT weights at test time.
    // Run with `--features test-with-models` once the cross-encoder feature
    // exists upstream.
    #[cfg(feature = "test-with-models")]
    #[test]
    fn test_rerank_preserves_input_count_neural_if_available() {
        let ce = CrossEncoder::new_neural_staged().expect("staged cross-encoder");
        let candidates: Vec<(Memory, f64)> = (0..5)
            .map(|i| (make_memory(&format!("t{i}"), &format!("body {i}")), 0.5))
            .collect();
        let reranked = ce.rerank("body", candidates);
        assert_eq!(reranked.len(), 5);
    }

    // -----------------------------------------------------------------
    // W12-E — heuristic-path branch coverage for reranker.rs
    //
    // Targets the Lexical variant only. The Neural variant requires
    // downloading 80+ MB of BERT weights from HuggingFace Hub and is
    // gated behind `feature = "test-with-models"`.
    // -----------------------------------------------------------------

    #[test]
    fn w12e_default_is_lexical() {
        let ce = CrossEncoder::default();
        assert!(!ce.is_neural(), "Default::default() must return Lexical");
    }

    #[test]
    fn w12e_new_returns_lexical() {
        let ce = CrossEncoder::new();
        assert!(!ce.is_neural());
    }

    #[test]
    fn w12e_score_dispatch_lexical_matches_helper() {
        // The CrossEncoder::score() dispatcher must delegate to lexical_score()
        // for the Lexical variant. Compute both and assert exact equality.
        let ce = CrossEncoder::new();
        let q = "rust async runtime";
        let title = "Tokio: Rust async runtime";
        let content = "Tokio is an async runtime for the Rust programming language.";
        let via_dispatcher = ce.score(q, title, content);
        let direct = lexical_score(q, title, content);
        assert!((via_dispatcher - direct).abs() < f32::EPSILON);
    }

    #[test]
    fn w12e_score_empty_inputs_safe() {
        let ce = CrossEncoder::new();
        // Empty query → 0.0 by short-circuit in lexical_score
        assert_eq!(ce.score("", "title", "content"), 0.0);
        // Empty title and content with non-empty query — must not panic
        let s = ce.score("query", "", "");
        assert!((0.0..=1.0).contains(&s));
        // Whitespace-only query treated as empty after tokenization
        let s_ws = ce.score("   \t\n", "title", "content");
        assert_eq!(s_ws, 0.0);
        // Punctuation-only query also yields no tokens
        let s_punct = ce.score("!?.,;:", "title", "content");
        assert_eq!(s_punct, 0.0);
    }

    #[test]
    fn w12e_lexical_score_is_bounded_for_unicode_and_long() {
        // Mixed Unicode tokens with apostrophes, accents, emoji boundaries.
        let s_unicode = lexical_score(
            "café résumé d'oeuvre",
            "Le Café d'Oeuvre",
            "résumé du café avec d'oeuvre noté",
        );
        assert!(
            (0.0..=1.0).contains(&s_unicode),
            "unicode score {s_unicode} out of bounds"
        );

        // Very long content stresses the length-normalization branches.
        let huge = "alpha beta gamma delta ".repeat(2_500);
        let s_long = lexical_score("alpha gamma", "headline", &huge);
        assert!(
            (0.0..=1.0).contains(&s_long),
            "long score {s_long} out of bounds"
        );
    }

    #[test]
    fn w12e_lexical_score_perfect_overlap_high() {
        // 100% query overlap with title and content should produce a high
        // (but bounded) score.
        let s = lexical_score(
            "alpha beta gamma",
            "alpha beta gamma",
            "alpha beta gamma alpha beta gamma",
        );
        assert!(s > 0.5, "expected high score for perfect overlap, got {s}");
        assert!(s <= 1.0);
    }

    #[test]
    fn w12e_tfidf_score_empty_doc_returns_zero() {
        // Branch: doc_tokens.is_empty() → 0.0 short-circuit.
        let q = vec!["alpha", "beta"];
        let doc: Vec<&str> = Vec::new();
        assert_eq!(tfidf_score(&q, &doc), 0.0);
    }

    #[test]
    fn w12e_tfidf_score_empty_query_returns_zero() {
        // Branch: query_terms.is_empty() → 0.0 short-circuit.
        let q: Vec<&str> = Vec::new();
        let doc = vec!["alpha", "beta", "gamma"];
        assert_eq!(tfidf_score(&q, &doc), 0.0);
    }

    #[test]
    fn w12e_tfidf_score_no_matching_terms() {
        // Query terms entirely absent from doc → tf == 0 continue branch.
        let q = vec!["xenon", "kryptonite"];
        let doc = vec!["alpha", "beta", "gamma"];
        let s = tfidf_score(&q, &doc);
        assert_eq!(s, 0.0);
    }

    #[test]
    fn w12e_tfidf_score_partial_match_bounded() {
        // Mixed presence/absence; clamp branch reachable.
        let q = vec!["alpha", "missing"];
        let doc = vec!["alpha", "alpha", "beta", "gamma"];
        let s = tfidf_score(&q, &doc);
        assert!((0.0..=1.0).contains(&s));
        assert!(s > 0.0);
    }

    #[test]
    fn w12e_bigrams_empty_and_single_and_multi() {
        // Empty input → empty bigram list.
        let empty: Vec<&str> = Vec::new();
        assert!(bigrams(&empty).is_empty());

        // Single token → no bigrams (windows(2) yields nothing).
        let one = vec!["solo"];
        assert!(bigrams(&one).is_empty());

        // Multi-token → N-1 bigrams.
        let three = vec!["a", "b", "c"];
        let bg = bigrams(&three);
        assert_eq!(bg, vec![("a", "b"), ("b", "c")]);
    }

    #[test]
    fn w12e_tokenize_handles_apostrophe_and_unicode() {
        // Apostrophes are preserved (e.g., "don't"), other punctuation splits.
        let toks = tokenize("don't stop, I won't!");
        assert!(toks.contains(&"don't"));
        assert!(toks.contains(&"won't"));
        assert!(toks.contains(&"stop"));
        assert!(toks.contains(&"I"));

        // Pure-punctuation yields no tokens.
        let none = tokenize("!!!,,,;;;");
        assert!(none.is_empty());

        // Empty string yields no tokens.
        let empty = tokenize("");
        assert!(empty.is_empty());

        // Unicode alphanumerics survive (café = 4 alphanumeric chars).
        let unicode = tokenize("café résumé");
        assert_eq!(unicode.len(), 2);
    }

    #[test]
    fn w12e_rerank_single_candidate_keeps_it() {
        let ce = CrossEncoder::new();
        let only = make_memory("solo title", "solo content body");
        let out = ce.rerank("solo", vec![(only.clone(), 0.42)]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0.title, "solo title");
        // Final score is a blend of original and CE score, both nonneg.
        assert!(out[0].1 >= 0.0);
    }

    #[test]
    fn w12e_rerank_identical_originals_stable_under_score() {
        // When original scores are identical, ordering is determined by the
        // CE score. The candidate whose title/content overlaps the query
        // should rank first.
        let ce = CrossEncoder::new();
        let on_topic = make_memory("rust async runtime", "rust async runtime tokio");
        let off_topic = make_memory("grocery", "milk eggs bread");
        let out = ce.rerank(
            "rust async",
            vec![(off_topic.clone(), 0.5), (on_topic.clone(), 0.5)],
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0.title, "rust async runtime");
    }

    #[test]
    fn w12e_rerank_descending_invariant_holds_across_shapes() {
        // Property-style: irrespective of input shape, output is sorted desc.
        let ce = CrossEncoder::new();
        let cands: Vec<(Memory, f64)> = vec![
            (make_memory("a", "alpha words"), 0.10),
            (make_memory("b", "beta words"), 0.95),
            (make_memory("c", "gamma alpha"), 0.55),
            (make_memory("d", ""), 0.0),
            (make_memory("", "empty title doc"), 0.30),
        ];
        let out = ce.rerank("alpha", cands);
        assert_eq!(out.len(), 5);
        for w in out.windows(2) {
            assert!(
                w[0].1 >= w[1].1,
                "non-descending pair: {} then {}",
                w[0].1,
                w[1].1
            );
        }
    }

    #[test]
    fn w12e_lexical_score_no_title_branch_via_empty_title() {
        // Empty title means title_set is empty; title_bonus == 0.0.
        // query_set non-empty so the else branch (title_hits / |Q|) runs.
        let s_empty_title = lexical_score("alpha beta", "", "alpha beta gamma");
        let s_with_title = lexical_score("alpha beta", "alpha beta", "alpha beta gamma");
        assert!(s_with_title >= s_empty_title);
        assert!((0.0..=1.0).contains(&s_empty_title));
    }

    #[test]
    fn w12e_lexical_score_query_terms_only_in_title() {
        // Title contains all query terms; content has none.
        let s = lexical_score("rust crate", "Rust Crate Index", "unrelated body text");
        assert!(s > 0.0);
        assert!(s <= 1.0);
    }

    // PR-9i — buffer coverage uplift.

    #[test]
    fn pr9i_new_neural_dual_outcome() {
        // #9509/#9515: one exact outcome. The neural constructor over an
        // EMPTY hub (never the network, never the host cache) takes the
        // documented degrade path: the lexical encoder marked degraded,
        // scoring within [0.0, 1.0].
        let hub = tempfile::tempdir().expect("empty hub");
        let ce = CrossEncoder::new_neural_in(hub.path());
        assert!(
            !ce.is_neural(),
            "an empty hub must not build the neural encoder"
        );
        assert!(
            ce.is_degraded_lexical(),
            "an empty hub must degrade to the lexical encoder"
        );
        let s = ce.score("query", "title", "content");
        assert!((0.0..=1.0).contains(&s), "score {s} out of bounds");
    }

    /// Start of the error [`CrossEncoder::load_cross_encoder_from_fallback`]
    /// returns on a cache miss (#9509: exact reason assertions).
    const CROSS_ENCODER_CACHE_MISS_PREFIX: &str = "offline (AI_MEMORY_EMBED_OFFLINE/HF_HUB_OFFLINE): \
         cross-encoder model files not found in pre-stage dir: ";

    /// The hf-hub repo dir of the cross-encoder under the job-private
    /// `home/hf-home/hub` that `test_support::with_offline_home` points
    /// `HF_HOME` at (#9509).
    fn staged_repo_dir(home: &std::path::Path) -> std::path::PathBuf {
        crate::embeddings::Embedder::hf_repo_dir(
            &home.join("hf-home").join("hub"),
            CROSS_ENCODER_MODEL_ID,
        )
    }

    /// Write the three placeholder artifacts into `leaf`.
    fn write_placeholder_artifacts(leaf: &std::path::Path) {
        std::fs::create_dir_all(leaf).expect("mk snapshot leaf");
        for name in [
            crate::embeddings::HF_CONFIG_FILE,
            crate::embeddings::HF_TOKENIZER_FILE,
            crate::embeddings::HF_WEIGHTS_FILE,
        ] {
            std::fs::write(leaf.join(name), b"{}").expect("write placeholder");
        }
    }

    // -----------------------------------------------------------------
    // #2086 — offline/bundled cross-encoder pre-stage (mirrors the
    // embedder's FALLBACK_MODEL_SUBDIR pattern in src/embeddings.rs).
    // -----------------------------------------------------------------

    #[test]
    fn cross_encoder_fallback_bails_loud_when_uncached_2086() {
        // Offline + no pre-staged files at all (HOME points at an empty,
        // freshly-created dir) must bail LOUD naming the pre-stage dir and
        // the model id — never a silent network attempt, never a silent
        // lexical downgrade at this layer (that decision belongs to the
        // caller, new_neural). The `test_support` helper owns HOME, HF_HOME
        // and the knob under the crate env lock (#2115, #9509).
        let msg = crate::embeddings::test_support::offline_empty_cache_error(
            CrossEncoder::load_cross_encoder_from_fallback,
        );
        assert!(
            msg.starts_with(CROSS_ENCODER_CACHE_MISS_PREFIX),
            "error must be the named cross-encoder cache miss: {msg}"
        );
        assert!(
            msg.contains("offline"),
            "error must name the offline posture: {msg}"
        );
        assert!(
            msg.contains(CROSS_ENCODER_MODEL_ID),
            "error must name the model id so an operator knows what to pre-stage: {msg}"
        );
        assert!(
            msg.contains("pre-stage dir"),
            "error must point at the pre-stage dir: {msg}"
        );
    }

    #[test]
    fn cross_encoder_fallback_succeeds_when_prestaged_2086() {
        // With the three cross-encoder files present under the documented
        // pre-stage dir, resolution succeeds with zero network — the
        // air-gapped pre-stage path this issue exists to provide. The
        // `test_support` helper owns HOME and HF_HOME (#2115, #9509).
        let tmp = tempfile::tempdir().expect("pre-stage home");
        let model_dir = staged_repo_dir(tmp.path()).join("snapshots").join("main");
        write_placeholder_artifacts(&model_dir);
        let result = crate::embeddings::test_support::with_offline_home(
            tmp.path(),
            CrossEncoder::load_cross_encoder_from_fallback,
        );
        let (config, tokenizer, weights) =
            result.expect("pre-staged cross-encoder files must resolve");
        assert!(
            config.starts_with(&model_dir),
            "must resolve the snapshots/main leaf: {config:?}"
        );
        assert!(config.ends_with(crate::embeddings::HF_CONFIG_FILE));
        assert!(tokenizer.ends_with(crate::embeddings::HF_TOKENIZER_FILE));
        assert!(weights.ends_with(crate::embeddings::HF_WEIGHTS_FILE));
    }

    #[test]
    fn cross_encoder_fallback_resolves_online_populated_hash_snapshot_2114() {
        // #2114 — a cache populated by an EARLIER ONLINE run: hf-hub writes the
        // artifacts under `snapshots/<commit-hash>/` (with `refs/main` naming
        // the commit), NOT `snapshots/main`. The offline resolver must scan the
        // repo's snapshot leaves and resolve this layout so the documented
        // "ran online once, now offline" path does not silently degrade to
        // lexical. The repo dir holds NO `snapshots/main`, only a commit-hash
        // leaf + `refs/main`, exactly what an online fetch leaves behind.
        let tmp = tempfile::tempdir().expect("online-cache home");
        let repo_dir = staged_repo_dir(tmp.path());
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let hash_dir = repo_dir.join("snapshots").join(commit);
        write_placeholder_artifacts(&hash_dir);
        std::fs::create_dir_all(repo_dir.join("refs")).expect("mk refs dir");
        std::fs::write(repo_dir.join("refs").join("main"), commit).expect("write refs/main");
        let result = crate::embeddings::test_support::with_offline_home(
            tmp.path(),
            CrossEncoder::load_cross_encoder_from_fallback,
        );
        let (config, tokenizer, weights) =
            result.expect("online-populated snapshots/<hash>/ cache must resolve offline");
        assert!(
            config.starts_with(&hash_dir),
            "must resolve the hash leaf: {config:?}"
        );
        assert!(config.ends_with(crate::embeddings::HF_CONFIG_FILE));
        assert!(tokenizer.ends_with(crate::embeddings::HF_TOKENIZER_FILE));
        assert!(weights.ends_with(crate::embeddings::HF_WEIGHTS_FILE));
    }

    #[test]
    fn cross_encoder_resolve_files_routes_through_fallback_when_offline_2086() {
        // resolve_cross_encoder_files() must consult the pre-stage dir (not
        // attempt a network fetch) whenever the offline knob is set — proves
        // the #2086 wiring between the public resolver and the fallback
        // helper, independent of the fallback helper's own two tests above.
        // The `test_support` helper sets the knob, HOME and HF_HOME under the
        // crate env lock and asserts the knob is honored (#2115, #9509).
        let msg = crate::embeddings::test_support::offline_empty_cache_error(
            CrossEncoder::resolve_cross_encoder_files,
        );
        assert!(
            msg.starts_with(CROSS_ENCODER_CACHE_MISS_PREFIX),
            "offline empty-cache error must point at the pre-stage dir: {msg}"
        );
    }

    // -----------------------------------------------------------------
    // v0.7 G9 — batched rerank parity + coalescer smoke tests
    // -----------------------------------------------------------------

    #[test]
    fn g9_rerank_batch_matches_per_query_rerank_lexical() {
        // Spec: 3 queries × 5 candidates. Batched output must match
        // per-query rerank() output exactly for the deterministic Lexical
        // path. (Neural parity is gated behind `test-with-models`; the
        // implementation is symmetric — same blend, same sort.)
        let ce = CrossEncoder::new();
        let queries = vec!["alpha gamma", "beta words", "rust async"];
        let mut jobs: Vec<(String, Vec<(Memory, f64)>)> = Vec::new();
        let mut expected: Vec<Vec<(Memory, f64)>> = Vec::new();
        for q in &queries {
            let cands: Vec<(Memory, f64)> = (0..5)
                .map(|i| {
                    (
                        make_memory(
                            &format!("title-{i}-{q}"),
                            &format!("alpha beta gamma rust async body {i} {q}"),
                        ),
                        f64::from(i) * 0.1,
                    )
                })
                .collect();
            expected.push(ce.rerank(q, cands.clone()));
            jobs.push(((*q).to_string(), cands));
        }

        let batched = ce.rerank_batch(jobs);
        assert_eq!(batched.len(), expected.len());
        for (b, e) in batched.iter().zip(expected.iter()) {
            assert_eq!(b.len(), e.len());
            for (bi, ei) in b.iter().zip(e.iter()) {
                assert_eq!(bi.0.id, ei.0.id);
                assert_eq!(bi.0.title, ei.0.title);
                assert!(
                    (bi.1 - ei.1).abs() < 1e-12,
                    "blended score mismatch: batched={} per-query={}",
                    bi.1,
                    ei.1
                );
            }
        }
    }

    #[test]
    fn g9_rerank_batch_single_query_short_circuits() {
        // Single-query batches must not regress vs rerank() — use the
        // single-query short-circuit path.
        let ce = CrossEncoder::new();
        let cands: Vec<(Memory, f64)> = (0..5)
            .map(|i| (make_memory(&format!("t{i}"), &format!("body {i}")), 0.5))
            .collect();
        let direct = ce.rerank("body", cands.clone());
        let batched = ce.rerank_batch(vec![("body".to_string(), cands)]);
        assert_eq!(batched.len(), 1);
        assert_eq!(batched[0].len(), direct.len());
        for (a, b) in batched[0].iter().zip(direct.iter()) {
            assert_eq!(a.0.id, b.0.id);
            assert!((a.1 - b.1).abs() < 1e-12);
        }
    }

    #[test]
    fn g9_rerank_batch_empty_inputs() {
        let ce = CrossEncoder::new();
        let out = ce.rerank_batch(Vec::new());
        assert!(out.is_empty());

        // Multi-query but each has zero candidates.
        let out2 = ce.rerank_batch(vec![
            ("q1".to_string(), Vec::new()),
            ("q2".to_string(), Vec::new()),
        ]);
        assert_eq!(out2.len(), 2);
        assert!(out2.iter().all(std::vec::Vec::is_empty));
    }

    #[test]
    fn g9_batched_reranker_serial_calls_match_rerank() {
        use super::BatchedReranker;
        let batched = BatchedReranker::new(CrossEncoder::new());
        let cands: Vec<(Memory, f64)> = (0..4)
            .map(|i| {
                (
                    make_memory(
                        &format!("t{i}"),
                        &format!("alpha gamma body {i} content words"),
                    ),
                    f64::from(i) * 0.1,
                )
            })
            .collect();
        let direct = CrossEncoder::new().rerank("alpha", cands.clone());
        let via_batcher = batched.rerank("alpha", cands);
        assert_eq!(via_batcher.len(), direct.len());
        for (a, b) in via_batcher.iter().zip(direct.iter()) {
            assert_eq!(a.0.id, b.0.id);
            assert!((a.1 - b.1).abs() < 1e-12);
        }
    }

    #[test]
    fn g9_batched_reranker_concurrent_calls_all_succeed() {
        use super::BatchedReranker;
        use std::sync::Arc;
        let batched = Arc::new(BatchedReranker::new(CrossEncoder::new()));
        let mut handles = Vec::new();
        for i in 0..8 {
            let b = Arc::clone(&batched);
            handles.push(std::thread::spawn(move || {
                let cands: Vec<(Memory, f64)> = (0..5)
                    .map(|j| {
                        (
                            make_memory(
                                &format!("t{i}-{j}"),
                                &format!("body {j} alpha gamma rust"),
                            ),
                            0.5,
                        )
                    })
                    .collect();
                let q = format!("alpha {i}");
                let out = b.rerank(&q, cands);
                assert_eq!(out.len(), 5);
                // Output is sorted descending.
                for w in out.windows(2) {
                    assert!(w[0].1 >= w[1].1);
                }
            }));
        }
        for h in handles {
            h.join().expect("worker thread panicked");
        }
    }

    /// #1579 B10 — the auto-select predicate: lexical NEVER batches
    /// (criterion: batched 7.6 ms vs direct 0.65 ms at N=8 — 12×
    /// inversion from the flush window); neural batches only at
    /// concurrency ≥ `BATCHED_RERANK_MIN_CONCURRENCY`.
    #[test]
    fn issue_1579_b10_auto_select_predicate() {
        use super::{BATCHED_RERANK_MIN_CONCURRENCY, use_batched_rerank_path};
        // Lexical: direct at every concurrency level.
        assert!(!use_batched_rerank_path(false, 1));
        assert!(!use_batched_rerank_path(false, 8));
        assert!(!use_batched_rerank_path(false, 1024));
        // Neural: lone caller goes direct (nothing to coalesce with)…
        assert!(!use_batched_rerank_path(true, 1));
        // …real concurrency keeps the G9 batched win.
        assert!(use_batched_rerank_path(
            true,
            BATCHED_RERANK_MIN_CONCURRENCY
        ));
        assert!(use_batched_rerank_path(true, 8));
    }

    /// #1579 B10 — behavioral pin: a lexical `BatchedReranker` routes
    /// every call (serial AND concurrent) down the DIRECT path; the
    /// coalescing worker never sees a job. Pre-fix, all 8 concurrent
    /// lexical calls funneled through the worker and paid the 5 ms
    /// flush window per batch.
    #[test]
    fn issue_1579_b10_lexical_rerank_never_reaches_worker() {
        use super::BatchedReranker;
        use std::sync::Arc;
        let batched = Arc::new(BatchedReranker::new(CrossEncoder::new()));
        let mut handles = Vec::new();
        for i in 0..8 {
            let b = Arc::clone(&batched);
            handles.push(std::thread::spawn(move || {
                let cands: Vec<(Memory, f64)> = (0..5)
                    .map(|j| {
                        (
                            make_memory(&format!("b10-{i}-{j}"), &format!("body {j} alpha gamma")),
                            0.5,
                        )
                    })
                    .collect();
                let out = b.rerank(&format!("alpha {i}"), cands);
                assert_eq!(out.len(), 5);
            }));
        }
        for h in handles {
            h.join().expect("worker thread panicked");
        }
        assert_eq!(
            batched.worker_submissions(),
            0,
            "lexical rerank must auto-select the direct path (no worker jobs)"
        );
    }

    /// #1579 B10 — the forced coalesced path stays alive (both paths
    /// are kept per the remediation contract) and produces output
    /// byte-equal to the direct path on a lexical encoder.
    #[test]
    fn issue_1579_b10_forced_coalesced_path_matches_direct() {
        use super::BatchedReranker;
        let batched = BatchedReranker::new(CrossEncoder::new());
        let cands: Vec<(Memory, f64)> = (0..4)
            .map(|i| {
                (
                    make_memory(
                        &format!("b10-forced-{i}"),
                        &format!("alpha gamma body {i} content words"),
                    ),
                    f64::from(i) * 0.1,
                )
            })
            .collect();
        let direct = batched.rerank("alpha", cands.clone());
        let coalesced = batched.rerank_coalesced("alpha", cands);
        assert_eq!(
            batched.worker_submissions(),
            1,
            "rerank_coalesced must route through the worker"
        );
        assert_eq!(coalesced.len(), direct.len());
        for (a, b) in coalesced.iter().zip(direct.iter()) {
            assert_eq!(a.0.id, b.0.id);
            assert!((a.1 - b.1).abs() < 1e-12);
        }
    }

    #[test]
    fn pr9i_rerank_via_score_returns_blend() {
        // #9509/#9515: one exact outcome. The neural constructor over an
        // empty hub degrades to lexical (never the network, never the host
        // cache), and rerank() must still produce a deterministic [0..1]
        // blend on that degraded encoder.
        let hub = tempfile::tempdir().expect("empty hub");
        let ce = CrossEncoder::new_neural_in(hub.path());
        assert!(
            ce.is_degraded_lexical(),
            "an empty hub must degrade to the lexical encoder"
        );
        let cands = vec![
            (
                Memory {
                    cid: None,
                    valid_from: None,
                    valid_until: None,
                    id: "a".to_string(),
                    tier: Tier::Mid,
                    namespace: "ns".to_string(),
                    title: "rust async runtime".to_string(),
                    content: "tokio rust async".to_string(),
                    tags: vec![],
                    priority: 5,
                    confidence: 1.0,
                    source: "test".to_string(),
                    access_count: 0,
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                    last_accessed_at: None,
                    expires_at: None,
                    metadata: serde_json::json!({}),
                    reflection_depth: 0,
                    memory_kind: crate::models::MemoryKind::Observation,
                    entity_id: None,
                    persona_version: None,
                    citations: Vec::new(),
                    source_uri: None,
                    source_span: None,
                    confidence_source: crate::models::ConfidenceSource::CallerProvided,
                    confidence_signals: None,
                    confidence_decayed_at: None,
                    version: 1,
                    lifecycle_state: crate::models::LifecycleState::Open,
                },
                0.6,
            ),
            (
                Memory {
                    cid: None,
                    valid_from: None,
                    valid_until: None,
                    id: "b".to_string(),
                    tier: Tier::Mid,
                    namespace: "ns".to_string(),
                    title: "grocery list".to_string(),
                    content: "milk eggs".to_string(),
                    tags: vec![],
                    priority: 5,
                    confidence: 1.0,
                    source: "test".to_string(),
                    access_count: 0,
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                    last_accessed_at: None,
                    expires_at: None,
                    metadata: serde_json::json!({}),
                    reflection_depth: 0,
                    memory_kind: crate::models::MemoryKind::Observation,
                    entity_id: None,
                    persona_version: None,
                    citations: Vec::new(),
                    source_uri: None,
                    source_span: None,
                    confidence_source: crate::models::ConfidenceSource::CallerProvided,
                    confidence_signals: None,
                    confidence_decayed_at: None,
                    version: 1,
                    lifecycle_state: crate::models::LifecycleState::Open,
                },
                0.4,
            ),
        ];
        let out = ce.rerank("rust async", cands);
        assert_eq!(out.len(), 2);
        for (_, score) in &out {
            assert!(score.is_finite());
        }
        // First entry's blended score >= second by sort contract.
        assert!(out[0].1 >= out[1].1);
    }

    // ---------- Issue #1319 — reranker score floor (calibration) -----------

    #[test]
    fn issue_1691_n14_score_floor_parse_grammar() {
        // #1691/n14 — the config/env parser that finally makes the
        // with_score_floor capability operator-reachable.
        assert_eq!(
            RerankerScoreFloor::parse("off"),
            Some(RerankerScoreFloor::Off)
        );
        assert_eq!(
            RerankerScoreFloor::parse("  OFF "),
            Some(RerankerScoreFloor::Off)
        );
        assert_eq!(
            RerankerScoreFloor::parse("absolute:0.3"),
            Some(RerankerScoreFloor::Absolute(0.3))
        );
        assert_eq!(
            RerankerScoreFloor::parse("ABS: 0.25"),
            Some(RerankerScoreFloor::Absolute(0.25))
        );
        assert_eq!(
            RerankerScoreFloor::parse("relative:0.5"),
            Some(RerankerScoreFloor::RelativeToTop(0.5))
        );
        assert_eq!(
            RerankerScoreFloor::parse("relative_to_top:0.8"),
            Some(RerankerScoreFloor::RelativeToTop(0.8))
        );
        // Unparseable values fall through (resolver then uses the next
        // precedence layer / the Off default).
        assert_eq!(RerankerScoreFloor::parse(""), None);
        assert_eq!(RerankerScoreFloor::parse("absolute"), None);
        assert_eq!(RerankerScoreFloor::parse("absolute:notanumber"), None);
        assert_eq!(RerankerScoreFloor::parse("bogus:0.5"), None);
        assert_eq!(RerankerScoreFloor::parse("absolute:inf"), None);
    }

    /// Issue #1319 — `RerankerScoreFloor::Off` is the default and a
    /// no-op. Pre-#1319 callers see byte-identical output through the
    /// new `apply` helper.
    #[test]
    fn reranker_score_floor_default_is_off_1319() {
        let floor = RerankerScoreFloor::default();
        assert_eq!(floor, RerankerScoreFloor::Off);
        let mut scored = vec![
            (make_memory("a", "x"), 0.9_f64),
            (make_memory("b", "y"), 0.4_f64),
            (make_memory("c", "z"), 0.1_f64),
        ];
        let before = scored.clone();
        floor.apply(&mut scored);
        assert_eq!(scored.len(), before.len());
        for (i, (mem, s)) in scored.iter().enumerate() {
            assert_eq!(mem.title, before[i].0.title);
            assert!((s - before[i].1).abs() < f64::EPSILON);
        }
    }

    /// Issue #1319 — absolute floor drops the tail. Top row is
    /// preserved even when its score happens to fall below the floor
    /// (small-corpus safety so a 1-row recall never returns nothing).
    #[test]
    fn reranker_score_floor_absolute_drops_tail_1319() {
        let floor = RerankerScoreFloor::Absolute(0.5);
        let mut scored = vec![
            (make_memory("top", "x"), 0.90_f64),
            (make_memory("mid", "y"), 0.60_f64),
            (make_memory("low", "z"), 0.30_f64),
            (make_memory("noise", "n"), 0.10_f64),
        ];
        floor.apply(&mut scored);
        // top + mid kept; low + noise dropped.
        let titles: Vec<&str> = scored.iter().map(|(m, _)| m.title.as_str()).collect();
        assert_eq!(titles, vec!["top", "mid"]);
    }

    /// Issue #1319 — relative floor preserves the head and drops
    /// candidates below `top_score * ratio`.
    #[test]
    fn reranker_score_floor_relative_drops_tail_1319() {
        let floor = RerankerScoreFloor::RelativeToTop(0.5);
        // top_score = 0.80, cutoff = 0.40.
        let mut scored = vec![
            (make_memory("top", "x"), 0.80_f64),
            (make_memory("kept", "y"), 0.50_f64),
            (make_memory("dropped_1", "z"), 0.35_f64),
            (make_memory("dropped_2", "z"), 0.20_f64),
        ];
        floor.apply(&mut scored);
        let titles: Vec<&str> = scored.iter().map(|(m, _)| m.title.as_str()).collect();
        assert_eq!(titles, vec!["top", "kept"]);
    }

    /// Issue #1319 — top row is preserved even when the absolute
    /// floor sits above every blended score. A tiny corpus that all
    /// scored at 0.20 must still surface its top hit, not return
    /// empty.
    #[test]
    fn reranker_score_floor_preserves_top_row_when_everything_below_1319() {
        let floor = RerankerScoreFloor::Absolute(0.5);
        let mut scored = vec![
            (make_memory("apollo", "moon landing"), 0.20_f64),
            (make_memory("recall", "blends fts and semantic"), 0.10_f64),
        ];
        floor.apply(&mut scored);
        assert_eq!(scored.len(), 1);
        assert_eq!(scored[0].0.title, "apollo");
    }

    /// Issue #1319 — empty input is a no-op (no panic on `.first()`).
    #[test]
    fn reranker_score_floor_handles_empty_1319() {
        let floor = RerankerScoreFloor::Absolute(0.5);
        let mut scored: Vec<(Memory, f64)> = vec![];
        floor.apply(&mut scored);
        assert!(scored.is_empty());
    }

    /// Issue #1319 — v1 P5 probe surfaced a paraphrase-aware corpus
    /// where an Apollo-11 row scored 0.479 above a
    /// substantively-relevant recall-mechanics row at 0.363 with
    /// nothing visible to the operator that would have explained the
    /// ordering. This regression test reconstructs the empirical
    /// situation (disjoint-vocab paraphrase query — query terms appear
    /// in neither candidate's title or content) and asserts that, with
    /// an operator-opt-in `RerankerScoreFloor::Absolute(0.40)`, the
    /// Apollo-11 false positive is dropped while the head ranking is
    /// preserved.
    ///
    /// **Why the floor matters here.** With the lexical CE, both
    /// candidates score 0.0 on the paraphrase query (disjoint vocab).
    /// The blend `0.6 * original + 0.4 * 0.0` reduces to `0.6 * original`,
    /// so the empirical ordering is set entirely by the upstream
    /// `original` score. The substrate cannot reorder them away from
    /// the noise — but it CAN expose an operator handle that drops
    /// the entire tail below a threshold the operator chose. That's
    /// what `RerankerScoreFloor` provides.
    #[test]
    fn reranker_v1_p5_paraphrase_noise_dropped_by_floor_1319() {
        let ce = CrossEncoder::new(); // lexical, deterministic.
        let apollo = make_memory(
            "Apollo 11 moon landing",
            "Neil Armstrong walked on the moon in 1969.",
        );
        let recall_b = make_memory(
            "Recall blends FTS and semantic scores",
            "The hybrid pipeline weighs cosine vs BM25 then reranks the top-k.",
        );

        // Empirical pre-#1319 shape: upstream hybrid retrieval scored
        // Apollo above recall_b. The exact numbers mirror the v1 P5
        // probe (Apollo 0.479, recall_b 0.363) so the test reads as
        // the operator-observed evidence on the issue.
        let candidates = vec![(apollo.clone(), 0.479_f64), (recall_b.clone(), 0.363_f64)];

        // Operator query: a paraphrase that lexically misses both
        // candidates ("what makes a recall implementation good?").
        // Lexical CE produces 0 for both, so the blend reduces to
        // `0.6 * original`.
        let query = "what makes a recall implementation good?";

        // Sanity: pre-floor, Apollo still sits on top — the
        // substrate has no way to reorder paraphrase-disjoint
        // candidates without semantic input from upstream.
        let pre = ce.rerank(query, candidates.clone());
        assert_eq!(pre[0].0.title, "Apollo 11 moon landing");
        // Blended top score = 0.6 * 0.479 = 0.2874 (paraphrase noise band).
        assert!(pre[0].1 < 0.30, "top score in noise band: {}", pre[0].1);

        // Post-#1319 with absolute floor at 0.40: the entire tail is
        // dropped EXCEPT the top row (preserved per the small-corpus
        // safety rule). The operator now sees a single result and can
        // judge "noise" vs "this is genuinely the best the substrate
        // has" without an Apollo-11 false positive sitting beneath it
        // at 0.218.
        let mut post = pre.clone();
        RerankerScoreFloor::Absolute(0.40).apply(&mut post);
        assert_eq!(
            post.len(),
            1,
            "floor at 0.40 must drop tail when blended scores in noise band: {post:?}"
        );
        // Top preserved.
        assert_eq!(post[0].0.title, "Apollo 11 moon landing");
    }

    /// Issue #1319 — `BatchedReranker::with_score_floor` plumbs the
    /// operator-opt-in floor end-to-end through the batched worker.
    /// Pinned via the wrapper so future refactors of the worker
    /// pipeline can't silently bypass the floor.
    #[test]
    fn batched_reranker_score_floor_plumbed_end_to_end_1319() {
        use super::BatchedReranker;
        let batched = BatchedReranker::with_score_floor(
            CrossEncoder::new(),
            RerankerScoreFloor::Absolute(0.40),
        );
        assert_eq!(batched.score_floor(), RerankerScoreFloor::Absolute(0.40));

        let apollo = make_memory("Apollo 11 moon landing", "Armstrong, 1969");
        let recall_b = make_memory(
            "Recall blends FTS and semantic scores",
            "hybrid pipeline weighs cosine vs BM25",
        );
        let candidates = vec![(apollo, 0.479_f64), (recall_b, 0.363_f64)];
        let out = batched.rerank("paraphrase miss query", candidates);
        // Default daemon path uses `BatchedReranker::new` (floor Off),
        // so existing behavior is preserved — only the opt-in
        // constructor plumbs the floor.
        assert_eq!(out.len(), 1, "score floor must drop tail: {out:?}");
    }

    /// Issue #1319 — the existing `BatchedReranker::new` path leaves
    /// the floor at `Off`, preserving pre-#1319 byte-equality for
    /// every daemon that has not opted in.
    #[test]
    fn batched_reranker_default_constructor_leaves_floor_off_1319() {
        use super::BatchedReranker;
        let batched = BatchedReranker::new(CrossEncoder::new());
        assert_eq!(batched.score_floor(), RerankerScoreFloor::Off);
    }
}

#[cfg(test)]
#[allow(
    clippy::unused_self,
    clippy::unnecessary_wraps,
    clippy::needless_pass_by_value,
    clippy::wildcard_imports
)]
pub mod test_support {
    use super::*;

    /// Mock neural cross-encoder for testing. Returns deterministic scores
    /// based on (query, title, content) without loading BERT.
    pub struct MockCrossEncoder {
        pub use_neural: bool,
    }

    impl MockCrossEncoder {
        /// Create a mock lexical encoder (like CrossEncoder::new()).
        pub fn new() -> Self {
            Self { use_neural: false }
        }

        /// Create a mock neural encoder (like CrossEncoder::new_neural()).
        pub fn new_neural() -> Self {
            Self { use_neural: true }
        }

        /// Mock score: deterministic hash-based score in [0, 1].
        /// Neural path uses a different formula than lexical for testing.
        pub fn score(&self, query: &str, title: &str, content: &str) -> f32 {
            if self.use_neural {
                // Neural mock: combine query+title hash
                let combined = format!("{}{}", query, title);
                let hash = combined.bytes().fold(0u32, |acc, b| {
                    acc.wrapping_mul(31).wrapping_add(u32::from(b))
                });
                let base = ((hash % 1000) as f32) / 1000.0;
                // Boost for exact title matches
                if title.contains(query) {
                    (base * 0.5 + 0.5).min(1.0)
                } else {
                    base
                }
            } else {
                // Lexical path uses the real lexical_score
                lexical_score(query, title, content)
            }
        }

        /// Whether this is a neural mock.
        pub fn is_neural(&self) -> bool {
            self.use_neural
        }

        /// Rerank candidates (same blending formula as real CrossEncoder).
        pub fn rerank(
            &self,
            query: &str,
            mut candidates: Vec<(Memory, f64)>,
        ) -> Vec<(Memory, f64)> {
            let mut scored: Vec<(Memory, f64)> = candidates
                .drain(..)
                .map(|(mem, original_score)| {
                    let ce_score = f64::from(self.score(query, &mem.title, &mem.content));
                    let final_score =
                        ORIGINAL_WEIGHT * original_score + CROSS_ENCODER_WEIGHT * ce_score;
                    (mem, final_score)
                })
                .collect();

            scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
            scored
        }
    }

    impl Default for MockCrossEncoder {
        fn default() -> Self {
            Self::new()
        }
    }
}

#[cfg(test)]
mod mock_tests {
    use super::test_support::*;
    use super::{
        BatchedReranker, CrossEncoder, Ordering, RERANK_POOL_MAX, reranker_pool_size_from,
        resolve_reranker_pool_size,
    };
    use crate::models::{Memory, Tier};
    use std::time::Duration;

    fn make_memory(title: &str, content: &str) -> Memory {
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: "test-id".to_string(),
            tier: Tier::Mid,
            namespace: "test".to_string(),
            title: title.to_string(),
            content: content.to_string(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({}),
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
        }
    }

    #[test]
    fn mock_lexical_new() {
        let ce = MockCrossEncoder::new();
        assert!(!ce.is_neural());
    }

    #[test]
    fn mock_neural_new() {
        let ce = MockCrossEncoder::new_neural();
        assert!(ce.is_neural());
    }

    #[test]
    fn mock_neural_score_deterministic() {
        let ce = MockCrossEncoder::new_neural();
        let s1 = ce.score("query", "title", "content");
        let s2 = ce.score("query", "title", "content");
        assert_eq!(s1, s2);
    }

    #[test]
    fn mock_neural_score_title_match_boost() {
        let ce = MockCrossEncoder::new_neural();
        let s_title_contains = ce.score("apple", "apple pie recipe", "delicious dessert");
        let s_no_match = ce.score("apple", "unrelated", "delicious dessert");
        assert!(
            s_title_contains > s_no_match,
            "title match ({s_title_contains}) should beat no match ({s_no_match})"
        );
    }

    #[test]
    fn mock_neural_score_bounded() {
        let ce = MockCrossEncoder::new_neural();
        for query in &["test", "neural", "reranker", "machine learning"] {
            for title in &["a", "b", "the quick brown"] {
                let s = ce.score(query, title, "content");
                assert!((0.0..=1.0).contains(&s), "score {s} out of bounds");
            }
        }
    }

    #[test]
    fn mock_neural_rerank_reorders() {
        let ce = MockCrossEncoder::new_neural();
        let a = make_memory("neural network", "deep learning with transformers");
        let b = make_memory("grocery list", "milk eggs bread butter");
        let candidates = vec![(b.clone(), 0.3), (a.clone(), 0.2)];
        let reranked = ce.rerank("neural network", candidates);
        // Neural encoder should boost the neural-network-titled memory
        assert_eq!(reranked[0].0.title, "neural network");
    }

    #[test]
    fn mock_neural_rerank_preserves_count() {
        let ce = MockCrossEncoder::new_neural();
        let candidates = vec![
            (make_memory("A", "content a"), 0.5),
            (make_memory("B", "content b"), 0.4),
            (make_memory("C", "content c"), 0.6),
        ];
        let reranked = ce.rerank("test", candidates);
        assert_eq!(reranked.len(), 3);
    }

    #[test]
    fn mock_lexical_path_via_mock() {
        let ce = MockCrossEncoder::new();
        let s = ce.score(
            "network adapter",
            "Network Configuration",
            "the network adapter is connected",
        );
        assert!((0.0..=1.0).contains(&s));
    }

    #[test]
    fn mock_neural_different_from_lexical() {
        let lexical = MockCrossEncoder::new();
        let neural = MockCrossEncoder::new_neural();
        let s_lex = lexical.score("machine learning", "ML title", "neural networks");
        let s_neu = neural.score("machine learning", "ML title", "neural networks");
        // They should use different scoring formulas
        assert_ne!(s_lex, s_neu);
    }

    // -----------------------------------------------------------------
    // H2 (v0.7.0 round-2) + #1867 B7-RR-2 — worker-pool shutdown
    // discipline.
    //
    // Contract: spawning a `BatchedReranker` and dropping it immediately
    // must terminate EVERY worker in the pool within a bounded
    // wall-clock window. The shared `stop` flag + work-channel
    // disconnect close the worst-case (e.g. a stashed `Sender` clone)
    // and bound the shutdown latency by the worker's SHUTDOWN_POLL
    // cadence, regardless of pool size.
    // -----------------------------------------------------------------
    #[test]
    fn h2_drop_terminates_worker_within_500ms() {
        use std::time::Instant;
        let reranker = BatchedReranker::new(CrossEncoder::new());
        // Exfiltrate the worker handles + the shutdown primitives BEFORE
        // drop so we can observe pool termination from the outside. We
        // re-implement the Drop body inline for the assertion: raise the
        // stop flag, drop the sender, join every worker within a
        // wall-clock budget.
        let mut r = reranker;
        let pool_size = r.pool_size();
        assert!(pool_size >= 1, "pool must have at least one worker");
        let stop = std::sync::Arc::clone(&r.stop);
        let workers: Vec<_> = r.workers.drain(..).collect();
        // Drop the work-channel sender first to mimic the same
        // disconnect semantics the production Drop sequence produces.
        r.sender.take();
        let start = Instant::now();
        stop.store(true, Ordering::Release);
        // Spawn the joins on a side thread so we can apply a hard
        // wall-clock budget. `JoinHandle::join` does not take a timeout,
        // so the side-thread + deadline form is the idiomatic pattern.
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            for w in workers {
                let _ = w.join();
            }
            let _ = done_tx.send(());
        });
        let observed = done_rx
            .recv_timeout(Duration::from_millis(500))
            .map(|()| Instant::now().duration_since(start));
        assert!(
            observed.is_ok(),
            "BatchedReranker pool ({pool_size} workers) did not terminate \
             within 500ms after shutdown — observed: {observed:?}"
        );
    }

    // -----------------------------------------------------------------
    // #1867 B7-RR-2 (G7-step2) — pool-sizing resolver.
    // -----------------------------------------------------------------

    #[test]
    fn pool_size_from_env_override_wins_and_clamps() {
        // A positive override is honoured verbatim (within the cap).
        assert_eq!(reranker_pool_size_from(Some("3"), Some(16)), 3);
        assert_eq!(reranker_pool_size_from(Some("  7 "), Some(1)), 7);
        // Above the cap → clamped to RERANK_POOL_MAX.
        assert_eq!(
            reranker_pool_size_from(Some("9999"), Some(2)),
            RERANK_POOL_MAX
        );
        // Exactly the cap survives.
        assert_eq!(
            reranker_pool_size_from(Some(&RERANK_POOL_MAX.to_string()), Some(2)),
            RERANK_POOL_MAX
        );
    }

    #[test]
    fn pool_size_from_invalid_env_falls_through_to_detected() {
        // Zero / negative / unparseable all fall through to `detected`.
        assert_eq!(reranker_pool_size_from(Some("0"), Some(4)), 4);
        assert_eq!(reranker_pool_size_from(Some("-2"), Some(4)), 4);
        assert_eq!(reranker_pool_size_from(Some("abc"), Some(4)), 4);
        assert_eq!(reranker_pool_size_from(Some(""), Some(4)), 4);
        // Detected is itself clamped into 1..=cap.
        assert_eq!(reranker_pool_size_from(None, Some(9999)), RERANK_POOL_MAX);
    }

    #[test]
    fn pool_size_defaults_to_one_when_detection_fails() {
        // No override + failed platform query → single worker (the
        // pre-#1867 behaviour), never zero.
        assert_eq!(reranker_pool_size_from(None, None), 1);
        assert_eq!(reranker_pool_size_from(Some("bad"), None), 1);
    }

    #[test]
    fn resolve_pool_size_is_within_bounds() {
        // The live resolver (reads env + host cores) always lands in
        // 1..=RERANK_POOL_MAX.
        let n = resolve_reranker_pool_size();
        assert!(
            (1..=RERANK_POOL_MAX).contains(&n),
            "resolved pool size {n} out of bounds"
        );
    }

    #[test]
    fn constructed_reranker_spawns_a_bounded_pool() {
        // The constructor spawns `resolve_reranker_pool_size()` workers,
        // and reranking still returns correct, descending-sorted output
        // regardless of pool size.
        let r = BatchedReranker::new(CrossEncoder::new());
        let n = r.pool_size();
        assert_eq!(n, resolve_reranker_pool_size());
        assert!((1..=RERANK_POOL_MAX).contains(&n));

        let cands: Vec<(Memory, f64)> = (0..6)
            .map(|i| {
                (
                    make_memory(&format!("p{i}"), &format!("alpha gamma body {i}")),
                    f64::from(i) * 0.1,
                )
            })
            .collect();
        let out = r.rerank("alpha gamma", cands);
        assert_eq!(out.len(), 6, "no candidate dropped");
        for w in out.windows(2) {
            assert!(w[0].1 >= w[1].1, "results must sort descending");
        }
    }

    #[test]
    fn pool_concurrent_rerank_all_succeed_and_terminate() {
        use std::sync::Arc;
        // Overlapping rerank calls across many threads exercise the
        // multi-worker accept/coalesce/forward path; every call must
        // return correct output and the pool must drain + terminate on
        // drop without hanging.
        let batched = Arc::new(BatchedReranker::new(CrossEncoder::new()));
        assert!(batched.pool_size() >= 1);
        let mut handles = Vec::new();
        for i in 0..16 {
            let b = Arc::clone(&batched);
            handles.push(std::thread::spawn(move || {
                let cands: Vec<(Memory, f64)> = (0..5)
                    .map(|j| {
                        (
                            make_memory(
                                &format!("pool-{i}-{j}"),
                                &format!("body {j} alpha gamma rust"),
                            ),
                            0.5,
                        )
                    })
                    .collect();
                let out = b.rerank_coalesced(&format!("alpha {i}"), cands);
                assert_eq!(out.len(), 5);
                for w in out.windows(2) {
                    assert!(w[0].1 >= w[1].1);
                }
            }));
        }
        for h in handles {
            h.join().expect("rerank worker thread panicked");
        }
    }
}

#[test]
fn score_handles_empty_query_string() {
    let s = lexical_score("", "Document Title", "This is document content");
    assert_eq!(s, 0.0, "empty query must return 0.0");
}

#[test]
fn score_handles_unicode_normalization() {
    // Query with accented characters, document with decomposed/composed variants
    let s1 = lexical_score("café", "café", "the café is open");
    let s2 = lexical_score("cafe", "cafe", "the cafe is open");
    // Both should score positively; exact equality not required due to normalization
    assert!(s1 > 0.0);
    assert!(s2 > 0.0);
}

#[test]
fn score_handles_very_long_content_truncation() {
    // Query and document with extreme length (lexical tokenizer should handle it)
    let long_content = "word ".repeat(10000); // 50k+ chars
    let s = lexical_score("word", "title", &long_content);
    assert!((0.0..=1.0).contains(&s), "score must be bounded [0, 1]");
}

#[test]
fn bigram_score_with_single_token_query() {
    // Query with only one token — bigrams should be empty, no crash
    let s = lexical_score("query", "Single Token Title", "single token content");
    assert!((0.0..=1.0).contains(&s));
}

#[cfg(test)]
mod issue_1597_tests {
    //! #1597 — rerank pool cap + batched cross-encoder forward pass.
    //!
    //! The counting-mock route is unavailable: `MockCrossEncoder` is a
    //! standalone test struct, not a pluggable `CrossEncoder` variant,
    //! so call counts cannot be observed through the production enum.
    //! Instead the cap is pinned via score mutation: with a query that
    //! shares zero tokens with every candidate, the lexical
    //! cross-encoder scores every scored pair `0.0`, so a cross-encoded
    //! candidate's final score becomes EXACTLY `ORIGINAL_WEIGHT * orig`
    //! while an uncapped candidate keeps `orig` bit-for-bit — making
    //! "exactly RERANK_POOL_MAX candidates were cross-encoded"
    //! observable from the output alone.

    use super::*;
    use crate::models::Memory;

    /// Query with zero token overlap against [`pool_memory`] docs —
    /// lexical cross-encoder score is exactly 0.0 for every pair.
    const NO_OVERLAP_QUERY: &str = "zzz qqq www";

    fn pool_memory(i: i32) -> Memory {
        Memory {
            id: format!("cand-{i}"),
            title: format!("alpha {i}"),
            content: format!("beta gamma {i}"),
            ..Memory::default()
        }
    }

    /// `n` candidates with distinct ascending original scores
    /// `0.01 * (i + 1)`, supplied in ASCENDING order so the cap's
    /// pre-sort is load-bearing (not a pass-through of input order).
    fn pool(n: i32) -> Vec<(Memory, f64)> {
        (0..n)
            .map(|i| (pool_memory(i), f64::from(i + 1) * 0.01))
            .collect()
    }

    fn orig_score(i: i32) -> f64 {
        f64::from(i + 1) * 0.01
    }

    /// Pool of 50 → exactly [`RERANK_POOL_MAX`] candidates get
    /// cross-encoder scores (their final scores move to
    /// `ORIGINAL_WEIGHT * orig`); the other 30 keep their blended
    /// scores bit-for-bit and sort below the reranked head. No
    /// candidate is lost.
    #[test]
    fn rerank_pool_cap_honored_1597() {
        let ce = CrossEncoder::Lexical { degraded: false };
        let n = 50;
        let out = ce.rerank(NO_OVERLAP_QUERY, pool(n));

        assert_eq!(out.len(), 50, "no candidate may be lost");
        let ids: std::collections::HashSet<&str> = out.iter().map(|(m, _)| m.id.as_str()).collect();
        assert_eq!(ids.len(), 50, "no duplicate / dropped ids");

        // Head: the top RERANK_POOL_MAX by original score (i = 30..49,
        // descending), each cross-encoded → ORIGINAL_WEIGHT * orig.
        for (rank, (mem, score)) in out.iter().take(RERANK_POOL_MAX).enumerate() {
            let i = 49 - i32::try_from(rank).expect("rank fits i32");
            assert_eq!(mem.id, format!("cand-{i}"), "head rank {rank}");
            assert!(
                (score - ORIGINAL_WEIGHT * orig_score(i)).abs() < f64::EPSILON,
                "head rank {rank} must carry the cross-encoded blend"
            );
        }

        // Tail: the remaining 30 (i = 29..0, descending), blended
        // scores untouched (bit-for-bit the input score).
        for (off, (mem, score)) in out.iter().skip(RERANK_POOL_MAX).enumerate() {
            let i = 29 - i32::try_from(off).expect("offset fits i32");
            assert_eq!(mem.id, format!("cand-{i}"), "tail offset {off}");
            assert_eq!(
                *score,
                orig_score(i),
                "tail offset {off} must keep its blended score untouched"
            );
        }
    }

    /// Order correctness: reranked head internally sorted descending,
    /// tail internally sorted descending, tail strictly after the head.
    #[test]
    fn rerank_pool_cap_order_correctness_1597() {
        let ce = CrossEncoder::Lexical { degraded: false };
        let out = ce.rerank(NO_OVERLAP_QUERY, pool(50));
        let head = &out[..RERANK_POOL_MAX];
        let tail = &out[RERANK_POOL_MAX..];
        assert!(
            head.windows(2).all(|w| w[0].1 >= w[1].1),
            "reranked head must be sorted descending"
        );
        assert!(
            tail.windows(2).all(|w| w[0].1 >= w[1].1),
            "uncapped tail must be sorted descending"
        );
        // Every tail member's ORIGINAL score is below every head
        // member's original score (the cap kept the strongest pool).
        let min_head_orig = orig_score(30);
        assert!(
            tail.iter().all(|(_, s)| *s < min_head_orig),
            "tail must hold only candidates the cap excluded"
        );
    }

    /// Pool exactly at the cap → full rerank (tail empty): every
    /// candidate is cross-encoded.
    #[test]
    fn rerank_pool_at_cap_fully_cross_encoded_1597() {
        let ce = CrossEncoder::Lexical { degraded: false };
        let n = i32::try_from(RERANK_POOL_MAX).expect("cap fits i32");
        let out = ce.rerank(NO_OVERLAP_QUERY, pool(n));
        assert_eq!(out.len(), RERANK_POOL_MAX);
        for (rank, (_, score)) in out.iter().enumerate() {
            let i = n - 1 - i32::try_from(rank).expect("rank fits i32");
            assert!(
                (score - ORIGINAL_WEIGHT * orig_score(i)).abs() < f64::EPSILON,
                "at-cap pool: rank {rank} must be cross-encoded"
            );
        }
    }

    /// Cap > pool size degenerates to the historical full rerank.
    #[test]
    fn rerank_cap_gt_pool_degenerates_to_full_rerank_1597() {
        let ce = CrossEncoder::Lexical { degraded: false };
        let out = ce.rerank(NO_OVERLAP_QUERY, pool(5));
        assert_eq!(out.len(), 5);
        for (rank, (_, score)) in out.iter().enumerate() {
            let i = 4 - i32::try_from(rank).expect("rank fits i32");
            assert!(
                (score - ORIGINAL_WEIGHT * orig_score(i)).abs() < f64::EPSILON,
                "small pool: rank {rank} must be cross-encoded (no tail)"
            );
        }
    }

    /// The G9 multi-query batch path applies the cap per query job.
    #[test]
    fn rerank_batch_applies_pool_cap_per_query_1597() {
        let ce = CrossEncoder::Lexical { degraded: false };
        let jobs = vec![
            (NO_OVERLAP_QUERY.to_string(), pool(50)),
            (NO_OVERLAP_QUERY.to_string(), pool(50)),
        ];
        let outs = ce.rerank_batch(jobs);
        assert_eq!(outs.len(), 2);
        for out in &outs {
            assert_eq!(out.len(), 50, "per-job candidate count preserved");
            for (off, (_, score)) in out.iter().skip(RERANK_POOL_MAX).enumerate() {
                let i = 29 - i32::try_from(off).expect("offset fits i32");
                assert_eq!(
                    *score,
                    orig_score(i),
                    "per-job tail must keep blended scores untouched"
                );
            }
        }
    }

    /// The `BatchedReranker` production wrapper inherits the cap via
    /// the direct encoder path (lexical traffic never reaches the
    /// coalescing worker per #1579 B10).
    #[test]
    fn batched_reranker_inherits_pool_cap_1597() {
        let br = BatchedReranker::with_reflection_boost(
            CrossEncoder::Lexical { degraded: false },
            ReflectionBoostConfig::disabled(),
        );
        let out = br.rerank(NO_OVERLAP_QUERY, pool(50));
        assert_eq!(out.len(), 50);
        for (off, (_, score)) in out.iter().skip(RERANK_POOL_MAX).enumerate() {
            let i = 29 - i32::try_from(off).expect("offset fits i32");
            assert_eq!(*score, orig_score(i), "wrapper tail untouched");
        }
    }

    /// #1597 bench evidence — manual run against the REAL neural
    /// cross-encoder, resolved from the staged offline cache only (never a
    /// download, #9509; stage it with `scripts/ci/stage_hf_cache.py`):
    ///
    /// ```bash
    /// AI_MEMORY_NO_CONFIG=1 cargo test --release --lib \
    ///     issue_1597_neural_rerank_timing_evidence -- --ignored --nocapture
    /// ```
    ///
    /// Prints BEFORE (sequential per-pair forward over the full
    /// 50-candidate pool — the pre-#1597 `rerank` shape) vs AFTER
    /// (capped pool + one batched forward — the shipped path).
    #[test]
    #[ignore = "#1597 manual bench evidence: loads the real neural cross-encoder"]
    fn issue_1597_neural_rerank_timing_evidence() {
        let ce = CrossEncoder::new_neural_staged().expect("staged cross-encoder");
        assert!(
            ce.is_neural(),
            "neural encoder failed to load; timing evidence invalid"
        );
        let bench_pool: Vec<(Memory, f64)> = (0..50)
            .map(|i| {
                let m = Memory {
                    id: format!("bench-{i}"),
                    title: format!("benchmark candidate number {i} recall pipeline"),
                    content: format!(
                        "long-form benchmark document body number {i} with enough \
                         material to exercise the cross-encoder, covering recall \
                         pipeline reranking, cross encoder scoring, candidate \
                         blending and ordering semantics for run {i}"
                    ),
                    ..Memory::default()
                };
                (m, f64::from(i) * 0.01)
            })
            .collect();
        let query = "how does the recall pipeline rerank candidates";

        // Warm-up (first forward pays one-time allocation cost).
        let _ = ce.score(query, "warmup", "warmup body");

        // BEFORE shape: one full forward per (query, candidate) pair,
        // sequentially, over the entire 50-candidate pool.
        let t0 = Instant::now();
        for (m, _) in &bench_pool {
            let _ = ce.score(query, &m.title, &m.content);
        }
        let before = t0.elapsed();

        // AFTER: shipped path — cap at RERANK_POOL_MAX + single
        // batched forward.
        let t1 = Instant::now();
        let out = ce.rerank(query, bench_pool.clone());
        let after = t1.elapsed();

        assert_eq!(out.len(), 50, "no candidate lost on the neural path");
        eprintln!(
            "#1597 timing (50-candidate pool, CPU): BEFORE sequential-full = {before:?}; \
             AFTER capped+batched = {after:?}"
        );
    }
}

#[cfg(test)]
mod reranker_budget_seam_2608_tests {
    //! #2608 — CI coverage of the pluggable [`PairScorer`] seam + the
    //! pre-flight wall-clock rerank budget. These run WITHOUT a BERT model:
    //! whether `CrossEncoder::new_neural()` loads depends on the cache the
    //! host has staged (#9509), so the seam is the only host-independent way
    //! to exercise the neural-rerank decision path (`neural_score_pairs` and
    //! its blend) and the budget-degrade branch.
    use super::{
        BatchedReranker, PairScorer, RERANK_FORWARD_NANOS_PER_PAIR_TOKEN, RERANK_POOL_MAX,
        RerankerScoreFloor, degrade_to_hybrid_ordering, est_token_len, estimate_rerank_forward_ms,
        rerank_budget, resolve_rerank_budget_ms, set_rerank_budget_for_test,
    };
    use crate::models::Memory;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // The budget lives in a process-global atomic (`set_rerank_budget_for_test`);
    // serialise every test that mutates it so parallel runners never race.
    static BUDGET_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn mem(title: &str, content: &str) -> Memory {
        Memory {
            title: title.to_string(),
            content: content.to_string(),
            ..Memory::default()
        }
    }

    /// Deterministic stand-in for the neural cross-encoder. Records call
    /// count so a test can assert the budget-degrade path SKIPPED scoring.
    struct StubScorer {
        neural: bool,
        calls: AtomicUsize,
        /// Fixed score returned per candidate, in input order.
        scores: Vec<f32>,
    }

    impl PairScorer for StubScorer {
        fn score_pairs(&self, _query: &str, candidates: &[(Memory, f64)]) -> Vec<f32> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            candidates
                .iter()
                .enumerate()
                .map(|(i, _)| self.scores.get(i).copied().unwrap_or(0.0))
                .collect()
        }
        fn scorer_is_neural(&self) -> bool {
            self.neural
        }
    }

    // ---- tri-state budget grammar (mirrors #2577) -------------------------

    #[test]
    fn rerank_budget_tri_state_resolution() {
        // unset ⇒ compiled default.
        assert_eq!(
            resolve_rerank_budget_ms(None),
            super::RERANK_BUDGET_MS_DEFAULT
        );
        // explicit 0 ⇒ disabled sentinel (0), distinct from unset.
        assert_eq!(resolve_rerank_budget_ms(Some("0")), 0);
        // a parseable value wins, whitespace-trimmed.
        assert_eq!(resolve_rerank_budget_ms(Some("1500")), 1500);
        assert_eq!(resolve_rerank_budget_ms(Some("  3000 ")), 3000);
        // unparseable (and a negative, which u64 rejects) ⇒ default + WARN,
        // never a silently-widened (0/disabled) window.
        assert_eq!(
            resolve_rerank_budget_ms(Some("nonsense")),
            super::RERANK_BUDGET_MS_DEFAULT
        );
        assert_eq!(
            resolve_rerank_budget_ms(Some("-5")),
            super::RERANK_BUDGET_MS_DEFAULT
        );
    }

    #[test]
    fn rerank_budget_explicit_zero_disables() {
        let _guard = BUDGET_LOCK.lock().unwrap();
        set_rerank_budget_for_test(Some(0));
        assert!(rerank_budget().is_none(), "explicit 0 disables the budget");
        set_rerank_budget_for_test(Some(2_000));
        assert_eq!(rerank_budget().map(|d| d.as_millis()), Some(2_000));
        set_rerank_budget_for_test(None);
    }

    // ---- estimate ---------------------------------------------------------

    #[test]
    fn rerank_estimate_is_zero_for_empty_and_grows_with_work() {
        assert_eq!(estimate_rerank_forward_ms("q", &[]), 0);
        // WordPiece byte→token proxy: 4 bytes ≈ 1 token, rounded up.
        assert_eq!(est_token_len(""), 0);
        assert_eq!(est_token_len("abcd"), 1);
        assert_eq!(est_token_len("abcde"), 2);

        // A small, short batch estimates well under the 2000 ms default.
        let small: Vec<(Memory, f64)> = (0..5)
            .map(|i| (mem(&format!("t{i}"), "short body"), 0.5))
            .collect();
        assert!(
            estimate_rerank_forward_ms("query", &small) < 2_000,
            "a small short-content batch must not trip the default budget"
        );

        // A full pool of long content estimates far higher (the tail-cutter
        // target): 20 pairs × a document that truncates at max_seq.
        let long_doc = "x".repeat(4_000);
        let big: Vec<(Memory, f64)> = (0..RERANK_POOL_MAX + 10)
            .map(|i| (mem(&format!("t{i}"), &long_doc), 0.5))
            .collect();
        let est = estimate_rerank_forward_ms("query", &big);
        assert!(
            est > estimate_rerank_forward_ms("query", &small),
            "more/longer candidates estimate a higher forward cost"
        );
        assert!(est > 0);
        // Coefficient is a real, non-zero named const (calibratable knob).
        assert!(RERANK_FORWARD_NANOS_PER_PAIR_TOKEN > 0);
    }

    #[test]
    fn rerank_degrade_orders_by_hybrid_score_descending() {
        let out = degrade_to_hybrid_ordering(vec![
            (mem("a", "aa"), 0.1),
            (mem("b", "bb"), 0.9),
            (mem("c", "cc"), 0.5),
        ]);
        let scores: Vec<f64> = out.iter().map(|(_, s)| *s).collect();
        assert_eq!(scores, vec![0.9, 0.5, 0.1], "pre-rerank hybrid order desc");
    }

    // ---- end-to-end via the seam -----------------------------------------

    #[test]
    fn rerank_neural_stub_over_budget_degrades_to_hybrid_and_skips_forward() {
        let _guard = BUDGET_LOCK.lock().unwrap();
        let stub = Arc::new(StubScorer {
            neural: true,
            calls: AtomicUsize::new(0),
            // ce scores that WOULD reorder if applied (a beats b).
            scores: vec![1.0, 0.0],
        });
        let br = BatchedReranker::with_scorer(
            stub.clone() as Arc<dyn PairScorer>,
            RerankerScoreFloor::Off,
        );

        let before = crate::metrics::registry()
            .rerank_budget_degraded_total
            .get();
        set_rerank_budget_for_test(Some(1)); // 1 ms ⇒ any real batch is over budget
        let out = br.rerank(
            "query",
            vec![(mem("a", "aaaa"), 0.1), (mem("b", "bbbb"), 0.9)],
        );
        set_rerank_budget_for_test(None);

        // DEGRADE: pre-rerank hybrid ordering by ORIGINAL score, no ce blend.
        assert_eq!(out.len(), 2);
        assert_eq!(
            out[0].0.title, "b",
            "highest original score leads on degrade"
        );
        assert!(
            (out[0].1 - 0.9).abs() < 1e-9,
            "original score preserved, not blended"
        );
        assert!((out[1].1 - 0.1).abs() < 1e-9);
        assert_eq!(
            stub.calls.load(Ordering::Relaxed),
            0,
            "the neural forward MUST NOT run when pre-flight admission degrades"
        );
        assert!(
            crate::metrics::registry()
                .rerank_budget_degraded_total
                .get()
                > before,
            "a degrade increments the observability counter"
        );
    }

    #[test]
    fn rerank_neural_stub_within_budget_applies_forward_blend() {
        let _guard = BUDGET_LOCK.lock().unwrap();
        let stub = Arc::new(StubScorer {
            neural: true,
            calls: AtomicUsize::new(0),
            scores: vec![1.0, 0.0],
        });
        let br = BatchedReranker::with_scorer(
            stub.clone() as Arc<dyn PairScorer>,
            RerankerScoreFloor::Off,
        );

        set_rerank_budget_for_test(Some(10_000_000)); // huge ⇒ always admitted
        let out = br.rerank(
            "query",
            vec![(mem("a", "aaaa"), 0.1), (mem("b", "bbbb"), 0.9)],
        );
        set_rerank_budget_for_test(None);

        assert_eq!(stub.calls.load(Ordering::Relaxed), 1, "neural forward ran");
        // Blend applied: a = 0.6*0.1 + 0.4*1.0 = 0.46; b = 0.6*0.9 + 0.4*0.0 = 0.54.
        // Output is the blended score, not the original — proving the ce path ran.
        let by_title = |t: &str| {
            out.iter()
                .find(|(m, _)| m.title == t)
                .map(|(_, s)| *s)
                .unwrap()
        };
        assert!(
            (by_title("a") - 0.46).abs() < 1e-9,
            "a carries the blended ce score"
        );
        assert!(
            (by_title("b") - 0.54).abs() < 1e-9,
            "b carries the blended ce score"
        );
    }

    #[test]
    fn rerank_lexical_scorer_is_never_budget_gated() {
        let _guard = BUDGET_LOCK.lock().unwrap();
        let stub = Arc::new(StubScorer {
            neural: false, // lexical — CPU-trivial, never gated
            calls: AtomicUsize::new(0),
            scores: vec![0.0, 0.0],
        });
        let br = BatchedReranker::with_scorer(
            stub.clone() as Arc<dyn PairScorer>,
            RerankerScoreFloor::Off,
        );

        set_rerank_budget_for_test(Some(1)); // would degrade a neural scorer
        let out = br.rerank(
            "query",
            vec![(mem("a", "aaaa"), 0.1), (mem("b", "bbbb"), 0.9)],
        );
        set_rerank_budget_for_test(None);

        assert_eq!(out.len(), 2);
        assert_eq!(
            stub.calls.load(Ordering::Relaxed),
            1,
            "a non-neural scorer is never gated, so scoring still runs under a 1 ms budget"
        );
    }

    #[test]
    fn rerank_budget_degrade_still_applies_score_floor() {
        // Data-integrity invariant (#2608): a degrade must NOT silently return
        // rows the operator configured AI_MEMORY_RERANK_SCORE_FLOOR to drop.
        let _guard = BUDGET_LOCK.lock().unwrap();
        let stub = Arc::new(StubScorer {
            neural: true,
            calls: AtomicUsize::new(0),
            scores: vec![0.0, 0.0, 0.0],
        });
        // Absolute floor at 0.4: on the pre-rerank hybrid scale the two
        // sub-0.4 rows are dropped (the top row is always preserved).
        let br = BatchedReranker::with_scorer(
            stub.clone() as Arc<dyn PairScorer>,
            RerankerScoreFloor::Absolute(0.4),
        );

        set_rerank_budget_for_test(Some(1));
        let out = br.rerank(
            "query",
            vec![
                (mem("top", "aaaa"), 0.9),
                (mem("mid", "bbbb"), 0.3),
                (mem("low", "cccc"), 0.1),
            ],
        );
        set_rerank_budget_for_test(None);

        assert_eq!(
            stub.calls.load(Ordering::Relaxed),
            0,
            "forward skipped on degrade"
        );
        // The floor still fired on the degraded (pre-rerank) scores: the two
        // rows below 0.4 are dropped, the top row survives.
        assert_eq!(out.len(), 1, "score floor applies on the degrade path");
        assert_eq!(out[0].0.title, "top");
    }
}

#[cfg(test)]
mod session_recall_tracker_tests {
    use super::{
        DEFAULT_MAX_TRACKED_SESSIONS, DEFAULT_SESSION_TTL, MAX_SESSION_ID_BYTES,
        SessionRecallTracker,
    };
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn session_tracker_defaults_match_named_constants() {
        let tracker = SessionRecallTracker::new();
        assert_eq!(tracker.max_sessions(), DEFAULT_MAX_TRACKED_SESSIONS);
        assert_eq!(tracker.ttl(), DEFAULT_SESSION_TTL);
    }

    #[test]
    fn session_tracker_lru_eviction_and_touch_order() {
        let tracker = SessionRecallTracker::with_limits(3, Duration::from_secs(60));
        let t0 = Instant::now();

        tracker.record_at("s1", ["m1".to_string()], t0);
        tracker.record_at("s2", ["m2".to_string()], t0 + Duration::from_secs(1));
        tracker.record_at("s3", ["m3".to_string()], t0 + Duration::from_secs(2));
        assert_eq!(tracker.session_count_at(t0 + Duration::from_secs(2)), 3);

        // Touch s1 via `with_recent_ids_at` so s2 becomes the LRU victim.
        let hit_s1 = tracker.with_recent_ids_at("s1", t0 + Duration::from_secs(3), |is_recent| {
            is_recent("m1")
        });
        assert!(hit_s1, "s1 must hit before eviction");

        // Inserting s4 evicts s2 (LRU), keeping s1, s3, s4.
        tracker.record_at("s4", ["m4".to_string()], t0 + Duration::from_secs(4));
        assert_eq!(tracker.session_count_at(t0 + Duration::from_secs(4)), 3);
        assert!(
            tracker
                .recent_ids_at("s2", t0 + Duration::from_secs(4))
                .is_empty(),
            "s2 (LRU) must be evicted"
        );
        assert!(
            tracker
                .recent_ids_at("s1", t0 + Duration::from_secs(5))
                .contains("m1"),
            "s1 was touched and must survive eviction"
        );

        // Touch s3 via `recent_ids_at`; now order is [s3, s1, s4] so s4 is LRU.
        assert!(
            tracker
                .recent_ids_at("s3", t0 + Duration::from_secs(6))
                .contains("m3")
        );
        // Updating an existing session via `record_at` moves it to MRU without evicting.
        tracker.record_at("s4", ["m4b".to_string()], t0 + Duration::from_secs(7));
        assert_eq!(tracker.session_count_at(t0 + Duration::from_secs(7)), 3);
        // Now order is [s4, s3, s1], so inserting s5 evicts s1.
        tracker.record_at("s5", ["m5".to_string()], t0 + Duration::from_secs(8));
        assert_eq!(tracker.session_count_at(t0 + Duration::from_secs(8)), 3);
        assert!(
            tracker
                .recent_ids_at("s1", t0 + Duration::from_secs(8))
                .is_empty(),
            "s1 (now LRU) must be evicted when s5 is inserted"
        );
        let s4_ids = tracker.recent_ids_at("s4", t0 + Duration::from_secs(8));
        assert!(s4_ids.contains("m4") && s4_ids.contains("m4b"));
        assert!(
            tracker
                .recent_ids_at("s3", t0 + Duration::from_secs(8))
                .contains("m3")
        );
        assert!(
            tracker
                .recent_ids_at("s5", t0 + Duration::from_secs(8))
                .contains("m5")
        );
        assert!(
            tracker.slot_vec_len() <= 3,
            "reused arena slots must never exceed cap, got {}",
            tracker.slot_vec_len()
        );
    }

    #[test]
    fn session_tracker_ttl_expiration_deterministic() {
        let ttl = Duration::from_secs(60);
        let tracker = SessionRecallTracker::with_limits(4, ttl);
        let t0 = Instant::now();

        tracker.record_at("s1", ["old-1".to_string()], t0);
        tracker.record_at("s2", ["old-2".to_string()], t0 + Duration::from_secs(30));

        // Just before s1's TTL boundary: both are live.
        assert_eq!(tracker.session_count_at(t0 + Duration::from_secs(59)), 2);

        // At exact TTL boundary (t0 + 60s): s1 is expired, s2 is still live.
        let s1_hit = tracker.with_recent_ids_at("s1", t0 + ttl, |is_recent| is_recent("old-1"));
        assert!(!s1_hit, "s1 must expire at exact TTL boundary");
        assert!(
            tracker.recent_ids_at("s2", t0 + ttl).contains("old-2"),
            "s2 must remain live and refresh its TTL on touch"
        );
        assert_eq!(tracker.session_count_at(t0 + ttl), 1);

        // Because s2 was touched at t0 + 60s, it stays live at t0 + 119s and expires at t0 + 120s.
        assert_eq!(tracker.session_count_at(t0 + Duration::from_secs(119)), 1);
        assert_eq!(tracker.session_count_at(t0 + Duration::from_secs(120)), 0);
        assert!(
            tracker
                .recent_ids_at("s2", t0 + Duration::from_secs(120))
                .is_empty()
        );

        // Expired entries are purged before evicting live entries at capacity.
        let cap_tracker = SessionRecallTracker::with_limits(2, ttl);
        cap_tracker.record_at("a", ["ma".to_string()], t0);
        cap_tracker.record_at("b", ["mb".to_string()], t0 + Duration::from_secs(10));
        // At t0 + 65s, `a` is expired while `b` (age 55s) is live.
        cap_tracker.record_at("c", ["mc".to_string()], t0 + Duration::from_secs(65));
        assert_eq!(
            cap_tracker.session_count_at(t0 + Duration::from_secs(65)),
            2
        );
        assert!(
            cap_tracker
                .recent_ids_at("a", t0 + Duration::from_secs(65))
                .is_empty()
        );
        assert!(
            cap_tracker
                .recent_ids_at("b", t0 + Duration::from_secs(65))
                .contains("mb")
        );
        assert!(
            cap_tracker
                .recent_ids_at("c", t0 + Duration::from_secs(65))
                .contains("mc")
        );

        // Re-recording into an expired session resets its stale ring.
        cap_tracker.record_at("b", ["fresh-b".to_string()], t0 + Duration::from_secs(200));
        let b_ids = cap_tracker.recent_ids_at("b", t0 + Duration::from_secs(200));
        assert!(!b_ids.contains("mb"), "stale ids must not survive expiry");
        assert!(b_ids.contains("fresh-b"));
    }

    #[test]
    fn session_tracker_degenerate_inputs_and_poison_recovery() {
        let t0 = Instant::now();

        // 0 capacity: clean no-op, no panic.
        let zero_cap = SessionRecallTracker::with_limits(0, Duration::from_secs(60));
        zero_cap.record_at("s1", ["m1".to_string()], t0);
        assert_eq!(zero_cap.session_count_at(t0), 0);
        assert!(zero_cap.recent_ids_at("s1", t0).is_empty());
        assert!(!zero_cap.with_recent_ids_at("s1", t0, |is_recent| is_recent("m1")));

        // 0 TTL: clean no-op, no panic.
        let zero_ttl = SessionRecallTracker::with_limits(16, Duration::ZERO);
        zero_ttl.record_at("s1", ["m1".to_string()], t0);
        assert_eq!(zero_ttl.session_count_at(t0), 0);
        assert!(zero_ttl.recent_ids_at("s1", t0).is_empty());

        // Empty session_id and empty id batches do not allocate slots or evict live entries.
        let single_cap = SessionRecallTracker::with_limits(1, Duration::from_secs(60));
        single_cap.record_at("", ["m0".to_string()], t0);
        assert_eq!(single_cap.session_count_at(t0), 0);
        assert!(single_cap.recent_ids_at("", t0).is_empty());
        assert!(!single_cap.with_recent_ids_at("", t0, |is_recent| is_recent("m0")));

        single_cap.record_at("ghost", std::iter::empty::<String>(), t0);
        assert_eq!(single_cap.session_count_at(t0), 0);

        // Single-slot cap (`head == tail`): insert, touch, then evict cleanly.
        single_cap.record_at("only", ["m1".to_string()], t0);
        single_cap.record_at("ghost-2", std::iter::empty::<String>(), t0);
        assert!(single_cap.recent_ids_at("only", t0).contains("m1"));
        single_cap.record_at("next", ["m2".to_string()], t0 + Duration::from_secs(1));
        assert_eq!(single_cap.session_count_at(t0 + Duration::from_secs(1)), 1);
        assert_eq!(single_cap.slot_vec_len(), 1);
        assert!(
            single_cap
                .recent_ids_at("only", t0 + Duration::from_secs(1))
                .is_empty()
        );
        assert!(
            single_cap
                .recent_ids_at("next", t0 + Duration::from_secs(1))
                .contains("m2")
        );

        // Poisoned mutex stays infallible (no unwrap/panic).
        let poisoned = Arc::new(SessionRecallTracker::with_limits(
            4,
            Duration::from_secs(60),
        ));
        poisoned.record("victim", ["m1".to_string()]);
        let poisoned_clone = Arc::clone(&poisoned);
        let handle = thread::spawn(move || {
            poisoned_clone.with_recent_ids("victim", |_| {
                panic!("intentional poison test panic");
            });
        });
        assert!(handle.join().is_err());
        assert_eq!(poisoned.session_count(), 0);
        assert!(poisoned.recent_ids("victim").is_empty());
        assert!(!poisoned.with_recent_ids("victim", |is_recent| is_recent("m1")));
        poisoned.record("after-poison", ["m2".to_string()]);
    }

    #[test]
    fn session_tracker_concurrent_multithread_bounded() {
        const CAP: usize = 64;
        const THREADS: usize = 8;
        const OPS_PER_THREAD: usize = 1_000;

        let tracker = Arc::new(SessionRecallTracker::with_limits(
            CAP,
            Duration::from_secs(60),
        ));
        let mut handles = Vec::with_capacity(THREADS);
        for tid in 0..THREADS {
            let t = Arc::clone(&tracker);
            handles.push(thread::spawn(move || {
                for step in 0..OPS_PER_THREAD {
                    let sid = format!("t{tid}-s{}", step % 256);
                    t.record(&sid, [format!("m-{tid}-{step}")]);
                    let _ =
                        t.with_recent_ids(&sid, |is_recent| is_recent(&format!("m-{tid}-{step}")));
                    if step % 16 == 0 {
                        let _ = t.recent_ids(&sid);
                        assert!(
                            t.session_count() <= CAP,
                            "concurrent session_count exceeded cap {CAP}"
                        );
                    }
                }
            }));
        }
        for handle in handles {
            assert!(handle.join().is_ok(), "worker thread must not panic");
        }
        assert!(tracker.session_count() <= CAP);
        assert!(
            tracker.slot_vec_len() <= CAP,
            "backing arena must remain bounded at {CAP}, got {}",
            tracker.slot_vec_len()
        );
    }

    #[test]
    fn session_tracker_100k_ephemeral_sessions_stress_bounded() {
        let tracker = SessionRecallTracker::new();
        let t0 = Instant::now();
        for i in 0..100_000_usize {
            tracker.record_at(
                &format!("ephemeral-{i}"),
                [format!("mem-a-{i}"), format!("mem-b-{i}")],
                t0,
            );
        }
        assert_eq!(
            tracker.session_count_at(t0),
            DEFAULT_MAX_TRACKED_SESSIONS,
            "session tracker must stay bounded at DEFAULT_MAX_TRACKED_SESSIONS under 100K ephemeral sessions"
        );
        assert_eq!(
            tracker.slot_vec_len(),
            DEFAULT_MAX_TRACKED_SESSIONS,
            "backing slot arena must stay bounded at DEFAULT_MAX_TRACKED_SESSIONS"
        );
        assert!(
            tracker.recent_ids_at("ephemeral-0", t0).is_empty(),
            "oldest ephemeral session must have been evicted"
        );
        let newest = tracker.recent_ids_at("ephemeral-99999", t0);
        assert!(newest.contains("mem-a-99999") && newest.contains("mem-b-99999"));
    }

    #[test]
    fn session_tracker_rejects_oversize_session_id_and_accepts_max_boundary() {
        let t0 = Instant::now();
        let oversize_plus_one = "a".repeat(MAX_SESSION_ID_BYTES + 1);
        let one_mib = "x".repeat(1024 * 1024);
        let exact_max = "b".repeat(MAX_SESSION_ID_BYTES);

        // Empty tracker: oversize session_ids allocate nothing and remain untracked.
        let empty = SessionRecallTracker::with_limits(4, Duration::from_secs(60));
        empty.record_at(&oversize_plus_one, ["m-bad".to_string()], t0);
        empty.record_at(&one_mib, ["m-huge".to_string()], t0);
        assert_eq!(empty.session_count_at(t0), 0);
        assert_eq!(empty.slot_vec_len(), 0);
        assert!(empty.recent_ids_at(&oversize_plus_one, t0).is_empty());
        assert!(empty.recent_ids_at(&one_mib, t0).is_empty());
        assert!(!empty.with_recent_ids_at(&oversize_plus_one, t0, |f| f("m-bad")));
        assert!(!empty.with_recent_ids_at(&one_mib, t0, |f| f("m-huge")));

        // Full 1-slot tracker: oversize session_ids must not evict an existing valid session.
        let single = SessionRecallTracker::with_limits(1, Duration::from_secs(60));
        single.record_at("valid-session", ["m-valid".to_string()], t0);
        single.record_at(&oversize_plus_one, ["m-bad".to_string()], t0);
        single.record_at(&one_mib, ["m-huge".to_string()], t0);
        assert_eq!(single.session_count_at(t0), 1);
        assert!(
            single
                .recent_ids_at("valid-session", t0)
                .contains("m-valid")
        );
        assert!(single.recent_ids_at(&oversize_plus_one, t0).is_empty());
        assert!(single.recent_ids_at(&one_mib, t0).is_empty());

        // Exact boundary (`len == MAX_SESSION_ID_BYTES`) is accepted and tracked normally.
        empty.record_at(&exact_max, ["m-max".to_string()], t0);
        assert_eq!(empty.session_count_at(t0), 1);
        assert!(empty.recent_ids_at(&exact_max, t0).contains("m-max"));
        assert!(empty.with_recent_ids_at(&exact_max, t0, |f| f("m-max")));
    }

    #[test]
    fn session_tracker_out_of_order_instant_preserves_tail_monotonicity_and_expiry() {
        let tracker = SessionRecallTracker::with_limits(4, Duration::from_secs(60));
        let t0 = Instant::now();

        tracker.record_at("s-old", ["m-old".to_string()], t0);
        tracker.record_at("s-mid", ["m-mid".to_string()], t0 + Duration::from_secs(10));
        // Synthetic out-of-order insert earlier than current `head` (`t0 + 10s`).
        tracker.record_at(
            "s-retro",
            ["m-retro".to_string()],
            t0 + Duration::from_secs(5),
        );
        // Synthetic out-of-order touch earlier than `s-mid`'s own `last_touched`.
        let mid_ids = tracker.recent_ids_at("s-mid", t0 + Duration::from_secs(2));
        assert!(mid_ids.contains("m-mid"));
        assert!(
            tracker.is_head_to_tail_monotonic(),
            "head-to-tail last_touched monotonicity must hold even under out-of-order timestamps"
        );

        // At `t0 + 60s`, `s-old` (last_touched = t0) expires cleanly from the tail while
        // `s-mid` and `s-retro` (clamped at `t0 + 10s`) remain live.
        let t_expire_old = t0 + Duration::from_secs(60);
        assert_eq!(tracker.session_count_at(t_expire_old), 2);
        assert!(tracker.recent_ids_at("s-old", t_expire_old).is_empty());
        assert!(
            tracker
                .recent_ids_at("s-mid", t_expire_old)
                .contains("m-mid")
        );
        assert!(
            tracker
                .recent_ids_at("s-retro", t_expire_old)
                .contains("m-retro")
        );
        assert!(tracker.is_head_to_tail_monotonic());

        // Advancing 60s past the `t_expire_old` touches expires every remaining slot cleanly.
        let t_expire_all = t_expire_old + Duration::from_secs(60);
        assert_eq!(tracker.session_count_at(t_expire_all), 0);
        assert!(tracker.is_head_to_tail_monotonic());

        // Concurrent lock-contention stress with real `Instant::now()` sampled inside the lock.
        let concurrent = Arc::new(SessionRecallTracker::with_limits(
            16,
            Duration::from_secs(60),
        ));
        let mut handles = Vec::new();
        for tid in 0..8 {
            let t = Arc::clone(&concurrent);
            handles.push(thread::spawn(move || {
                for step in 0..500 {
                    let sid = format!("race-{tid}-{}", step % 32);
                    t.record(&sid, [format!("m-{tid}-{step}")]);
                    let _ = t.with_recent_ids(&sid, |f| f("m-0-0"));
                    if step % 10 == 0 {
                        let _ = t.recent_ids(&sid);
                        let _ = t.session_count();
                    }
                }
            }));
        }
        for handle in handles {
            assert!(handle.join().is_ok(), "worker thread must not panic");
        }
        assert!(
            concurrent.is_head_to_tail_monotonic(),
            "concurrent lock contention must preserve head-to-tail timestamp monotonicity"
        );
    }
}
