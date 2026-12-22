// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L1 per-session bounded LRU + TTL recall tracker lifted from `crate::reranker`
//! (#518 / #1091 / #10749) so `runtime_context` (L1) carries zero upward
//! dependency on `reranker` (L2). Re-exported verbatim by `crate::reranker`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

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
/// The tracker is consulted by `reranker::apply_session_recency_boost` after
/// the rerank stage of `handle_recall` (MCP) and `recall_response` (HTTP).
///
/// Both the number of tracked sessions (`max_sessions`, defaulting to
/// [`DEFAULT_MAX_TRACKED_SESSIONS`]) and idle session lifetime (`ttl`,
/// defaulting to [`DEFAULT_SESSION_TTL`]) are hard-bounded with O(1)
/// LRU + TTL eviction so ephemeral agent sessions cannot leak daemon RSS.
/// Session identifiers longer than [`MAX_SESSION_ID_BYTES`] (or empty) are
/// rejected as untracked no-ops in O(1) before locking, and accepted keys are
/// stored as fixed 32-byte SHA-256 digests computed outside the lock.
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
    /// and [`DEFAULT_SESSION_TTL`].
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

    /// v0.7.0 #1091 — allocation-free per-id membership lookup against
    /// the per-session ring.
    pub fn with_recent_ids<R>(
        &self,
        session_id: &str,
        f: impl FnOnce(&dyn Fn(&str) -> bool) -> R,
    ) -> R {
        self.with_recent_ids_with_clock(session_id, Instant::now, f)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    #[doc(hidden)]
    pub fn with_recent_ids_at<R>(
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

    /// Return the set of recently-accessed memory ids for `session_id`,
    /// or an empty set if the session is unknown, expired, empty, or exceeds
    /// [`MAX_SESSION_ID_BYTES`]. A live hit refreshes the session's LRU
    /// recency and TTL timestamp.
    #[must_use]
    pub fn recent_ids(&self, session_id: &str) -> HashSet<String> {
        self.recent_ids_with_clock(session_id, Instant::now)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    #[doc(hidden)]
    pub fn recent_ids_at(&self, session_id: &str, now: Instant) -> HashSet<String> {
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

    /// Record the ids of memories returned by the just-completed recall into
    /// the per-session ring.
    pub fn record(&self, session_id: &str, ids: impl IntoIterator<Item = String>) {
        self.record_with_clock(session_id, ids, Instant::now);
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    #[doc(hidden)]
    pub fn record_at(
        &self,
        session_id: &str,
        ids: impl IntoIterator<Item = String>,
        now: Instant,
    ) {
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

    /// Diagnostic: number of live (non-expired) tracked sessions.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.session_count_with_clock(Instant::now)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    #[doc(hidden)]
    pub fn session_count_at(&self, now: Instant) -> usize {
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

    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    #[doc(hidden)]
    pub fn slot_vec_len(&self) -> usize {
        self.inner.lock().map_or(0, |g| g.slots.len())
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    #[doc(hidden)]
    pub fn is_head_to_tail_monotonic(&self) -> bool {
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
