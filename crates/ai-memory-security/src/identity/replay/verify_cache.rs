// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! H5 (v0.7.0 round-2) — Ed25519 verify-link replay protection cache.
//!
//! Private leaf submodule backing `crate::identity::replay::{ReplayCache, ReplayDecision}`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

/// The tracing target of every replay-cache log line in this module.
pub(super) const REPLAY_LOG_TARGET: &str = "ai_memory::identity::replay";

/// #2032 LM3 (class-a, 5-agent vote `4d3ea1c5`) — per-CALLER FIFO bound for
/// the replay-protection cache. Mirrors `FEDERATION_NONCE_CAPACITY_PER_PEER`
/// (10 000): each caller partition holds at most this many
/// `(link_id, signature, nonce)` fingerprints before FIFO-evicting its own
/// oldest. Because the cache is now partitioned by caller, an attacker who
/// floods 10 000+ unique fingerprints only exhausts THEIR OWN slot — they can
/// no longer flush a victim's fingerprint (the pre-#2032 single-global-FIFO
/// eviction-flush attack). Was `SEEN_VERIFICATIONS_CAPACITY = 100_000` on the
/// single global cache.
pub const VERIFY_REPLAY_CAPACITY_PER_CALLER: usize = 10_000;

/// #2032 LM3 (class-a, 5-agent vote `4d3ea1c5`) — outer-HashMap LRU bound on
/// the number of distinct caller partitions. Mirrors
/// `FEDERATION_NONCE_MAX_PEERS` (1024): each caller slot costs ~320 KB at
/// full per-caller capacity, so the ceiling caps the worst-case footprint at
/// ~320 KB × 1024 ≈ 320 MB. When a NEW caller pushes past the ceiling the
/// least-recently-touched caller slot is evicted.
pub const VERIFY_REPLAY_MAX_CALLERS: usize = 1024;

/// #2032 LM3 — per-caller replay slot: the same O(1) `HashSet` + FIFO
/// `VecDeque` shape as `KeyNonceSlot`, plus a monotonic `last_touch`
/// stamp so the outer LRU can pick the least-recently-touched caller to
/// evict. The two collections are kept in lockstep: `seen.insert(fp)` ↔
/// `order.push_back(fp)`, `seen.remove(&evicted)` ↔ `order.pop_front()`.
#[derive(Debug, Default)]
struct CallerReplaySlot {
    seen: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
    last_touch: u64,
}

/// #2032 LM3 (class-a, 5-agent vote `4d3ea1c5`) — per-caller partitioned
/// bounded FIFO cache of `(link_id, signature, nonce)` SHA-256 fingerprints,
/// structurally identical to `FederationNonceCache` but keyed on a CALLER
/// partition id instead of a peer id and without the (deferred) disk
/// persistence. Cheap to clone (it's behind an `Arc` in the daemon's
/// `AppState`); the inner mutex serialises every insert/lookup so the cache
/// is safe to share across handler invocations.
///
/// Partitioning by caller is the LM3 hardening: one caller can only evict its
/// OWN fingerprints, so it can no longer flush a victim's fingerprint to
/// re-open the victim's replay window.
#[derive(Debug, Default)]
pub struct ReplayCache {
    inner: Mutex<HashMap<String, CallerReplaySlot>>,
    /// Monotonic touch counter. Advances on every `record_and_check`; each
    /// caller slot stamps its `last_touch` with the value at insert/update
    /// time so the outer LRU can evict the slot with the smallest value.
    touch_counter: AtomicU64,
    /// Cumulative count of per-caller FIFO fingerprint evictions since
    /// process boot. Non-zero values mean SOME caller hit its per-caller
    /// ceiling and dropped its own oldest fingerprints — a paging signal for
    /// verify-flow load, no longer a cross-caller flush signal. Surfaced via
    /// [`Self::evictions_since_boot`].
    evictions: AtomicU64,
    /// Cumulative count of outer-LRU caller-slot evictions since boot.
    /// Non-zero means caller churn hit [`VERIFY_REPLAY_MAX_CALLERS`] and
    /// dropped an older caller's slot. Surfaced via
    /// [`Self::caller_evictions_since_boot`].
    caller_evictions: AtomicU64,
}

impl ReplayCache {
    /// Fresh empty cache at the documented per-caller capacity.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Fingerprint `(link_id, signature, nonce)` within `caller_id`'s
    /// partition and check membership. Returns [`ReplayDecision::Replay`] if
    /// the fingerprint has been seen before for THIS caller — the caller
    /// should reject the request as a replay. Returns [`ReplayDecision::Fresh`]
    /// on the first seen value AND inserts it as a side effect.
    ///
    /// `caller_id` partitions the cache (#2032 LM3): fingerprints are isolated
    /// per caller, so one caller flooding fresh fingerprints can only evict
    /// its OWN slot. The callers pass the HTTP-resolved agent id (or a fresh
    /// `anonymous:req-<uuid8>` — an anonymous partition can only evict
    /// itself). The nonce is still the per-request anti-replay token; the
    /// wire caller is responsible for producing it and for choosing whether
    /// to bypass this check when the request omits it (back-compat mode).
    pub fn record_and_check(
        &self,
        caller_id: &str,
        link_id: &str,
        signature: &[u8],
        nonce: &str,
    ) -> ReplayDecision {
        let fp = Self::fingerprint(link_id, signature, nonce);
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            // A poisoned mutex means a prior insert panicked; we'd
            // rather degrade open (no replay protection) than crash
            // the daemon. Surface via the return enum so the caller
            // can log it.
            Err(p) => p.into_inner(),
        };
        // #2032 LM3 — bound the outer HashMap to VERIFY_REPLAY_MAX_CALLERS.
        // When the incoming caller is a NEW entry AND the map is at the
        // ceiling, evict the least-recently-touched caller (LRU) before
        // inserting. Re-touch of an existing caller is free (no eviction).
        if !guard.contains_key(caller_id)
            && guard.len() >= VERIFY_REPLAY_MAX_CALLERS
            && let Some((evict_id, _)) = guard
                .iter()
                .min_by_key(|(_, s)| s.last_touch)
                .map(|(k, s)| (k.clone(), s.last_touch))
        {
            guard.remove(&evict_id);
            self.caller_evictions.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                target: REPLAY_LOG_TARGET,
                evicted_caller = %evict_id,
                "ReplayCache: at caller ceiling ({}); evicted LRU caller slot to make \
                 room (#2032 LM3). Operator-visible via caller_evictions_since_boot().",
                VERIFY_REPLAY_MAX_CALLERS,
            );
        }
        let touch = self.touch_counter.fetch_add(1, Ordering::Relaxed);
        let slot = guard.entry(caller_id.to_string()).or_default();
        slot.last_touch = touch;
        // O(1) HashSet membership check (per-caller).
        if slot.seen.contains(&fp) {
            return ReplayDecision::Replay;
        }
        if slot.order.len() >= VERIFY_REPLAY_CAPACITY_PER_CALLER {
            // Per-caller FIFO eviction: the caller's oldest fingerprint is
            // dropped to make room. Keep `seen` + `order` in lockstep.
            if let Some(evicted) = slot.order.pop_front() {
                slot.seen.remove(&evicted);
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
        slot.order.push_back(fp);
        slot.seen.insert(fp);
        ReplayDecision::Fresh
    }

    /// Total currently-cached fingerprints across every caller partition.
    /// Useful for tests and for a future metrics exporter.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .map(|g| g.values().map(|s| s.order.len()).sum())
            .unwrap_or(0)
    }

    /// Whether the cache is empty. Trivial helper to satisfy clippy
    /// (`len_zero`) on the few call sites that care.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// #2032 LM3 — distinct caller partitions currently resident.
    #[must_use]
    pub fn caller_count(&self) -> usize {
        self.inner.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// #2032 LM3 — cached fingerprints for one caller partition.
    #[must_use]
    pub fn len_for_caller(&self, caller_id: &str) -> usize {
        self.inner
            .lock()
            .map(|g| g.get(caller_id).map_or(0, |s| s.order.len()))
            .unwrap_or(0)
    }

    /// Cumulative number of per-caller FIFO fingerprint evictions since
    /// process boot. Non-zero values mean SOME caller hit its per-caller
    /// ceiling and dropped its own oldest fingerprints — a verify-flow load
    /// signal (no longer the cross-caller flush signal it was pre-#2032).
    #[must_use]
    pub fn evictions_since_boot(&self) -> u64 {
        self.evictions.load(Ordering::Relaxed)
    }

    /// #2032 LM3 — cumulative number of outer-LRU caller-slot evictions
    /// (a new caller pushed the partition count past
    /// [`VERIFY_REPLAY_MAX_CALLERS`]). Operators page on sustained growth.
    #[must_use]
    pub fn caller_evictions_since_boot(&self) -> u64 {
        self.caller_evictions.load(Ordering::Relaxed)
    }

    /// Compute the 32-byte SHA-256 fingerprint over the three-element
    /// tuple. Public for tests; not exported via `pub mod`. The caller
    /// partition id is NOT part of the fingerprint — it is the outer
    /// HashMap key (so two different callers presenting the same tuple are
    /// both `Fresh`, which is correct: cross-caller identical tuples are
    /// not a replay of one authenticated principal's request).
    fn fingerprint(link_id: &str, signature: &[u8], nonce: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        // Length prefix every component so concatenation is unambiguous
        // — preempts the `("a", "bc")` vs `("ab", "c")` collision class.
        let lid = link_id.as_bytes();
        let sig = signature;
        let non = nonce.as_bytes();
        #[allow(clippy::cast_possible_truncation)]
        hasher.update((lid.len() as u32).to_be_bytes());
        hasher.update(lid);
        #[allow(clippy::cast_possible_truncation)]
        hasher.update((sig.len() as u32).to_be_bytes());
        hasher.update(sig);
        #[allow(clippy::cast_possible_truncation)]
        hasher.update((non.len() as u32).to_be_bytes());
        hasher.update(non);
        hasher.finalize().into()
    }
}

/// Result of [`ReplayCache::record_and_check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayDecision {
    /// First time we've seen this `(link_id, signature, nonce)` tuple
    /// in the current daemon process. The fingerprint was inserted.
    Fresh,
    /// Identical fingerprint has been seen before. Caller must reject.
    Replay,
    /// #9192 (C3) — the durable nonce store could not answer (database
    /// error, lost table, failed commit). Nothing was admitted and nothing
    /// was cached; the caller refuses with 503 `nonce_store_unavailable`
    /// (never with a replay 401, never by admitting the request). Only the
    /// federation nonce paths return it; [`ReplayCache`] never does.
    Unavailable,
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every test threads a caller partition id (#2032 LM3). A single
    // caller reproduces the pre-#2032 single-partition behaviour.
    const C: &str = "caller-a";

    fn fresh_nonce() -> String {
        uuid::Uuid::new_v4().to_string()
    }

    #[test]
    fn first_seen_returns_fresh() {
        let cache = ReplayCache::new();
        let nonce = fresh_nonce();
        let d = cache.record_and_check(C, "link-a", b"sig", &nonce);
        assert_eq!(d, ReplayDecision::Fresh);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.len_for_caller(C), 1);
    }

    #[test]
    fn exact_repeat_returns_replay() {
        let cache = ReplayCache::new();
        let nonce = fresh_nonce();
        assert_eq!(
            cache.record_and_check(C, "link-a", b"sig", &nonce),
            ReplayDecision::Fresh
        );
        assert_eq!(
            cache.record_and_check(C, "link-a", b"sig", &nonce),
            ReplayDecision::Replay
        );
        // Replay doesn't grow the cache.
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn different_nonces_for_same_link_and_sig_are_fresh() {
        // Verifying the SAME link with the SAME signature but a fresh
        // nonce on each call must always succeed — the nonce is a
        // per-request anti-replay token, not a per-link state.
        let cache = ReplayCache::new();
        let nonce_a = fresh_nonce();
        let nonce_b = fresh_nonce();
        assert_eq!(
            cache.record_and_check(C, "link-a", b"sig", &nonce_a),
            ReplayDecision::Fresh
        );
        assert_eq!(
            cache.record_and_check(C, "link-a", b"sig", &nonce_b),
            ReplayDecision::Fresh
        );
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn different_links_with_same_nonce_are_fresh() {
        // A nonce collision across different link_ids is benign —
        // they hash to different fingerprints. (Operators are
        // advised to use UUID v4 nonces; we don't enforce.)
        let cache = ReplayCache::new();
        let shared = fresh_nonce();
        assert_eq!(
            cache.record_and_check(C, "link-a", b"sig", &shared),
            ReplayDecision::Fresh
        );
        assert_eq!(
            cache.record_and_check(C, "link-b", b"sig", &shared),
            ReplayDecision::Fresh
        );
    }

    #[test]
    fn fifo_eviction_at_per_caller_capacity() {
        let cache = ReplayCache::new();
        let first_nonce = fresh_nonce();
        // Fill one caller to its per-caller capacity.
        for i in 0..VERIFY_REPLAY_CAPACITY_PER_CALLER {
            let n = if i == 0 {
                first_nonce.clone()
            } else {
                fresh_nonce()
            };
            assert_eq!(
                cache.record_and_check(C, "link", b"sig", &n),
                ReplayDecision::Fresh
            );
        }
        assert_eq!(cache.len_for_caller(C), VERIFY_REPLAY_CAPACITY_PER_CALLER);
        // One more push evicts the caller's oldest entry (first_nonce).
        let extra = fresh_nonce();
        assert_eq!(
            cache.record_and_check(C, "link", b"sig", &extra),
            ReplayDecision::Fresh
        );
        assert_eq!(cache.len_for_caller(C), VERIFY_REPLAY_CAPACITY_PER_CALLER);
        // The evicted first_nonce is now "unseen" again — replay
        // protection is best-effort, not unbounded.
        assert_eq!(
            cache.record_and_check(C, "link", b"sig", &first_nonce),
            ReplayDecision::Fresh
        );
    }

    #[test]
    fn length_prefixed_fingerprint_avoids_concatenation_collision() {
        // ("ab", "c") and ("a", "bc") would have the same byte
        // concatenation if we didn't length-prefix each field.
        let nonce = fresh_nonce();
        let fp1 = ReplayCache::fingerprint("ab", b"c", &nonce);
        let fp2 = ReplayCache::fingerprint("a", b"bc", &nonce);
        assert_ne!(fp1, fp2);
    }

    #[test]
    fn is_empty_starts_true() {
        let cache = ReplayCache::new();
        assert!(cache.is_empty());
        let nonce = fresh_nonce();
        let _ = cache.record_and_check(C, "a", b"b", &nonce);
        assert!(!cache.is_empty());
    }

    // -----------------------------------------------------------------
    // v0.7.0 #1033 (Agent-5 #4) + #2032 LM3 regression coverage
    // -----------------------------------------------------------------

    #[test]
    fn evictions_counter_starts_at_zero() {
        // Fresh cache reports zero evictions.
        let cache = ReplayCache::new();
        assert_eq!(cache.evictions_since_boot(), 0);
        assert_eq!(cache.caller_evictions_since_boot(), 0);
        // Insert below the ceiling — no eviction.
        for _ in 0..16 {
            let n = fresh_nonce();
            let _ = cache.record_and_check(C, "l", b"s", &n);
        }
        assert_eq!(cache.evictions_since_boot(), 0);
    }

    #[test]
    fn evictions_counter_bumps_on_per_caller_capacity_overflow() {
        // Drive one caller's insertions to per-caller capacity + N and
        // assert the eviction counter sees exactly N bumps. Non-zero
        // values mean SOME caller hit its ceiling and dropped its own
        // oldest fingerprints (a verify-flow load signal). The FIRST
        // eviction happens when `order.len() >= CAPACITY` AND a new
        // fingerprint arrives.
        let cache = ReplayCache::new();
        for _ in 0..VERIFY_REPLAY_CAPACITY_PER_CALLER {
            let n = fresh_nonce();
            assert_eq!(
                cache.record_and_check(C, "l", b"s", &n),
                ReplayDecision::Fresh
            );
        }
        assert_eq!(
            cache.evictions_since_boot(),
            0,
            "no evictions at exactly capacity"
        );
        // One more push: the caller's oldest entry is evicted.
        let n1 = fresh_nonce();
        assert_eq!(
            cache.record_and_check(C, "l", b"s", &n1),
            ReplayDecision::Fresh
        );
        assert_eq!(
            cache.evictions_since_boot(),
            1,
            "exactly one eviction at capacity+1"
        );
        // Another push: another eviction.
        let n2 = fresh_nonce();
        assert_eq!(
            cache.record_and_check(C, "l", b"s", &n2),
            ReplayDecision::Fresh
        );
        assert_eq!(
            cache.evictions_since_boot(),
            2,
            "two evictions at capacity+2"
        );
    }

    #[test]
    fn o1_lookup_under_sustained_load() {
        // Pre-#1033 each `record_and_check` ran an O(N)
        // `VecDeque::iter().any(...)` scan. The HashSet membership
        // replacement is O(1). Pin the algorithmic contract by timing N
        // inserts and asserting the total stays well below a per-insert
        // ceiling that would FAIL if the implementation regressed to O(N).
        let cache = ReplayCache::new();
        let start = std::time::Instant::now();
        for _ in 0..5_000 {
            let n = fresh_nonce();
            let _ = cache.record_and_check(C, "link", b"sig", &n);
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "5000 record_and_check calls MUST complete in <500ms (HashSet lookup). \
             O(N) shape would take seconds; got {elapsed:?}"
        );
    }

    // -----------------------------------------------------------------
    // #2032 LM3 (class-a, 5-agent vote `4d3ea1c5`) — partition hardening.
    // Ported from `FederationNonceCache`'s outer-LRU test + the NEW
    // cross-caller isolation invariant.
    // -----------------------------------------------------------------

    #[test]
    fn outer_lru_evicts_least_recently_touched() {
        // When the caller HashMap hits VERIFY_REPLAY_MAX_CALLERS, a NEW
        // caller's insert evicts the least-recently-touched caller slot
        // (ported from FederationNonceCache::
        // outer_lru_evicts_least_recently_touched_at_ceiling_1038).
        let cache = ReplayCache::new();
        // Fill to exactly the caller ceiling.
        for i in 0..VERIFY_REPLAY_MAX_CALLERS {
            let n = fresh_nonce();
            let _ = cache.record_and_check(&format!("caller-{i}"), "l", b"s", &n);
        }
        assert_eq!(cache.caller_count(), VERIFY_REPLAY_MAX_CALLERS);
        assert_eq!(cache.caller_evictions_since_boot(), 0);
        // Touch caller-0 to make it most-recently-touched; caller-1 is
        // now the LRU candidate.
        let touch_nonce = fresh_nonce();
        let _ = cache.record_and_check("caller-0", "l", b"s", &touch_nonce);
        // Push a NEW caller past the ceiling — caller-1 (LRU) is evicted.
        let new_caller_nonce = fresh_nonce();
        assert_eq!(
            cache.record_and_check("caller-new", "l", b"s", &new_caller_nonce),
            ReplayDecision::Fresh
        );
        assert_eq!(
            cache.caller_count(),
            VERIFY_REPLAY_MAX_CALLERS,
            "#2032 LM3: at ceiling the outer HashMap must stay at VERIFY_REPLAY_MAX_CALLERS"
        );
        assert_eq!(
            cache.caller_evictions_since_boot(),
            1,
            "#2032 LM3: exactly one caller-slot eviction must have fired"
        );
        // caller-1 (LRU) is gone; caller-0 (recently touched) survives.
        assert_eq!(cache.len_for_caller("caller-1"), 0);
        assert!(cache.len_for_caller("caller-0") > 0);
    }

    #[test]
    fn one_caller_cannot_evict_anothers_fingerprint() {
        // The core LM3 invariant. Caller-B records a fingerprint; caller-A
        // then floods PAST its own per-caller capacity. Because the cache
        // is partitioned by caller, caller-A's flood evicts only caller-A's
        // OWN fingerprints — caller-B's earlier fingerprint is untouched and
        // still returns Replay on re-presentation. Pre-#2032 (one global
        // FIFO) caller-A's flood would have evicted caller-B's fingerprint,
        // re-opening caller-B's replay window (the eviction-flush attack).
        let cache = ReplayCache::new();
        let victim_nonce = fresh_nonce();

        // Caller-B's victim fingerprint.
        assert_eq!(
            cache.record_and_check("caller-b", "link-victim", b"sig", &victim_nonce),
            ReplayDecision::Fresh
        );

        // Caller-A floods to per-caller capacity + 1 (one FIFO eviction
        // WITHIN caller-A's own slot).
        for _ in 0..=VERIFY_REPLAY_CAPACITY_PER_CALLER {
            let n = fresh_nonce();
            assert_eq!(
                cache.record_and_check("caller-a", "link-flood", b"sig", &n),
                ReplayDecision::Fresh
            );
        }
        // Caller-A DID evict — but only its own oldest fingerprint.
        assert!(
            cache.evictions_since_boot() >= 1,
            "caller-a's flood must have evicted (its OWN) fingerprints"
        );
        assert_eq!(
            cache.len_for_caller("caller-b"),
            1,
            "#2032 LM3: caller-b's partition is untouched by caller-a's flood"
        );

        // Caller-B re-presents its original tuple → STILL a Replay.
        assert_eq!(
            cache.record_and_check("caller-b", "link-victim", b"sig", &victim_nonce),
            ReplayDecision::Replay,
            "#2032 LM3: one caller MUST NOT be able to evict another caller's fingerprint"
        );
    }
}
