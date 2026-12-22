// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! H5 (v0.7.0 round-2) — Ed25519 verify-link replay protection.
//!
//! `POST /api/v1/links/verify` accepts the *same* `(link_id, signature)`
//! pair on every call by construction — Ed25519 signatures are
//! re-verifiable in perpetuity, that's the whole point of the
//! algorithm. The replay window only appears when an operator wires
//! the verify endpoint into a higher-level protocol (proof-of-claim
//! workflow, federation handshake, etc.) where the verify call itself
//! is an authentication primitive: the attacker captures a single
//! successful `verify_link` request and replays it indefinitely.
//!
//! The mitigation is straightforward: every verify request carries a
//! caller-supplied `verification_nonce` (UUID v4 expected — we don't
//! enforce the format, only uniqueness). Hash
//! `(link_id, signature, nonce)` into a 32-byte SHA-256 fingerprint
//! and check against a bounded in-memory LRU. First-time fingerprints
//! get cached and the verify proceeds; repeats produce 409 Conflict.
//!
//! # Memory bound (partitioned — #2032 LM3, 5-agent vote `4d3ea1c5`)
//!
//! The cache is a two-level partitioned structure identical in shape to
//! [`FederationNonceCache`]: an outer `Mutex<HashMap<caller_id, slot>>`
//! where each slot is a per-caller `HashSet` + FIFO `VecDeque` capped at
//! [`VERIFY_REPLAY_CAPACITY_PER_CALLER`] (10 000) fingerprints, and an outer
//! LRU that bounds the number of distinct caller partitions to
//! [`VERIFY_REPLAY_MAX_CALLERS`] (1024), evicting the least-recently-touched
//! caller when a new caller pushes past the ceiling. Worst-case resident
//! memory is ~320 KB/caller × 1024 ≈ 320 MB, the same envelope
//! `FederationNonceCache` already accepts.
//!
//! Pre-#2032 the cache was ONE global 100 000-entry FIFO shared across every
//! caller, so any caller submitting 100 000+ unique fingerprints could evict
//! a *victim's* fingerprint and re-open the victim's replay window (the
//! "eviction-flush attack" this doc used to concede). Partitioning by caller
//! closes that: one caller can now only evict its OWN fingerprints.
//!
//! # Threat model
//!
//! The cache is a defense **within a single daemon process**. Across
//! restarts, the cache is empty — a replay attacker who waits past
//! the restart wins. Cross-process clustering (multiple daemons
//! behind a load balancer) is also out of scope: each replica has its
//! own cache. Either limitation is acceptable because:
//!
//! 1. The verify endpoint is GET-equivalent semantically (no
//!    persistent state changes), and operators wiring it into an
//!    auth flow already need to layer their own freshness checks on
//!    top — the nonce check raises the cost of trivial replay
//!    without claiming to be a complete authentication primitive.
//! 2. A Redis or DB-backed cache would be appropriate for a true
//!    distributed deployment; disk persistence for THIS cache is a
//!    tracked follow-up (deferred — the federation nonce cache's #1255
//!    persistence path is the precedent to mirror).

use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

mod nonce_cache_state;
mod nonce_key;
#[cfg(test)]
mod settle_race_tests;
mod verify_cache;

use nonce_cache_state::{ClaimOrigin, NonceCacheState};

pub(crate) use nonce_key::claim_nonce_sqlite;
pub use nonce_key::{
    FEDERATION_NONCE_MAX_BYTES, NonceClaim, NonceClaimKey, NonceKeyError, check_nonce_len,
};
use verify_cache::REPLAY_LOG_TARGET;
pub use verify_cache::{
    ReplayCache, ReplayDecision, VERIFY_REPLAY_CAPACITY_PER_CALLER, VERIFY_REPLAY_MAX_CALLERS,
};

// ---------------------------------------------------------------------------
// #9192 (C2 + C3) — federation nonce claims: key-lifetime replay protection
// ---------------------------------------------------------------------------
//
// Ruling R (PR #9187 review r1, 3-agent vote 71472661; wire envelope #9234):
// the signed federation nonce carries no time, so the replay window is the
// lifetime of the signing key and an accepted nonce is NEVER forgotten. The
// authoritative record is one row per accepted `(key_fp, nonce_fp)` pair in the
// store's `federation_nonce_claims` table (schema v103). Its PRIMARY KEY is the
// atomic arbiter: ONE `INSERT ... ON CONFLICT DO NOTHING` decides — one row
// inserted means this request claimed the nonce, zero rows means some earlier
// request (on any daemon over the store) already did, and an error means the
// store could not answer. Nothing prunes, deletes or selects-then-inserts.
//
// The claim is at-most-once: a request whose claim committed but whose handler
// then failed (or whose future was dropped) has burned its nonce, and the
// sender must re-sign with a fresh one. That is the safe direction.
//
// [`FederationNonceCache`] is a BOUNDED, per-process cache in front of that
// table and nothing more. Every check calls the store; the cache is filled only
// after the store has answered; eviction drops cache entries, never rows.
//
// Growth (#9192, measured at 100 000 claim rows, PK index included): sqlite
// 162 bytes per row (rowid table plus the PRIMARY KEY index, measured with
// `dbstat`), PostgreSQL 18 235 bytes per row (`pg_total_relation_size`, heap
// plus PK index). One row per accepted signed push AND per signed
// `GET /sync/since` (a catch-up poller at one GET per peer per 30 s adds about
// 2 880 rows per peer per day: about 0.47 MB sqlite, 0.68 MB PostgreSQL).

/// v0.7.0 #922 / #9192 — per-key bound of the in-process CACHE.
///
/// It bounds memory only. A nonce that falls out of the cache is still
/// refused, because every check consults the claims store (Ruling R).
pub const FEDERATION_NONCE_CAPACITY_PER_PEER: usize = 10_000;

/// v0.7.0 #922 / #9192 — number of signing-key slots the CACHE keeps before it
/// drops the least-recently-touched slot. Dropping a slot drops cache entries,
/// never claim rows.
pub const FEDERATION_NONCE_MAX_PEERS: usize = 1024;

/// RAII guard draining `in_flight` on return, cancellation, or panic.
pub(crate) struct InFlightGuard<'a> {
    cache: &'a FederationNonceCache,
    pair: ([u8; 32], [u8; 32]),
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.cache.leave_in_flight(&self.pair);
    }
}

/// #9192 — the bounded per-process cache in front of the nonce claims store.
///
/// A check ALWAYS asks the store (`decision:` always call the store over a
/// cache short-circuit, because a store outage must refuse a cached nonce with
/// 503 too). The cache is filled only after the store answered `Claimed` or
/// `AlreadyClaimed`, under one lock with no `.await` (CONCURRENCY-20), so a
/// dropped future leaves no entry (CONCURRENCY-23 by construction:
/// `decision:` fill-after-answer over a provisional entry plus a drop guard).
/// A cache hit whose store answer is `Claimed` (the store lost the row, e.g.
/// a restored database) is refused as a replay.
#[derive(Debug)]
pub struct FederationNonceCache {
    /// `None` = no cache (store only).
    per_key_cap: Option<NonZeroUsize>,
    state: Mutex<NonceCacheState>,
    peer_evictions: AtomicU64,
}

impl Default for FederationNonceCache {
    fn default() -> Self {
        Self::with_capacity(FEDERATION_NONCE_CAPACITY_PER_PEER)
    }
}

impl FederationNonceCache {
    /// A cache bounded at [`FEDERATION_NONCE_CAPACITY_PER_PEER`] per key.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A cache bounded at `per_key_cap` entries per key; `0` is valid and
    /// means no cache (every check is decided by the store alone).
    #[must_use]
    pub fn with_capacity(per_key_cap: usize) -> Self {
        Self {
            per_key_cap: NonZeroUsize::new(per_key_cap),
            state: Mutex::new(NonceCacheState::default()),
            peer_evictions: AtomicU64::new(0),
        }
    }

    /// Decide `key` through a sqlite connection the caller already holds (the
    /// sqlite federation paths hold the daemon connection). Synchronous: no
    /// `.await` exists between the claim and the cache fill.
    #[must_use]
    pub fn check_with_conn(
        &self,
        conn: &rusqlite::Connection,
        key: &NonceClaimKey,
    ) -> ReplayDecision {
        let guard = self.enter_in_flight(key);
        let answer = claim_nonce_sqlite(conn, key)
            .inspect_err(|e| log_store_unavailable(key, e))
            .ok();
        self.settle_with_flight(key, answer, guard.is_some())
    }

    /// Track an active caller for `key` (`None` when caching is disabled).
    pub(crate) fn enter_in_flight(&self, key: &NonceClaimKey) -> Option<InFlightGuard<'_>> {
        self.per_key_cap?;
        let pair = (*key.key_fp(), *key.nonce_fp());
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .enter(pair);
        Some(InFlightGuard { cache: self, pair })
    }

    /// Release one active caller; when the last caller drains, promote any
    /// still-cached `AlreadyClaimed` entry to `Claimed` for restore defense.
    fn leave_in_flight(&self, pair: &([u8; 32], [u8; 32])) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .leave(pair);
    }

    /// Fold the store's answer (`None` = it could not answer) into a decision
    /// and, only on an answer, the cache.
    pub(crate) fn settle_with_flight(
        &self,
        key: &NonceClaimKey,
        answer: Option<NonceClaim>,
        caller_counted: bool,
    ) -> ReplayDecision {
        let Some(answer) = answer else {
            crate::metrics::inc_federation_nonce_store_unavailable();
            return ReplayDecision::Unavailable;
        };
        let Some(cap) = self.per_key_cap else {
            return match answer {
                NonceClaim::Claimed => ReplayDecision::Fresh,
                NonceClaim::AlreadyClaimed => ReplayDecision::Replay,
            };
        };
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prior = state
            .slots
            .get(key.key_fp())
            .and_then(|slot| slot.seen.get(key.nonce_fp()).copied());
        let decision = match (answer, prior) {
            (NonceClaim::Claimed, None | Some(ClaimOrigin::AlreadyClaimed)) => {
                ReplayDecision::Fresh
            }
            (NonceClaim::Claimed, Some(ClaimOrigin::Claimed)) | (NonceClaim::AlreadyClaimed, _) => {
                ReplayDecision::Replay
            }
        };
        let base_origin = match (answer, prior) {
            (NonceClaim::Claimed, _) | (_, Some(ClaimOrigin::Claimed)) => ClaimOrigin::Claimed,
            (NonceClaim::AlreadyClaimed, _) => ClaimOrigin::AlreadyClaimed,
        };
        let pair = (*key.key_fp(), *key.nonce_fp());
        let origin = if base_origin == ClaimOrigin::AlreadyClaimed
            && !state.has_other_in_flight(&pair, caller_counted)
        {
            ClaimOrigin::Claimed
        } else {
            base_origin
        };
        if prior != Some(origin)
            && state.fill(
                key.key_fp(),
                key.nonce_fp(),
                cap,
                FEDERATION_NONCE_MAX_PEERS,
                origin,
            )
        {
            self.peer_evictions.fetch_add(1, Ordering::Relaxed);
        }
        decision
    }

    /// Whether `key` is in the CACHE (diagnostics and tests; never a decision).
    #[must_use]
    pub fn is_cached(&self, key: &NonceClaimKey) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .slots
            .get(key.key_fp())
            .is_some_and(|slot| slot.seen.contains_key(key.nonce_fp()))
    }

    /// Number of key slots in the cache.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .slots
            .len()
    }

    /// Cached nonces of the key whose fingerprint is `key_fp`.
    #[must_use]
    pub fn len_for_key(&self, key_fp: &[u8; 32]) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .slots
            .get(key_fp)
            .map_or(0, |slot| slot.order.len())
    }

    /// Key slots dropped from the cache since boot (never claim rows).
    #[must_use]
    pub fn peer_evictions_since_boot(&self) -> u64 {
        self.peer_evictions.load(Ordering::Relaxed)
    }

    /// The per-key cache bound (`0` = no cache).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.per_key_cap.map_or(0, NonZeroUsize::get)
    }
}

/// One WARN per claim the store could not decide (no nonce bytes logged).
pub(crate) fn log_store_unavailable(key: &NonceClaimKey, err: &dyn std::fmt::Display) {
    tracing::warn!(
        target: REPLAY_LOG_TARGET,
        peer_id = %key.legacy_peer_id(),
        error = %err,
        "federation.nonce.store_unavailable: the nonce claims store could not answer; \
         refusing with 503 and admitting nothing (#9192)"
    );
}

#[cfg(test)]
mod federation_nonce_cache_tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// Two fixed verifying keys (raw Ed25519 public-key bytes).
    const KEY_A: [u8; 32] = [0xA1; 32];
    /// The peer id the cells claim as.
    const PEER: &str = "ai:peer-9192-unit";

    /// The legacy fingerprint stays byte-identical to the v51 formula.
    #[test]
    fn legacy_fingerprint_matches_the_v51_formula_9192() {
        let mut h = Sha256::new();
        h.update(4_u32.to_be_bytes());
        h.update(b"peer");
        h.update(5_u32.to_be_bytes());
        h.update(b"nonce");
        let want: [u8; 32] = h.finalize().into();
        let k = NonceClaimKey::for_unverified_peer("peer", "nonce").expect("key");
        assert_eq!(k.legacy_fingerprint(), &want);
    }

    /// Item 6 — the nonce bound: exactly MAX bytes is accepted, MAX+1 and an
    /// empty nonce are typed errors.
    #[test]
    fn nonce_length_bound_is_exact_9192() {
        let at = "n".repeat(FEDERATION_NONCE_MAX_BYTES);
        let over = "n".repeat(FEDERATION_NONCE_MAX_BYTES + 1);
        assert!(NonceClaimKey::for_verifying_key(&KEY_A, PEER, &at).is_ok());
        assert_eq!(
            NonceClaimKey::for_verifying_key(&KEY_A, PEER, &over),
            Err(NonceKeyError::NonceTooLong {
                len: FEDERATION_NONCE_MAX_BYTES + 1
            })
        );
        assert_eq!(
            NonceClaimKey::for_unverified_peer(PEER, ""),
            Err(NonceKeyError::NonceEmpty)
        );
        assert_eq!(
            check_nonce_len(&over),
            Err(NonceKeyError::NonceTooLong {
                len: FEDERATION_NONCE_MAX_BYTES + 1
            })
        );
    }
}
