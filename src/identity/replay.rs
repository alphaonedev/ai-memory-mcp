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
struct InFlightGuard<'a> {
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

    /// Decide `key` through the SAL store (the PostgreSQL federation paths).
    /// Cancel-safe: the cache is touched only after the store answered.
    #[cfg(feature = "sal")]
    pub async fn check_store(
        &self,
        store: &dyn crate::store::MemoryStore,
        key: &NonceClaimKey,
    ) -> ReplayDecision {
        let guard = self.enter_in_flight(key);
        let answer = store
            .federation_nonce_claim(key)
            .await
            .inspect_err(|e| log_store_unavailable(key, e))
            .ok();
        self.settle_with_flight(key, answer, guard.is_some())
    }

    /// Track an active caller for `key` (`None` when caching is disabled).
    fn enter_in_flight(&self, key: &NonceClaimKey) -> Option<InFlightGuard<'_>> {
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
    fn settle_with_flight(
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
fn log_store_unavailable(key: &NonceClaimKey, err: &dyn std::fmt::Display) {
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

    /// Seed of every nonce these unit cells mint (#9192 item 9).
    const UNIT_SEED: &str = "nonce-9192-unit";
    /// The cache bounds every invariant cell runs over (#9192 test a).
    const CAPS: [usize; 4] = [0, 1, 3, FEDERATION_NONCE_CAPACITY_PER_PEER];
    /// Two fixed verifying keys (raw Ed25519 public-key bytes).
    const KEY_A: [u8; 32] = [0xA1; 32];
    const KEY_B: [u8; 32] = [0xB2; 32];
    /// The peer id the cells claim as.
    const PEER: &str = "ai:peer-9192-unit";
    /// The claims table (schema v103).
    const CLAIMS_TABLE: &str = "federation_nonce_claims";
    /// Racing claimants of one nonce (#9192 test d).
    const RACERS: usize = 8;
    /// The 100K-claim cell's size and wall-clock ceiling (#9192 test k). The
    /// claims share one transaction, so the ceiling bounds the algorithm, not
    /// the host disk's commit latency.
    const BULK_CLAIMS: u64 = 100_000;
    const BULK_CEILING: std::time::Duration = std::time::Duration::from_secs(300);
    /// Growth ratchet: bytes per claim row, PRIMARY KEY index included.
    const BYTES_PER_ROW_CEILING: u64 = 256;

    /// Deterministic nonce `i` of `seed` (#9192 item 9).
    fn test_nonce(seed: &str, i: u64) -> String {
        format!("{seed}-{i:016x}")
    }

    fn key(verifying_key: &[u8; 32], i: u64) -> NonceClaimKey {
        NonceClaimKey::for_verifying_key(verifying_key, PEER, &test_nonce(UNIT_SEED, i))
            .expect("claim key")
    }

    /// The `i`-th of many distinct verifying keys.
    fn nth_key(i: u64) -> [u8; 32] {
        let mut k = [0_u8; 32];
        k[..8].copy_from_slice(&i.to_be_bytes());
        k
    }

    fn scratch() -> tempfile::TempDir {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs");
        std::fs::create_dir_all(&root).expect("scratch root");
        tempfile::Builder::new()
            .prefix("nonce-9192-unit-")
            .tempdir_in(&root)
            .expect("scratch dir")
    }

    /// A migrated database file and one connection on it.
    fn store_conn(dir: &tempfile::TempDir) -> (std::path::PathBuf, rusqlite::Connection) {
        let path = dir.path().join("ai-memory.db");
        let conn = crate::db::open(&path).expect("db::open");
        (path, conn)
    }

    fn rows(conn: &rusqlite::Connection) -> i64 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {CLAIMS_TABLE}"), [], |r| {
            r.get(0)
        })
        .expect("count claims")
    }

    fn as_u64(n: usize) -> u64 {
        u64::try_from(n).expect("usize fits u64")
    }

    /// (a) + (b) — for every cache bound (0 included): cap+1 accepted nonces,
    /// then nonce 0 is a replay; again after a restart (a fresh cache over the
    /// same store) and after more keys than [`FEDERATION_NONCE_MAX_PEERS`].
    #[test]
    fn accepted_nonce_is_refused_for_every_cap_restart_and_peer_count_9192() {
        for cap in CAPS {
            let dir = scratch();
            let (_path, conn) = store_conn(&dir);
            let cache = FederationNonceCache::with_capacity(cap);
            assert_eq!(cache.capacity(), cap, "cap {cap}: the bound is honoured");
            let accepted = as_u64(cap) + 1;
            for i in 0..accepted {
                assert_eq!(
                    cache.check_with_conn(&conn, &key(&KEY_A, i)),
                    ReplayDecision::Fresh,
                    "cap {cap}: nonce {i} is fresh"
                );
            }
            assert!(
                cache.len_for_key(key(&KEY_A, 0).key_fp()) <= cap,
                "cap {cap}: the cache stays bounded"
            );
            assert_eq!(
                cache.check_with_conn(&conn, &key(&KEY_A, 0)),
                ReplayDecision::Replay,
                "cap {cap}: nonce 0 after cap+1 accepted nonces"
            );
            let restarted = FederationNonceCache::with_capacity(cap);
            for i in [0, accepted - 1] {
                assert_eq!(
                    restarted.check_with_conn(&conn, &key(&KEY_A, i)),
                    ReplayDecision::Replay,
                    "cap {cap}: nonce {i} after a restart"
                );
            }
            if cap <= 3 {
                let peers = as_u64(FEDERATION_NONCE_MAX_PEERS) + 1;
                for p in 1..=peers {
                    let k = NonceClaimKey::for_verifying_key(&nth_key(p), PEER, "flood")
                        .expect("flood key");
                    assert_eq!(restarted.check_with_conn(&conn, &k), ReplayDecision::Fresh);
                }
                assert!(restarted.peer_count() <= FEDERATION_NONCE_MAX_PEERS);
                assert_eq!(
                    restarted.check_with_conn(&conn, &key(&KEY_A, 0)),
                    ReplayDecision::Replay,
                    "cap {cap}: nonce 0 after more keys than the slot bound"
                );
            }
            assert_eq!(
                rows(&conn),
                i64::try_from(accepted).expect("i64")
                    + if cap <= 3 {
                        i64::try_from(FEDERATION_NONCE_MAX_PEERS).expect("i64") + 1
                    } else {
                        0
                    }
            );
        }
    }

    /// (b) — a zero bound is a store-only checker, never an error.
    #[test]
    fn zero_cap_caches_nothing_and_still_refuses_9192() {
        let dir = scratch();
        let (_path, conn) = store_conn(&dir);
        let cache = FederationNonceCache::with_capacity(0);
        assert_eq!(
            cache.check_with_conn(&conn, &key(&KEY_A, 1)),
            ReplayDecision::Fresh
        );
        assert_eq!(cache.peer_count(), 0, "cap 0 keeps no slot");
        assert!(!cache.is_cached(&key(&KEY_A, 1)));
        assert_eq!(
            cache.check_with_conn(&conn, &key(&KEY_A, 1)),
            ReplayDecision::Replay
        );
    }

    /// (c) — two handles (two daemons) over one store: whichever claims first
    /// wins, the other refuses, and the claimant still refuses its own replay.
    #[test]
    fn two_handles_over_one_store_admit_a_nonce_once_9192() {
        let dir = scratch();
        let (path, conn_a) = store_conn(&dir);
        let conn_b = crate::db::open(&path).expect("second handle");
        let (a, b) = (FederationNonceCache::new(), FederationNonceCache::new());
        for i in 0..16 {
            let (first, second) = if i % 2 == 0 {
                ((&a, &conn_a), (&b, &conn_b))
            } else {
                ((&b, &conn_b), (&a, &conn_a))
            };
            let k = key(&KEY_A, i);
            assert_eq!(first.0.check_with_conn(first.1, &k), ReplayDecision::Fresh);
            assert_eq!(
                second.0.check_with_conn(second.1, &k),
                ReplayDecision::Replay
            );
            assert_eq!(first.0.check_with_conn(first.1, &k), ReplayDecision::Replay);
        }
    }

    /// (d) — RACERS threads, each its own connection and cache, claim one
    /// nonce at once: exactly one Fresh, at cap 0 and at the default bound.
    #[test]
    fn concurrent_identical_claims_admit_exactly_one_9192() {
        for cap in [0, FEDERATION_NONCE_CAPACITY_PER_PEER] {
            let dir = scratch();
            let (path, _conn) = store_conn(&dir);
            let conns: Vec<_> = (0..RACERS)
                .map(|_| crate::db::open(&path).expect("racer handle"))
                .collect();
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(RACERS));
            let handles: Vec<_> = conns
                .into_iter()
                .map(|conn| {
                    let barrier = std::sync::Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        let cache = FederationNonceCache::with_capacity(cap);
                        barrier.wait();
                        cache.check_with_conn(&conn, &key(&KEY_A, 42))
                    })
                })
                .collect();
            let decisions: Vec<_> = handles
                .into_iter()
                .map(|h| h.join().expect("racer"))
                .collect();
            let fresh = decisions
                .iter()
                .filter(|d| **d == ReplayDecision::Fresh)
                .count();
            let replay = decisions
                .iter()
                .filter(|d| **d == ReplayDecision::Replay)
                .count();
            assert_eq!((fresh, replay), (1, RACERS - 1), "cap {cap}: {decisions:?}");
        }
    }

    /// (e) — the store cannot answer: a new AND an already-cached nonce are
    /// `Unavailable` (never Replay, never Fresh), the new one leaves no cache
    /// entry, the counter moves once per refusal, and nothing is written.
    #[test]
    fn store_outage_is_unavailable_for_cached_and_new_nonces_9192() {
        let dir = scratch();
        let (_path, conn) = store_conn(&dir);
        let cache = FederationNonceCache::new();
        let cached = key(&KEY_A, 1);
        assert_eq!(cache.check_with_conn(&conn, &cached), ReplayDecision::Fresh);
        conn.execute_batch(&format!("DROP TABLE {CLAIMS_TABLE}"))
            .expect("break the store");
        let before = crate::metrics::federation_nonce_store_unavailable_count();
        let fresh = key(&KEY_A, 2);
        assert_eq!(
            cache.check_with_conn(&conn, &cached),
            ReplayDecision::Unavailable
        );
        assert_eq!(
            cache.check_with_conn(&conn, &fresh),
            ReplayDecision::Unavailable
        );
        assert!(
            !cache.is_cached(&fresh),
            "an unanswered claim caches nothing"
        );
        assert_eq!(
            crate::metrics::federation_nonce_store_unavailable_count() - before,
            2
        );
    }

    /// (e) commit-error cell — the deciding INSERT itself fails (a trigger
    /// aborts it): `Unavailable`, no row, no cache entry.
    #[test]
    fn failing_claim_insert_is_unavailable_and_writes_nothing_9192() {
        let dir = scratch();
        let (_path, conn) = store_conn(&dir);
        conn.execute_batch(&format!(
            "CREATE TRIGGER nonce_9192_abort BEFORE INSERT ON {CLAIMS_TABLE} \
             BEGIN SELECT RAISE(ABORT, 'forced claim failure'); END"
        ))
        .expect("arm the failure");
        let cache = FederationNonceCache::new();
        let k = key(&KEY_A, 3);
        assert_eq!(
            cache.check_with_conn(&conn, &k),
            ReplayDecision::Unavailable
        );
        assert!(!cache.is_cached(&k));
        assert_eq!(rows(&conn), 0);
        conn.execute_batch("DROP TRIGGER nonce_9192_abort")
            .expect("disarm");
        assert_eq!(
            cache.check_with_conn(&conn, &k),
            ReplayDecision::Fresh,
            "after recovery the never-admitted nonce is claimable"
        );
    }

    /// (j) — a nonce in the legacy v51 table is a replay; nothing is written
    /// to either table and the legacy row is never deleted.
    #[test]
    fn legacy_v51_row_is_a_replay_9192() {
        let dir = scratch();
        let (_path, conn) = store_conn(&dir);
        let nonce = test_nonce(UNIT_SEED, 9);
        let k = NonceClaimKey::for_verifying_key(&KEY_A, PEER, &nonce).expect("key");
        conn.execute(
            "INSERT INTO federation_nonce_cache (peer_id, fingerprint, last_touch, inserted_at) \
             VALUES (?1, ?2, 0, '2026-01-01T00:00:00+00:00')",
            rusqlite::params![PEER, k.legacy_fingerprint().as_slice()],
        )
        .expect("seed a v51 row");
        for cap in [0, FEDERATION_NONCE_CAPACITY_PER_PEER] {
            let cache = FederationNonceCache::with_capacity(cap);
            assert_eq!(
                cache.check_with_conn(&conn, &k),
                ReplayDecision::Replay,
                "cap {cap}"
            );
        }
        assert_eq!(rows(&conn), 0);
        let legacy: i64 = conn
            .query_row("SELECT COUNT(*) FROM federation_nonce_cache", [], |r| {
                r.get(0)
            })
            .expect("legacy count");
        assert_eq!(legacy, 1, "the legacy row is read-only");
    }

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

    /// (g) + item 1 — the namespace is the key: one key under two peer ids is
    /// one namespace; two keys are two; a verified key never aliases the
    /// unverified-peer namespace.
    #[test]
    fn namespace_is_the_verifying_key_9192() {
        let n = test_nonce(UNIT_SEED, 5);
        let a1 = NonceClaimKey::for_verifying_key(&KEY_A, "ai:one", &n).expect("a1");
        let a2 = NonceClaimKey::for_verifying_key(&KEY_A, "ai:two", &n).expect("a2");
        let b = NonceClaimKey::for_verifying_key(&KEY_B, "ai:one", &n).expect("b");
        let u = NonceClaimKey::for_unverified_peer("ai:one", &n).expect("u");
        assert_eq!(a1.key_fp(), a2.key_fp());
        assert_eq!(a1.nonce_fp(), a2.nonce_fp());
        assert_ne!(a1.key_fp(), b.key_fp());
        assert_ne!(a1.key_fp(), u.key_fp());
        let dir = scratch();
        let (_path, conn) = store_conn(&dir);
        let cache = FederationNonceCache::new();
        assert_eq!(cache.check_with_conn(&conn, &a1), ReplayDecision::Fresh);
        assert_eq!(
            FederationNonceCache::new().check_with_conn(&conn, &a2),
            ReplayDecision::Replay,
            "the same key re-added under another peer id"
        );
        assert_eq!(cache.check_with_conn(&conn, &b), ReplayDecision::Fresh);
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

    /// FIFO and slot eviction drop CACHE entries only: an evicted nonce is
    /// still refused because the store still holds its row.
    #[test]
    fn cache_eviction_never_forgets_a_claim_9192() {
        let dir = scratch();
        let (_path, conn) = store_conn(&dir);
        let cache = FederationNonceCache::with_capacity(1);
        let first = key(&KEY_A, 0);
        assert_eq!(cache.check_with_conn(&conn, &first), ReplayDecision::Fresh);
        assert_eq!(
            cache.check_with_conn(&conn, &key(&KEY_A, 1)),
            ReplayDecision::Fresh
        );
        assert!(!cache.is_cached(&first), "FIFO dropped the cache entry");
        assert_eq!(cache.check_with_conn(&conn, &first), ReplayDecision::Replay);
        let before = cache.peer_evictions_since_boot();
        for p in 1..=as_u64(FEDERATION_NONCE_MAX_PEERS) {
            let k = NonceClaimKey::for_verifying_key(&nth_key(p), PEER, "slot").expect("key");
            assert_eq!(cache.check_with_conn(&conn, &k), ReplayDecision::Fresh);
        }
        assert!(
            cache.peer_evictions_since_boot() > before,
            "a slot was dropped"
        );
        assert_eq!(cache.check_with_conn(&conn, &first), ReplayDecision::Replay);
    }

    /// A cache hit the store answers `Claimed` for (the store lost the row,
    /// e.g. a restored database) is refused, never admitted twice.
    #[test]
    fn cache_hit_with_a_lost_row_is_a_replay_9192() {
        let dir = scratch();
        let (_path, conn) = store_conn(&dir);
        let cache = FederationNonceCache::new();
        let k = key(&KEY_A, 4);
        assert_eq!(cache.check_with_conn(&conn, &k), ReplayDecision::Fresh);
        conn.execute_batch(&format!("DELETE FROM {CLAIMS_TABLE}"))
            .expect("simulate a restore");
        assert_eq!(cache.check_with_conn(&conn, &k), ReplayDecision::Replay);
    }

    /// (k) — 100 000 distinct claims on one key stay linear: every one is
    /// fresh, one row each, under a fixed wall-clock ceiling.
    #[test]
    fn hundred_thousand_claims_stay_bounded_9192() {
        let dir = scratch();
        let (_path, conn) = store_conn(&dir);
        let cache = FederationNonceCache::new();
        let started = std::time::Instant::now();
        conn.execute_batch("BEGIN").expect("batch");
        for i in 0..BULK_CLAIMS {
            assert_eq!(
                cache.check_with_conn(&conn, &key(&KEY_A, i)),
                ReplayDecision::Fresh
            );
        }
        conn.execute_batch("COMMIT").expect("commit");
        let elapsed = started.elapsed();
        assert!(
            elapsed < BULK_CEILING,
            "{BULK_CLAIMS} claims took {elapsed:?}"
        );
        assert_eq!(rows(&conn), i64::try_from(BULK_CLAIMS).expect("i64"));
        assert_eq!(
            cache.len_for_key(key(&KEY_A, 0).key_fp()),
            FEDERATION_NONCE_CAPACITY_PER_PEER
        );
        assert_eq!(
            cache.check_with_conn(&conn, &key(&KEY_A, 0)),
            ReplayDecision::Replay
        );
        // Growth: the rowid table plus its PRIMARY KEY autoindex.
        let bytes: i64 = conn
            .query_row(
                "SELECT SUM(pgsize) FROM dbstat WHERE name = ?1 \
                 OR name = 'sqlite_autoindex_' || ?1 || '_1'",
                [CLAIMS_TABLE],
                |r| r.get(0),
            )
            .expect("dbstat");
        let per_row = u64::try_from(bytes).expect("non-negative size") / BULK_CLAIMS;
        eprintln!("#9192 sqlite growth: {bytes} bytes, {per_row} bytes/row, {elapsed:?}");
        assert!(
            per_row <= BYTES_PER_ROW_CEILING,
            "{per_row} bytes per claim row exceeds {BYTES_PER_ROW_CEILING}"
        );
    }
}
