// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Deterministic regression tests for `FederationNonceCache` settle races (#10778).

use super::{
    FEDERATION_NONCE_CAPACITY_PER_PEER, FederationNonceCache, NonceClaim, NonceClaimKey,
    ReplayDecision,
};

const KEY_A: [u8; 32] = [0xA7; 32];
const PEER: &str = "ai:peer-10778";

fn claim_key(label: &str) -> NonceClaimKey {
    NonceClaimKey::for_verifying_key(&KEY_A, PEER, label).expect("claim key")
}

fn in_flight_len(cache: &FederationNonceCache) -> usize {
    cache
        .state
        .lock()
        .expect("cache state lock")
        .in_flight
        .len()
}

#[test]
fn losing_racer_settling_before_winner_still_admits_winner_once_10778() {
    let cache = FederationNonceCache::with_capacity(FEDERATION_NONCE_CAPACITY_PER_PEER);
    let k = claim_key("race-10778-a");

    // 8 concurrent callers enter the cache before any store call completes.
    let mut guards: Vec<_> = (0..8).map(|_| cache.enter_in_flight(&k)).collect();
    // 7 losers receive AlreadyClaimed and settle BEFORE the single winner.
    let mut decisions = Vec::new();
    for _ in 0..7 {
        let g = guards.pop().expect("loser guard");
        decisions.push(cache.settle_with_flight(&k, Some(NonceClaim::AlreadyClaimed), g.is_some()));
        drop(g);
    }
    assert!(cache.is_cached(&k), "losers still populate the cache");
    assert_eq!(
        cache.len_for_key(k.key_fp()),
        1,
        "repeated losers never duplicate FIFO entries"
    );

    // Winner arrives last with Claimed while still in flight: MUST return Fresh.
    let winner = guards.pop().expect("winner guard");
    decisions.push(cache.settle_with_flight(&k, Some(NonceClaim::Claimed), winner.is_some()));
    drop(winner);

    let fresh = decisions
        .iter()
        .filter(|d| **d == ReplayDecision::Fresh)
        .count();
    let replay = decisions
        .iter()
        .filter(|d| **d == ReplayDecision::Replay)
        .count();
    assert_eq!((fresh, replay), (1, 7), "{decisions:?}");
    assert_eq!(
        cache.len_for_key(k.key_fp()),
        1,
        "upgrading AlreadyClaimed -> Claimed must not duplicate FIFO entry"
    );

    // After draining, a later Claimed (simulated DB wipe/restore) MUST be refused.
    let restore = cache.enter_in_flight(&k);
    assert_eq!(
        cache.settle_with_flight(&k, Some(NonceClaim::Claimed), restore.is_some()),
        ReplayDecision::Replay
    );
    drop(restore);
    assert_eq!(in_flight_len(&cache), 0, "in_flight map must drain cleanly");
}

#[test]
fn winner_settling_before_loser_never_downgrades_claim_origin_10778() {
    let cache = FederationNonceCache::with_capacity(FEDERATION_NONCE_CAPACITY_PER_PEER);
    let k = claim_key("race-10778-b");

    let g_win = cache.enter_in_flight(&k);
    let g_lose = cache.enter_in_flight(&k);
    assert_eq!(
        cache.settle_with_flight(&k, Some(NonceClaim::Claimed), g_win.is_some()),
        ReplayDecision::Fresh
    );
    drop(g_win);
    assert_eq!(
        cache.settle_with_flight(&k, Some(NonceClaim::AlreadyClaimed), g_lose.is_some()),
        ReplayDecision::Replay
    );
    drop(g_lose);

    // Restore defense remains intact.
    let restore = cache.enter_in_flight(&k);
    assert_eq!(
        cache.settle_with_flight(&k, Some(NonceClaim::Claimed), restore.is_some()),
        ReplayDecision::Replay
    );
}

#[test]
fn uncontended_already_claimed_promotes_for_restore_defense_10778() {
    let cache = FederationNonceCache::with_capacity(FEDERATION_NONCE_CAPACITY_PER_PEER);
    let k = claim_key("restore-10778-uncontended");

    // Daemon B observes AlreadyClaimed alone (no concurrent claimant).
    let g = cache.enter_in_flight(&k);
    assert_eq!(
        cache.settle_with_flight(&k, Some(NonceClaim::AlreadyClaimed), g.is_some()),
        ReplayDecision::Replay
    );
    drop(g);

    // Later DB restore yields Claimed: Daemon B must still refuse as Replay.
    let restore = cache.enter_in_flight(&k);
    assert_eq!(
        cache.settle_with_flight(&k, Some(NonceClaim::Claimed), restore.is_some()),
        ReplayDecision::Replay
    );
}

#[test]
fn cancelled_winner_promotes_loser_entry_and_drains_in_flight_10778() {
    let cache = FederationNonceCache::with_capacity(FEDERATION_NONCE_CAPACITY_PER_PEER);
    let k = claim_key("cancel-10778");

    let g_cancelled = cache.enter_in_flight(&k);
    let g_loser = cache.enter_in_flight(&k);
    assert_eq!(
        cache.settle_with_flight(&k, Some(NonceClaim::AlreadyClaimed), g_loser.is_some()),
        ReplayDecision::Replay
    );
    drop(g_loser);
    // Drop the other in-flight guard without settling (simulates cancelled future / outage).
    drop(g_cancelled);

    assert_eq!(in_flight_len(&cache), 0);
    // Now uncontended restore Claimed must be refused as Replay.
    let restore = cache.enter_in_flight(&k);
    assert_eq!(
        cache.settle_with_flight(&k, Some(NonceClaim::Claimed), restore.is_some()),
        ReplayDecision::Replay
    );
}

#[test]
fn cancelled_sole_claim_caches_nothing_and_drains_in_flight_10778() {
    let cache = FederationNonceCache::with_capacity(FEDERATION_NONCE_CAPACITY_PER_PEER);
    let k = claim_key("cancel-sole-10778");

    let g = cache.enter_in_flight(&k);
    drop(g);
    assert!(!cache.is_cached(&k));
    assert_eq!(in_flight_len(&cache), 0);
    let retry = cache.enter_in_flight(&k);
    assert_eq!(
        cache.settle_with_flight(&k, Some(NonceClaim::Claimed), retry.is_some()),
        ReplayDecision::Fresh
    );
}

#[test]
fn zero_cap_skips_in_flight_tracking_and_caches_nothing_10778() {
    let cache = FederationNonceCache::with_capacity(0);
    let k = claim_key("cap0-10778");

    let g = cache.enter_in_flight(&k);
    assert!(g.is_none());
    assert_eq!(
        cache.settle_with_flight(&k, Some(NonceClaim::Claimed), false),
        ReplayDecision::Fresh
    );
    assert!(!cache.is_cached(&k));
    assert_eq!(in_flight_len(&cache), 0);
}
