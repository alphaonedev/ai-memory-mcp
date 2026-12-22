// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::identity::replay::federation_nonce_cache_tests`
//! (#10749 Phase 3c): SQLite-backed #9192 federation nonce cache tests.

use ai_memory::identity::replay::{
    FEDERATION_NONCE_CAPACITY_PER_PEER, FEDERATION_NONCE_MAX_PEERS, FederationNonceCache,
    NonceClaimKey, ReplayDecision,
};

const UNIT_SEED: &str = "nonce-9192-unit";
const CAPS: [usize; 4] = [0, 1, 3, FEDERATION_NONCE_CAPACITY_PER_PEER];
const KEY_A: [u8; 32] = [0xA1; 32];
const KEY_B: [u8; 32] = [0xB2; 32];
const PEER: &str = "ai:peer-9192-unit";
const CLAIMS_TABLE: &str = "federation_nonce_claims";
const RACERS: usize = 8;
const BULK_CLAIMS: u64 = 100_000;
const BULK_CEILING: std::time::Duration = std::time::Duration::from_secs(300);
const BYTES_PER_ROW_CEILING: u64 = 256;

fn test_nonce(seed: &str, i: u64) -> String {
    format!("{seed}-{i:016x}")
}

fn key(verifying_key: &[u8; 32], i: u64) -> NonceClaimKey {
    NonceClaimKey::for_verifying_key(verifying_key, PEER, &test_nonce(UNIT_SEED, i))
        .expect("claim key")
}

fn nth_key(i: u64) -> [u8; 32] {
    let mut k = [0_u8; 32];
    k[..8].copy_from_slice(&i.to_be_bytes());
    k
}

fn scratch() -> tempfile::TempDir {
    let root = ai_memory::workspace_paths::workspace_local_runs();
    std::fs::create_dir_all(&root).expect("scratch root");
    tempfile::Builder::new()
        .prefix("nonce-9192-unit-")
        .tempdir_in(&root)
        .expect("scratch dir")
}

fn store_conn(dir: &tempfile::TempDir) -> (std::path::PathBuf, rusqlite::Connection) {
    let path = dir.path().join("ai-memory.db");
    let conn = ai_memory::db::open(&path).expect("db::open");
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

#[test]
fn two_handles_over_one_store_admit_a_nonce_once_9192() {
    let dir = scratch();
    let (path, conn_a) = store_conn(&dir);
    let conn_b = ai_memory::db::open(&path).expect("second handle");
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

#[test]
fn concurrent_identical_claims_admit_exactly_one_9192() {
    for cap in [0, FEDERATION_NONCE_CAPACITY_PER_PEER] {
        let dir = scratch();
        let (path, _conn) = store_conn(&dir);
        let conns: Vec<_> = (0..RACERS)
            .map(|_| ai_memory::db::open(&path).expect("racer handle"))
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

#[test]
fn store_outage_is_unavailable_for_cached_and_new_nonces_9192() {
    let dir = scratch();
    let (_path, conn) = store_conn(&dir);
    let cache = FederationNonceCache::new();
    let cached = key(&KEY_A, 1);
    assert_eq!(cache.check_with_conn(&conn, &cached), ReplayDecision::Fresh);
    conn.execute_batch(&format!("DROP TABLE {CLAIMS_TABLE}"))
        .expect("break the store");
    let before = ai_memory::metrics::federation_nonce_store_unavailable_count();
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
        ai_memory::metrics::federation_nonce_store_unavailable_count() - before,
        2
    );
}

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
