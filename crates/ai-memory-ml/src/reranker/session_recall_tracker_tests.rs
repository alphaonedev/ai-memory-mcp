// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::{
    DEFAULT_MAX_TRACKED_SESSIONS, DEFAULT_SESSION_TTL, MAX_SESSION_ID_BYTES, SessionRecallTracker,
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
                let _ = t.with_recent_ids(&sid, |is_recent| is_recent(&format!("m-{tid}-{step}")));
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
