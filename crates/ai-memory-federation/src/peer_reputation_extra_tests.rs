// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Additional unit coverage for `peer_reputation.rs` (`#10830` `STD2-NHI-P1-7`).

use super::*;

#[test]
fn violation_kind_strings_and_long_threshold_zero() {
    assert_eq!(ViolationKind::ForgedSignature.as_str(), "forged_signature");
    assert_eq!(
        ViolationKind::UnattributedQuarantine.as_str(),
        "unattributed_quarantine"
    );
    assert_eq!(long_threshold_for(0), 0);
    assert_eq!(long_threshold_for(5), 5 * LONG_THRESHOLD_MULTIPLIER);
}

#[test]
fn violation_stamp_persisted_without_loaded_at_and_quarantine_corrupt_edges() {
    let stamp = ViolationStamp::Persisted {
        unix_secs: current_unix_secs().saturating_sub(120),
    };
    assert!(stamp.age_at(Instant::now(), None).as_secs() >= 119);

    // Parentless path returns early cleanly; missing path logs rename warning cleanly.
    quarantine_corrupt_file(std::path::Path::new(""), 12345);
    let base = std::env::var("TMPDIR").unwrap_or_else(|_| ".".to_string());
    let dir = tempfile::tempdir_in(base).expect("disk-backed tempdir");
    quarantine_corrupt_file(&dir.path().join("does-not-exist.json"), 12345);
}

#[test]
fn open_durable_rejects_unsupported_version_and_non_file_and_prunes_stale_entries() {
    let base = std::env::var("TMPDIR").unwrap_or_else(|_| ".".to_string());
    let dir = tempfile::tempdir_in(base).expect("disk-backed tempdir");

    // 1. Unsupported version -> quarantined + InvalidData + corrupt_fail_closed.
    let v2_path = dir.path().join("v2.json");
    std::fs::write(
        &v2_path,
        serde_json::to_vec(&serde_json::json!({
            "version": 2,
            "saturated_degraded": false,
            "peers": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let err = PeerReputationTracker::open_durable(v2_path.clone()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(!v2_path.exists());

    // 2. Non-regular path (directory) -> read_regular_nofollow_capped error branch.
    let sub_dir = dir.path().join("is-a-dir");
    std::fs::create_dir_all(&sub_dir).unwrap();
    assert!(PeerReputationTracker::open_durable(sub_dir).is_err());

    // 3. Valid v1 with blank peer key + expired timestamps (all pruned -> peer dropped) + recent stamp.
    let v1_path = dir.path().join("v1-mixed.json");
    let now_u = current_unix_secs();
    let ancient = now_u.saturating_sub(10 * 86_400);
    std::fs::write(
        &v1_path,
        serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "saturated_degraded": false,
            "peers": {
                "   ": [now_u],
                "stale-peer": [ancient],
                "fresh-peer": [ancient, now_u]
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let tracker = PeerReputationTracker::open_durable(v1_path).expect("load v1");
    assert_eq!(tracker.tracked_peer_count(), 1);
    assert_eq!(
        tracker.long_window_violation_count_at(
            "fresh-peer",
            Instant::now(),
            Duration::from_secs(3600)
        ),
        1
    );
}

#[test]
fn bounded_eviction_reclaim_per_peer_cap_and_counts() {
    let tracker = PeerReputationTracker::new();
    let t0 = Instant::now();
    let win = Duration::from_secs(10);

    // Degenerate args return 0 cleanly.
    assert_eq!(
        tracker.record_violation_bounded("  ", ViolationKind::ForgedSignature, t0, win, 4, 4, 2),
        0
    );
    assert_eq!(
        tracker.record_violation_bounded("p", ViolationKind::ForgedSignature, t0, win, 0, 4, 2),
        0
    );
    assert_eq!(
        tracker.record_violation_bounded("p", ViolationKind::ForgedSignature, t0, win, 4, 0, 2),
        0
    );

    // Per-peer deque cap pops oldest entries.
    for i in 0..4u64 {
        tracker.record_violation_bounded(
            "capped-peer",
            ViolationKind::UnattributedQuarantine,
            t0 + Duration::from_secs(i),
            win,
            4,
            2,
            5,
        );
    }
    assert_eq!(
        tracker.long_window_violation_count_at("capped-peer", t0 + Duration::from_secs(4), win),
        2
    );

    // Evicts oldest non-degraded peer when full of non-degraded peers.
    let evict_tracker = PeerReputationTracker::new();
    evict_tracker.record_violation_bounded("p1", ViolationKind::ForgedSignature, t0, win, 2, 10, 5);
    evict_tracker.record_violation_bounded(
        "p2",
        ViolationKind::ForgedSignature,
        t0 + Duration::from_secs(1),
        win,
        2,
        10,
        5,
    );
    evict_tracker.record_violation_bounded(
        "p3",
        ViolationKind::ForgedSignature,
        t0 + Duration::from_secs(2),
        win,
        2,
        10,
        5,
    );
    assert_eq!(evict_tracker.tracked_peer_count(), 2);
    assert_eq!(
        evict_tracker.violation_count_at("p1", t0 + Duration::from_secs(2), win),
        0
    );

    // Reclaims expired entries when full past long window (24 * 10s = 240s).
    let t_after_long = t0 + Duration::from_secs(300);
    evict_tracker.record_violation_bounded(
        "p4",
        ViolationKind::ForgedSignature,
        t_after_long,
        win,
        2,
        10,
        5,
    );
    assert_eq!(evict_tracker.tracked_peer_count(), 1);
}

#[test]
fn decay_clears_saturation_and_counts_and_clear_peer_and_helpers() {
    let tracker = PeerReputationTracker::new();
    let t0 = Instant::now();
    let win = Duration::from_secs(10);

    // Empty / absent peer queries return 0 / false.
    assert_eq!(tracker.violation_count_at("", t0, win), 0);
    assert_eq!(tracker.violation_count_at("absent", t0, win), 0);
    assert_eq!(tracker.long_window_violation_count_at("", t0, win), 0);
    assert_eq!(tracker.long_window_violation_count_at("absent", t0, win), 0);
    assert!(!tracker.is_saturated_degraded_with(t0, win, 0));
    assert!(!tracker.is_saturated_degraded_with(t0, win, 2));
    assert!(!tracker.is_peer_degraded_with("p", t0, win, 0));
    assert!(!tracker.is_peer_degraded_with("  ", t0, win, 2));
    assert!(!tracker.is_peer_degraded("clean-peer-never-seen"));
    assert!(!tracker.clear_peer("  "));
    assert!(!tracker.clear_peer("absent"));

    // Saturate with 1 degraded peer, then verify decay past long window clears saturation.
    tracker.record_violation_bounded("sat-a", ViolationKind::ForgedSignature, t0, win, 1, 10, 2);
    tracker.record_violation_bounded("sat-a", ViolationKind::ForgedSignature, t0, win, 1, 10, 2);
    tracker.record_violation_bounded("sat-b", ViolationKind::ForgedSignature, t0, win, 1, 10, 2);
    assert!(tracker.is_saturated_degraded_with(t0, win, 2));
    assert!(tracker.is_peer_degraded_with("  ", t0, win, 2));

    let t_expired = t0 + Duration::from_secs(300);
    assert!(!tracker.is_saturated_degraded_with(t_expired, win, 2));

    // Re-saturate and verify decay via is_peer_degraded_with for untracked peer & tracked peer.
    tracker.record_violation_bounded("sat-c", ViolationKind::ForgedSignature, t0, win, 1, 10, 1);
    tracker.record_violation_bounded("sat-d", ViolationKind::ForgedSignature, t0, win, 1, 10, 1);
    assert!(!tracker.is_peer_degraded_with("untracked", t_expired, win, 1));

    tracker.record_violation_bounded(
        "decay-me",
        ViolationKind::ForgedSignature,
        t0,
        win,
        4,
        10,
        1,
    );
    assert!(!tracker.is_peer_degraded_with("decay-me", t_expired, win, 1));
    assert_eq!(tracker.tracked_peer_count(), 0);

    // Decay via violation_count_at and long_window_violation_count_at removes empty queue.
    tracker.record_violation_bounded("vc-peer", ViolationKind::ForgedSignature, t0, win, 4, 10, 2);
    assert_eq!(tracker.violation_count_at("vc-peer", t_expired, win), 0);
    tracker.record_violation_bounded("lc-peer", ViolationKind::ForgedSignature, t0, win, 4, 10, 2);
    assert_eq!(
        tracker.long_window_violation_count_at("lc-peer", t_expired, win),
        0
    );

    // clear_peer removes present peer and resets saturation.
    tracker.record_violation_bounded(
        "rem-peer",
        ViolationKind::ForgedSignature,
        t0,
        win,
        4,
        10,
        2,
    );
    assert!(tracker.clear_peer("rem-peer"));
    assert!(!tracker.clear_peer("rem-peer"));

    // is_private_scope, apply_peer_reputation_quarantine_with (false & non-object metadata), content_hash_matches.
    let mut mem = Memory::default();
    assert!(is_private_scope(&mem));
    mem.metadata = serde_json::json!({"scope": "shared"});
    assert!(!is_private_scope(&mem));
    assert!(!apply_peer_reputation_quarantine_with(
        &tracker,
        &mut mem,
        Some("clean"),
        t0,
        win,
        2
    ));

    tracker.record_violation_bounded(
        "bad-meta",
        ViolationKind::ForgedSignature,
        t0,
        win,
        4,
        10,
        1,
    );
    mem.metadata = serde_json::Value::Null;
    assert!(apply_peer_reputation_quarantine_with(
        &tracker,
        &mut mem,
        Some("bad-meta"),
        t0,
        win,
        1
    ));
    assert_eq!(mem.lifecycle_state, LifecycleState::Quarantined);

    let hex = sha256_content_hex("hello world");
    assert_eq!(hex.len(), 64);
    assert!(content_hash_matches("hello world", &hex.to_uppercase()));
    assert!(!content_hash_matches("hello world", "0000"));
}
