// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 Wave 2D (`G-14`) — SQLite integration tests for:
//! - `#4445`: SQLite `upsert_pending_action` non-object payload guard
//! - `#3945`: `list_quarantined` returning both `quarantined` and `contaminated` with `lifecycle_state`
//! - `#9150`: quarantine release `expected_content_hash` binding
//! - `#6162`: `dequarantine_if_verified_unit` refusing auto-release for peer-reputation holds
//! - `#9099` & Peer-Reputation sliding-window quarantine weighting

use std::time::{Duration, Instant};

use ai_memory::db;
use ai_memory::federation::peer_reputation::{
    PeerReputationTracker, QUARANTINE_REASON_KEY, REASON_PEER_REPUTATION_DEGRADED, ViolationKind,
    apply_peer_reputation_quarantine_with, content_hash_matches, is_peer_reputation_quarantined,
    is_private_scope, sha256_content_hex,
};
use ai_memory::models::{LifecycleState, Memory, PendingAction, Tier};
use serde_json::json;

fn fresh_db() -> rusqlite::Connection {
    db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

#[test]
fn g14_4445_upsert_pending_action_rejects_non_object_payloads() {
    let conn = fresh_db();
    let now = chrono::Utc::now().to_rfc3339();

    for (idx, bad_payload) in [json!([]), json!(null), json!("str"), json!(42), json!(true)]
        .into_iter()
        .enumerate()
    {
        let pa = PendingAction {
            id: format!("pa-bad-{idx}"),
            action_type: "store".to_string(),
            memory_id: None,
            namespace: "g14-ns".to_string(),
            payload: bad_payload,
            requested_by: "ai:peer-a".to_string(),
            requested_at: now.clone(),
            status: "pending".to_string(),
            decided_by: None,
            decided_at: None,
            approvals: Vec::new(),
            decision_attestation: None,
        };
        let err = db::upsert_pending_action(&conn, &pa)
            .expect_err("non-object payload must be refused (#4445)");
        assert!(
            err.to_string().contains("#4445"),
            "error should cite #4445: {err}"
        );
    }

    // Valid object payload still succeeds and preserves `$.__effect_applied_at`.
    let good = PendingAction {
        id: "pa-good-1".to_string(),
        action_type: "store".to_string(),
        memory_id: None,
        namespace: "g14-ns".to_string(),
        payload: json!({"title": "ok", "content": "valid object"}),
        requested_by: "ai:peer-a".to_string(),
        requested_at: now.clone(),
        status: "pending".to_string(),
        decided_by: None,
        decided_at: None,
        approvals: Vec::new(),
        decision_attestation: None,
    };
    db::upsert_pending_action(&conn, &good).expect("object payload accepted");
    conn.execute(
        "UPDATE pending_actions \
         SET payload = json_set(payload, '$.__effect_applied_at', '2026-09-01T00:00:00Z') \
         WHERE id = 'pa-good-1'",
        [],
    )
    .expect("stamp marker");

    // Re-upserting with a valid object preserves the server-side marker.
    db::upsert_pending_action(&conn, &good).expect("re-upsert object");
    let raw_payload: String = conn
        .query_row(
            "SELECT payload FROM pending_actions WHERE id = 'pa-good-1'",
            [],
            |r| r.get(0),
        )
        .expect("read payload");
    let parsed: serde_json::Value = serde_json::from_str(&raw_payload).expect("valid json");
    assert_eq!(
        parsed["__effect_applied_at"].as_str(),
        Some("2026-09-01T00:00:00Z"),
        "marker must survive object convergence"
    );
}

#[test]
fn g14_3945_list_quarantined_returns_both_quarantined_and_contaminated() {
    let conn = fresh_db();
    let now = chrono::Utc::now().to_rfc3339();

    let mut q = Memory {
        id: "m-quar-3945".to_string(),
        tier: Tier::Mid,
        namespace: "g14-list".to_string(),
        title: "quarantined row".to_string(),
        content: "untrusted payload".to_string(),
        lifecycle_state: LifecycleState::Quarantined,
        created_at: now.clone(),
        updated_at: now.clone(),
        ..Memory::default()
    };
    let mut c = Memory {
        id: "m-cont-3945".to_string(),
        tier: Tier::Mid,
        namespace: "g14-list".to_string(),
        title: "contaminated row".to_string(),
        content: "rewound lineage payload".to_string(),
        lifecycle_state: LifecycleState::Contaminated,
        created_at: now.clone(),
        updated_at: now,
        ..Memory::default()
    };
    db::insert(&conn, &q).expect("insert q");
    db::insert(&conn, &c).expect("insert c");
    // Ensure lifecycle_state columns reflect both held states.
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = 'm-quar-3945'",
        [],
    )
    .expect("set q");
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'contaminated' WHERE id = 'm-cont-3945'",
        [],
    )
    .expect("set c");
    q.lifecycle_state = LifecycleState::Quarantined;
    c.lifecycle_state = LifecycleState::Contaminated;

    let listed = db::list_quarantined(&conn, Some("g14-list"), 50).expect("list");
    assert_eq!(
        listed.len(),
        2,
        "must list both quarantined and contaminated"
    );
    let q_row = listed.iter().find(|r| r.id == q.id).expect("q present");
    let c_row = listed.iter().find(|r| r.id == c.id).expect("c present");
    assert_eq!(q_row.lifecycle_state, "quarantined");
    assert_eq!(c_row.lifecycle_state, "contaminated");
}

#[test]
fn g14_6162_and_9150_peer_reputation_hold_blocks_auto_dequarantine_and_hash_binding() {
    let conn = fresh_db();
    let now = chrono::Utc::now().to_rfc3339();
    let content = "sensitive belief under peer-reputation hold";

    let mem = Memory {
        id: "m-rep-hold".to_string(),
        tier: Tier::Mid,
        namespace: "g14-rep".to_string(),
        title: "reputation held".to_string(),
        content: content.to_string(),
        lifecycle_state: LifecycleState::Quarantined,
        metadata: json!({
            "scope": "collective",
            (QUARANTINE_REASON_KEY): REASON_PEER_REPUTATION_DEGRADED,
        }),
        created_at: now.clone(),
        updated_at: now,
        ..Memory::default()
    };
    db::insert(&conn, &mem).expect("insert");
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = 'm-rep-hold'",
        [],
    )
    .expect("mark quarantined");

    assert!(is_peer_reputation_quarantined(&mem));

    // #6162: automatic dequarantine_if_verified_unit must NEVER auto-release a
    // peer-reputation-quarantined row.
    let auto_released =
        db::dequarantine_if_verified_unit(&conn, "m-rep-hold", &mem).expect("check auto release");
    assert!(
        !auto_released,
        "peer-reputation quarantine hold must not auto-release on attest"
    );

    // #9150: content-hash binding helper verifies exact SHA-256 hex.
    let good_hash = sha256_content_hex(content);
    assert!(content_hash_matches(content, &good_hash));
    assert!(content_hash_matches(content, &good_hash.to_uppercase()));
    assert!(!content_hash_matches("mutated content", &good_hash));
}

#[test]
fn g14_peer_reputation_sliding_window_and_9099_private_scope() {
    let tracker = PeerReputationTracker::new();
    let t0 = Instant::now();
    let win = Duration::from_secs(60);

    // Record 2 forged-sig + 1 unattributed violation -> hits threshold=3.
    assert_eq!(
        tracker.record_violation_at("peer-x", ViolationKind::ForgedSignature, t0, win),
        1
    );
    assert!(!tracker.is_peer_degraded_with("peer-x", t0, win, 3));
    tracker.record_violation_at("peer-x", ViolationKind::ForgedSignature, t0, win);
    assert!(!tracker.is_peer_degraded_with("peer-x", t0, win, 3));
    tracker.record_violation_at("peer-x", ViolationKind::UnattributedQuarantine, t0, win);
    assert!(tracker.is_peer_degraded_with("peer-x", t0, win, 3));

    // Subsequent inbound memory from degraded peer is auto-quarantined.
    let mut inbound = Memory {
        id: "m-from-peer-x".to_string(),
        metadata: json!({"scope": "collective"}),
        ..Memory::default()
    };
    assert!(apply_peer_reputation_quarantine_with(
        &tracker,
        &mut inbound,
        Some("peer-x"),
        t0,
        win,
        3
    ));
    assert_eq!(inbound.lifecycle_state, LifecycleState::Quarantined);
    assert!(is_peer_reputation_quarantined(&inbound));

    // After sliding window expires, peer recovers automatically.
    let t_after = t0 + Duration::from_secs(61);
    assert!(!tracker.is_peer_degraded_with("peer-x", t_after, win, 3));

    // Operator clear_peer resets immediately.
    tracker.record_violation_at("peer-y", ViolationKind::ForgedSignature, t0, win);
    assert!(tracker.is_peer_degraded_with("peer-y", t0, win, 1));
    assert!(tracker.clear_peer("peer-y"));
    assert!(!tracker.is_peer_degraded_with("peer-y", t0, win, 1));

    // #9099 private-scope detection.
    let priv_explicit = Memory {
        metadata: json!({"scope": "private"}),
        ..Memory::default()
    };
    let priv_absent = Memory {
        metadata: json!({}),
        ..Memory::default()
    };
    let collective = Memory {
        metadata: json!({"scope": "collective"}),
        ..Memory::default()
    };
    assert!(is_private_scope(&priv_explicit));
    assert!(is_private_scope(&priv_absent));
    assert!(!is_private_scope(&collective));
}

#[test]
fn g14_peer_reputation_bounded_memory_evicts_non_degraded_and_caps_deque() {
    let tracker = PeerReputationTracker::new();
    let t0 = Instant::now();
    let win = Duration::from_secs(60);

    // 1. Degraded peer ("bad-peer") reaches threshold=3.
    for _ in 0..3 {
        tracker.record_violation_bounded(
            "bad-peer",
            ViolationKind::ForgedSignature,
            t0,
            win,
            3,
            5,
            3,
        );
    }
    assert!(tracker.is_peer_degraded_with("bad-peer", t0, win, 3));

    // 2. Flood 10 non-degraded peers under max_peers = 3 -> tracked count stays <= 3
    //    AND degraded "bad-peer" is preserved!
    for i in 0..10 {
        let p = format!("flood-{i}");
        tracker.record_violation_bounded(
            &p,
            ViolationKind::UnattributedQuarantine,
            t0 + Duration::from_millis(u64::try_from(i).unwrap_or(0) + 1),
            win,
            3,
            5,
            3,
        );
        assert!(
            tracker.tracked_peer_count() <= 3,
            "peer map must stay bounded"
        );
    }
    assert!(
        tracker.is_peer_degraded_with("bad-peer", t0 + Duration::from_secs(1), win, 3),
        "degraded peer must be preserved when evicting non-degraded flood peers"
    );

    // 3. Per-peer deque cap (max_per_peer = 5): 20 violations stay capped at 5.
    for _ in 0..20 {
        let n = tracker.record_violation_bounded(
            "bad-peer",
            ViolationKind::ForgedSignature,
            t0 + Duration::from_secs(2),
            win,
            3,
            5,
            3,
        );
        assert!(n <= 5, "per-peer deque must stay capped at max_per_peer");
    }

    // 4. Expired entries are removed on read so stale peers do not accumulate.
    let expired = t0 + Duration::from_secs(120);
    assert_eq!(tracker.violation_count_at("bad-peer", expired, win), 0);
}

#[test]
fn g14_3945_state_filter_applies_in_sql_before_limit() {
    let conn = fresh_db();
    let t1 = "2026-09-01T00:00:01Z";
    let t2 = "2026-09-01T00:00:02Z";

    let q = Memory {
        id: "m-q-older".to_string(),
        tier: Tier::Mid,
        namespace: "g14-limit".to_string(),
        title: "older quarantined".to_string(),
        content: "q".to_string(),
        created_at: t1.to_string(),
        updated_at: t1.to_string(),
        ..Memory::default()
    };
    let c = Memory {
        id: "m-c-newer".to_string(),
        tier: Tier::Mid,
        namespace: "g14-limit".to_string(),
        title: "newer contaminated".to_string(),
        content: "c".to_string(),
        created_at: t2.to_string(),
        updated_at: t2.to_string(),
        ..Memory::default()
    };
    db::insert(&conn, &q).expect("insert q");
    db::insert(&conn, &c).expect("insert c");
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'quarantined', updated_at = ?1 WHERE id = 'm-q-older'",
        [t1],
    )
    .expect("set q");
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'contaminated', updated_at = ?1 WHERE id = 'm-c-newer'",
        [t2],
    )
    .expect("set c");

    // With LIMIT 1 and state="quarantined", SQL filter MUST find m-q-older even
    // though m-c-newer has a newer updated_at.
    let only_q = db::list_quarantined_by_state(&conn, Some("g14-limit"), Some("quarantined"), 1)
        .expect("list q");
    assert_eq!(only_q.len(), 1);
    assert_eq!(only_q[0].id, "m-q-older");
    assert_eq!(only_q[0].lifecycle_state, "quarantined");
}
