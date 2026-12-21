// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::storage::swarm_guard_stop::emit_trip_audit_sqlite;

fn active_cfg() -> SwarmGuardConfig {
    SwarmGuardConfig {
        enabled: true,
        window_secs: 60,
        max_writes_per_window: 3,
        max_recalls_per_memory_window: 3,
        max_distinct_readers_burst: 2,
        max_contradictions_per_window: 2,
        max_tokens_per_window: 1_000,
        cooldown_secs: 10,
        auto_record_stop: false,
    }
}

#[test]
fn disabled_guard_is_noop() {
    let g = SwarmGuard::new(SwarmGuardConfig::default());
    assert!(!g.config().enabled);
    for i in 0..10 {
        assert!(g.check_write_allowed_at("ns/a", 100 + i).is_ok());
        assert!(g.record_write_at("ns/a", 10_000_000, 100 + i).is_none());
        assert!(
            g.record_recall_at("ns/a", "m1", Some("a1"), 10_000_000, 100 + i)
                .is_none()
        );
        assert!(
            g.record_contradiction_at("ns/a", Some("m1"), 100 + i)
                .is_none()
        );
    }
    assert_eq!(g.status().tripped_count, 0);
}

#[test]
fn write_burst_trips_cooldown_half_open_and_closes_on_clean_probe() {
    let g = SwarmGuard::new(active_cfg());
    let ns = "ns/burst";
    assert!(g.record_write_at(ns, 10, 100).is_none());
    assert!(g.record_write_at(ns, 10, 101).is_none());
    assert!(g.record_write_at(ns, 10, 102).is_none());
    let trip = g
        .record_write_at(ns, 10, 103)
        .expect("4th write exceeds max_writes=3");
    assert_eq!(trip.reason.tag(), "write_burst");
    assert_eq!(trip.cooldown_until_secs, 113);

    // During cooldown, writes are refused.
    let err = g
        .check_write_allowed_at(ns, 110)
        .expect_err("tripped during cooldown");
    assert_eq!(err.namespace, ns);
    assert_eq!(g.status().tripped_count, 1);

    // After cooldown (t=170, old window pruned), first check enters HalfOpen.
    assert!(g.check_write_allowed_at(ns, 170).is_ok());
    assert_eq!(g.status().half_open_count, 1);
    // Concurrent second write while probe is in flight is refused.
    assert!(g.check_write_allowed_at(ns, 170).is_err());
    // Clean probe write closes the breaker.
    assert!(g.record_write_at(ns, 10, 170).is_none());
    assert_eq!(g.status().tripped_count, 0);
    assert_eq!(g.status().half_open_count, 0);
}

#[test]
fn token_burn_velocity_trips_breaker_and_reset_restores() {
    let g = SwarmGuard::new(active_cfg());
    let ns = "ns/tokens";
    assert!(g.record_write_at(ns, 600, 200).is_none());
    let trip = g
        .record_write_at(ns, 500, 201)
        .expect("1100 tokens > 1000 limit");
    assert_eq!(trip.reason.tag(), "token_burn_velocity");
    assert!(g.check_write_allowed_at(ns, 202).is_err());

    assert_eq!(g.reset(Some(ns)), 1);
    assert!(g.check_write_allowed_at(ns, 202).is_ok());
}

#[test]
fn monoculture_convergence_and_recall_fanout_trip_breaker() {
    let g = SwarmGuard::new(active_cfg());
    // Monoculture: 3 distinct readers > max_distinct_readers_burst=2
    assert!(
        g.record_recall_at("ns/mono", "m-bad", Some("a1"), 10, 300)
            .is_none()
    );
    assert!(
        g.record_recall_at("ns/mono", "m-bad", Some("a2"), 10, 301)
            .is_none()
    );
    let trip = g
        .record_recall_at("ns/mono", "m-bad", Some("a3"), 10, 302)
        .expect("3 distinct readers > 2");
    assert_eq!(trip.reason.tag(), "monoculture_convergence");
    assert_eq!(trip.root_id.as_deref(), Some("m-bad"));

    // Recall fanout: 4 recalls by same reader > max_recalls_per_memory_window=3
    assert!(
        g.record_recall_at("ns/fan", "m-hot", Some("a1"), 10, 300)
            .is_none()
    );
    assert!(
        g.record_recall_at("ns/fan", "m-hot", Some("a1"), 10, 301)
            .is_none()
    );
    assert!(
        g.record_recall_at("ns/fan", "m-hot", Some("a1"), 10, 302)
            .is_none()
    );
    let fan_trip = g
        .record_recall_at("ns/fan", "m-hot", Some("a1"), 10, 303)
        .expect("4 recalls > 3");
    assert_eq!(fan_trip.reason.tag(), "recall_fanout");
}

#[test]
fn contradiction_storm_trips_breaker_and_emits_signed_audit_event() {
    let g = SwarmGuard::new(active_cfg());
    let ns = "ns/storm";
    assert!(g.record_contradiction_at(ns, Some("r1"), 400).is_none());
    assert!(g.record_contradiction_at(ns, Some("r1"), 401).is_none());
    let trip = g
        .record_contradiction_at(ns, Some("r1"), 402)
        .expect("3 contradictions > 2");
    assert_eq!(trip.reason.tag(), "contradiction_storm");

    let dir = tempfile::tempdir().expect("tempdir");
    let conn = crate::db::open(&dir.path().join("sg.db")).expect("open sqlite");
    emit_trip_audit_sqlite(&conn, &trip);
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            rusqlite::params![crate::signed_events::event_types::SWARM_CIRCUIT_BREAKER_TRIPPED],
            |r| r.get(0),
        )
        .expect("count signed_events");
    assert_eq!(
        count, 1,
        "signed swarm.circuit_breaker.tripped event emitted"
    );
}

#[test]
fn enterprise_defaults_and_token_estimator() {
    let cfg = SwarmGuardConfig::enterprise_defaults();
    assert!(cfg.enabled);
    assert_eq!(estimate_tokens(0), 1);
    assert_eq!(estimate_tokens(400), 100);
}

#[test]
fn bounded_memory_under_adversarial_namespace_and_memory_flood() {
    let g = SwarmGuard::new(active_cfg());
    // Trip one namespace first and verify it is NEVER evicted under flood.
    let tripped_ns = "ns/must-stay-tripped";
    for i in 0..4_u64 {
        let _ = g.record_write_at(tripped_ns, 5, 100 + i);
    }
    assert!(g.check_write_allowed_at(tripped_ns, 104).is_err());

    // Flood > MAX_TRACKED_NAMESPACES unique namespaces.
    for i in 0..(MAX_TRACKED_NAMESPACES + 250) {
        let ns = format!("ns/flood-{i}");
        let _ = g.record_write_at(&ns, 1, 200 + (i as u64));
    }
    let tracked_ns = g.status().namespaces.len();
    assert!(
        tracked_ns <= MAX_TRACKED_NAMESPACES,
        "tracked namespaces ({tracked_ns}) must stay <= {MAX_TRACKED_NAMESPACES}"
    );
    // The tripped namespace must still be present and tripped.
    assert!(
        g.check_write_allowed_at(tripped_ns, 104).is_err(),
        "tripped namespace must never be evicted by closed-namespace flood"
    );

    // Flood > MAX_TRACKED_MEMORIES_PER_NS unique memory IDs in one namespace.
    let hot_ns = "ns/hot-recalls";
    for i in 0..(MAX_TRACKED_MEMORIES_PER_NS + 200) {
        let mid = format!("mem-{i}");
        let _ = g.record_recall_at(hot_ns, &mid, Some("a1"), 1, 500 + (i as u64));
    }
    let guard = g.inner.lock().unwrap_or_else(|e| e.into_inner());
    let win = guard.namespaces.get(hot_ns).expect("hot_ns present");
    assert!(
        win.recalls_by_memory.len() <= MAX_TRACKED_MEMORIES_PER_NS,
        "recalls_by_memory ({}) must stay <= {MAX_TRACKED_MEMORIES_PER_NS}",
        win.recalls_by_memory.len()
    );
}

#[test]
fn half_open_probe_guard_releases_on_failed_write_and_lease_timeout() {
    let g = SwarmGuard::new(active_cfg());
    let ns = "ns/probe-recovery";
    for i in 0..4_u64 {
        let _ = g.record_write_at(ns, 5, 100 + i);
    }
    // Cooldown expires at 113; acquire a probe and drop it WITHOUT disarming
    // (simulating a failed/refused write).
    {
        let _probe = g
            .acquire_write_probe_at(ns, 113)
            .expect("first probe admitted after cooldown");
        // Concurrent second caller is refused while probe is held.
        assert!(g.acquire_write_probe_at(ns, 113).is_err());
    }
    // Probe dropped without disarm -> immediately released; next caller succeeds!
    {
        let mut probe = g
            .acquire_write_probe_at(ns, 114)
            .expect("probe slot must be released after failed write");
        probe.disarm();
    }
    // Simulate a leaked/stalled probe (disarmed without record_write):
    // within lease it blocks, after DEFAULT_PROBE_LEASE_SECS it is reclaimed!
    assert!(g.acquire_write_probe_at(ns, 120).is_err());
    let mut reclaimed = g
        .acquire_write_probe_at(ns, 114 + DEFAULT_PROBE_LEASE_SECS)
        .expect("stalled probe lease must be reclaimed after timeout");
    reclaimed.disarm();
    assert!(g.record_write_at(ns, 5, 200).is_none());
    assert!(g.check_write_allowed_at(ns, 201).is_ok());
}

#[test]
fn auto_record_stop_engages_sqlite_record_stop_on_trip() {
    let mut cfg = active_cfg();
    cfg.auto_record_stop = true;
    let g = SwarmGuard::new(cfg);
    let ns = "ns/auto-stop";
    let mut trip = None;
    for i in 0..4_u64 {
        trip = g.record_write_at(ns, 5, 300 + i);
    }
    let snap = trip.expect("write burst trips");
    assert!(snap.auto_record_stop);

    let dir = tempfile::tempdir().expect("tempdir");
    let conn = crate::db::open(&dir.path().join("autostop.db")).expect("open sqlite");
    emit_trip_audit_sqlite(&conn, &snap);
    let st = crate::storage::record_stop::status_sqlite(&conn).expect("record_stop status");
    assert!(
        st.stopped,
        "auto_record_stop=true must engage sqlite record_stop on trip"
    );
}
