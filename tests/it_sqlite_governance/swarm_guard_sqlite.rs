// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::swarm_guard::swarm_guard_tests` (#10749 Phase 3c):
//! SQLite-backed swarm guard audit & `auto_record_stop` tests.

use ai_memory::storage::swarm_guard_stop::emit_trip_audit_sqlite;
use ai_memory::swarm_guard::{SwarmGuard, SwarmGuardConfig};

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

fn scratch_tempdir() -> tempfile::TempDir {
    let root = ai_memory::workspace_paths::workspace_local_runs().join("swarm-guard-sqlite");
    std::fs::create_dir_all(&root).expect("mkdir scratch root");
    tempfile::tempdir_in(&root).expect("tempdir")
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

    let dir = scratch_tempdir();
    let conn = ai_memory::db::open(&dir.path().join("sg.db")).expect("open sqlite");
    emit_trip_audit_sqlite(&conn, &trip);
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            rusqlite::params![ai_memory::signed_events::event_types::SWARM_CIRCUIT_BREAKER_TRIPPED],
            |r| r.get(0),
        )
        .expect("count signed_events");
    assert_eq!(
        count, 1,
        "signed swarm.circuit_breaker.tripped event emitted"
    );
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

    let dir = scratch_tempdir();
    let conn = ai_memory::db::open(&dir.path().join("autostop.db")).expect("open sqlite");
    emit_trip_audit_sqlite(&conn, &snap);
    let st = ai_memory::storage::record_stop::status_sqlite(&conn).expect("record_stop status");
    assert!(
        st.stopped,
        "auto_record_stop=true must engage sqlite record_stop on trip"
    );
}
