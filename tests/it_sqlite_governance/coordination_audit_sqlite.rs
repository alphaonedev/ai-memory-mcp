// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::coordination_audit::tests` (#10749 Phase 3c):
//! SQLite-backed coordination audit tests.

use ai_memory::coordination_audit::{
    ACTION_CREATE, CHECKPOINT_RESOLVE, LEASE_ACQUIRE, SIGNAL_SEND, emit,
};

fn fresh() -> rusqlite::Connection {
    ai_memory::storage::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

#[test]
fn emit_appends_exactly_one_row_attributed_to_actor() {
    let conn = fresh();
    emit(
        &conn,
        ACTION_CREATE,
        "ai:alice",
        &["action-1", "ai:alice", "create"],
    );

    let (count, agent): (i64, String) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(agent_id), '') FROM signed_events \
             WHERE event_type = ?1",
            rusqlite::params![ACTION_CREATE],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("query audit row");
    assert_eq!(count, 1, "expected exactly one {ACTION_CREATE} audit row");
    assert_eq!(agent, "ai:alice", "row attributed to the actor");
}

#[test]
fn emit_keeps_the_append_only_chain_intact() {
    let conn = fresh();
    emit(&conn, LEASE_ACQUIRE, "holder-a", &["lease-1", "holder-a"]);
    emit(
        &conn,
        CHECKPOINT_RESOLVE,
        "resolver-b",
        &["cp-1", "resolver-b", "resolved"],
    );

    let report = ai_memory::signed_events::verify_audit_trail(&conn, None, None).expect("verify");
    assert!(report.chain_intact, "chain must verify; report={report:?}");
    assert!(report.total_events >= 2);
}

#[test]
fn emit_hashes_distinct_identities_to_distinct_payload_hashes() {
    let conn = fresh();
    emit(&conn, SIGNAL_SEND, "ai:a", &["sig-1", "ai:a"]);
    emit(&conn, SIGNAL_SEND, "ai:a", &["sig-2", "ai:a"]);

    let distinct: i64 = conn
        .query_row(
            "SELECT COUNT(DISTINCT payload_hash) FROM signed_events WHERE event_type = ?1",
            rusqlite::params![SIGNAL_SEND],
            |r| r.get(0),
        )
        .expect("query distinct payload hashes");
    assert_eq!(
        distinct, 2,
        "distinct identity_parts → distinct payload_hash"
    );
}
