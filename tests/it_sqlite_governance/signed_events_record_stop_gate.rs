// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::signed_events::record_stop_gate` (#10749 Phase 3c
//! security test-ref reduction): SQLite-backed record-stop and schema-ahead
//! gate tests.

use ai_memory::signed_events::record_stop_gate_test_support::{
    SCOPE_RECORD_AND_READ_PLANE, WriteGateError, conn_key, engage_flag_for_key, gate_l1_write_conn,
    gate_l1_write_conn_without_schema_gate, gate_read_conn_l1, gate_storage_conn_rusqlite,
    release_flag_for_key, write_gate_err_to_rusqlite,
};

#[test]
fn gate_l1_write_conn_rusqlite_wraps_stop_refusal() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let conn = ai_memory::storage::open(&tmp.path().join("gate.db")).expect("open db");
    let key = conn_key(&conn);
    engage_flag_for_key(&key, "ai:test-op", SCOPE_RECORD_AND_READ_PLANE);
    let err = gate_storage_conn_rusqlite(&conn, write_gate_err_to_rusqlite)
        .expect_err("engaged stop must refuse");
    assert!(err.to_string().contains("ai:test-op"));
    let read_err = gate_read_conn_l1(&conn).expect_err("read-freeze must refuse");
    assert_eq!(
        read_err,
        WriteGateError::RecordStopped {
            issued_by: "ai:test-op".into(),
            scope: SCOPE_RECORD_AND_READ_PLANE.into(),
        }
    );
    release_flag_for_key(&key);
}

#[test]
fn gate_l1_write_conn_refuses_schema_ahead_when_registered_5035() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let conn = ai_memory::storage::open(&tmp.path().join("ahead.db")).expect("open db");
    let ahead = ai_memory::storage::migrations::current_schema_version() + 1;
    conn.execute(
        "INSERT INTO schema_version (version) VALUES (?1)",
        rusqlite::params![ahead],
    )
    .expect("stamp ahead schema");
    let err = gate_l1_write_conn(&conn).expect_err("ahead schema must refuse");
    assert!(
        matches!(err, WriteGateError::SchemaAheadOfBinary { .. }),
        "expected SchemaAheadOfBinary, got {err:?}"
    );
}

#[test]
fn gate_l1_write_conn_fails_closed_when_schema_gate_unregistered_5035() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let conn = ai_memory::storage::open(&tmp.path().join("unreg.db")).expect("open db");
    // With `schema_version` present, an unregistered live schema gate MUST
    // fail closed rather than silently admitting the write.
    let err = gate_l1_write_conn_without_schema_gate(&conn)
        .expect_err("unregistered schema gate on DB with schema_version must refuse");
    match err {
        WriteGateError::RecordStopIndeterminate { reason } => {
            assert!(
                reason.contains("live schema-ahead gate unregistered"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected RecordStopIndeterminate, got {other:?}"),
    }

    // Partial-fixture parity with `schema_guard::gate_live_sqlite_write`:
    // a DB without a `schema_version` table defers.
    conn.execute("DROP TABLE schema_version", [])
        .expect("drop schema_version");
    gate_l1_write_conn_without_schema_gate(&conn)
        .expect("partial fixture without schema_version defers");
}
