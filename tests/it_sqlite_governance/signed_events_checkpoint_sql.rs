// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::signed_events::checkpoint_sql::tests` (#10749 Phase 3c):
//! SQLite-backed checkpoint insert write-gate test.

use ai_memory::models::{Checkpoint, CheckpointState, ConditionType};
use ai_memory::signed_events::record_stop_gate_test_support::{
    SCOPE_RECORD_PLANE, conn_key, engage_flag_for_key, insert_checkpoint_gated,
    release_flag_for_key,
};

#[test]
fn insert_gated_enforces_write_gate_unconditionally() {
    let root = ai_memory::workspace_paths::workspace_local_runs();
    std::fs::create_dir_all(&root).expect("mkdir scratch root");
    let tmp = tempfile::Builder::new()
        .prefix("cp-gate-")
        .tempdir_in(&root)
        .expect("tempdir");
    let conn = ai_memory::storage::open(&tmp.path().join("cp_gate.db")).expect("open db");
    let key = conn_key(&conn);
    engage_flag_for_key(&key, "ai:cp-stopper", SCOPE_RECORD_PLANE);
    let cp = Checkpoint {
        id: "cp-refused-1".into(),
        namespace: "ns".into(),
        title: "t".into(),
        condition_type: ConditionType::default(),
        condition: serde_json::json!({}),
        state: CheckpointState::Pending,
        created_by: "ai:test".into(),
        resolved_by: None,
        resolution: None,
        resolution_note: None,
        signature: vec![],
        resolver_pubkey: vec![],
        created_at: 1,
        deadline_at: None,
        resolved_at: None,
        metadata: serde_json::json!({}),
    };
    let err = insert_checkpoint_gated(&conn, &cp, |e| {
        rusqlite::Error::ToSqlConversionFailure(Box::new(e))
    })
    .expect_err("engaged record-stop must unconditionally refuse checkpoint insert");
    assert!(err.to_string().contains("ai:cp-stopper"));
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM checkpoints WHERE id = 'cp-refused-1'",
            [],
            |r| r.get(0),
        )
        .expect("count checkpoints");
    assert_eq!(count, 0, "refused insert must write zero rows");
    release_flag_for_key(&key);
}
