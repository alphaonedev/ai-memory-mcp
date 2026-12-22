// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::spawn_audit::tests` (#10749 Phase 3c):
//! SQLite-backed `emit_spawn_audit` test.

use ai_memory::signed_events::event_types::PROCESS_SPAWN_AUDITED;
use ai_memory::spawn_audit::{CALLER_CLI_NAMESPACE_GIT, emit_spawn_audit};

#[test]
fn emit_writes_one_verifiable_row() {
    let root = ai_memory::workspace_paths::workspace_local_runs();
    std::fs::create_dir_all(&root).expect("mkdir scratch root");
    let dir = tempfile::Builder::new()
        .prefix("spawn-audit-")
        .tempdir_in(&root)
        .expect("tempdir");
    let path = dir.path().join("audit.db");
    {
        let conn = ai_memory::db::open(&path).expect("init db");
        emit_spawn_audit(&conn, "git", CALLER_CLI_NAMESPACE_GIT).expect("emit");
    }
    let conn = ai_memory::db::open(&path).expect("reopen");
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            [PROCESS_SPAWN_AUDITED],
            |r| r.get(0),
        )
        .expect("count spawn rows");
    assert_eq!(count, 1, "exactly one process.spawn_audited row expected");
    let report = ai_memory::signed_events::verify_audit_trail(&conn, None, None).expect("verify");
    assert!(report.chain_intact, "chain must be intact: {report:?}");
    assert_eq!(
        report.total_events, 1,
        "the spawn row is counted: {report:?}"
    );
}
