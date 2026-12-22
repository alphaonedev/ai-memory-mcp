// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::governance::audit::tail_tests` (#10749 Phase 3c):
//! SQLite-backed #4199 forensic sink outage recorder tests.

use std::path::PathBuf;

use ai_memory::governance::audit::test_support::emit_forensic_sink_unavailable_on;
use ai_memory::governance::audit::{ForensicTailUnreadable, OutageRecord};
use ai_memory::storage::record_forensic_sink_unavailable;
use tempfile::TempDir;

fn outage(path: &str, cause: &str) -> ForensicTailUnreadable {
    ForensicTailUnreadable {
        path: PathBuf::from(path),
        cause: cause.to_string(),
    }
}

fn outage_rows(conn: &rusqlite::Connection) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
        [ai_memory::signed_events::event_types::FORENSIC_SINK_UNAVAILABLE],
        |r| r.get(0),
    )
    .unwrap()
}

fn scratch_tempdir() -> TempDir {
    let root = ai_memory::workspace_paths::workspace_local_runs().join("audit-tail-sqlite");
    std::fs::create_dir_all(&root).expect("mkdir scratch root");
    tempfile::tempdir_in(&root).expect("tempdir")
}

#[test]
fn outage_row_is_deduplicated_per_path_and_cause_4199() {
    let tmp = scratch_tempdir();
    let db = tmp.path().join("m.db");
    drop(ai_memory::storage::open(&db).unwrap());
    let a = outage("/x/forensic-2026-07-31.jsonl", "no parseable row");
    assert_eq!(
        record_forensic_sink_unavailable(&db, &a).unwrap(),
        OutageRecord::Recorded
    );
    assert_eq!(
        record_forensic_sink_unavailable(&db, &a).unwrap(),
        OutageRecord::Duplicate
    );
    let b = outage("/x/forensic-2026-07-31.jsonl", "permission denied");
    assert_eq!(
        record_forensic_sink_unavailable(&db, &b).unwrap(),
        OutageRecord::Recorded
    );
    let conn = ai_memory::storage::open_unmigrated(&db).unwrap();
    assert_eq!(outage_rows(&conn), 2);
}

#[test]
fn outage_dedupe_does_not_outlive_its_day_4199() {
    let tmp = scratch_tempdir();
    let db = tmp.path().join("m.db");
    let conn = ai_memory::storage::open(&db).unwrap();
    let a = outage("/x/forensic-2026-07-31.jsonl", "no parseable row");
    assert!(emit_forensic_sink_unavailable_on(&conn, &a, "2026-07-31").unwrap());
    assert!(!emit_forensic_sink_unavailable_on(&conn, &a, "2026-07-31").unwrap());
    assert!(emit_forensic_sink_unavailable_on(&conn, &a, "2026-08-01").unwrap());
    assert_eq!(outage_rows(&conn), 2);
}

#[test]
fn outage_recorder_never_creates_or_migrates_a_store_4199() {
    let tmp = scratch_tempdir();
    let err = outage("/x/f.jsonl", "unreadable");
    let absent = tmp.path().join("absent.db");
    assert!(matches!(
        record_forensic_sink_unavailable(&absent, &err).unwrap(),
        OutageRecord::Skipped(_)
    ));
    assert!(!absent.exists(), "an absent store is not created");
    let empty = tmp.path().join("empty.db");
    std::fs::write(&empty, b"").unwrap();
    assert!(matches!(
        record_forensic_sink_unavailable(&empty, &err).unwrap(),
        OutageRecord::Skipped(_)
    ));
    let conn = ai_memory::storage::open_unmigrated(&empty).unwrap();
    let tables: i64 = conn
        .query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))
        .unwrap();
    assert_eq!(tables, 0, "an un-bootstrapped store is not bootstrapped");
}
