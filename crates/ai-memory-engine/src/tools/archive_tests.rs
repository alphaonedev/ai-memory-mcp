// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `src/mcp/tools/archive.rs` (extracted for `#10749` Phase 3B).

use super::*;
use serde_json::json;

fn open_conn() -> rusqlite::Connection {
    crate::db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

#[test]
fn handle_archive_restore_missing_id_errors() {
    // Hits the `id is required` branch on line 24.
    let conn = open_conn();
    let err = handle_archive_restore(&conn, &json!({}), None).unwrap_err();
    assert!(err.contains("id"), "got: {err}");
}

#[test]
fn handle_archive_restore_invalid_id_maps_validator_error() {
    // Covers `validate_id(...).map_err(...)` on line 25.
    let conn = open_conn();
    let err = handle_archive_restore(&conn, &json!({"id": "not-a-valid-uuid"}), None).unwrap_err();
    assert!(!err.is_empty(), "expected non-empty validator error");
}

#[test]
fn handle_archive_restore_unknown_uuid_returns_not_found() {
    // Well-formed UUID but no row exists → line 28 "not found in archive".
    let conn = open_conn();
    let err = handle_archive_restore(
        &conn,
        &json!({"id": "00000000-0000-0000-0000-000000000000"}),
        None,
    )
    .unwrap_err();
    assert!(err.contains("not found"), "got: {err}");
}

#[test]
fn handle_archive_list_default_paging_returns_empty() {
    // Exercises `params["limit"].as_u64().unwrap_or(50)` and
    // `params["offset"].as_u64().unwrap_or(0)` defaults on lines 13-14.
    let conn = open_conn();
    let result = handle_archive_list(&conn, &json!({}), None).expect("list ok");
    assert_eq!(result["count"], 0);
    assert!(result["archived"].is_array());
}

#[test]
fn handle_archive_stats_returns_object() {
    // Covers the `archive_stats(...).map_err(...)` happy path
    // (line 73) on an empty DB. The stats schema is an object.
    let conn = open_conn();
    let result = handle_archive_stats(&conn, None).expect("stats ok");
    assert!(
        result.is_object(),
        "archive_stats must return a JSON object on empty DB, got: {result}"
    );
}

/// v1.0.0 #3382 — insert a row owned by `agent_id` and ARCHIVE it,
/// returning its id.
fn seed_archived(conn: &rusqlite::Connection, ns: &str, title: &str, agent_id: &str) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = crate::models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: crate::models::Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: format!("archived body for {title}"),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({"agent_id": agent_id, "scope": "private"}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let id = crate::db::insert(conn, &mem).expect("insert");
    assert!(
        crate::db::archive_memory(conn, &id, Some("test")).expect("archive"),
        "seed row must archive"
    );
    id
}

/// v1.0.0 #3382 (DENIED direction) — `memory_archive_list` no longer hands
/// one tenant another tenant's archived title, content and
/// `metadata.agent_id`.
#[test]
fn archive_list_is_owner_scoped_3382() {
    let conn = open_conn();
    seed_archived(&conn, "alice/notes", "alice-archived-secret", "ai:alice");
    seed_archived(&conn, "bob/notes", "bob-archived", "ai:bob");

    let out = handle_archive_list(&conn, &json!({}), Some("ai:bob")).expect("list ok");
    assert_eq!(out["count"], json!(1), "got: {out}");
    let rendered = out.to_string();
    assert!(
        !rendered.contains("alice-archived-secret") && !rendered.contains("ai:alice"),
        "another owner's archived row leaked: {rendered}"
    );
    assert!(rendered.contains("bob-archived"), "own row missing: {out}");
}

/// #3382 — the aggregate is corpus-shape metadata and is scoped the same
/// way the listing is.
#[test]
fn archive_stats_is_owner_scoped_3382() {
    let conn = open_conn();
    seed_archived(&conn, "alice/notes", "alice-archived-secret", "ai:alice");
    seed_archived(&conn, "bob/notes", "bob-archived", "ai:bob");

    let out = handle_archive_stats(&conn, Some("ai:bob")).expect("stats ok");
    assert_eq!(out["archived_total"], json!(1), "got: {out}");
    let by_ns = out["by_namespace"].as_array().expect("by_namespace array");
    assert_eq!(by_ns.len(), 1, "got: {out}");
    assert_eq!(by_ns[0]["namespace"], json!("bob/notes"), "got: {out}");
}

/// #3382 (DENIED direction) — a non-owner cannot pull another owner's
/// archived row back into the live working set, and the refusal is the
/// SAME message an absent id produces (no archived-id oracle).
#[test]
fn archive_restore_refuses_non_owner_3382() {
    let conn = open_conn();
    let alice = seed_archived(&conn, "alice/notes", "alice-archived-secret", "ai:alice");

    let err = handle_archive_restore(&conn, &json!({"id": alice.clone()}), Some("ai:bob"))
        .expect_err("non-owner restore must be refused");
    assert_eq!(err, crate::errors::msg::NOT_FOUND_IN_ARCHIVE, "got: {err}");
    // Fail CLOSED: the row stays archived and never becomes live.
    let live: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE id = ?1",
            rusqlite::params![alice],
            |r| r.get(0),
        )
        .expect("count live");
    assert_eq!(live, 0, "a refused restore must not resurrect the row");
    let archived: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM archived_memories WHERE id = ?1",
            rusqlite::params![alice],
            |r| r.get(0),
        )
        .expect("count archived");
    assert_eq!(archived, 1, "a refused restore must not consume the row");
}

/// #3382 (ALLOWED direction) — the OWNER still restores their own archived
/// row. The gate must not cost the legitimate path.
#[test]
fn archive_restore_allows_owner_3382() {
    let conn = open_conn();
    let alice = seed_archived(&conn, "alice/notes", "alice-archived-secret", "ai:alice");

    let out = handle_archive_restore(&conn, &json!({"id": alice.clone()}), Some("ai:alice"))
        .expect("owner restore must succeed");
    assert_eq!(out["restored"], json!(true));
    assert!(
        crate::db::get(&conn, &alice)
            .expect("get")
            .is_some_and(|m| m.title == "alice-archived-secret"),
        "owner restore must put the row back"
    );
}

/// #3382 — the single-operator default (`caller == None`, no
/// `AI_MEMORY_AGENT_ID`) is byte-for-byte unchanged on all three verbs.
#[test]
fn archive_reads_unscoped_for_single_operator_3382() {
    let conn = open_conn();
    let alice = seed_archived(&conn, "alice/notes", "alice-archived-secret", "ai:alice");
    seed_archived(&conn, "bob/notes", "bob-archived", "ai:bob");

    assert_eq!(
        handle_archive_list(&conn, &json!({}), None).expect("list ok")["count"],
        json!(2)
    );
    assert_eq!(
        handle_archive_stats(&conn, None).expect("stats ok")["archived_total"],
        json!(2)
    );
    handle_archive_restore(&conn, &json!({"id": alice}), None).expect("operator restore");
}

#[test]
fn handle_gc_dry_run_on_empty_db_returns_zero() {
    // Covers the `dry_run = true` branch on lines 82-92.
    let conn = open_conn();
    let result = handle_gc(&conn, &json!({"dry_run": true}), false).expect("gc dry-run ok");
    assert_eq!(result["collected"], 0);
    assert_eq!(result["dry_run"], true);
}

#[test]
fn handle_gc_actual_run_on_empty_db_returns_zero() {
    // Covers the actual-gc branch on lines 94-95 with archive=true.
    let conn = open_conn();
    let result = handle_gc(&conn, &json!({"dry_run": false}), true).expect("gc run ok");
    assert_eq!(result["collected"], 0);
    assert_eq!(result["dry_run"], false);
}

#[test]
fn handle_archive_purge_default_no_filter_succeeds_on_empty_db() {
    // Covers the `older_than_days` None path on line 37, and the
    // permission-Allow happy path (lines 53-54), and the
    // `purge_archive(...)` success branch on lines 68-69.
    let conn = open_conn();
    let result = handle_archive_purge(&conn, &json!({})).expect("purge ok");
    let purged = &result["purged"];
    // Single-branch numeric assertion so the `||` short-circuit
    // doesn't leave the right side unexercised.
    assert!(
        purged.is_number(),
        "expected numeric `purged`, got: {purged}"
    );
}

#[test]
fn archive_purge_refuses_huge_days_and_allows_maximum_3384() {
    let conn = open_conn();
    let err = handle_archive_purge(
        &conn,
        &json!({"older_than_days": i64::MAX, "agent_id": "ai:archive-owner"}),
    )
    .expect_err("huge archive cutoff must be refused without panicking");
    assert!(err.contains("must not exceed 36500"), "got: {err}");

    let value = handle_archive_purge(
        &conn,
        &json!({
            "older_than_days": crate::validate::MAX_DURATION_DAYS,
            "agent_id": "ai:archive-owner",
        }),
    )
    .expect("maximum bounded cutoff remains valid");
    assert_eq!(value["purged"].as_u64(), Some(0));
}

/// #9945 — a malformed or non-positive bound is refused with the exact
/// reason and destroys nothing. Pre-#9945 `as_i64` read `"5"`, `7.5` and
/// `true` as ABSENT, which is the purge-all request, and `0` swept every
/// row through the storage cutoff.
#[test]
fn archive_purge_refuses_malformed_and_non_positive_bound_9945() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let cases = [
        (json!("5"), "older_than_days must be an integer"),
        (json!(7.5), "older_than_days must be an integer"),
        (json!(true), "older_than_days must be an integer"),
        (json!([1]), "older_than_days must be an integer"),
        (json!(u64::MAX), "older_than_days must be an integer"),
        (json!(0), "older_than_days must be at least 1 day (got 0)"),
        (json!(-3), "older_than_days must be at least 1 day (got -3)"),
        (
            json!(36_501),
            "older_than_days must not exceed 36500 days (got 36501)",
        ),
    ];
    let conn = open_conn();
    let id = seed_archived(&conn, "ns9945", "t9945", "ai:archive-owner");
    for (bound, want) in cases {
        let err = handle_archive_purge(
            &conn,
            &json!({"older_than_days": bound, "agent_id": "ai:archive-owner"}),
        )
        .expect_err("invalid bound must refuse");
        assert_eq!(err, want, "bound={bound}");
    }
    let kept: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM archived_memories WHERE id = ?1",
            [&id],
            |r| r.get(0),
        )
        .expect("count archived");
    assert_eq!(kept, 1, "a refused purge destroys nothing");
}

// #3761 — a driver fault behind `memory_archive_restore` reaches the
// caller as the storage class, never as SQL text. RED on the base tree,
// where the `match`-arm `.map_err(|e| e.to_string())` rendered
// `no such table: memories` verbatim. The fault drops the LIVE table
// (the archived-existence probe swallows errors into `Ok(false)` via
// `unwrap_or`, so only the restore INSERT still propagates loudly).
#[test]
fn archive_restore_fault_renders_closed_3761() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = open_conn();
    let id = seed_archived(&conn, "ns3761", "t3761", "ai:test-3761");
    conn.execute_batch("DROP TABLE memories")
        .expect("drop memories");
    let err = handle_archive_restore(&conn, &json!({"id": id}), None)
        .expect_err("a dropped memories table must fail the restore");
    assert_eq!(
        err,
        crate::error_text::DB_ERROR_TEXT,
        "the caller gets the class, got: {err}"
    );
    assert!(
        !err.contains("no such table") && !err.contains("memories"),
        "#3761: driver text must not cross to the caller: {err}"
    );
}

#[test]
fn archive_list_stats_and_purge_db_errors_render_closed() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = open_conn();
    conn.execute_batch("ALTER TABLE archived_memories RENAME TO archived_memories_gone")
        .expect("rename archived_memories");

    let list_err = handle_archive_list(&conn, &json!({}), None).unwrap_err();
    assert_eq!(list_err, crate::error_text::DB_ERROR_TEXT);

    let stats_err = handle_archive_stats(&conn, None).unwrap_err();
    assert_eq!(stats_err, crate::error_text::DB_ERROR_TEXT);

    let purge_err = handle_archive_purge(
        &conn,
        &json!({"older_than_days": 7, "agent_id": "ai:archive-owner"}),
    )
    .unwrap_err();
    assert_eq!(purge_err, crate::error_text::DB_ERROR_TEXT);
}

#[test]
fn archive_purge_refused_subject_records_refuse_audit_and_errors() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = open_conn();
    let err = handle_archive_purge(&conn, &json!({"agent_id": "bad\ncaller"})).unwrap_err();
    assert!(!err.is_empty(), "invalid agent_id must be refused");
}

#[test]
fn gc_sweep_fold_error_dry_run_db_error_and_unreadable_policy_4043() {
    let _envg = crate::identity::agent_id_env_test_lock();

    // 1. Fold failure (record-stop engaged) fails closed on memory_gc.
    // Use a unique disk-backed DB (never `:memory:`) and always release the
    // stop on exit so `SQLITE_FLAGS` keyed by `conn_key` cannot leak across
    // parallel or sequential tests reusing stack addresses.
    let scratch_root = std::env::var_os("TMPDIR")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let stop_dir = tempfile::tempdir_in(scratch_root).expect("disk-backed tempdir");
    let stop_db = stop_dir.path().join("gc_fold_stop.db");
    let conn_stop = crate::db::open(&stop_db).expect("open stop db");
    struct RecordStopReset<'a>(&'a rusqlite::Connection);
    impl Drop for RecordStopReset<'_> {
        fn drop(&mut self) {
            let _ = crate::storage::record_stop::actuate_sqlite(
                self.0,
                false,
                "test-mcp-gc-fold-fail",
                crate::storage::record_stop::SCOPE_RECORD_PLANE,
            );
        }
    }
    crate::storage::record_stop::actuate_sqlite(
        &conn_stop,
        true,
        "test-mcp-gc-fold-fail",
        crate::storage::record_stop::SCOPE_RECORD_PLANE,
    )
    .expect("engage record-stop");
    let _reset_stop = RecordStopReset(&conn_stop);
    let fold_err = handle_gc(&conn_stop, &json!({"dry_run": true}), true).unwrap_err();
    assert!(
        fold_err.contains("record plane stopped"),
        "expected record-stop fold refusal, got: {fold_err}"
    );
    drop(_reset_stop);
    drop(conn_stop);

    // 2. Dropped memories table fails closed on dry_run count and destructive gate probe.
    let conn_drop = open_conn();
    conn_drop
        .execute_batch("DROP TABLE memories")
        .expect("drop memories");
    let dry_err = handle_gc(&conn_drop, &json!({"dry_run": true}), true).unwrap_err();
    assert_eq!(dry_err, crate::error_text::DB_ERROR_TEXT);
    let gate_err = handle_gc(&conn_drop, &json!({}), false).unwrap_err();
    assert_eq!(gate_err, crate::error_text::DB_ERROR_TEXT);

    // 3. Unreadable governance policy on an expired row's namespace is treated as governed (#4043).
    let conn_gov = open_conn();
    let past = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
    let now = chrono::Utc::now().to_rfc3339();
    let mem = crate::models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: crate::models::Tier::Short,
        namespace: "ns-broken-gov".to_string(),
        title: "expired-row".to_string(),
        content: "body".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: Some(past),
        metadata: json!({"agent_id": "ai:test-gov"}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    crate::db::insert(&conn_gov, &mem).expect("insert expired row");
    conn_gov
        .execute_batch("DROP TABLE namespace_meta")
        .expect("drop namespace_meta to trigger unreadable policy");
    let gov_err = handle_gc(&conn_gov, &json!({}), false).unwrap_err();
    assert!(
        gov_err.contains("ns-broken-gov") && gov_err.contains("delete policy"),
        "expected unreadable-policy governance refusal, got: {gov_err}"
    );
}
