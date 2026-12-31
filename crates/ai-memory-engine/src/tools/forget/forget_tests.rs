// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Tests for `handle_forget`, `handle_stats`, and the D1.5/D1.6 schema parity
//! checks for `memory_stats` and `memory_forget`.

use super::*;
use crate::models::Memory;
use crate::storage as db;

mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_stats`.
    //! Shared helpers live at [`crate::parity_test_helpers`].
    use super::*;
    use crate::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn stats_parity_986() {
        let derived = derived_props_for::<StatsRequest>();
        assert_property_set_parity("memory_stats", &derived);
        assert_descriptions_match("memory_stats", &derived);
    }

    #[test]
    fn stats_tool_metadata_986() {
        assert_eq!(StatsTool::name(), "memory_stats");
        assert_eq!(StatsTool::family(), "meta");
    }
}

mod d1_6_987_tests {
    //! D1.6 (#987) — schema parity for `memory_forget`.
    use super::*;
    use crate::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn forget_parity_987() {
        let derived = derived_props_for::<ForgetRequest>();
        assert_property_set_parity("memory_forget", &derived);
        assert_descriptions_match("memory_forget", &derived);
    }

    #[test]
    fn forget_tool_metadata_987() {
        assert_eq!(ForgetTool::name(), "memory_forget");
        assert_eq!(ForgetTool::family(), "lifecycle");
    }
}

pub(super) fn fresh_conn() -> rusqlite::Connection {
    db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

pub(super) fn insert_one(conn: &rusqlite::Connection, ns: &str, title: &str, tier: Tier) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: format!("body for {title}"),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({"agent_id": "ai:test"}),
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
    db::insert(conn, &mem).expect("insert")
}

// #1772 — insert a memory carrying an explicit `metadata` (so the test can
// control `agent_id` — owned by `owner`, or unstamped via `{}`).
pub(super) fn insert_meta(
    conn: &rusqlite::Connection,
    ns: &str,
    title: &str,
    metadata: Value,
) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: format!("body for {title}"),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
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
    db::insert(conn, &mem).expect("insert")
}

// #1772 — install a namespace standard on `ns` gating `delete` at
// `delete_level`, owned by `owner` (so Owner-level checks have a target).
pub(super) fn install_delete_policy(
    conn: &rusqlite::Connection,
    ns: &str,
    delete_level: crate::models::GovernanceLevel,
    owner: &str,
) {
    use crate::models::{CorePolicy, GovernancePolicy, default_metadata};
    let policy = GovernancePolicy {
        core: CorePolicy {
            delete: delete_level,
            ..CorePolicy::default()
        },
        ..Default::default()
    };
    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert("agent_id".to_string(), Value::String(owner.to_string()));
        obj.insert(
            "governance".to_string(),
            serde_json::to_value(&policy).unwrap(),
        );
    }
    let standard = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: format!("_standards-{ns}"),
        title: format!("std-{ns}"),
        content: "policy".to_string(),
        tags: vec![],
        priority: 9,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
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
    let sid = db::insert(conn, &standard).expect("insert standard");
    db::set_namespace_standard(conn, ns, &sid, None).expect("set standard");
}

// Dry-run path: returns would_delete count without removing rows.
#[test]
fn forget_dry_run_counts_without_deleting() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = fresh_conn();
    let _ = insert_one(&conn, "forget-ns", "a", Tier::Short);
    let _ = insert_one(&conn, "forget-ns", "b", Tier::Short);
    let resp = handle_forget(
        &conn,
        &json!({"namespace": "forget-ns", "dry_run": true}),
        false,
        None,
    )
    .expect("ok");
    assert_eq!(resp["dry_run"], true);
    assert_eq!(resp["would_delete"].as_u64(), Some(2));
    // Rows must still exist.
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = 'forget-ns'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 2);
}

// Real-delete path: removes matching rows, returns deleted count.
#[test]
fn forget_deletes_matching_rows() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = fresh_conn();
    let _ = insert_one(&conn, "del-ns", "a", Tier::Short);
    let _ = insert_one(&conn, "del-ns", "b", Tier::Short);
    let resp = handle_forget(
        &conn,
        &json!({"namespace": "del-ns", "dry_run": false}),
        false,
        None,
    )
    .expect("ok");
    assert_eq!(resp["deleted"].as_u64(), Some(2));
    assert_eq!(resp["archived"], false);
}

// Archive flag wired through verbatim.
#[test]
fn forget_with_archive_propagates_flag() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = fresh_conn();
    let _ = insert_one(&conn, "arc-ns", "a", Tier::Mid);
    let resp = handle_forget(&conn, &json!({"namespace": "arc-ns"}), true, None).expect("ok");
    assert_eq!(resp["archived"], true);
    assert_eq!(resp["deleted"].as_u64(), Some(1));
}

// Tier filter is parsed and forwarded.
#[test]
fn forget_with_tier_filter() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = fresh_conn();
    let _ = insert_one(&conn, "tier-ns", "s", Tier::Short);
    let _ = insert_one(&conn, "tier-ns", "m", Tier::Mid);
    let resp = handle_forget(
        &conn,
        &json!({"namespace": "tier-ns", "tier": Tier::Short.as_str()}),
        false,
        None,
    )
    .expect("ok");
    // Only the short-tier row should be deleted.
    assert_eq!(resp["deleted"].as_u64(), Some(1));
}

// v1.0.0 #3130 — an invalid tier string is REFUSED, and the refusal
// names the valid values. Pre-fix it fell back to `None`, which
// `db::forget` reads as "no tier constraint": this very test asserted
// `would_delete == 1` for a row the caller's filter excluded, and a
// non-dry-run of the same call erased every tier in the namespace.
#[test]
fn forget_with_invalid_tier_string_is_refused_3130() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = fresh_conn();
    let _ = insert_one(&conn, "bad-tier-ns", "x", Tier::Mid);
    let err = handle_forget(
        &conn,
        &json!({"namespace": "bad-tier-ns", "tier": "not-a-tier", "dry_run": true}),
        false,
        None,
    )
    .expect_err("an unrecognised tier must be refused");
    assert!(err.contains("invalid tier"), "got: {err}");
    assert!(
        err.contains(Tier::VALUES_HINT),
        "must name the valid tiers: {err}"
    );
    // And nothing was erased: the row is still there.
    let still = crate::storage::list(
        &conn,
        Some("bad-tier-ns"),
        None,
        10,
        0,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .expect("list");
    assert_eq!(still.len(), 1, "a refused forget must erase nothing");
}

// Substrate error path: no namespace, no pattern, no tier → error.
#[test]
fn forget_no_filter_returns_error() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = fresh_conn();
    let err = handle_forget(&conn, &json!({"dry_run": true}), false, None).unwrap_err();
    assert!(!err.is_empty());
}

// handle_stats — returns a serializable stats object.
#[test]
fn stats_returns_object_shape() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = fresh_conn();
    let _ = insert_one(&conn, "stats-ns", "a", Tier::Short);
    let resp = handle_stats(&conn, Path::new(":memory:")).expect("ok");
    assert!(resp.is_object(), "stats must be an object");
}

// #1602 — dry-run is a sighted preview: the matched rows'
// id/title/namespace/tier ride along with the count.
#[test]
fn forget_dry_run_lists_matched_rows_1602() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = fresh_conn();
    let id_a = insert_one(&conn, "preview-ns", "alpha row", Tier::Short);
    let id_b = insert_one(&conn, "preview-ns", "beta row", Tier::Short);
    let resp = handle_forget(
        &conn,
        &json!({"namespace": "preview-ns", "dry_run": true}),
        false,
        None,
    )
    .expect("ok");
    assert_eq!(resp["would_delete"].as_u64(), Some(2));
    assert_eq!(resp["truncated"], false);
    let rows = resp["rows"].as_array().expect("rows array");
    assert_eq!(rows.len(), 2);
    let ids: Vec<&str> = rows.iter().filter_map(|r| r["id"].as_str()).collect();
    assert!(ids.contains(&id_a.as_str()) && ids.contains(&id_b.as_str()));
    let titles: Vec<&str> = rows.iter().filter_map(|r| r["title"].as_str()).collect();
    assert!(titles.contains(&"alpha row") && titles.contains(&"beta row"));
    assert!(rows.iter().all(|r| r["namespace"] == "preview-ns"));
    assert!(rows.iter().all(|r| r["tier"] == Tier::Short.as_str()));
}

// #1602 — a corpus larger than the preview cap sets truncated=true,
// caps the listing, and keeps the count exact.
#[test]
fn forget_dry_run_truncates_past_preview_cap_1602() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = fresh_conn();
    let total = DRY_RUN_PREVIEW_CAP + 5;
    for i in 0..total {
        let _ = insert_one(&conn, "cap-ns", &format!("row {i}"), Tier::Short);
    }
    let resp = handle_forget(
        &conn,
        &json!({"namespace": "cap-ns", "dry_run": true}),
        false,
        None,
    )
    .expect("ok");
    assert_eq!(resp["would_delete"].as_u64(), Some(total as u64));
    assert_eq!(resp["truncated"], true);
    assert_eq!(
        resp["rows"].as_array().map(Vec::len),
        Some(DRY_RUN_PREVIEW_CAP)
    );
}

// #1602 — live run returns the deleted ids so archive recovery is
// one memory_archive_restore call.
#[test]
fn forget_live_run_returns_deleted_ids_1602() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = fresh_conn();
    let id_a = insert_one(&conn, "live-ns", "a", Tier::Mid);
    let id_b = insert_one(&conn, "live-ns", "b", Tier::Mid);
    let resp = handle_forget(&conn, &json!({"namespace": "live-ns"}), true, None).expect("ok");
    assert_eq!(resp["deleted"].as_u64(), Some(2));
    assert_eq!(resp["truncated"], false);
    let ids: Vec<&str> = resp["deleted_ids"]
        .as_array()
        .expect("deleted_ids array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(ids.contains(&id_a.as_str()) && ids.contains(&id_b.as_str()));
}

// #3761 — a driver fault behind the dry-run count reaches the caller
// as the storage class, never as SQL text. RED on the base tree, where
// the `match`-arm `.map_err(|e| e.to_string())` rendered
// `no such table: memories` verbatim.
#[test]
fn dry_run_count_fault_renders_closed_3761() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = fresh_conn();
    conn.execute_batch("DROP TABLE memories")
        .expect("drop memories");
    let err = handle_forget(
        &conn,
        &json!({"namespace": "ns3761", "dry_run": true}),
        false,
        None,
    )
    .expect_err("a dropped memories table must fail the dry-run count");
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

// #3761 — the live-run preview arm: same closed render, same sink.
#[test]
fn live_preview_fault_renders_closed_3761() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = fresh_conn();
    conn.execute_batch("DROP TABLE memories")
        .expect("drop memories");
    let err = handle_forget(&conn, &json!({"namespace": "ns3761"}), false, None)
        .expect_err("a dropped memories table must fail the live preview");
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
