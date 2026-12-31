// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::super::*;
use crate::models::{Memory, Tier};
use serde_json::json;

// ------------------------------------------------------------------
// Less-common tool handlers — happy paths
// ------------------------------------------------------------------

#[test]
fn handle_archive_list_returns_empty_when_no_archived() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_archive_list", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["count"], 0);
    assert!(val["archived"].is_array());
}

#[test]
fn handle_archive_list_with_namespace_filter() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_archive_list",
        json!({"namespace": "w12-archive", "limit": 5, "offset": 0}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_archive_restore_unknown_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_archive_restore",
        json!({"id": "00000000-0000-0000-0000-000000000000"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("archive") || msg.contains("not found"));
}

#[test]
fn handle_archive_purge_with_older_than_zero_refused_9945() {
    // #9945 — older_than_days=0 is not a bound: refused over the wire
    // with the exact reason (pre-#9945 it purged every archived row).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_archive_purge", json!({"older_than_days": 0}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    assert_eq!(
        result["content"][0]["text"].as_str(),
        Some("older_than_days must be at least 1 day (got 0)")
    );
}

#[test]
fn handle_archive_stats_returns_struct() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_archive_stats", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    // Stats fields vary; just confirm the response is an object/value.
    assert!(val.is_object() || val.is_number() || val.is_array());
}

#[test]
fn handle_kg_timeline_unknown_source_returns_empty_events() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_timeline",
        json!({"source_id": "00000000-0000-0000-0000-000000000000"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["events"].is_array());
    assert_eq!(val["count"], 0);
}

#[test]
fn handle_kg_timeline_with_since_until_filters() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_timeline",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "since": "2024-01-01T00:00:00Z",
            "until": "2025-01-01T00:00:00Z",
            "limit": 50,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_kg_timeline_invalid_since_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_timeline",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "since": "this-is-not-a-timestamp",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_kg_invalidate_no_match_returns_found_false() {
    let _perm_guard = crate::config::lock_permissions_mode_for_test();
    let _env_guard = crate::identity::agent_id_env_test_lock();
    crate::permissions::clear_active_permission_rules_for_test();
    crate::approvals::clear_synthetic_rules_for_test();
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_invalidate",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "target_id": "11111111-1111-1111-1111-111111111111",
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["found"], false);
}

#[test]
fn handle_kg_invalidate_with_explicit_valid_until() {
    // Seed source + target memories and a link, then invalidate with
    // an explicit timestamp — drives the Some(ts) validation branch
    // and the Some(res) match arm.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-kg".into(),
        title: "src".into(),
        content: "c".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({}),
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
    let mut tgt = src.clone();
    tgt.id = uuid::Uuid::new_v4().to_string();
    tgt.title = "tgt".into();
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();
    db::create_link(&conn, &src_id, &tgt_id, "related_to").unwrap();

    let req = make_tools_call(
        "memory_kg_invalidate",
        json!({
            "source_id": src_id,
            "target_id": tgt_id,
            "relation": "related_to",
            "valid_until": "2025-01-01T00:00:00Z",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["found"], true);
    assert_eq!(val["valid_until"], "2025-01-01T00:00:00Z");
}

#[test]
fn handle_kg_invalidate_invalid_valid_until_format() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_invalidate",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "target_id": "11111111-1111-1111-1111-111111111111",
            "relation": "related_to",
            "valid_until": "not-a-date",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_kg_query_with_max_depth_and_filters() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_query",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "max_depth": 2,
            "valid_at": "2025-01-01T00:00:00Z",
            "allowed_agents": ["agent-a", "agent-b"],
            "limit": 10,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["max_depth"], 2);
    assert!(val["memories"].is_array());
}

#[test]
fn handle_kg_query_invalid_valid_at() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_query",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "valid_at": "garbage",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_kg_query_rejects_invalid_agent_id() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_query",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "allowed_agents": ["bad agent with spaces!!"],
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_session_start_happy_returns_memories() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Seed a memory so list returns at least one row.
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-session".into(),
        title: "seed".into(),
        content: "c".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({}),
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
    db::insert(&conn, &mem).unwrap();
    let req = make_tools_call(
        "memory_session_start",
        json!({"namespace": "w12-session", "limit": 5, "format": "json"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["mode"], "session_start");
    assert!(val["memories"].is_array());
}

#[test]
fn handle_session_start_empty_namespace_returns_zero() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_session_start",
        json!({"namespace": "w12-empty-ns", "format": "json"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["count"], 0);
}

/// B4 (R2-LOW) — `handle_session_start` MUST call
/// `validate::validate_namespace` so a space-containing
/// `namespace` argument is rejected at the MCP entry point
/// before reaching the storage layer.
///
/// The handler-level error envelope is the MCP-spec text shape:
/// `result.isError = true` + `content[0].text` carries the
/// validator's message (per the B4 doc comment on the dispatch
/// `Err` arm in this module).
#[test]
fn handle_session_start_rejects_invalid_namespace() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_session_start",
        // Space is unconditionally rejected by `validate_namespace`.
        json!({"namespace": "foo bar", "format": "json"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    // No protocol-level error (handler validates → ok_response
    // with isError=true).
    assert!(resp.error.is_none(), "must not surface as RPC error");
    let result = resp.result.expect("ok_response present");
    assert_eq!(
        result.get("isError").and_then(|v| v.as_bool()),
        Some(true),
        "invalid namespace must return isError=true, got {result}"
    );
    let text = result["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        text.to_lowercase().contains("namespace"),
        "error message should mention namespace, got: {text}"
    );
}
