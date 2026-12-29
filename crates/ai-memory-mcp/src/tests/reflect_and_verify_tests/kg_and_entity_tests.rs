// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::super::{db, i4_decode_response_payload, invoke_handle_request, make_tools_call};
use crate::models::{Memory, Tier};
use serde_json::{Value, json};

// =====================================================================
// L0.7-3 Tier B coverage closures — small-module validation arms.
//
// Several MCP tool handlers sit just below the 95% Tier B floor
// because their `*_is_required` validation branches are only
// exercised by the smoke-matrix happy paths in the integration tests
// (which run in `cargo test --tests`, not `--lib`). These tests
// drive each missing-required-param arm via the dispatch path so the
// line-coverage report matches the actual surface count.
// =====================================================================

#[test]
fn handle_entity_register_missing_namespace_returns_error() {
    // src/mcp/tools/entity_register.rs:18 — `namespace is required`.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_entity_register", json!({"canonical_name": "Pluto"}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("namespace"), "got {text}");
}

#[test]
fn handle_entity_register_metadata_object_is_accepted() {
    // src/mcp/tools/entity_register.rs:28 — `metadata.is_object()` arm.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_entity_register",
        json!({
            "canonical_name": "Charon",
            "namespace": "team/dwarf",
            "metadata": {"orbit": "outer"},
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
    let payload = i4_decode_response_payload(&resp);
    assert!(payload["entity_id"].is_string());
    assert_eq!(payload["canonical_name"], "Charon");
    assert_eq!(payload["namespace"], "team/dwarf");
}

#[test]
fn handle_kg_invalidate_missing_target_id_returns_error() {
    // src/mcp/tools/kg_invalidate.rs:19 — `target_id is required`.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_invalidate",
        json!({"source_id": "abc", "relation": "related_to"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("target_id"), "got {text}");
}

#[test]
fn handle_kg_invalidate_missing_relation_returns_error() {
    // src/mcp/tools/kg_invalidate.rs:20 — `relation is required`.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_invalidate",
        json!({"source_id": "abc", "target_id": "def"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("relation"), "got {text}");
}

// -----------------------------------------------------------------
// L0.7-3 Tier B Chunk B — KG surface + verify >=95% coverage
// -----------------------------------------------------------------
//
// The handlers below already have *integration* tests under
// `tests/memory_verify.rs` and `tests/memory_find_paths.rs`, but
// `cargo llvm-cov --lib` only picks up the in-lib `mod tests`
// surface. The tests below add the missing in-lib coverage for the
// seven Chunk B modules (kg_query, kg_timeline, kg_invalidate,
// find_paths, entity_get_by_alias, get_taxonomy, verify) without
// touching production code.

// --- B. Input validation -----------------------------------------

/// kg_invalidate.rs:16 — `source_id is required` (covers the early
/// missing-`source_id` arm).
#[test]
fn handle_kg_invalidate_missing_source_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_invalidate",
        json!({"target_id": "11111111-1111-1111-1111-111111111111", "relation": "related_to"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("source_id"), "got {text}");
}

/// kg_invalidate.rs:21 — `validate::validate_link` must reject a
/// source_id containing a control character (the validator's
/// `is_clean_string` gate). Other shape rules (uuid form etc.)
/// are not enforced here, so we drive a control-char rejection.
#[test]
fn handle_kg_invalidate_malformed_source_id_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_invalidate",
        json!({
            // Embedded NUL byte → fails `is_clean_string`.
            "source_id": "abc\u{0000}def",
            "target_id": "11111111-1111-1111-1111-111111111111",
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

/// kg_invalidate.rs:53 — when the source memory has been deleted
/// but the link row survives, the dispatch helper falls through
/// to the `_ => ("global".to_string(), None)` arm. We construct
/// that orphan-link state by inserting two memories + a link,
/// then turning OFF foreign keys before deleting the source so
/// the ON DELETE CASCADE does not also drop the link row. The
/// invalidate then hits `Some(res)` (link still present) AND
/// `db::get(conn, source_id)` returns `Ok(None)` (source memory
/// gone) — the orphan path.
#[test]
fn handle_kg_invalidate_orphan_link_uses_global_namespace_fallback() {
    let _perm_guard = crate::config::lock_permissions_mode_for_test();
    let _env_guard = crate::identity::agent_id_env_test_lock();
    crate::permissions::clear_active_permission_rules_for_test();
    crate::approvals::clear_synthetic_rules_for_test();
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-orphan".into(),
        title: "orphan-src".into(),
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
    tgt.title = "orphan-tgt".into();
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();
    db::create_link(&conn, &src_id, &tgt_id, "related_to").unwrap();

    // Drop the source memory while leaving the link row in place.
    // memory_links has `ON DELETE CASCADE` on source_id; we must
    // disable foreign keys to leave the link orphaned.
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    conn.execute(
        "DELETE FROM memories WHERE id = ?1",
        rusqlite::params![&src_id],
    )
    .unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();

    let req = make_tools_call(
        "memory_kg_invalidate",
        json!({
            "source_id": src_id,
            "target_id": tgt_id,
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected err: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    // The invalidate still succeeds (link row exists) even though
    // the source memory was deleted — that's the orphan path.
    assert_eq!(val["found"], true);
}

// --- kg_timeline ---

/// kg_timeline.rs:28 — `until` value with a malformed RFC3339
/// string returns the validation error (covers the `Some(u)`
/// branch in the second `if let`).
#[test]
fn handle_kg_timeline_invalid_until_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_kg_timeline",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "until": "not-a-timestamp",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

/// kg_timeline.rs:14 — `source_id is required`. Pins the missing
/// arm at the entry of the handler.
#[test]
fn handle_kg_timeline_missing_source_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_kg_timeline", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("source_id"), "got {text}");
}

// --- find_paths ---

/// find_paths.rs:22 — `source_id is required` arm. The integration
/// suite covers happy paths via `tests/memory_find_paths.rs`; this
/// test pins the missing-`source_id` branch in --lib coverage.
#[test]
fn handle_find_paths_missing_source_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_find_paths",
        json!({"target_id": "11111111-1111-1111-1111-111111111111"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("source_id"), "got {text}");
}

/// find_paths.rs:25 — `target_id is required` arm.
#[test]
fn handle_find_paths_missing_target_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_find_paths",
        json!({"source_id": "00000000-0000-0000-0000-000000000000"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("target_id"), "got {text}");
}

/// find_paths.rs:26-27 — validate_id rejects IDs containing a
/// control character (the validator's `is_clean_string` gate).
#[test]
fn handle_find_paths_invalid_source_id_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_find_paths",
        json!({
            // Embedded NUL byte → fails `is_clean_string`.
            "source_id": "abc\u{0000}def",
            "target_id": "11111111-1111-1111-1111-111111111111",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

/// find_paths.rs:29-34 + 41-54 — happy path with max_depth +
/// max_results passed; exercises the `.as_u64()` + `usize::try_from`
/// arms for both options.
#[test]
fn handle_find_paths_happy_path_with_explicit_depth_and_limit() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Two-hop linear chain: a -> b -> c.
    let mk = |title: &str| Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-fp".into(),
        title: title.into(),
        content: "x".into(),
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
    let a = db::insert(&conn, &mk("a")).unwrap();
    let b = db::insert(&conn, &mk("b")).unwrap();
    let c = db::insert(&conn, &mk("c")).unwrap();
    db::create_link(&conn, &a, &b, "related_to").unwrap();
    db::create_link(&conn, &b, &c, "related_to").unwrap();

    let req = make_tools_call(
        "memory_find_paths",
        json!({
            "source_id": a,
            "target_id": c,
            "max_depth": 5_u64,
            "max_results": 10_u64,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "err: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["count"].as_u64().unwrap() >= 1, "got {val}");
    let paths = val["paths"].as_array().unwrap();
    assert!(!paths.is_empty());
}

/// find_paths.rs:49-54 — `db::find_paths` Err branch is reached
/// when `max_depth = 0` (storage layer rejects with explicit
/// `max_depth must be >= 1`).
#[test]
fn handle_find_paths_zero_depth_surfaces_db_error_verbatim() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_find_paths",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "target_id": "11111111-1111-1111-1111-111111111111",
            "max_depth": 0_u64,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("max_depth"), "got {text}");
}

/// find_paths.rs:49-54 — depth above `FIND_PATHS_MAX_DEPTH` surfaces
/// the depth-budget error verbatim through the map_err closure.
/// Covers the `.map_err(|e| e.to_string())?` closure body.
#[test]
fn handle_find_paths_excessive_depth_surfaces_max_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_find_paths",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "target_id": "11111111-1111-1111-1111-111111111111",
            "max_depth": 1_000_000_u64,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("max_depth") || text.contains("FIND_PATHS_MAX_DEPTH"),
        "got {text}"
    );
}

/// find_paths.rs:39 + db dispatch — include_invalidated=true
/// happy path (covers the `as_bool().unwrap_or(false)` truthy arm
/// and the db-side include_invalidated branch wiring).
#[test]
fn handle_find_paths_include_invalidated_true_round_trip() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Self-path short-circuit means same source/target returns a
    // 1-element path regardless of the invalidated edge filter.
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-fp-inv".into(),
        title: "solo".into(),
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
    let id = db::insert(&conn, &mem).unwrap();
    let req = make_tools_call(
        "memory_find_paths",
        json!({
            "source_id": id,
            "target_id": id,
            "include_invalidated": true,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "err: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["count"].as_u64().unwrap() >= 1);
}

// --- entity_get_by_alias ---

/// entity_get_by_alias.rs:12 — `alias is required` arm.
#[test]
fn handle_entity_get_by_alias_missing_alias_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_entity_get_by_alias", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("alias"), "got {text}");
}

/// entity_get_by_alias.rs:18 — namespace validator rejects bad
/// namespace before the storage lookup.
#[test]
fn handle_entity_get_by_alias_invalid_namespace_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_entity_get_by_alias",
        json!({"alias": "any", "namespace": "BAD NS"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

/// entity_get_by_alias.rs:22-28 — registered alias resolves and
/// returns the `Some(rec)` envelope (entity_id, canonical_name,
/// namespace, aliases). This drives the `Some(rec)` arm that was
/// previously uncovered by --lib tests.
#[test]
fn handle_entity_get_by_alias_registered_alias_resolves() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Register an entity via the public MCP tool, then look it up
    // by one of its aliases.
    let reg = make_tools_call(
        "memory_entity_register",
        json!({
            "canonical_name": "Acme Inc",
            "namespace": "w12-entities",
            "aliases": ["Acme", "ACME"],
        }),
    );
    let reg_resp = invoke_handle_request(&conn, &reg);
    assert!(
        reg_resp.error.is_none(),
        "entity_register err: {:?}",
        reg_resp.error
    );

    let req = make_tools_call(
        "memory_entity_get_by_alias",
        json!({"alias": "Acme", "namespace": "w12-entities"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "err: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["found"], true, "got {val}");
    assert_eq!(val["canonical_name"], "Acme Inc");
    assert_eq!(val["namespace"], "w12-entities");
    assert!(val["aliases"].is_array());
}

/// entity_get_by_alias.rs:13-16 — whitespace-only namespace
/// triggers the `filter` arm and treats namespace as None (covers
/// the `s.is_empty()` filter branch). The namespace-validator
/// `if let Some(ns)` arm is NOT entered, so this succeeds.
#[test]
fn handle_entity_get_by_alias_whitespace_only_namespace_treated_as_none() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_entity_get_by_alias",
        json!({"alias": "x", "namespace": "   "}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "err: {:?}", resp.error);
}
