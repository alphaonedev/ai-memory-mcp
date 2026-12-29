// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L0.7-3 Tier B chunk-A — coverage tests for `handle_update`.
//!
//! Six-category template:
//! A. happy path — title/content/tier/namespace/tags/priority/confidence/expires_at/metadata
//! B. validation — every gated branch
//! D. state-dependent — id not found
//! E. idempotency — repeat update yields same shape
//! Embedder-bound: `None` path AND `Some(&dyn Embed)` path (re-embed on content change)

use super::*;
use crate::embeddings::test_support::MockEmbedder;
use crate::hnsw::VectorIndex;
use crate::models::{Memory, Tier as MTier};
use crate::storage as db;

pub(super) fn fresh_conn() -> rusqlite::Connection {
    db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

/// #2357 (W1A4-08) — a namespace MOVE into the write-reserved
/// `_peer_head_entanglement` namespace is refused on the MCP update
/// surface (parity with the HTTP `validate_create` / `validate_update`
/// funnels).
#[test]
fn issue_2357_update_rejects_reserved_namespace_move() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("issue-2357-move");
    db::insert(&conn, &mem).expect("insert");
    let err = handle_update(
        &conn,
        &json!({
            "id": mem.id,
            "namespace": crate::identity::equivocation::PEER_HEAD_ENTANGLEMENT_NAMESPACE,
        }),
        None,
        None,
        None,
    )
    .expect_err("reserved namespace move must be refused");
    assert!(err.contains("reserved"), "got: {err}");
}

pub(super) fn make_mem(title: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: MTier::Mid,
        namespace: "test".to_string(),
        title: title.to_string(),
        content: format!("body for {title}"),
        tags: vec!["a".to_string()],
        priority: 5,
        confidence: 0.5,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({"agent_id": "ai:owner"}),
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
    }
}

// FBL-12 (v1.0.0 pre-ship 3x7) — a content-growing in-place update
// charges the storage-byte GROWTH against the row OWNER's storage
// quota. Pre-fix every update funnel charged ZERO, so an agent could
// grow each row toward MAX_CONTENT_SIZE while its
// `current_storage_bytes` counter stayed at the store-time value — an
// unbounded-growth bypass of the per-agent storage cap.
#[test]
fn fbl12_content_growing_update_charges_storage_quota() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("quota-grow"); // owner "ai:owner", namespace "test"
    let id = db::insert(&conn, &mem).expect("ins");
    let before = crate::storage::quotas_sqlite::get_status(&conn, "ai:owner", "test")
        .expect("status")
        .current_storage_bytes;
    let big = "x".repeat(20_000);
    handle_update(
        &conn,
        &json!({ "id": id, "content": big }),
        None,
        None,
        None,
    )
    .expect("update ok");
    let after = crate::storage::quotas_sqlite::get_status(&conn, "ai:owner", "test")
        .expect("status")
        .current_storage_bytes;
    assert!(
        after >= before + 15_000,
        "content growth must charge the storage-bytes delta (before={before}, after={after})"
    );
}

// FBL-12 — a SHRINKING update charges nothing: the caller can never
// bank negative storage credit, and a shrink is never refused.
#[test]
fn fbl12_shrinking_update_charges_nothing() {
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mut mem = make_mem("quota-shrink");
    mem.content = "y".repeat(10_000);
    let id = db::insert(&conn, &mem).expect("ins");
    let before = crate::storage::quotas_sqlite::get_status(&conn, "ai:owner", "test")
        .expect("status")
        .current_storage_bytes;
    handle_update(
        &conn,
        &json!({ "id": id, "content": "tiny" }),
        None,
        None,
        None,
    )
    .expect("update ok");
    let after = crate::storage::quotas_sqlite::get_status(&conn, "ai:owner", "test")
        .expect("status")
        .current_storage_bytes;
    assert_eq!(
        before, after,
        "a shrink must not change the storage counter"
    );
}

// A. happy path — update multiple fields, no embedder
#[test]
fn happy_path_updates_all_fields_no_embedder() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("orig");
    let id = db::insert(&conn, &mem).expect("ins");
    let out = handle_update(
        &conn,
        &json!({
            "id": id,
            "title": "new title",
            "content": "new body content here",
            "tier": MTier::Long.as_str(),
            "namespace": "ns2",
            "tags": ["x", "y"],
            "priority": 7,
            "confidence": 0.9,
            "expires_at": "2030-01-01T00:00:00Z",
            "metadata": {"k": "v"},
        }),
        None,
        None,
        None,
    )
    .expect("ok");
    assert_eq!(out["updated"].as_bool(), Some(true));
    let m = &out["memory"];
    assert_eq!(m["title"].as_str(), Some("new title"));
    assert_eq!(m["namespace"].as_str(), Some("ns2"));
    // agent_id immutability preserved
    assert_eq!(
        m["metadata"]["agent_id"].as_str(),
        Some("ai:owner"),
        "agent_id must be preserved through update"
    );
}

// A. prefix resolution branch
#[test]
fn prefix_resolution_branch() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mut mem = make_mem("p");
    mem.id = "fedcba98-1111-2222-3333-444455556666".to_string();
    let _ = db::insert(&conn, &mem).expect("ins");
    let out = handle_update(
        &conn,
        &json!({"id": "fedcba98", "title": "renamed"}),
        None,
        None,
        None,
    )
    .expect("prefix ok");
    assert_eq!(out["memory"]["title"].as_str(), Some("renamed"));
}

// Embedder Some-path: content changed → re-embed + index touched
#[test]
fn embedder_some_path_reembeds_when_content_changes() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("xyz");
    let id = db::insert(&conn, &mem).expect("ins");
    let mock = MockEmbedder::new_local().expect("mock");
    let idx = VectorIndex::empty();
    let out = handle_update(
        &conn,
        &json!({"id": id.clone(), "content": "completely new content"}),
        Some(&mock as &dyn crate::embeddings::Embed),
        Some(&idx),
        None,
    )
    .expect("ok");
    assert_eq!(out["updated"].as_bool(), Some(true));
    // embedding was written
    let emb = db::get_embedding(&conn, &id).expect("ok").expect("some");
    assert_eq!(emb.len(), 384);
}

// Embedder Some-path but no content change (only tags) → no re-embed
#[test]
fn embedder_some_path_skips_when_content_unchanged() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("nochange");
    let id = db::insert(&conn, &mem).expect("ins");
    let mock = MockEmbedder::new_local().expect("mock");
    let out = handle_update(
        &conn,
        &json!({"id": id.clone(), "tags": ["new-tag"]}),
        Some(&mock as &dyn crate::embeddings::Embed),
        None,
        None,
    )
    .expect("ok");
    assert_eq!(out["updated"].as_bool(), Some(true));
    // no embedding stored
    let emb = db::get_embedding(&conn, &id).expect("ok");
    assert!(emb.is_none());
}

// B. missing id
#[test]
fn missing_id_errors() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let err = handle_update(&conn, &json!({}), None, None, None).unwrap_err();
    assert!(err.contains("id is required"));
}

// B. invalid id format
#[test]
fn invalid_id_format_errors() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let err = handle_update(&conn, &json!({"id": ""}), None, None, None).unwrap_err();
    assert!(!err.is_empty());
}

// D. id not found
#[test]
fn unknown_id_errors() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let err = handle_update(
        &conn,
        &json!({"id": "11111111-aaaa-bbbb-cccc-dddddddddddd", "title": "x"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("not found"));
}

// B. invalid title (empty)
#[test]
fn invalid_title_errors() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("ok");
    let id = db::insert(&conn, &mem).expect("ins");
    let err = handle_update(&conn, &json!({"id": id, "title": ""}), None, None, None).unwrap_err();
    assert!(!err.is_empty());
}

// B. invalid content (empty)
#[test]
fn invalid_content_errors() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("ok");
    let id = db::insert(&conn, &mem).expect("ins");
    let err =
        handle_update(&conn, &json!({"id": id, "content": ""}), None, None, None).unwrap_err();
    assert!(!err.is_empty());
}

// B. invalid namespace (has space)
#[test]
fn invalid_namespace_errors() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("ok");
    let id = db::insert(&conn, &mem).expect("ins");
    let err = handle_update(
        &conn,
        &json!({"id": id, "namespace": "has space"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(!err.is_empty());
}

// B. invalid priority (out of range)
#[test]
fn invalid_priority_errors() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("ok");
    let id = db::insert(&conn, &mem).expect("ins");
    let err =
        handle_update(&conn, &json!({"id": id, "priority": 99}), None, None, None).unwrap_err();
    assert!(!err.is_empty());
}

// B. invalid confidence
#[test]
fn invalid_confidence_errors() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("ok");
    let id = db::insert(&conn, &mem).expect("ins");
    let err = handle_update(
        &conn,
        &json!({"id": id, "confidence": 5.0}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(!err.is_empty());
}

// B. invalid expires_at format
#[test]
fn invalid_expires_at_errors() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("ok");
    let id = db::insert(&conn, &mem).expect("ins");
    let err = handle_update(
        &conn,
        &json!({"id": id, "expires_at": "not-a-date"}),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(!err.is_empty());
}

// metadata.agent_id immutability when caller tries to overwrite
#[test]
fn metadata_preserves_existing_agent_id() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("immut");
    let id = db::insert(&conn, &mem).expect("ins");
    let out = handle_update(
        &conn,
        &json!({"id": id, "metadata": {"agent_id": "ai:other", "note": "hi"}}),
        None,
        None,
        None,
    )
    .expect("ok");
    assert_eq!(
        out["memory"]["metadata"]["agent_id"].as_str(),
        Some("ai:owner"),
        "agent_id immutable"
    );
    assert_eq!(out["memory"]["metadata"]["note"].as_str(), Some("hi"));
}

// E. idempotency
#[test]
fn idempotent_repeated_update() {
    // #1874 — depends-on-unset AI_MEMORY_AGENT_ID (see mcp::link tests).
    let _agent_env = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let mem = make_mem("idem");
    let id = db::insert(&conn, &mem).expect("ins");
    let one =
        handle_update(&conn, &json!({"id": &id, "priority": 8}), None, None, None).expect("ok 1");
    let two =
        handle_update(&conn, &json!({"id": &id, "priority": 8}), None, None, None).expect("ok 2");
    assert_eq!(one["updated"], two["updated"]);
}
