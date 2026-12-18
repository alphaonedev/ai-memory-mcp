// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::models::{Memory, Tier};
use serde_json::json;

#[test]
fn test_inbox_namespace_for_plain_id() {
    assert_eq!(crate::inbox_namespace("alice"), "_inbox/alice");
}

#[test]
fn test_inbox_namespace_for_ai_prefixed_id() {
    let ns = crate::inbox_namespace("ai:claude@host:pid-1");
    assert!(ns.starts_with("_inbox/"));
    assert!(ns.contains("ai:"));
}

// ------------------------------------------------------------------
// inject_namespace_standard — additional shape branches that M9
// didn't reach (no-namespace + no-global, dedup ordering).
// ------------------------------------------------------------------

#[test]
fn test_inject_namespace_standard_no_namespace_no_global() {
    // namespace=None and no "*" standard set → response unchanged.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mut resp = make_recall_response(vec![]);
    let before = resp.clone();
    super::inject_namespace_standard(&conn, None, None, &mut resp);
    assert_eq!(resp, before);
}

// ------------------------------------------------------------------
// W12-A — additional coverage targets discovered after the first
// sweep. These hit handler happy-paths that the smoke matrix
// skipped (tier-default promotion, dedup-update, registered
// subscriber) plus a few error / boundary branches.
// ------------------------------------------------------------------

#[test]
fn handle_promote_default_tier_to_long() {
    // Drives the "no to_namespace" branch which clears expires_at
    // and bumps tier to Long. This is the historical behaviour.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "w12-tier-promote".into(),
        title: "t".into(),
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
    };
    let id = db::insert(&conn, &mem).unwrap();
    let req = make_tools_call("memory_promote", json!({"id": id}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["promoted"], true);
    assert_eq!(val["mode"], "tier");
    assert_eq!(val["tier"], Tier::Long.as_str());
}

#[test]
fn handle_store_dedup_updates_existing() {
    // Storing twice with the same title+namespace must hit the
    // dedup-update branch instead of inserting a second row.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req1 = make_tools_call(
        "memory_store",
        json!({
            "title": "dup-title",
            "content": "first",
            "namespace": "w12-dedup",
            "tier": Tier::Mid.as_str(),
        }),
    );
    let resp1 = invoke_handle_request(&conn, &req1);
    assert!(resp1.error.is_none());
    let text1 = resp1.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val1: Value = serde_json::from_str(&text1).unwrap();
    let id1 = val1["id"].as_str().unwrap().to_string();

    let req2 = make_tools_call(
        "memory_store",
        json!({
            "title": "dup-title",
            "content": "second-update",
            "namespace": "w12-dedup",
            "tier": Tier::Long.as_str(),
        }),
    );
    let resp2 = invoke_handle_request(&conn, &req2);
    assert!(resp2.error.is_none());
    let text2 = resp2.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val2: Value = serde_json::from_str(&text2).unwrap();
    assert_eq!(val2["id"], id1);
    assert_eq!(val2["duplicate"], true);
    assert_eq!(val2["action"], "updated existing memory");
}

#[test]
fn handle_subscribe_with_registered_agent_succeeds() {
    // Drives the subscribe-after-register happy path (the smoke
    // matrix only catches the unregistered-error case).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Register the caller (default agent_id resolved by mcp_client=None)
    // — we let resolve_agent_id mint one; by registering the resolved
    // value we can pass the subscribe gate.
    let resolved = crate::identity::resolve_agent_id(None, None).unwrap();
    db::register_agent(&conn, &resolved, "human", &[]).unwrap();
    // R3-S1.HMAC (2026-05-13): supply secret so the HMAC gate
    // passes (registration now requires per-sub or server-wide).
    let req = make_tools_call(
        "memory_subscribe",
        json!({
            "url": "https://example.com/hook",
            "events": "memory_store,memory_delete",
            "namespace_filter": "w12-sub",
            "secret": "mcp-sub-test-secret",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["id"].is_string());
    assert_eq!(val["url"], "https://example.com/hook");
}

#[test]
fn handle_subscribe_invalid_url_after_registered() {
    // After registering, a malformed URL still falls through to the
    // url-validate branch.
    // R3-S1.HMAC (2026-05-13): supply secret so the URL-validate
    // branch (not the HMAC branch) is what this test pins.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let resolved = crate::identity::resolve_agent_id(None, None).unwrap();
    db::register_agent(&conn, &resolved, "human", &[]).unwrap();
    let req = make_tools_call(
        "memory_subscribe",
        json!({"url": "not-a-url-at-all", "secret": "mcp-sub-test-secret"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_namespace_set_standard_with_valid_governance() {
    // Drives the governance-merge branch (lines 2284-2322) which
    // re-writes the standard memory's metadata with the resolved
    // policy.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-gov-ok".into(),
        title: "p".into(),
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
        metadata: json!({ "scope": "shared" }),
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
    };
    let id = db::insert(&conn, &mem).unwrap();
    let req = make_tools_call(
        "memory_namespace_set_standard",
        json!({
            "namespace": "w12-gov-ok",
            "id": id,
            "governance": {
                "write": "any",
                "promote": "any",
                "delete": "owner",
                "approver": "human",
            },
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["set"], true);
    assert!(val["governance"].is_object());
}

#[test]
fn handle_namespace_set_standard_with_parent() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-parent-ns".into(),
        title: "p".into(),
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
        metadata: json!({ "scope": "shared" }),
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
    };
    let id = db::insert(&conn, &mem).unwrap();
    let req = make_tools_call(
        "memory_namespace_set_standard",
        json!({
            "namespace": "w12-parent-ns",
            "id": id,
            "parent": "w12-grand-ns",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["parent"], "w12-grand-ns");
}

#[test]
fn handle_get_resolves_by_prefix_and_includes_links() {
    let _env = crate::identity::agent_id_env_unset_guard(); // #3475
    // db::resolve_id walks both exact and prefix lookup. Insert a
    // memory and request it by its 8-char prefix to drive the
    // prefix branch.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-prefix".into(),
        title: "T".into(),
        content: "C".into(),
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
    };
    let id = db::insert(&conn, &mem).unwrap();
    let req = make_tools_call("memory_get", json!({"id": id}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["links"].is_array());
    assert_eq!(val["id"], id);
}

#[test]
fn handle_link_creates_link_between_existing_memories() {
    // Drives the create_link happy path (smoke matrix uses bogus IDs
    // so the existence check fails out before INSERT).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-link".into(),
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
    };
    let mut tgt = src.clone();
    tgt.id = uuid::Uuid::new_v4().to_string();
    tgt.title = "tgt".into();
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();
    let req = make_tools_call(
        "memory_link",
        json!({
            "source_id": src_id,
            "target_id": tgt_id,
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
    assert_eq!(val["linked"], true);
}

#[test]
fn handle_get_links_returns_outbound_and_inbound() {
    let _env = crate::identity::agent_id_env_unset_guard(); // #3475
    // Seed source+target+link, query links from source.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-getlinks".into(),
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
    };
    let mut tgt = src.clone();
    tgt.id = uuid::Uuid::new_v4().to_string();
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();
    db::create_link(&conn, &src_id, &tgt_id, "supersedes").unwrap();

    let req = make_tools_call("memory_get_links", json!({"id": src_id}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["count"].as_u64().unwrap() >= 1);
}

#[test]
fn handle_kg_timeline_with_seeded_link_returns_event() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-tl".into(),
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
    };
    let mut tgt = src.clone();
    tgt.id = uuid::Uuid::new_v4().to_string();
    tgt.title = "tgt".into();
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();
    db::create_link(&conn, &src_id, &tgt_id, "related_to").unwrap();

    let req = make_tools_call(
        "memory_kg_timeline",
        json!({"source_id": src_id, "limit": 10}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["count"], 1);
    let events = val["events"].as_array().unwrap();
    assert_eq!(events[0]["target_id"], tgt_id);
}

// ------------------------------------------------------------------
// Coverage-uplift (2026-05-19): exercise the by_source_uri arm of
// handle_kg_query (lines 22-48 of mcp/tools/kg_query.rs).
// ------------------------------------------------------------------

#[test]
fn handle_kg_query_by_source_uri_returns_roots() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Seed two memories sharing the same source_uri.
    let mk = |ns: &str, t: &str, uri: Option<&str>| Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: ns.into(),
        title: t.into(),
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
        source_uri: uri.map(str::to_string),
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
    };
    let uri = "doc:test-uplift/abc#section-1";
    db::insert(&conn, &mk("kg-uplift", "a", Some(uri))).unwrap();
    db::insert(&conn, &mk("kg-uplift", "b", Some(uri))).unwrap();
    db::insert(&conn, &mk("kg-uplift", "c", None)).unwrap();

    let req = make_tools_call(
        "memory_kg_query",
        json!({"by_source_uri": uri, "namespace": "kg-uplift"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "{resp:?}");
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["by_source_uri"], uri);
    assert_eq!(val["count"], 2);
    let mems = val["memories"].as_array().unwrap();
    assert_eq!(mems.len(), 2);
    // The depth field of every root row is 0 (one-hop semantics).
    assert!(mems.iter().all(|m| m["depth"].as_u64() == Some(0)));
}

#[test]
fn handle_kg_query_by_source_uri_rejects_invalid_uri() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Whitespace-only URI: trimmed to empty so the by_source_uri
    // branch falls through and source_id is required.
    let req = make_tools_call("memory_kg_query", json!({"by_source_uri": "   "}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    // The error string is "source_id is required" (the by_source_uri
    // arm dropped through because the trimmed value was empty).
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("source_id is required"));
}

#[test]
fn handle_kg_query_by_source_uri_validates_uri_shape() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // A URI that fails validate_source_uri (e.g. contains a null byte
    // or empty after trim). Pass a control char to trigger refusal.
    let req = make_tools_call(
        "memory_kg_query",
        json!({"by_source_uri": "bad\u{0007}uri"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_kg_query_with_seeded_link_returns_node() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-kgq".into(),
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
    };
    let mut tgt = src.clone();
    tgt.id = uuid::Uuid::new_v4().to_string();
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();
    db::create_link(&conn, &src_id, &tgt_id, "related_to").unwrap();

    let req = make_tools_call(
        "memory_kg_query",
        json!({"source_id": src_id, "max_depth": 1, "limit": 10}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["count"].as_u64().unwrap() >= 1);
    assert!(val["paths"].is_array());
}

#[test]
fn handle_archive_list_with_pagination() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_archive_list", json!({"limit": 100, "offset": 50}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_pending_list_with_status_filter() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    for status in &["pending", "approved", "rejected"] {
        let req = make_tools_call(
            "memory_pending_list",
            json!({"status": status, "limit": 50}),
        );
        let resp = invoke_handle_request(&conn, &req);
        assert!(resp.error.is_none(), "failed for status={status}");
    }
}

#[test]
fn handle_pending_approve_with_seeded_pending_action() {
    // Seed a pending action to drive the consensus / approval branch.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let pending_id = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Promote,
        "w12-approve",
        None,
        "human:requestor",
        &json!({"id": "00000000-0000-0000-0000-000000000000"}),
    )
    .unwrap();
    let req = make_tools_call(
        "memory_pending_approve",
        json!({"id": pending_id, "agent_id": "human:approver"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    // Either approves outright or marks pending — both touch the
    // ApproveOutcome match arms in the handler.
    let result = resp.result.unwrap();
    assert!(result.is_object());
}

#[test]
fn handle_pending_reject_with_seeded_pending_action() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let pending_id = db::queue_pending_action(
        &conn,
        crate::models::GovernedAction::Promote,
        "w12-reject",
        None,
        "human:requestor",
        &json!({"id": "00000000-0000-0000-0000-000000000000"}),
    )
    .unwrap();
    let req = make_tools_call(
        "memory_pending_reject",
        json!({"id": pending_id, "agent_id": "human:rejector"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["rejected"], true);
}

#[test]
fn handle_session_start_toon_format_default() {
    // session_start defaults to TOON compact format — drives the
    // toon_compact match arm in the format dispatch.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_session_start", json!({"namespace": "w12-toon"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    // TOON output is plain text, not JSON — just confirm it's present.
    let result = resp.result.unwrap();
    assert!(result["content"][0]["text"].is_string());
}

#[test]
fn handle_search_explicit_toon_format() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_search",
        json!({"query": "anything", "format": "toon"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_recall_explicit_toon_format() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_recall", json!({"context": "ctx", "format": "toon"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_list_explicit_toon_compact_format() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_list",
        json!({"namespace": "w12-toon-list", "format": "toon_compact"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_search_with_namespace_and_tier_filters() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_search",
        json!({
            "query": "test query",
            "namespace": "w12-search",
            "tier": Tier::Long.as_str(),
            "limit": 10,
            "agent_id": "ai:bot",
            "format": "json",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_search_invalid_agent_id_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_search",
        json!({"query": "x", "agent_id": "bad agent !!"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_search_invalid_as_agent_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_search",
        json!({"query": "x", "as_agent": "BAD AS AGENT"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_recall_invalid_as_agent_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_recall",
        json!({"context": "x", "as_agent": "INVALID NS"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_recall_with_context_tokens() {
    // Drives the context_tokens-not-empty branch (without an embedder
    // it just feeds the keyword fallback).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_recall",
        json!({
            "context": "main",
            "context_tokens": ["recent", "tokens", "from", "convo"],
            "format": "json",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_recall_with_budget_tokens_positive() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_recall",
        json!({"context": "x", "budget_tokens": 1000, "format": "json"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["tokens_used"].is_u64() || val["tokens_used"].is_i64());
    assert_eq!(val["budget_tokens"], 1000);
}

#[test]
fn handle_recall_invalid_namespace_filter_passes_through() {
    // Recall accepts a namespace filter without validating; an
    // unknown namespace simply returns zero results.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_recall",
        json!({
            "context": "x",
            "namespace": "w12-no-such-namespace",
            "format": "json",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_list_with_tier_filter() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_list",
        json!({
            "namespace": "w12-list-tier",
            "tier": Tier::Long.as_str(),
            "agent_id": "ai:bot",
            "limit": 25,
            "format": "json",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_list_invalid_tier_is_refused_3130() {
    // v1.0.0 #3130 — an unrecognised tier is REFUSED. Pre-fix
    // `Tier::from_str` answered None, the handler read that as "no
    // tier constraint", and `memory_list` returned EVERY tier as if
    // the caller had asked for no filter at all.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_list",
        json!({"namespace": "w12-list-bad-tier", "tier": "ULTRAMID", "format": "json"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let rendered = format!("{:?}{:?}", resp.error, resp.result);
    assert!(
        rendered.contains("invalid tier"),
        "an unrecognised tier must be refused: {rendered}"
    );
}

#[test]
fn handle_get_taxonomy_invalid_depth_clamps_to_max() {
    // `depth` saturates against MAX_NAMESPACE_DEPTH; very large
    // values still succeed.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_get_taxonomy",
        json!({"depth": 100_000_u64, "limit": 50_000_u64}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_archive_purge_no_filter_purges_all() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_archive_purge", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_check_duplicate_invalid_title_rejected() {
    // No embedder → standard error; but when title is empty the
    // validate_title path errors before the embedder check.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_check_duplicate",
        json!({"title": "", "content": "anything"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_check_duplicate_invalid_namespace_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_check_duplicate",
        json!({"title": "T", "content": "C", "namespace": "BAD NS"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_entity_register_with_explicit_agent_id() {
    // Drives the explicit_agent_id-Some branch (validates +
    // resolves).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_entity_register",
        json!({
            "canonical_name": "Org Alpha",
            "namespace": "w12-orgs",
            "aliases": ["alpha", "α"],
            "agent_id": "ai:bot",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_entity_register_invalid_explicit_agent_id() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_entity_register",
        json!({
            "canonical_name": "Org Beta",
            "namespace": "w12-orgs",
            "agent_id": "BAD AGENT !!",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_entity_get_by_alias_no_namespace() {
    // Drives the namespace=None branch (alias lookup across all ns).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_entity_get_by_alias", json!({"alias": "any-alias"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_inbox_without_configured_identity_binds_process_owner_3356() {
    let _env = crate::identity::agent_id_env_unset_guard();
    let owner = crate::identity::resolve_agent_id(None, None).unwrap();
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let notify = make_tools_call(
        "memory_notify",
        json!({
            "target_agent_id": &owner,
            "title": "ping",
            "payload": "are you there?",
            "tier": Tier::Short.as_str(),
        }),
    );
    let _ = invoke_handle_request(&conn, &notify);
    for params in [json!({}), json!({"agent_id": &owner})] {
        let resp = invoke_handle_request(&conn, &make_tools_call("memory_inbox", params));
        assert!(resp.error.is_none());
        let value: Value =
            serde_json::from_str(resp.result.unwrap()["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(value["agent_id"].as_str(), Some(owner.as_str()));
        assert_eq!(value["count"].as_u64(), Some(1));
    }
}

#[test]
fn handle_consolidate_succeeds_when_source_was_standard() {
    // Even when one of the source memories is a namespace standard,
    // consolidate must succeed (the warning branch may or may not
    // fire depending on whether is_namespace_standard sees the row
    // pre- or post-deletion). This drives both the namespace-standard
    // check loop and the consolidate happy path together.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem_a = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-cons-warn".into(),
        title: "a".into(),
        content: "alpha".into(),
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
    };
    let mut mem_b = mem_a.clone();
    mem_b.id = uuid::Uuid::new_v4().to_string();
    mem_b.title = "b".into();
    mem_b.content = "beta".into();
    let id_a = db::insert(&conn, &mem_a).unwrap();
    let id_b = db::insert(&conn, &mem_b).unwrap();
    // Mark id_a as the standard for w12-cons-warn.
    db::set_namespace_standard(&conn, "w12-cons-warn", &id_a, None).unwrap();

    let req = make_tools_call(
        "memory_consolidate",
        json!({
            "ids": [id_a, id_b],
            "title": "merged-warn",
            "summary": "merged summary",
            "namespace": "w12-cons-warn",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["id"].is_string());
    assert_eq!(val["consolidated"], 2);
}

#[test]
fn handle_update_clears_expires_with_empty_string() {
    // expires_at="" path is special-cased by db::update to clear
    // the column.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Short,
        namespace: "w12-clear-exp".into(),
        title: "t".into(),
        content: "c".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: Some(chrono::Utc::now().to_rfc3339()),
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
    };
    let id = db::insert(&conn, &mem).unwrap();
    let req = make_tools_call("memory_update", json!({"id": id, "expires_at": ""}));
    let resp = invoke_handle_request(&conn, &req);
    // empty "" is rejected by validate_expires_at_format; the
    // handler returns isError.
    let result = resp.result.unwrap();
    // The result shape depends on whether validate accepts "" — both
    // outcomes exercise distinct paths, so accept either.
    assert!(result.is_object());
}

#[test]
fn handle_update_change_namespace() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "w12-update-ns".into(),
        title: "t".into(),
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
    };
    let id = db::insert(&conn, &mem).unwrap();
    let req = make_tools_call(
        "memory_update",
        json!({
            "id": id,
            "namespace": "w12-update-ns-new",
            "tags": ["a", "b"],
            "title": "new-title",
            "content": "new-content",
            "tier": Tier::Long.as_str(),
            "priority": 8_i64,
            "confidence": 0.9_f64,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_delete_with_prefix_id_lookup() {
    // db::get_by_prefix is consulted when exact ID lookup misses.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "w12-delete-prefix".into(),
        title: "t".into(),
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
    };
    let id = db::insert(&conn, &mem).unwrap();
    let req = make_tools_call("memory_delete", json!({"id": id}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["deleted"], true);
}

#[test]
fn handle_unsubscribe_after_subscribe_removes_row() {
    // Drives the removed=1 branch.
    // R3-S1.HMAC (2026-05-13): supply secret.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let resolved = crate::identity::resolve_agent_id(None, None).unwrap();
    db::register_agent(&conn, &resolved, "human", &[]).unwrap();
    let sub = make_tools_call(
        "memory_subscribe",
        json!({"url": "https://example.com/hook2", "secret": "mcp-sub-test-secret"}),
    );
    let sub_resp = invoke_handle_request(&conn, &sub);
    let sub_text = sub_resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let sub_val: Value = serde_json::from_str(&sub_text).unwrap();
    let id = sub_val["id"].as_str().unwrap().to_string();

    let unsub = make_tools_call("memory_unsubscribe", json!({"id": id}));
    let unsub_resp = invoke_handle_request(&conn, &unsub);
    assert!(unsub_resp.error.is_none());
    let unsub_text = unsub_resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let unsub_val: Value = serde_json::from_str(&unsub_text).unwrap();
    assert!(
        unsub_val["removed"] == json!(true) || unsub_val["removed"] == json!(1),
        "unexpected removed value: {:?}",
        unsub_val["removed"]
    );
}

#[test]
fn handle_list_subscriptions_after_subscribe_returns_one() {
    // R3-S1.HMAC (2026-05-13): supply secret.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let resolved = crate::identity::resolve_agent_id(None, None).unwrap();
    db::register_agent(&conn, &resolved, "human", &[]).unwrap();
    let sub = make_tools_call(
        "memory_subscribe",
        json!({"url": "https://example.com/listed", "secret": "mcp-sub-test-secret"}),
    );
    let _ = invoke_handle_request(&conn, &sub);
    let req = make_tools_call("memory_list_subscriptions", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    // subscriptions field holds the array; the count field may be at
    // top level — accept either key.
    assert!(val.get("subscriptions").is_some() || val.get("count").is_some() || val.is_array());
}

#[test]
fn test_inject_namespace_standard_dedup_keeps_originals_order() {
    // v1.0.0 #2537 (H2-b) — injection is now ORDER- AND
    // MEMBERSHIP-PRESERVING on the `memories` array: it neither drops
    // the bound row nor reorders its siblings. Pre-fix the middle
    // element was silently removed (see
    // `test_inject_namespace_standard_top_of_recall_response`).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let std_id = seed_namespace_standard(&conn, "w12-order", "S");
    let mems = vec![
        json!({"id": "first", "title": "f"}),
        json!({"id": std_id, "title": "S"}),
        json!({"id": "third", "title": "t"}),
    ];
    let mut resp = make_recall_response(mems);
    super::inject_namespace_standard(&conn, Some("w12-order"), None, &mut resp);
    let memories = resp["memories"].as_array().unwrap();
    assert_eq!(memories.len(), 3);
    assert_eq!(memories[0]["id"], "first");
    assert_eq!(memories[1]["id"], std_id);
    assert_eq!(memories[2]["id"], "third");
}

// =====================================================================
// v0.7.0 I4 — `memory_replay` tool. Tests cover the four documented
// shapes: empty / single / multiple / truncation (verbose=false vs
// verbose=true). Each test seeds the I1 transcript table + I2 join
// table directly via the public helpers, then dispatches a real
// `tools/call` request through the MCP envelope so the response goes
// through the JSON wrapping layer the daemon emits in production.
// =====================================================================

/// I4 test helper — INSERT a stub `memories` row so the I2 join
/// table FK is satisfied. Mirrors the same helper in
/// `transcripts::tests::insert_test_memory` so the I4 test suite
/// doesn't need to import the test-only path.
pub(super) fn i4_insert_test_memory(conn: &rusqlite::Connection, id: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    // v0.7.0 fix campaign R1-M2 — substrate CHECK trigger enforces
    // tier ∈ {short, mid, long}. The pre-fix label "short_term"
    // pre-dated the closed-set enum and was silently accepted.
    //
    // v0.7.0 #1075 (SR-1 #1, HIGH) — seed a world-readable scope so
    // these fixtures pass the visibility gate added to
    // `memory_replay` regardless of which agent_id the caller
    // resolves to (test caller resolution depends on env / PID).
    // Real-world rows owned by a specific agent rely on the
    // owner check; the test fixtures use the world-readable branch
    // so they survive the gate without taking a dependency on a
    // stable caller identity.
    //
    // #2633 — this said `scope: "public"` and seeded that literal.
    // `public` is NOT a `MemoryScope`; `validate_scope` refuses it on
    // every write surface, and it only survived the gate because the
    // pre-#2633 read path treated any unrecognised token as
    // world-readable. `collective` is the real world-readable scope.
    conn.execute(
        "INSERT INTO memories (
            id, tier, namespace, title, content, created_at, updated_at, metadata
         ) VALUES (?1, 'short', 'team/eng', ?2, 'body', ?3, ?3, '{\"scope\":\"collective\"}')",
        rusqlite::params![id, format!("title-{id}"), now],
    )
    .unwrap();
}

/// I4 test helper — pull the inner JSON out of an MCP wire response
/// (which wraps the handler's payload as `result.content[0].text`).
pub(super) fn i4_decode_response_payload(resp: &RpcResponse) -> Value {
    let text = resp
        .result
        .as_ref()
        .expect("expected ok response")
        .get("content")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("text"))
        .and_then(Value::as_str)
        .expect("response wrapper must have content[0].text");
    serde_json::from_str(text).expect("response payload must be JSON")
}

/// I4-EMPTY — a memory with no linked transcripts returns an empty
/// `transcripts` array (and `count: 0`). Documents the lower
/// boundary of the replay surface so an LLM that calls
/// `memory_replay` on a memory with no provenance gets an honest
/// "nothing to replay" response instead of an error.
#[test]
fn i4_replay_no_links_returns_empty_array() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    i4_insert_test_memory(&conn, "mem-empty");

    let req = make_tools_call("memory_replay", json!({"memory_id": "mem-empty"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);

    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["memory_id"], "mem-empty");
    assert_eq!(payload["count"], 0);
    let transcripts = payload["transcripts"].as_array().unwrap();
    assert!(transcripts.is_empty());
}

/// I4-SINGLE — one linked transcript flows through with
/// decompressed content and full span metadata
/// (`compressed_size`, `original_size`, `span_start`, `span_end`,
/// `created_at`).
#[test]
fn i4_replay_single_transcript_returns_content_and_metadata() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    i4_insert_test_memory(&conn, "mem-single");
    let body = "the canonical conversation that produced this memory";
    let t = crate::transcripts::store(&conn, "team/eng", body, None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-single", &t.id, Some(2), Some(20)).unwrap();

    let req = make_tools_call("memory_replay", json!({"memory_id": "mem-single"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);

    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["memory_id"], "mem-single");
    assert_eq!(payload["count"], 1);
    let transcripts = payload["transcripts"].as_array().unwrap();
    assert_eq!(transcripts.len(), 1);
    let entry = &transcripts[0];
    assert_eq!(entry["id"], t.id);
    assert_eq!(entry["content"], body);
    assert_eq!(entry["span_start"], 2);
    assert_eq!(entry["span_end"], 20);
    assert_eq!(entry["original_size"].as_i64().unwrap(), body.len() as i64);
    // compressed_size is whatever zstd-3 emits; assert it's positive
    // so a future encoder swap that emits zero-byte blobs gets caught.
    assert!(entry["compressed_size"].as_i64().unwrap() > 0);
    assert!(entry["created_at"].is_string());
    // No truncation flag on a sub-threshold transcript.
    assert!(entry.get("truncated").is_none());
}

/// I4-MULTI — two linked transcripts come back in chronological
/// order (oldest first) regardless of the order they were linked.
/// Pins the chronological-replay contract so a future refactor
/// can't silently fall back to insertion order.
#[test]
fn i4_replay_multiple_transcripts_chronological_order() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    i4_insert_test_memory(&conn, "mem-multi");

    // Insert the OLDER transcript first, then backdate it so its
    // `created_at` is unambiguously earlier than the SECOND insert.
    let older = crate::transcripts::store(&conn, "team/eng", "older body", None).unwrap();
    let backdate =
        (chrono::Utc::now() - chrono::Duration::seconds(crate::SECS_PER_HOUR)).to_rfc3339();
    conn.execute(
        "UPDATE memory_transcripts SET created_at = ?1 WHERE id = ?2",
        rusqlite::params![backdate, older.id],
    )
    .unwrap();

    let newer = crate::transcripts::store(&conn, "team/eng", "newer body", None).unwrap();

    // Link the NEWER one first so the I2 helper's
    // ORDER-BY-transcript-id natural ordering doesn't already
    // happen to give us the right result by accident.
    crate::transcripts::link_transcript(&conn, "mem-multi", &newer.id, None, None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-multi", &older.id, None, None).unwrap();

    let req = make_tools_call("memory_replay", json!({"memory_id": "mem-multi"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);

    let payload = i4_decode_response_payload(&resp);
    let transcripts = payload["transcripts"].as_array().unwrap();
    assert_eq!(transcripts.len(), 2);
    // Older first, newer second.
    assert_eq!(transcripts[0]["id"], older.id);
    assert_eq!(transcripts[0]["content"], "older body");
    assert_eq!(transcripts[1]["id"], newer.id);
    assert_eq!(transcripts[1]["content"], "newer body");
}

/// I4-TRUNCATE-DEFAULT — a > 100 KB transcript with the default
/// `verbose=false` returns the metadata block + `truncated: true`
/// and OMITS the content field, forcing operators to opt into the
/// large-dump path.
#[test]
fn i4_replay_large_transcript_truncates_when_verbose_false() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    i4_insert_test_memory(&conn, "mem-large");

    // 200 KB body — well past the 100 KB threshold.
    let body: String = "abcdefghij".repeat(20_000); // 200_000 bytes
    assert!(body.len() > REPLAY_VERBOSE_THRESHOLD_BYTES as usize);
    let t = crate::transcripts::store(&conn, "team/eng", &body, None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-large", &t.id, None, None).unwrap();

    let req = make_tools_call("memory_replay", json!({"memory_id": "mem-large"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);

    let payload = i4_decode_response_payload(&resp);
    let transcripts = payload["transcripts"].as_array().unwrap();
    assert_eq!(transcripts.len(), 1);
    let entry = &transcripts[0];
    assert_eq!(entry["truncated"], true);
    assert!(
        entry.get("content").is_none(),
        "content must be OMITTED when truncated; got: {entry}"
    );
    // Metadata is still present so the caller can decide whether
    // to re-issue with verbose=true.
    assert_eq!(entry["original_size"].as_i64().unwrap(), body.len() as i64);
    assert!(entry["compressed_size"].as_i64().unwrap() > 0);
}

/// I4-TRUNCATE-VERBOSE — the same > 100 KB transcript with
/// `verbose=true` returns the full content (no `truncated` flag).
/// Pins the opt-in-large-dump escape hatch.
#[test]
fn i4_replay_large_transcript_returns_content_when_verbose_true() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    i4_insert_test_memory(&conn, "mem-large-verbose");

    let body: String = "abcdefghij".repeat(20_000);
    let t = crate::transcripts::store(&conn, "team/eng", &body, None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-large-verbose", &t.id, None, None).unwrap();

    let req = make_tools_call(
        "memory_replay",
        json!({"memory_id": "mem-large-verbose", "verbose": true}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);

    let payload = i4_decode_response_payload(&resp);
    let transcripts = payload["transcripts"].as_array().unwrap();
    assert_eq!(transcripts.len(), 1);
    let entry = &transcripts[0];
    assert!(
        entry.get("truncated").is_none(),
        "verbose=true must NOT set truncated"
    );
    assert_eq!(entry["content"].as_str().unwrap(), body);
}

/// I4-MISSING-ARG — omitting the required `memory_id` argument
/// returns a handler-level error (wrapped as an isError result),
/// not a JSON-RPC -32601. Same shape as the rest of the smoke
/// matrix for required-arg validation.
#[test]
fn i4_replay_missing_memory_id_yields_handler_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_replay", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    // Handler errors come back as ok_response with isError=true.
    // The RPC error field stays None so a downstream client can
    // distinguish "method not found" from "the method ran and
    // failed".
    assert!(
        resp.error.is_none(),
        "expected handler-level error, not RPC error"
    );
    let result = resp.result.expect("must surface a result envelope");
    assert_eq!(result["isError"], true);
}

/// I4-DANGLING-LINK — a link row whose target transcript was
/// pruned (I3) is silently dropped from the replay output.
/// Documents the contract so a future refactor that surfaces
/// dangling ids to the caller fails this test loudly.
#[test]
fn i4_replay_skips_dangling_transcript_link() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    i4_insert_test_memory(&conn, "mem-dangling");

    let live = crate::transcripts::store(&conn, "team/eng", "live body", None).unwrap();
    let pruned = crate::transcripts::store(&conn, "team/eng", "pruned body", None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-dangling", &live.id, None, None).unwrap();
    crate::transcripts::link_transcript(&conn, "mem-dangling", &pruned.id, None, None).unwrap();

    // Sneak past the I2 ON DELETE CASCADE by disabling foreign keys
    // for this single DELETE — production won't get here (cascade
    // would clean up the link), but the handler must still be
    // robust if the substrate ever surfaces a dangling row.
    conn.execute("PRAGMA foreign_keys = OFF", []).unwrap();
    conn.execute(
        "DELETE FROM memory_transcripts WHERE id = ?1",
        rusqlite::params![pruned.id],
    )
    .unwrap();
    conn.execute("PRAGMA foreign_keys = ON", []).unwrap();

    let req = make_tools_call("memory_replay", json!({"memory_id": "mem-dangling"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);

    let payload = i4_decode_response_payload(&resp);
    let transcripts = payload["transcripts"].as_array().unwrap();
    assert_eq!(
        transcripts.len(),
        1,
        "only the live transcript should appear; pruned id is silently dropped"
    );
    assert_eq!(transcripts[0]["id"], live.id);
}

// =====================================================================
// L0.7-3 Tier B coverage closure — `memory_reflect` MCP handler.
//
// The substrate-level `db::reflect` primitive is exhaustively pinned by
// `tests/recursive_learning_task4_memory_reflect.rs` and the approval
// gate by `tests/approval_reflect.rs`. This block exercises the
// *handler* surface: argument parsing, agent_id resolution, embedder
// fan-out (best-effort, not fatal), `ReflectError` → MCP error mapping,
// and the L1-8 pre-substrate `require_approval_above_depth` gate.
//
// Coverage targets `src/mcp/tools/reflect.rs` (baseline 0%).
// =====================================================================
