// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::super::*;
use crate::models::{Memory, Tier};
use serde_json::json;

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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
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
