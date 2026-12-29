// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::super::*;
use crate::models::{Memory, Tier};
use serde_json::json;

#[test]
fn handle_entity_register_happy() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_entity_register",
        json!({
            "canonical_name": "Hugo Boss",
            "namespace": "w12-people",
            "aliases": ["HB", "Hugo"],
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["entity_id"].is_string());
    assert_eq!(val["canonical_name"], "Hugo Boss");
}

#[test]
fn handle_entity_register_invalid_namespace() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_entity_register",
        json!({"canonical_name": "X", "namespace": "INVALID NS!"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_entity_get_by_alias_not_found_returns_null() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_entity_get_by_alias",
        json!({"alias": "no-such-alias", "namespace": "w12-people"}),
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
fn handle_get_taxonomy_with_prefix_and_depth() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_get_taxonomy",
        json!({"namespace_prefix": "w12-tax", "depth": 4, "limit": 100}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["tree"].is_object() || val["tree"].is_array());
}

#[test]
fn handle_get_taxonomy_strips_trailing_slash() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_get_taxonomy",
        json!({"namespace_prefix": "w12-tax/", "depth": 2}),
    );
    let resp = invoke_handle_request(&conn, &req);
    // Trailing-slash forgiveness branch: must not error.
    assert!(resp.error.is_none());
}

#[test]
fn handle_get_taxonomy_invalid_prefix_after_strip() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_get_taxonomy",
        json!({"namespace_prefix": "BAD NS!"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_check_duplicate_no_embedder_errors() {
    // Without embedder, check_duplicate must error (it requires
    // semantic tier or above).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_check_duplicate",
        json!({"title": "T", "content": "C"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("embedder") || msg.contains("semantic"));
}

#[test]
fn handle_expand_query_no_llm_errors() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_expand_query", json!({"query": "test"}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("smart") || msg.contains("LLM") || msg.contains("Ollama"));
}

#[test]
fn handle_auto_tag_no_llm_errors() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_auto_tag",
        json!({"id": "00000000-0000-0000-0000-000000000000"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_detect_contradiction_no_llm_errors() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_detect_contradiction",
        json!({"id_a": "00000000-0000-0000-0000-000000000000", "id_b": "11111111-1111-1111-1111-111111111111"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_update_unknown_id_returns_not_found() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_update",
        json!({
            "id": "00000000-0000-0000-0000-000000000000",
            "title": "new title",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("not found"));
}

#[test]
fn handle_update_invalid_priority_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // First insert a memory we can target.
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-update".into(),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let id = db::insert(&conn, &mem).unwrap();
    let req = make_tools_call(
        "memory_update",
        json!({"id": id, "priority": 99_i64}), // out of 1..=10 range
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_update_with_metadata_object_accepted() {
    // Drives the metadata-is-object branch which validates and merges
    // the agent_id-preserving payload.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "w12-meta".into(),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let id = db::insert(&conn, &mem).unwrap();
    let req = make_tools_call(
        "memory_update",
        json!({
            "id": id,
            "metadata": {"custom": "field", "numbers": [1, 2, 3]},
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_get_links_unknown_id_returns_empty() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_get_links",
        json!({"id": "00000000-0000-0000-0000-000000000000"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["links"].is_array());
    assert_eq!(val["count"], 0);
}

#[test]
fn handle_link_invalid_relation_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_link",
        json!({
            "source_id": "00000000-0000-0000-0000-000000000000",
            "target_id": "11111111-1111-1111-1111-111111111111",
            "relation": "BADRELATIONNOTALLOWED",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_promote_to_namespace_with_explicit_target() {
    // Vertical-promote branch: when `to_namespace` is provided, the
    // memory is cloned to an ancestor namespace and linked with
    // `derived_from`. db::promote_to_namespace requires the target
    // to be an ancestor of the source's namespace, so use a
    // hierarchical namespace.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "w12-parent/w12-child".into(),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let id = db::insert(&conn, &mem).unwrap();
    let req = make_tools_call(
        "memory_promote",
        json!({"id": id, "to_namespace": "w12-parent"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["mode"], "vertical");
    assert!(val["clone_id"].is_string());
}

#[test]
fn handle_promote_invalid_to_namespace_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "w12-pm".into(),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let id = db::insert(&conn, &mem).unwrap();
    let req = make_tools_call(
        "memory_promote",
        json!({"id": id, "to_namespace": "BAD NS WITH SPACES"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_consolidate_with_explicit_summary_no_llm() {
    // Drives the "explicit summary" branch (no LLM call needed).
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem_a = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "w12-cons".into(),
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

    let req = make_tools_call(
        "memory_consolidate",
        json!({
            "ids": [id_a, id_b],
            "title": "merged",
            "summary": "merged summary",
            "namespace": "w12-cons",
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
fn handle_consolidate_non_string_id_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_consolidate",
        json!({"ids": [42, "valid-id"], "title": "t", "summary": "s"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("must be a string"));
}
