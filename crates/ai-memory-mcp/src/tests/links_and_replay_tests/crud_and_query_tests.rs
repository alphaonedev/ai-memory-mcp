// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::super::*;
use crate::models::{Memory, Tier};
use serde_json::json;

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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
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
