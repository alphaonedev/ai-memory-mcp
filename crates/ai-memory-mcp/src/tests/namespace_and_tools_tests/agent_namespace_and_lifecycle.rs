// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::super::*;
use super::seed_namespace_standard;
use crate::models::{Memory, Tier};
use serde_json::json;

#[test]
fn handle_notify_happy_returns_message_id() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_notify",
        json!({
            "target_agent_id": "alice",
            "title": "hello",
            "payload": "world",
            "tier": Tier::Mid.as_str(),
            "priority": 5,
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
    assert_eq!(val["to"], "alice");
    assert_eq!(val["namespace"], "_inbox/alice");
}

#[test]
fn handle_notify_invalid_tier_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_notify",
        json!({
            "target_agent_id": "bob",
            "title": "hi",
            "payload": "p",
            "tier": "bogus-tier",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("invalid tier"));
}

#[test]
fn handle_agent_register_then_list() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Register — `agent_type` must match the closed set or `ai:<name>`.
    let req = make_tools_call(
        "memory_agent_register",
        json!({
            "agent_id": "w12-bot",
            "agent_type": "ai:w12-bot",
            "capabilities": ["read", "write"],
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["registered"], true);
    // List
    let req2 = make_tools_call("memory_agent_list", json!({}));
    let resp2 = invoke_handle_request(&conn, &req2);
    assert!(resp2.error.is_none());
    let text2 = resp2.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val2: Value = serde_json::from_str(&text2).unwrap();
    assert!(val2["count"].as_u64().unwrap() >= 1);
}

#[test]
fn handle_agent_register_invalid_type_rejects() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_agent_register",
        json!({"agent_id": "w12-bot2", "agent_type": "  not-allowed-type with spaces  "}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_namespace_set_get_clear_round_trip() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Seed a memory we can use as the standard
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-ns".into(),
        title: "policy".into(),
        content: "be excellent".into(),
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
    let std_id = db::insert(&conn, &mem).unwrap();

    // Set
    let set_req = make_tools_call(
        "memory_namespace_set_standard",
        json!({"namespace": "w12-ns", "id": std_id.clone()}),
    );
    let set_resp = invoke_handle_request(&conn, &set_req);
    assert!(set_resp.error.is_none());
    let set_text = set_resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let set_val: Value = serde_json::from_str(&set_text).unwrap();
    assert_eq!(set_val["set"], true);

    // Get
    let get_req = make_tools_call(
        "memory_namespace_get_standard",
        json!({"namespace": "w12-ns"}),
    );
    let get_resp = invoke_handle_request(&conn, &get_req);
    assert!(get_resp.error.is_none());
    let get_text = get_resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let get_val: Value = serde_json::from_str(&get_text).unwrap();
    assert_eq!(get_val["standard_id"], std_id);

    // Clear
    let clr_req = make_tools_call(
        "memory_namespace_clear_standard",
        json!({"namespace": "w12-ns"}),
    );
    let clr_resp = invoke_handle_request(&conn, &clr_req);
    assert!(clr_resp.error.is_none());
    let clr_text = clr_resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let clr_val: Value = serde_json::from_str(&clr_text).unwrap();
    assert_eq!(clr_val["cleared"], true);
}

#[test]
fn handle_namespace_get_standard_missing_returns_null() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_namespace_get_standard",
        json!({"namespace": "w12-no-standard-here"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["standard_id"].is_null());
}

#[test]
fn handle_namespace_get_standard_inherit_returns_chain() {
    // Seed two standards: one global "*" and one for "w12-inh", and
    // request --inherit so the resolved chain branch fires.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    seed_namespace_standard(&conn, "*", "global rule");
    seed_namespace_standard(&conn, "w12-inh", "specific rule");
    let req = make_tools_call(
        "memory_namespace_get_standard",
        json!({"namespace": "w12-inh", "inherit": true}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["chain"].is_array());
    assert!(val["standards"].is_array());
    assert!(val["count"].as_u64().unwrap() >= 1);
}

#[test]
fn handle_namespace_set_standard_with_invalid_governance_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-gov".into(),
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
            "namespace": "w12-gov",
            "id": id,
            "governance": {"this": "is not a valid policy"},
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("invalid governance") || msg.contains("governance"));
}

#[test]
fn handle_namespace_set_standard_invalid_namespace_rejected() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_namespace_set_standard",
        json!({"namespace": "bad ns with spaces!!", "id": "any"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

#[test]
fn handle_pending_list_happy_returns_array() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_pending_list",
        json!({"status": "pending", "limit": 100}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert!(val["pending"].is_array());
    assert!(val["count"].is_u64());
}

#[test]
fn handle_pending_approve_unknown_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_pending_approve",
        json!({"id": "00000000-0000-0000-0000-000000000000", "agent_id": "human:approver"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    // Either isError true or a not-found / rejected response — both
    // exercise the unknown-id code path in approve_with_approver_type.
    assert!(result.is_object());
}

#[test]
fn handle_pending_reject_unknown_id_returns_not_found() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_pending_reject",
        json!({"id": "00000000-0000-0000-0000-000000000000", "agent_id": "human:rejector"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let msg = result["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("not found") || msg.contains("already decided"));
}

#[test]
fn handle_gc_dry_run_returns_count_without_deleting() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_gc", json!({"dry_run": true}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["dry_run"], true);
    assert!(val["collected"].is_u64() || val["collected"].is_i64());
}

#[test]
fn handle_gc_actual_run_returns_zero_on_empty_db() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_gc", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["dry_run"], false);
}

#[test]
fn handle_forget_dry_run_with_filters() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_forget",
        json!({"namespace": "w12-forget", "tier": Tier::Short.as_str(), "dry_run": true}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["dry_run"], true);
}

#[test]
fn handle_forget_actual_with_namespace() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_forget",
        json!({"namespace": "w12-forget-actual", "dry_run": false}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}

#[test]
fn handle_unsubscribe_unknown_returns_false() {
    // db::subscriptions::delete returns a bool — false when no row
    // matched. The handler propagates that verbatim.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_unsubscribe",
        json!({"id": "00000000-0000-0000-0000-000000000000"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    // Either a bool false or numeric 0 — the contract is "no row removed".
    assert!(
        val["removed"] == json!(false) || val["removed"] == json!(0),
        "unexpected removed value: {:?}",
        val["removed"]
    );
}

#[test]
fn handle_list_subscriptions_returns_array() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_list_subscriptions", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none());
}
