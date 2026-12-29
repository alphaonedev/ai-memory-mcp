// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::super::{db, i4_decode_response_payload, invoke_handle_request, make_tools_call};
use crate::models::{Memory, Tier};
use serde_json::{Value, json};

/// Seed a source memory at the given namespace + reflection_depth.
/// Returns the inserted id.
fn reflect_test_seed_source(
    conn: &rusqlite::Connection,
    namespace: &str,
    title: &str,
    depth: i32,
) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: namespace.to_string(),
        title: title.to_string(),
        content: format!("seed body for {title}"),
        tags: vec!["reflect-test".to_string()],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        // #3176 / Fable #3237 item 4 — MCP reflect scopes source reads;
        // `collective` is world-readable (same fixture pattern as I4).
        metadata: json!({"agent_id": "test-agent-reflect", "scope": "collective"}),
        reflection_depth: depth,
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
    db::insert(conn, &mem).unwrap()
}

/// Persist a namespace standard with the supplied raw governance JSON.
/// Mirrors `tests/approval_reflect.rs::seed_governance_json` so we can
/// drive `require_approval_above_depth` and `max_reflection_depth`
/// from within the in-module test set.
fn reflect_test_seed_governance(conn: &rusqlite::Connection, namespace: &str, governance: Value) {
    let now = chrono::Utc::now().to_rfc3339();
    let metadata = json!({
        "agent_id": "test-agent-reflect",
        "governance": governance,
    });
    let standard = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: format!("_standards-{namespace}"),
        title: format!("standard for {namespace}"),
        content: "reflect-test policy".to_string(),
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
    let std_id = db::insert(conn, &standard).unwrap();
    db::set_namespace_standard(conn, namespace, &std_id, None).unwrap();
}

// ─── A. Happy path ────────────────────────────────────────────────

#[test]
fn handle_reflect_happy_path_single_source_returns_envelope() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = reflect_test_seed_source(&conn, "team/reflect-a", "src-1", 0);
    let req = make_tools_call(
        "memory_reflect",
        json!({
            "source_ids": [src],
            "title": "pattern: alpha",
            "content": "synthesised reflection content",
            "namespace": "team/reflect-a",
            "tier": Tier::Mid.as_str(),
            "priority": 7,
            "confidence": 0.9,
            "tags": ["reflection", "alpha"],
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
    let payload = i4_decode_response_payload(&resp);
    assert!(payload["id"].is_string());
    assert_eq!(payload["reflection_depth"], 1);
    assert_eq!(payload["namespace"], "team/reflect-a");
    let reflects_on = payload["reflects_on"].as_array().unwrap();
    assert_eq!(reflects_on.len(), 1);
}

#[test]
fn handle_reflect_happy_path_metadata_object_is_accepted() {
    // Passing a `metadata` object exercises the `is_object()` branch
    // (vs. the default empty-object fallback). The substrate stamps
    // its own metadata fields; the input metadata is preserved.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = reflect_test_seed_source(&conn, "team/reflect-meta", "src-1", 0);
    let req = make_tools_call(
        "memory_reflect",
        json!({
            "source_ids": [src],
            "title": "with metadata",
            "content": "body",
            "metadata": {"custom_field": "abc"},
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
    let payload = i4_decode_response_payload(&resp);
    assert!(payload["id"].is_string());
}

#[test]
fn handle_reflect_omitted_namespace_defaults_to_first_source_namespace() {
    // Exercises the `namespace = None` branch + the substrate default
    // (first source's namespace). The approval-gate prefetch ALSO
    // dereferences this path via `db::get(conn, id)`.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = reflect_test_seed_source(&conn, "team/reflect-defns", "src-1", 0);
    let req = make_tools_call(
        "memory_reflect",
        json!({
            "source_ids": [src],
            "title": "defaulted namespace",
            "content": "body",
            // namespace intentionally omitted
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["namespace"], "team/reflect-defns");
}

#[test]
fn handle_reflect_explicit_agent_id_is_honoured() {
    // Exercises the `agent_id` precedence chain: explicit field wins.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = reflect_test_seed_source(&conn, "team/reflect-aid", "src-1", 0);
    let req = make_tools_call(
        "memory_reflect",
        json!({
            "source_ids": [src],
            "title": "agent override",
            "content": "body",
            "namespace": "team/reflect-aid",
            "agent_id": "ai:explicit-agent",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
    let payload = i4_decode_response_payload(&resp);
    let new_id = payload["id"].as_str().unwrap();
    let stored = db::get(&conn, new_id).unwrap().unwrap();
    assert_eq!(
        stored.metadata["agent_id"].as_str(),
        Some("ai:explicit-agent")
    );
}

#[test]
fn handle_reflect_agent_id_from_metadata_blob_is_honoured() {
    // The handler also extracts agent_id from `metadata.agent_id`
    // when the top-level field is absent — `.or_else(...)` arm.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = reflect_test_seed_source(&conn, "team/reflect-mid", "src-1", 0);
    let req = make_tools_call(
        "memory_reflect",
        json!({
            "source_ids": [src],
            "title": "agent from metadata",
            "content": "body",
            "namespace": "team/reflect-mid",
            "metadata": {"agent_id": "ai:meta-agent"},
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
    let payload = i4_decode_response_payload(&resp);
    let new_id = payload["id"].as_str().unwrap();
    let stored = db::get(&conn, new_id).unwrap().unwrap();
    assert_eq!(stored.metadata["agent_id"].as_str(), Some("ai:meta-agent"));
}

// ─── B. Input validation errors ──────────────────────────────────

#[test]
fn handle_reflect_missing_source_ids_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_reflect", json!({"title": "t", "content": "c"}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("source_ids"), "got {text}");
}

#[test]
fn handle_reflect_empty_source_ids_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_reflect",
        json!({"source_ids": [], "title": "t", "content": "c"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("cannot be empty"), "got {text}");
}

#[test]
fn handle_reflect_non_string_source_id_returns_error() {
    // source_ids[i] must be a string — number / null / object should
    // surface a typed error naming the index.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_reflect",
        json!({
            "source_ids": ["valid-id", 42, "another"],
            "title": "t",
            "content": "c",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("source_ids[1]"), "got {text}");
}

#[test]
fn handle_reflect_missing_title_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = reflect_test_seed_source(&conn, "team/r-mt", "src", 0);
    let req = make_tools_call(
        "memory_reflect",
        json!({"source_ids": [src], "content": "c"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("title"), "got {text}");
}

#[test]
fn handle_reflect_missing_content_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = reflect_test_seed_source(&conn, "team/r-mc", "src", 0);
    let req = make_tools_call("memory_reflect", json!({"source_ids": [src], "title": "t"}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("content"), "got {text}");
}

#[test]
fn handle_reflect_invalid_tier_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = reflect_test_seed_source(&conn, "team/r-tier", "src", 0);
    let req = make_tools_call(
        "memory_reflect",
        json!({
            "source_ids": [src],
            "title": "t",
            "content": "c",
            "tier": "ephemeral",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("invalid tier"), "got {text}");
}

// ─── D. State-dependent errors (substrate ReflectError mapping) ──

#[test]
fn handle_reflect_source_not_found_returns_error_string() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_reflect",
        json!({
            "source_ids": ["nonexistent-id"],
            "title": "t",
            "content": "c",
            "namespace": "team/r-nf",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("source memory not found"), "got {text}",);
    assert!(text.contains("nonexistent-id"), "got {text}");
}

#[test]
fn handle_reflect_depth_exceeded_returns_typed_error() {
    // Configure namespace cap = 1, then attempt depth-2 reflection.
    // Hits the `ReflectError::DepthExceeded` arm; substrate refusal,
    // NOT the L1-8 pre-substrate approval gate (no
    // require_approval_above_depth in this governance blob).
    //
    // GovernancePolicy requires `write` for deserialization (the
    // other fields have serde defaults). Supplying a minimal valid
    // shape here exercises the substrate cap path; without `write`
    // the resolver returns `None` and the cap falls back to the
    // compiled-in default of 3, which would allow the attempted
    // depth-2 write through.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    reflect_test_seed_governance(
        &conn,
        "team/r-depth",
        json!({
            "write": "any",
            "max_reflection_depth": 1,
        }),
    );
    let s1 = reflect_test_seed_source(&conn, "team/r-depth", "src-1", 1);
    let req = make_tools_call(
        "memory_reflect",
        json!({
            "source_ids": [s1],
            "title": "would be depth 2",
            "content": "body",
            "namespace": "team/r-depth",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("REFLECTION_DEPTH_EXCEEDED"),
        "expected typed error prefix; got {text}",
    );
    // #3638 — the tenant gets the typed code and nothing else. The
    // attempted depth, the namespace's configured cap and the namespace
    // name are PRIVATE POLICY: they go to the operator's log, never to
    // the caller who tripped the limit. Asserting their ABSENCE is the
    // point of this test now — it is the redaction guard, not a
    // formatting check.
    assert!(
        !text.contains("depth 2"),
        "attempted depth leaked to the tenant: {text}",
    );
    assert!(
        !text.contains("max_reflection_depth"),
        "configured cap leaked to the tenant: {text}",
    );
    assert!(
        !text.contains("team/r-depth"),
        "namespace leaked to the tenant: {text}",
    );
}

// ─── C. Authorization / approval-gate path (L1-8) ────────────────

#[test]
fn handle_reflect_approval_gate_queues_pending_above_threshold() {
    // Configure namespace with `require_approval_above_depth = 1`.
    // #4285 — the fixture is a VALID policy on purpose (`write: any`): a
    // knob-only blob is a corrupt level whose Owner floor refuses this
    // non-owner caller before the gate; that shape is pinned by
    // `tests/corrupt_governance_escape_4285.rs`.
    // A reflection that would land at depth 2 must be intercepted
    // BEFORE the substrate write, returning a `status: "pending"`
    // envelope with a fresh pending_id.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    reflect_test_seed_governance(
        &conn,
        "team/r-approve",
        json!({"write": "any", "require_approval_above_depth": 1}),
    );
    let s1 = reflect_test_seed_source(&conn, "team/r-approve", "src-1", 1);
    let req = make_tools_call(
        "memory_reflect",
        json!({
            "source_ids": [s1],
            "title": "would need approval",
            "content": "body",
            "namespace": "team/r-approve",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["status"], "pending");
    assert!(payload["pending_id"].is_string());
    assert_eq!(payload["action"], "reflect");
    assert_eq!(payload["namespace"], "team/r-approve");
    // The caller's OWN proposed depth is their input coming back and
    // stays. The namespace's configured approval threshold does not:
    // #3638 moved it to the operator log, because it tells a tenant
    // where another namespace's policy boundary sits.
    assert_eq!(payload["proposed_depth"], 2);
    assert!(
        payload.get("require_approval_above_depth").is_none(),
        "private approval threshold leaked to the tenant: {payload}",
    );
}

#[test]
fn handle_reflect_approval_gate_under_threshold_proceeds() {
    // Threshold = 5, depth-1 reflection → substrate write proceeds,
    // no pending row queued. Confirms the under-threshold branch.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    reflect_test_seed_governance(
        &conn,
        "team/r-under",
        // #4357 — this cell needs a VALID policy (`write` is required by the
        // typed shape): a threshold-only blob is a corrupt level that fails
        // closed to approval-required, so it could not "proceed".
        json!({"write": "any", "require_approval_above_depth": 5}),
    );
    let s1 = reflect_test_seed_source(&conn, "team/r-under", "src-1", 0);
    let req = make_tools_call(
        "memory_reflect",
        json!({
            "source_ids": [s1],
            "title": "under threshold",
            "content": "body",
            "namespace": "team/r-under",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
    let payload = i4_decode_response_payload(&resp);
    // Must NOT be a pending envelope.
    assert!(payload["status"].as_str() != Some("pending"));
    assert!(payload["id"].is_string());
    assert_eq!(payload["reflection_depth"], 1);
}

#[test]
fn handle_reflect_approval_gate_uses_default_namespace() {
    // L1-8 gate must also fire when the caller omits `namespace` —
    // the resolver falls through to the first source's namespace.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    reflect_test_seed_governance(
        &conn,
        "team/r-defgate",
        json!({"write": "any", "require_approval_above_depth": 0}),
    );
    let s1 = reflect_test_seed_source(&conn, "team/r-defgate", "src", 0);
    let req = make_tools_call(
        "memory_reflect",
        json!({
            "source_ids": [s1],
            "title": "default-namespace gate",
            "content": "body",
            // namespace omitted — resolver picks team/r-defgate
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["status"], "pending");
    assert_eq!(payload["namespace"], "team/r-defgate");
    assert_eq!(payload["proposed_depth"], 1);
}
