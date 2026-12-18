// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::models::{Memory, Tier};
use serde_json::json;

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

// =====================================================================
// L0.7-3 Tier B coverage closure — `memory_quota_status` MCP handler.
//
// The integration test in `tests/k8_quota_status_tool.rs` calls
// `handle_quota_status` directly. Those tests exist as a separate test
// binary, so `cargo llvm-cov --lib` (the L0.7 baseline) does NOT report
// their coverage against `src/mcp/tools/quota_status.rs`. These in-lib
// tests drive the same surface through the MCP dispatch path so the
// covered-line count reflects the actual production surface.
//
// Coverage targets `src/mcp/tools/quota_status.rs` (baseline 53%).
// =====================================================================

// =====================================================================
// L0.7-3 Tier B coverage closure — `memory_check_duplicate` MCP handler.
//
// The handler's happy path requires a real `Embedder` (LLM-bound;
// playbook §4 stipulates real embedder must never run in `cargo test`).
// The error/validation arms — the bulk of the line count — are driven
// here. The embedder-required path is exercised by the `tests/round2_f18_*`
// integration suite with a downloaded MiniLM weight.
//
// Coverage targets `src/mcp/tools/check_duplicate.rs` (baseline 48%).
// =====================================================================

#[test]
fn handle_check_duplicate_missing_title_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_check_duplicate", json!({"content": "c"}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("title"), "got {text}");
}

#[test]
fn handle_check_duplicate_missing_content_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_check_duplicate", json!({"title": "t"}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("content"), "got {text}");
}

#[test]
fn handle_check_duplicate_no_embedder_returns_error() {
    // `invoke_handle_request` always passes `None` for the embedder.
    // The handler must refuse with the documented "requires the
    // embedder" message — exercises the `Option::ok_or` error arm.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_check_duplicate",
        json!({
            "title": "duplicate-check",
            "content": "body",
            "namespace": "team/dup",
            "threshold": 0.85,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("requires the embedder"),
        "expected embedder-required error; got {text}",
    );
}

#[test]
fn handle_check_duplicate_whitespace_only_namespace_is_filtered() {
    // The handler trims `namespace` and filters out empty-after-trim
    // values — so a `   ` namespace is treated as if it were absent.
    // The handler must NOT call `validate_namespace` (which would
    // reject the trimmed-empty value) — instead it falls through to
    // the embedder-required arm. Exercises the `.filter(|s|
    // !s.is_empty())` short-circuit.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_check_duplicate",
        json!({
            "title": "t",
            "content": "c",
            "namespace": "   ",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    // Falls through to the embedder-required arm because the
    // whitespace-only namespace gets filtered out before reaching
    // `validate_namespace`. If this assertion fails because the
    // filter changed semantics, the spec is no longer "trim and
    // ignore" — fix the handler or update this test deliberately.
    assert!(
        text.contains("requires the embedder"),
        "expected fallthrough to embedder gate; got {text}",
    );
}

#[test]
fn handle_check_duplicate_explicit_threshold_is_accepted() {
    // Covers the `params["threshold"].as_f64()` → `Some(t)` arm.
    // The handler must still surface the no-embedder error because
    // that gate fires after the threshold parse. This is an
    // F-category (idempotency / shape) test — the threshold is
    // accepted without panicking before the next stage.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_check_duplicate",
        json!({
            "title": "t",
            "content": "c",
            "threshold": 0.92,
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("requires the embedder"), "got {text}");
}

#[test]
fn handle_quota_status_with_agent_id_returns_single_envelope() {
    // Exercises the `Some(agent_id)` arm. The substrate auto-inserts a
    // zero-usage row when the agent has none, so this exercises the
    // happy path for both seen-before and never-seen agents.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_quota_status", json!({"agent_id": "agent-status-a"}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
    let payload = i4_decode_response_payload(&resp);
    assert_eq!(payload["agent_id"], "agent-status-a");
    // Single-row envelope must carry the `quota` object.
    assert!(payload["quota"].is_object(), "expected quota object");
    // The list-envelope keys must NOT appear on this branch.
    assert!(payload["count"].is_null());
    assert!(payload["quotas"].is_null());
}

#[test]
fn handle_quota_status_without_agent_id_returns_list_envelope() {
    // Exercises the `else` arm — bulk-list over all quota rows.
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // #3171 — peek is read-only; seed via a real write so the list
    // envelope is non-empty.
    crate::quotas::record_op(
        &conn,
        "agent-a",
        crate::quotas::GLOBAL_NAMESPACE,
        crate::quotas::QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    crate::quotas::record_op(
        &conn,
        "agent-b",
        crate::quotas::GLOBAL_NAMESPACE,
        crate::quotas::QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    let req = make_tools_call("memory_quota_status", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
    let payload = i4_decode_response_payload(&resp);
    // List envelope.
    assert!(payload["count"].is_number());
    assert!(payload["quotas"].is_array());
    assert!(payload["count"].as_u64().unwrap() >= 2);
    // The single-row envelope keys must NOT appear on this branch.
    assert!(payload["agent_id"].is_null());
    assert!(payload["quota"].is_null());
}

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

// --- verify -------------------------------------------------------

/// verify.rs:62-66 — missing both `source_id` and `target_id`
/// returns the explicit-args error string.
#[test]
fn handle_verify_missing_required_args_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_verify", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("link_id") || text.contains("source_id"),
        "got {text}"
    );
}

/// verify.rs:62-66 — only `source_id` given, missing `target_id`.
#[test]
fn handle_verify_source_id_without_target_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_verify",
        json!({"source_id": "00000000-0000-0000-0000-000000000000"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

/// verify.rs:52-57 — `link_id` malformed (no `--rel-->`) returns
/// the parse-error string.
#[test]
fn handle_verify_malformed_link_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_verify", json!({"link_id": "totally-bad-shape"}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("link_id"), "got {text}");
}

/// verify.rs:77 — `validate::validate_link` rejects a malformed
/// source/target/relation triple before the DB lookup.
#[test]
fn handle_verify_invalid_link_rejected_by_validator() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_verify",
        json!({
            "source_id": "not a uuid",
            "target_id": "11111111-1111-1111-1111-111111111111",
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

/// verify.rs:79-81 — `get_link_for_verify` returns Ok(None) when
/// the requested triple does not exist: handler emits a "link not
/// found" error string.
#[test]
fn handle_verify_missing_link_returns_not_found_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Seed two memories so validate_link's UUID checks pass but
    // no link row exists.
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-vfn".into(),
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
        "memory_verify",
        json!({
            "source_id": src_id,
            "target_id": tgt_id,
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("link not found"), "got {text}");
}

/// verify.rs:106 + 151-173 — unsigned link (no signature blob)
/// returns `signature_verified=false`, `attest_level="unsigned"`,
/// `signed_by`/`signed_at` both null. Drives the
/// `(None, _) | (_, None)` arm and the not-verified `signed_by`/
/// `signed_at` else-branches.
#[test]
fn handle_verify_unsigned_link_reports_unsigned_and_null_fields() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-vu".into(),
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

    // H2 outbound with `keypair=None` lands an unsigned row —
    // identical wire shape to the existing tests/memory_verify.rs
    // fixture but reachable from the in-lib coverage harness.
    let attest = db::create_link_signed(&conn, &src_id, &tgt_id, "related_to", None)
        .expect("create_link_signed (unsigned)");
    assert_eq!(attest, "unsigned");

    let req = make_tools_call(
        "memory_verify",
        json!({
            "source_id": src_id,
            "target_id": tgt_id,
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "err: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["signature_verified"], false);
    assert_eq!(val["attest_level"], "unsigned");
    assert!(val["signed_by"].is_null());
    assert!(val["signed_at"].is_null());
}

/// verify.rs:52-57 — composite `link_id` form parses and resolves
/// the same row as the explicit-arg form. Drives the
/// `parse_link_id(lid)` Ok branch.
#[test]
fn handle_verify_link_id_composite_form_resolves_same_row() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-vc".into(),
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
    db::create_link_signed(&conn, &src_id, &tgt_id, "related_to", None)
        .expect("create_link_signed");

    let composite = format!("{src_id}--related_to-->{tgt_id}");
    let req = make_tools_call("memory_verify", json!({"link_id": composite}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "err: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["signature_verified"], false);
    assert_eq!(val["attest_level"], "unsigned");
}

/// Single-process gate against parallel `env::set_var` racing on
/// `AI_MEMORY_KEY_DIR`. The H4 verify tests below acquire the
/// keypair module's `pub(crate)` lock so they serialise with both
/// the keypair-module tests AND each other. Mirrors the pattern in
/// `tests/memory_verify.rs::ENV_GUARD`.
pub(super) fn verify_key_env_guard() -> &'static std::sync::Mutex<()> {
    crate::identity::keypair::key_dir_env_lock()
}

/// verify.rs:140-145 — signature present + observed_by present
/// but the pubkey is NOT enrolled on this host. Surfaces the
/// `None pubkey` arm: `signature_verified=false`, attest_level
/// echoes the stored column value (here: "self_signed").
///
/// We construct this state by signing the link with a keypair
/// whose public key is NOT saved under `AI_MEMORY_KEY_DIR`, so
/// the verify-time lookup fails.
#[test]
fn handle_verify_signed_link_without_local_pubkey_reports_stored_attest_and_unverified() {
    // PoisonError-tolerant lock — a panic in a sibling test
    // mustn't cascade-fail this one.
    let _g = verify_key_env_guard()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let prev = std::env::var("AI_MEMORY_KEY_DIR").ok();
    let tmp = crate::identity::test_key_dir::private_tempdir();
    // SAFETY: lock acquired above; env writes are serialised.
    unsafe {
        std::env::set_var("AI_MEMORY_KEY_DIR", tmp.path());
    }

    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-vnk".into(),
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

    // Generate alice's keypair entirely in memory — we never
    // save the public key under AI_MEMORY_KEY_DIR, so the
    // verify-time lookup returns None even though the link row
    // landed with attest_level="self_signed".
    let alice = crate::identity::keypair::generate("alice").unwrap();
    let attest = db::create_link_signed(&conn, &src_id, &tgt_id, "related_to", Some(&alice))
        .expect("create_link_signed");
    assert_eq!(attest, "self_signed");

    let req = make_tools_call(
        "memory_verify",
        json!({
            "source_id": src_id,
            "target_id": tgt_id,
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "err: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["signature_verified"], false);
    // Stored attest column = "self_signed"; handler echoes it
    // through the None-pubkey arm.
    assert_eq!(val["attest_level"], "self_signed");

    // SAFETY: lock still held; restore env.
    unsafe {
        match prev {
            Some(v) => std::env::set_var("AI_MEMORY_KEY_DIR", v),
            None => std::env::remove_var("AI_MEMORY_KEY_DIR"),
        }
    }
}

/// verify.rs:117-135 — happy path: signature present, observed_by
/// present, pubkey enrolled → `signature_verified=true`,
/// attest_level=self_signed, signed_by + signed_at populated.
///
/// Drives the `Some(pubkey)` arm + the `ok=true` branch + the
/// `stored_attest=SelfSigned` arm + the verified `signed_by`/
/// `signed_at` populate-from-record branches.
#[test]
fn handle_verify_self_signed_link_verifies_and_populates_signed_fields() {
    let _g = verify_key_env_guard()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let prev = std::env::var("AI_MEMORY_KEY_DIR").ok();
    let key_tmp = crate::identity::test_key_dir::private_tempdir();
    // SAFETY: lock acquired above; env writes serialised.
    unsafe {
        std::env::set_var("AI_MEMORY_KEY_DIR", key_tmp.path());
    }

    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-vss".into(),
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

    // Generate alice's keypair under the key dir so the verify-
    // time lookup succeeds.
    let alice = crate::identity::keypair::generate("alice").unwrap();
    crate::identity::keypair::save(&alice, key_tmp.path()).unwrap();
    let attest = db::create_link_signed(&conn, &src_id, &tgt_id, "related_to", Some(&alice))
        .expect("create_link_signed");
    assert_eq!(attest, "self_signed");

    let req = make_tools_call(
        "memory_verify",
        json!({
            "source_id": src_id,
            "target_id": tgt_id,
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "err: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["signature_verified"], true, "got {val}");
    assert_eq!(val["attest_level"], "self_signed");
    assert_eq!(val["signed_by"], "alice");
    assert!(
        val["signed_at"].is_string(),
        "signed_at must be RFC3339 string, got {:?}",
        val["signed_at"]
    );

    // SAFETY: restore env.
    unsafe {
        match prev {
            Some(v) => std::env::set_var("AI_MEMORY_KEY_DIR", v),
            None => std::env::remove_var("AI_MEMORY_KEY_DIR"),
        }
    }
}

/// verify.rs:118-119 + 136-137 — sig present, observed_by present,
/// pubkey enrolled → verify FAILS (e.g. tampered signature byte).
/// Drives the `ok=false` arm: `signature_verified=false` with the
/// STORED `attest_level` PRESERVED (#3021 — the pre-fix explicit
/// downgrade to `"unsigned"` erased the tamper evidence, so an
/// auditor sweeping `attest_level != 'unsigned'` skipped exactly the
/// forged edges).
#[test]
fn handle_verify_tampered_signature_returns_false_and_keeps_stored_level_3021() {
    let _g = verify_key_env_guard()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let prev = std::env::var("AI_MEMORY_KEY_DIR").ok();
    let key_tmp = crate::identity::test_key_dir::private_tempdir();
    // SAFETY: lock acquired above; env writes serialised.
    unsafe {
        std::env::set_var("AI_MEMORY_KEY_DIR", key_tmp.path());
    }

    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-vts".into(),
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

    let alice = crate::identity::keypair::generate("alice").unwrap();
    crate::identity::keypair::save(&alice, key_tmp.path()).unwrap();
    db::create_link_signed(&conn, &src_id, &tgt_id, "related_to", Some(&alice))
        .expect("create_link_signed");

    // Tamper byte 0 of the stored signature.
    let original_sig: Vec<u8> = conn
        .query_row(
            "SELECT signature FROM memory_links \
             WHERE source_id = ?1 AND target_id = ?2",
            rusqlite::params![&src_id, &tgt_id],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .expect("read signature");
    assert_eq!(original_sig.len(), 64);
    let mut tampered = original_sig.clone();
    tampered[0] ^= 0xFF;
    conn.execute(
        "UPDATE memory_links SET signature = ?3 \
         WHERE source_id = ?1 AND target_id = ?2",
        rusqlite::params![&src_id, &tgt_id, &tampered],
    )
    .unwrap();

    let req = make_tools_call(
        "memory_verify",
        json!({
            "source_id": src_id,
            "target_id": tgt_id,
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "err: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["signature_verified"], false, "got {val}");
    // #3021 — a FORGED signature keeps the level the substrate recorded
    // (`self_signed` here); the verdict rides on `signature_verified`.
    assert_eq!(val["attest_level"], "self_signed", "got {val}");
    assert!(val["signed_by"].is_null());
    assert!(val["signed_at"].is_null());

    // SAFETY: restore env.
    unsafe {
        match prev {
            Some(v) => std::env::set_var("AI_MEMORY_KEY_DIR", v),
            None => std::env::remove_var("AI_MEMORY_KEY_DIR"),
        }
    }
}

// =====================================================================
// L0.7-3 Tier B chunk-C coverage closure.
//
// Targets nine handler modules (operations + capabilities + smart_load):
// archive, consolidate, forget, namespace, promote, search, replay,
// capabilities, load_family. Each handler is exercised across the six
// playbook categories (happy / input validation / authz / state /
// idempotency / audit-chain side effects) where applicable, plus the
// F14 control-intent matrix for smart_load.
// =====================================================================

// ─── tiny shared helpers ──────────────────────────────────────────────
