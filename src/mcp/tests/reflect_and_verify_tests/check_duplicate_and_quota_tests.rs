// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::super::{db, i4_decode_response_payload, invoke_handle_request, make_tools_call};
use serde_json::json;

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
    crate::storage::quotas_sqlite::record_op(
        &conn,
        "agent-a",
        crate::quotas::GLOBAL_NAMESPACE,
        crate::quotas::QuotaOp::Memory { bytes: 1 },
    )
    .unwrap();
    crate::storage::quotas_sqlite::record_op(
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
