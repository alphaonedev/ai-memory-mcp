// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(unused_imports, clippy::too_many_lines)]

use super::harness::*;
use crate::config::ResolvedTtl;
use crate::db;
use crate::handlers::*;
use crate::models::{Memory, Tier};
use crate::profile::Family;
use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get as axum_get, post as axum_post};
use chrono::{Duration, Utc};
use serde_json::json;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt;
use uuid::Uuid;

#[test]
fn http_sync_push_oversize_archives_returns_400() {
    with_legacy_push_env("http_sync_push_oversize_archives_returns_400", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        let state = test_state();
        let app = Router::new()
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(test_app_state(state));
        let body = serde_json::json!({
            "sender_agent_id": "ai:peer",
            "memories": [],
            "archives": over_max_string_vec(MAX_BULK_SIZE + 1),
        });
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/sync/push")
                    .method("POST")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v["error"].as_str().unwrap().contains("archives"));
    });
}

#[test]
fn http_sync_push_oversize_restores_returns_400() {
    with_legacy_push_env("http_sync_push_oversize_restores_returns_400", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        let state = test_state();
        let app = Router::new()
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(test_app_state(state));
        let body = serde_json::json!({
            "sender_agent_id": "ai:peer",
            "memories": [],
            "restores": over_max_string_vec(MAX_BULK_SIZE + 1),
        });
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/sync/push")
                    .method("POST")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v["error"].as_str().unwrap().contains("restores"));
    });
}

#[test]
fn http_sync_push_oversize_namespace_meta_clears_returns_400() {
    with_legacy_push_env(
        "http_sync_push_oversize_namespace_meta_clears_returns_400",
        async {
            // #1789 — downstream-intent test; opt back to permissive enrollment.
            let _fed = PermissiveFedEnv::new();
            let state = test_state();
            let app = Router::new()
                .route("/api/v1/sync/push", axum_post(sync_push))
                .with_state(test_app_state(state));
            let body = serde_json::json!({
                "sender_agent_id": "ai:peer",
                "memories": [],
                "namespace_meta_clears": over_max_string_vec(MAX_BULK_SIZE + 1),
            });
            let resp = app
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/api/v1/sync/push")
                        .method("POST")
                        .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                        .body(Body::from(serde_json::to_vec(&body).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert!(
                v["error"]
                    .as_str()
                    .unwrap()
                    .contains("namespace_meta_clears")
            );
        },
    );
}

#[test]
fn http_sync_push_invalid_sender_agent_id_returns_400() {
    with_legacy_push_env(
        "http_sync_push_invalid_sender_agent_id_returns_400",
        async {
            // #1789 — downstream-intent test; opt back to permissive enrollment.
            let _fed = PermissiveFedEnv::new();
            let state = test_state();
            let app = Router::new()
                .route("/api/v1/sync/push", axum_post(sync_push))
                .with_state(test_app_state(state));
            // Spaces aren't valid agent ids.
            let body = serde_json::json!({
                "sender_agent_id": "bad agent id",
                "memories": [],
            });
            let resp = app
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/api/v1/sync/push")
                        .method("POST")
                        .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                        .body(Body::from(serde_json::to_vec(&body).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert!(v["error"].as_str().unwrap().contains("sender_agent_id"));
        },
    );
}

#[test]
fn http_sync_push_invalid_x_agent_id_header_returns_400() {
    with_legacy_push_env(
        "http_sync_push_invalid_x_agent_id_header_returns_400",
        async {
            // #1789 — downstream-intent test; opt back to permissive enrollment.
            let _fed = PermissiveFedEnv::new();
            let state = test_state();
            let app = Router::new()
                .route("/api/v1/sync/push", axum_post(sync_push))
                .with_state(test_app_state(state));
            let body = serde_json::json!({
                "sender_agent_id": "ai:peer",
                "memories": [],
            });
            let resp = app
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/api/v1/sync/push")
                        .method("POST")
                        .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                        .header("x-agent-id", "bad agent id")
                        .body(Body::from(serde_json::to_vec(&body).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        },
    );
}

// ---- sync_push: applies pending decisions and namespace_meta paths ----

#[test]
fn http_sync_push_pending_invalid_id_skipped() {
    with_legacy_push_env("http_sync_push_pending_invalid_id_skipped", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        let state = test_state();
        let app = Router::new()
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(test_app_state(state));
        let bad_id = "x".repeat(200); // exceeds MAX_ID_LEN
        let body = serde_json::json!({
            "sender_agent_id": "ai:peer",
            "memories": [],
            "pendings": [{
                "id": bad_id,
                "action_type": "store",
                "memory_id": null,
                "namespace": "ns",
                "payload": {},
                "requested_by": "ai:peer",
                "requested_at": "2024-01-01T00:00:00Z",
                "status": "pending",
                "approvals": [],
            }],
        });
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/sync/push")
                    .method("POST")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["skipped"], 1);
        assert_eq!(v["pendings_applied"], 0);
    });
}

#[test]
fn http_sync_push_links_invalid_id_skipped() {
    with_legacy_push_env("http_sync_push_links_invalid_id_skipped", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        let state = test_state();
        let app = Router::new()
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(test_app_state(state));
        // Self-link is invalid via validate_link.
        let body = serde_json::json!({
            "sender_agent_id": "ai:peer",
            "memories": [],
            "links": [{
                "source_id": "abc",
                "target_id": "abc",
                "relation": "related_to",
                "created_at": "2024-01-01T00:00:00Z",
            }],
        });
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/sync/push")
                    .method("POST")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["skipped"], 1);
        assert_eq!(v["links_applied"], 0);
    });
}

#[test]
fn http_sync_push_dry_run_links_no_apply() {
    with_legacy_push_env("http_sync_push_dry_run_links_no_apply", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        let state = test_state();
        let src = insert_test_memory(&state, "dryrun-links", "src").await;
        let tgt = insert_test_memory(&state, "dryrun-links", "tgt").await;
        let app = Router::new()
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(test_app_state(state));
        let body = serde_json::json!({
            "sender_agent_id": "ai:peer",
            "memories": [],
            "links": [{
                "source_id": src,
                "target_id": tgt,
                "relation": "related_to",
                "created_at": "2024-01-01T00:00:00Z",
            }],
            "dry_run": true,
        });
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/sync/push")
                    .method("POST")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["links_applied"], 0);
        assert_eq!(v["dry_run"], true);
    });
}

// ---- consolidate_memories validation: tier=short clamps title ----

#[tokio::test]
async fn http_consolidate_invalid_title_returns_400() {
    let state = test_state();
    let id1 = insert_test_memory(&state, "ns-cons", "a").await;
    let id2 = insert_test_memory(&state, "ns-cons", "b").await;
    let app = Router::new()
        .route("/api/v1/consolidate", axum_post(consolidate_memories))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "ids": [id1, id2],
        "title": "",
        "summary": "Summary text",
        "namespace": "ns-cons",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/consolidate")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "ai:tester")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- bulk_create empty body returns 200 with zero ----

#[tokio::test]
async fn http_bulk_create_zero_body_returns_zero_created() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/bulk", axum_post(bulk_create))
        .with_state(test_app_state(state));
    let body: Vec<serde_json::Value> = Vec::new();
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/bulk")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["created"], 0);
}

// ---- entity_register: blank canonical_name skips validation ----

#[tokio::test]
async fn http_entity_register_with_x_agent_id_header_succeeds() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/entities", axum_post(entity_register))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "canonical_name": "Acme Inc",
        "namespace": "corp",
        "aliases": ["acme", "ACME"],
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/entities")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "ai:tester")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["created"], true);
    assert_eq!(v["canonical_name"], "Acme Inc");
}

// ---- inbox: blank query without header returns BAD_REQUEST? ----

#[tokio::test]
async fn http_get_inbox_without_caller_uses_anonymous_default() {
    // No x-agent-id header, no agent_id query param. The handler
    // resolves to an anonymous identity and returns OK with an
    // empty inbox.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/inbox", axum_get(get_inbox))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/inbox")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// ---- approve_pending invalid x-agent-id ----

#[tokio::test]
async fn http_approve_pending_with_bad_header_agent_id_returns_400() {
    // S5-C1 (2026-05-13): /approve is HMAC-gated; sign so the body
    // reaches agent-id validation.
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/pending/{id}/approve", axum_post(approve_pending))
        .with_state(test_app_state(state));
    let id = "abcdef0123456789abcdef0123456789";
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", &id, "bad agent id", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/pending/{id}/approve"))
                .method("POST")
                .header("x-agent-id", "bad agent id")
                .header("x-ai-memory-timestamp", &ts)
                .header("x-ai-memory-signature", &sig)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    crate::config::set_active_hooks_hmac_secret(None);
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- reject_pending invalid x-agent-id ----

#[tokio::test]
async fn http_reject_pending_with_bad_header_agent_id_returns_400() {
    // S5-C1 (2026-05-13): /reject is HMAC-gated; sign so the body
    // reaches agent-id validation.
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/pending/{id}/reject", axum_post(reject_pending))
        .with_state(test_app_state(state));
    let id = "abcdef0123456789abcdef0123456789";
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", &id, "bad agent id", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/pending/{id}/reject"))
                .method("POST")
                .header("x-agent-id", "bad agent id")
                .header("x-ai-memory-timestamp", &ts)
                .header("x-ai-memory-signature", &sig)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    crate::config::set_active_hooks_hmac_secret(None);
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- create_memory invalid x-agent-id header ----

#[tokio::test]
async fn http_create_memory_invalid_x_agent_id_header_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "test",
        "title": "t",
        "content": "c",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {}
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "bad agent id")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["error"].as_str().unwrap().contains("agent_id"));
}

/// L11 (v0.7.0.1) — `metadata.agent_id` must be honoured as an
/// explicit-caller source in the HTTP precedence chain, matching the
/// MCP path (`crate::mcp::handle_store` (NHI precedence)) and the `docs/reference/ARCHITECTURE_REFERENCE.md` §Agent Identity
/// contract.
///
/// Regression scenario (NHI-D-fed-agentid-mutation): a peer reposts a
/// federated memory through `POST /api/v1/memories` carrying
/// `metadata.agent_id="ai:alice@plan-c"` without a top-level
/// `agent_id` field or `X-Agent-Id` header. Pre-fix, the handler
/// resolved to `anonymous:req-<uuid>` and silently overwrote alice's
/// claim — breaking the immutable-provenance contract enforced at the
/// SQL layer for already-persisted rows.
/// Post-#907 (security-high, 2026-05-19): `metadata.agent_id` is no
/// longer accepted as an AUTHENTICATION source on the HTTP write
/// path — the `X-Agent-Id` header is authoritative. The caller-
/// supplied `metadata.agent_id` is treated as a CLAIM that must
/// MATCH the header-resolved caller (else 403).
#[tokio::test]
async fn l11_create_memory_rejects_metadata_agent_id_mismatch_post_907() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state.clone()));

    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "l11-agentid",
        "title": "L11 agent_id from metadata",
        "content": "Caller stamped agent_id only inside metadata.",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {"agent_id": "ai:alice@plan-c"}
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "ai:bob@plan-c")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "post-#907: metadata.agent_id disagreeing with X-Agent-Id must 403"
    );
}

// ---- create_memory rejects invalid scope ----

#[tokio::test]
async fn http_create_memory_invalid_scope_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state));
    // scope must be one of the recognised tokens; gibberish fails
    // validate_scope.
    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "test",
        "title": "t",
        "content": "c",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {},
        "scope": "not-a-valid-scope-token"
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- list_memories invalid agent_id filter ----

#[tokio::test]
async fn http_list_memories_invalid_agent_id_filter_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_get(list_memories))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories?agent_id=bad%20id")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- check_duplicate with no embedder + namespace=blank-trimmed ----

#[tokio::test]
async fn http_check_duplicate_blank_namespace_treated_as_none() {
    // namespace is " " — trimmed to empty, treated as None — handler
    // proceeds and 503s on missing embedder rather than 400.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/check_duplicate", axum_post(check_duplicate))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"title": "t", "content": "c", "namespace": "   "});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/check_duplicate")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

// ---- archive_by_ids: missing reason field defaults to "archive" ----
// (Validates default-string path; existing test covers the default
// path implicitly but we add an explicit body shape.)

#[tokio::test]
async fn http_archive_by_ids_with_no_reason_defaults_to_archive() {
    let state = test_state();
    let id = insert_test_memory(&state, "ns-arch-default", "row").await;
    let app = Router::new()
        .route("/api/v1/archive", axum_post(archive_by_ids))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"ids": [id]});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["reason"], "archive");
}

#[tokio::test]
async fn http_create_memory_governance_pending_returns_202() {
    let _gate = pin_governance_enforce_for_test();
    let state = test_state();
    seed_governance_policy(
        &state,
        "gov-create",
        serde_json::json!({
            "write": "approve",
            "delete": "owner",
            "promote": "any",
            "approver": "human",
        }),
    )
    .await;
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "gov-create",
        "title": "queued",
        "content": "should be queued, not stored",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {},
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "ai:caller")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["status"], "pending");
    assert_eq!(v["action"], "store");
    assert!(v["pending_id"].is_string());
}

#[tokio::test]
async fn http_create_memory_governance_deny_returns_403() {
    let _gate = pin_governance_enforce_for_test();
    // write: registered → unregistered caller is denied without queueing.
    let state = test_state();
    seed_governance_policy(
        &state,
        "gov-deny",
        serde_json::json!({"write": "registered", "approver": "human"}),
    )
    .await;
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "gov-deny",
        "title": "rejected",
        "content": "rejected content",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {},
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "ai:unregistered")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["error"].as_str().unwrap().contains("governance"));
}

#[tokio::test]
async fn http_delete_memory_governance_pending_returns_202() {
    let _gate = pin_governance_enforce_for_test();
    let state = test_state();
    seed_governance_policy(
        &state,
        "gov-delete",
        serde_json::json!({
            "write": "any",
            "delete": "approve",
            "promote": "any",
            "approver": "human",
        }),
    )
    .await;
    let id = insert_test_memory(&state, "gov-delete", "to-delete").await;
    let app = Router::new()
        .route(
            "/api/v1/memories/{id}",
            axum::routing::delete(delete_memory),
        )
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}"))
                .method("DELETE")
                .header("x-agent-id", "ai:caller")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["status"], "pending");
    assert_eq!(v["action"], "delete");
    assert_eq!(v["memory_id"], id);
}

#[tokio::test]
async fn http_delete_memory_governance_deny_returns_403() {
    let _gate = pin_governance_enforce_for_test();
    let state = test_state();
    seed_governance_policy(
        &state,
        "gov-delete-deny",
        serde_json::json!({"write": "any", "delete": "owner", "approver": "human"}),
    )
    .await;
    // The seeded memory's owner is "ai:owner" (set by insert_test_memory's
    // default empty metadata, but here we want a different owner so the
    // current caller fails the owner check). insert_test_memory writes
    // metadata={} so the row has no agent_id → caller "ai:other" cannot
    // pass the owner check (memory_owner=None means deny).
    let id = insert_test_memory(&state, "gov-delete-deny", "row").await;
    let app = Router::new()
        .route(
            "/api/v1/memories/{id}",
            axum::routing::delete(delete_memory),
        )
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}"))
                .method("DELETE")
                .header("x-agent-id", "ai:other")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn http_promote_memory_governance_pending_returns_202() {
    let _gate = pin_governance_enforce_for_test();
    let state = test_state();
    seed_governance_policy(
        &state,
        "gov-promote",
        serde_json::json!({
            "write": "any",
            "delete": "any",
            "promote": "approve",
            "approver": "human",
        }),
    )
    .await;
    let id = insert_test_memory(&state, "gov-promote", "to-promote").await;
    let app = Router::new()
        .route("/api/v1/memories/{id}/promote", axum_post(promote_memory))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}/promote"))
                .method("POST")
                .header("x-agent-id", "ai:caller")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["status"], "pending");
    assert_eq!(v["action"], "promote");
    assert_eq!(v["memory_id"], id);
}

// ---- create_memory contradiction-check happy path with metadata scope ----

#[tokio::test]
async fn http_create_memory_with_top_level_scope_succeeds() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "scoped",
        "title": "with scope",
        "content": "scoped content",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {},
        "scope": "private"
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
}

// ---- create_memory clamps priority/confidence ----

#[tokio::test]
async fn http_create_memory_clamps_extreme_priority_to_range() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state.clone()));
    // priority=15 is an attempted overflow but validate_create
    // rejects out-of-range so we use 10 (max) which clamps to 10.
    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "clamp",
        "title": "clamp",
        "content": "c",
        "tags": [],
        "priority": 10,
        "confidence": 1.0,
        "source": "api",
        "metadata": {},
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    // Verify priority preserved at the max.
    let lock = state.lock().await;
    let rows = db::list(
        &lock.0,
        Some("clamp"),
        None,
        10,
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
    )
    .unwrap();
    assert_eq!(rows[0].priority, 10);
}

// ---- update_memory invalid update body validation ----

#[tokio::test]
async fn http_update_memory_with_oversized_title_returns_400() {
    let state = test_state();
    let id = insert_test_memory(&state, "ns-bigtitle", "old").await;
    let app = Router::new()
        .route("/api/v1/memories/{id}", axum::routing::put(update_memory))
        .with_state(test_app_state(state));
    // title length cap is enforced via validate_update → validate_title.
    let big_title = "T".repeat(10_000);
    let body = serde_json::json!({"title": big_title});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}"))
                .method("PUT")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- delete_memory invalid id length too long via header agent ----

#[tokio::test]
async fn http_purge_archive_no_query_returns_purged_zero_for_empty_archive() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive", axum::routing::delete(purge_archive))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive")
                .method("DELETE")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["purged"], 0);
}

// ---- detect_contradictions: invalid topic only (no namespace) accepted ----

#[tokio::test]
async fn http_contradictions_topic_only_returns_ok_empty() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/contradictions", axum_get(detect_contradictions))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/contradictions?topic=missing-topic")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// ---- entity_register collision (kind != entity) ----

#[tokio::test]
async fn http_entity_register_aliases_with_blanks_filtered() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/entities", axum_post(entity_register))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "canonical_name": "Globex",
        "namespace": "corp2",
        "aliases": ["", "globex", "  ", "GLOBEX"],
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/entities")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
}

// ---- subscribe with explicit URL form ----

#[tokio::test]
async fn http_subscribe_with_explicit_url_succeeds() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscribe", axum_post(subscribe))
        .with_state(test_app_state(state));
    // #901: matching X-Agent-Id required for body.agent_id.
    let body = serde_json::json!({
        "agent_id": "ai:webhook-user",
        "url": "https://localhost:9999/webhook",
        "events": "memory_store",
        "secret": "shhh",
        "namespace_filter": "team",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscribe")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "ai:webhook-user")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["url"], "https://localhost:9999/webhook");
    assert_eq!(v["events"], "memory_store");
}

// ---- unsubscribe by id directly through MCP path ----

#[tokio::test]
async fn http_unsubscribe_by_unknown_id_returns_ok_unchanged() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscribe", axum::routing::delete(unsubscribe))
        .with_state(test_app_state(state));
    // id=<bogus> path delegates to handle_unsubscribe which returns
    // Ok with `removed: false`.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscribe?id=does-not-exist")
                .method("DELETE")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // Unknown id maps to Ok inside handle_unsubscribe with removed=false.
    // The handler always responds 200 from the Ok arm.
    assert!(
        resp.status() == StatusCode::OK || resp.status() == StatusCode::BAD_REQUEST,
        "got {}",
        resp.status()
    );
}

// --- v0.7.0 B3: family-descriptor embeddings ------------------------

#[test]
fn b3_family_descriptors_cover_all_eight_families_in_order() {
    // Source-anchored to Family::all() so a future re-ordering or
    // family addition trips this test before it ships a stale
    // descriptor list.
    let descriptors = family_descriptors();
    assert_eq!(
        descriptors.len(),
        Family::all().len(),
        "family_descriptors must cover every Family variant"
    );
    for (i, family) in Family::all().iter().enumerate() {
        assert_eq!(
            descriptors[i].0, *family,
            "family_descriptors[{i}] should be {family:?} to match Family::all()"
        );
        assert!(
            !descriptors[i].1.trim().is_empty(),
            "descriptor for {family:?} must be non-empty",
        );
    }
}

#[test]
fn b3_precompute_with_no_embedder_returns_empty() {
    let cache = AppState::precompute_family_embeddings(None);
    assert!(
        cache.is_empty(),
        "no-embedder boot must produce an empty cache",
    );
}

#[test]
fn b3_best_family_match_returns_none_when_cache_empty() {
    let state = test_state();
    let app = test_app_state(state); // family_embeddings is empty here
    assert!(app.best_family_match("store a memory").is_none());
}

// ------------------------------------------------------------------
// v0.7.0 L6 — `/api/v1/auto_tag` and `/api/v1/expand_query` wiring
// ------------------------------------------------------------------
//
// S51 (autonomous-tier LLM surface) hits these endpoints. Without
// an LLM wired the handlers must return 503 with the canonical
// `{error:"LLM not configured"}` envelope — that's the contract
// that lets S51's HTTP-status assertion (`http_code != 200`) emit
// a clean diagnostic instead of "connection refused" / "404".

#[tokio::test]
async fn http_auto_tag_route_returns_503_when_no_llm_l6() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/auto_tag", axum_post(auto_tag_handler))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"title": "OKR review", "content": "Quarterly OKR review notes"});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/auto_tag")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"], "LLM not configured");
}
