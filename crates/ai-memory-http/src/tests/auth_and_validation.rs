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

#[tokio::test]
async fn api_key_invalid_header_rejected() {
    let app = auth_app(Some("secret123"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .header("x-api-key", "wrong")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_key_missing_header_rejected() {
    let app = auth_app(Some("secret123"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_key_valid_query_param_rejected_2032_l1() {
    // #2032 L1 (v1.0.0) — the `?api_key=` query-string credential is NO
    // LONGER honored (header-only). Even a value matching the configured
    // key must be rejected with 401 when it rides in the query string;
    // URL-embedded credentials leak into access / proxy / Referer logs.
    let app = auth_app(Some("secret123"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories?api_key=secret123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_key_health_exempt() {
    let app = auth_app(Some("secret123"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// --- Error arm unit tests (cov-80pct/handlers-errors) ---
// Target the 30% of handlers.rs that smoke tests don't reach:
// Axum extractor failures, domain validation errors, governance rejections,
// SSRF defense, and streaming error paths.

// ---- Axum extractor failures: invalid JSON, missing fields, oversized body ----

#[tokio::test]
async fn create_memory_rejects_invalid_json() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state));

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(b"not valid json".to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn create_memory_rejects_missing_required_fields() {
    // v0.7.0 Round-2 F9 — POST `/api/v1/memories` with a required
    // field absent now returns 400 BAD_REQUEST + a structured
    // `{"error", "fields"}` envelope instead of axum's default 422
    // UNPROCESSABLE_ENTITY (which leaked the raw serde diagnostic
    // and gave callers no stable hook to switch on).
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state));

    // Missing title
    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "test",
        "content": "body text",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {}
    });
    let resp = app
        .clone()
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
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        payload.get("error").and_then(|v| v.as_str()).is_some(),
        "F9: response must include sanitized `error` field"
    );
    let fields = payload
        .get("fields")
        .and_then(|v| v.as_array())
        .expect("F9: response must include `fields` array");
    assert!(
        fields.iter().any(|v| v.as_str() == Some("title")),
        "F9: `fields` must name the missing required field (`title`)"
    );
}

#[tokio::test]
async fn create_memory_rejects_empty_title() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "test",
        "title": "",
        "content": "body text",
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
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["error"].as_str().unwrap().contains("title"));
}

#[tokio::test]
async fn create_memory_rejects_oversized_content() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state));

    // 65KB + 1 — exceeds MAX_CONTENT_SIZE (65536)
    let oversized = "x".repeat(65537);
    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "test",
        "title": "Test",
        "content": oversized,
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
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["error"].as_str().unwrap().contains("exceeds max size"));
}

#[tokio::test]
async fn create_memory_rejects_invalid_tier() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state));

    // Invalid tier enum value
    let body_str = r#"{"tier":"invalid_tier","namespace":"test","title":"Test","content":"body","tags":[],"priority":5,"confidence":1.0,"source":"api","metadata":{}}"#;
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(body_str.as_bytes().to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    // v0.7.0 Round-2 F9 — JsonOrBadRequest folds every JSON
    // extractor rejection (missing field, type error, syntax
    // error) into a unified 400 BAD_REQUEST envelope. Pre-F9
    // axum surfaced 422 UNPROCESSABLE_ENTITY for type errors
    // specifically; post-F9 the wire is 400 for the whole class.
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn create_memory_rejects_invalid_priority() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "test",
        "title": "Test",
        "content": "body",
        "tags": [],
        "priority": 0,  // min is 1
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
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn create_memory_rejects_invalid_confidence() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "test",
        "title": "Test",
        "content": "body",
        "tags": [],
        "priority": 5,
        "confidence": 1.5,  // must be 0.0-1.0
        "source": "api",
        "metadata": {}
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

#[tokio::test]
async fn create_memory_rejects_invalid_source() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "test",
        "title": "Test",
        "content": "body",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "invalid_source",
        "metadata": {}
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

// ---- update_memory errors ----

#[tokio::test]
async fn update_memory_rejects_invalid_id() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/{id}", axum::routing::put(update_memory))
        .with_state(test_app_state(state));

    let body = serde_json::json!({"content": "new content"});
    // Test with a URL path that's invalid (most long IDs in memory system are UUIDs,
    // which are fixed 36 chars, so a very long string validates but doesn't exist -> 404)
    // Let's use a different approach: an ID with invalid characters
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/@@@@@@@@@@@@") // invalid characters
                .method("PUT")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    // Invalid characters in ID should return BAD_REQUEST from validation
    assert!(resp.status() == StatusCode::BAD_REQUEST || resp.status() == StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn update_memory_rejects_oversized_content() {
    let state = test_state();
    let now = Utc::now();
    let id = {
        let lock = state.lock().await;
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "test".into(),
            title: "To Update".into(),
            content: "Original".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.to_rfc3339(),
            updated_at: now.to_rfc3339(),
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({}),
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
        db::insert(&lock.0, &mem).unwrap()
    };

    let app = Router::new()
        .route("/api/v1/memories/{id}", axum::routing::put(update_memory))
        .with_state(test_app_state(state));

    let oversized = "x".repeat(65537);
    let body = serde_json::json!({"content": oversized});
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

#[tokio::test]
async fn update_memory_rejects_invalid_confidence() {
    let state = test_state();
    let now = Utc::now();
    let id = {
        let lock = state.lock().await;
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "test".into(),
            title: "To Update".into(),
            content: "Original".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.to_rfc3339(),
            updated_at: now.to_rfc3339(),
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({}),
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
        db::insert(&lock.0, &mem).unwrap()
    };

    let app = Router::new()
        .route("/api/v1/memories/{id}", axum::routing::put(update_memory))
        .with_state(test_app_state(state));

    let body = serde_json::json!({"confidence": -0.5});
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

// ---- link validation errors ----

#[tokio::test]
async fn link_rejects_self_link() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/links", axum_post(create_link))
        .with_state(test_app_state(state));

    let same_id = Uuid::new_v4().to_string();
    let body = serde_json::json!({
        "source_id": same_id,
        "target_id": same_id,
        "relation": "related_to"
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/links")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        v["error"]
            .as_str()
            .unwrap()
            .contains("cannot link a memory to itself")
    );
}

#[tokio::test]
async fn link_rejects_unknown_relation() {
    // v0.7.0 Wave-3 Cont 5 (commit cb92998) relaxed
    // `validate_relation` to accept any `[a-z0-9_]+` identifier so
    // S82/S65 chain markers and arbitrary AGE-style edge labels
    // round-tripped through `POST /api/v1/links`.
    //
    // v0.7.0 fix campaign R1-M2/M4 (#690) reverses that posture at
    // the SQL substrate: the CHECK clause refuses any relation
    // outside the closed set `{related_to, supersedes, contradicts,
    // derived_from, reflects_on}` — defense-in-depth matching the
    // typed `MemoryLinkRelation` enum.
    //
    // v0.7.0 G-PHASE-E-1 (#706) further hardens the HTTP path: the
    // create-link handler now pre-flights the relation against the
    // closed set and returns a structured 400 instead of the prior
    // generic 500 surfaced from the CHECK violation. We pin the
    // typed `{"error":"invalid_relation","got":...,"allowed":[...]}`
    // shape so a future loosening on either side surfaces here.
    let state = test_state();
    let src = insert_test_memory(&state, "ns-link-relation", "src").await;
    let tgt = insert_test_memory(&state, "ns-link-relation", "tgt").await;
    let app = Router::new()
        .route("/api/v1/links", axum_post(create_link))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "source_id": src,
        "target_id": tgt,
        // Passes `validate_relation` (lowercase identifier shape)
        // but is NOT in the closed set; the HTTP handler refuses
        // before reaching the SQL CHECK.
        "relation": "invalid_relation"
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/links")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "off-closed-set relation must surface as a structured 400 (#706)"
    );
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(v["error"], "invalid_relation");
    assert_eq!(v["got"], "invalid_relation");
    assert!(v["allowed"].is_array());
}

#[tokio::test]
async fn link_rejects_malformed_relation() {
    // v0.7.0 Wave-3 Cont 5 follow-up: coverage of the rejection
    // path that `link_rejects_unknown_relation` used to anchor.
    // The relaxed `validate_relation` still rejects structurally
    // malformed labels — anything carrying uppercase, whitespace,
    // dashes, slashes, or other non-`[a-z0-9_]` bytes. We exercise
    // each shape so future loosenings (e.g. accepting hyphens or
    // uppercase) surface here, not in production.
    let state = test_state();
    let src = insert_test_memory(&state, "ns-link-malformed", "src").await;
    let tgt = insert_test_memory(&state, "ns-link-malformed", "tgt").await;
    let app_state = test_app_state(state);
    for bad in ["BAD", "bad relation", "bad-relation", "bad/relation"] {
        let app = Router::new()
            .route("/api/v1/links", axum_post(create_link))
            .with_state(app_state.clone());
        let body = serde_json::json!({
            "source_id": src,
            "target_id": tgt,
            "relation": bad,
        });
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/links")
                    .method("POST")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "relation `{bad}` should be rejected by validate_relation",
        );
        let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            v["error"].as_str().unwrap().contains("relation"),
            "error body for `{bad}` should mention `relation`; got: {v}",
        );
    }
}

// ---- recall validation errors ----

#[tokio::test]
async fn recall_post_rejects_empty_context() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/recall", axum_post(recall_memories_post))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "context": "",
        "limit": 10
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/recall")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn recall_post_zero_budget_tokens_returns_empty() {
    // Phase P6 (R1): budget_tokens=0 is a valid request meaning
    // "give me nothing"; returns 200 with an empty memories array
    // and meta.budget_overflow=false. Supersedes the v0.6.3
    // Ultrareview #348 hard-reject of 0.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/recall", axum_post(recall_memories_post))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "context": "search term",
        "limit": 10,
        "budget_tokens": 0
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/recall")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["count"], 0, "budget_tokens=0 returns zero memories");
    assert_eq!(v["budget_tokens"], 0);
    assert_eq!(v["meta"]["budget_overflow"], false);
}

#[tokio::test]
async fn recall_get_rejects_empty_context() {
    let state = test_state();
    let app = Router::new()
        .route(
            "/api/v1/memories/recall",
            axum::routing::get(recall_memories_get),
        )
        .with_state(test_app_state(state));

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/recall?context=")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- register_agent validation errors ----

#[tokio::test]
async fn register_agent_rejects_invalid_agent_id() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/agents", axum_post(register_agent))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "agent_id": "x".repeat(129),  // exceeds max 128
        "agent_type": "human",
        "capabilities": []
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/agents")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn register_agent_rejects_invalid_agent_type() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/agents", axum_post(register_agent))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "agent_id": "test-agent",
        "agent_type": "invalid_type",
        "capabilities": []
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/agents")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- subscribe validation (SSRF defense) ----

#[tokio::test]
async fn subscribe_rejects_private_ip() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscriptions", axum_post(subscribe))
        .with_state(test_app_state(state));

    // R3-S1.HMAC (2026-05-13): subscribe now requires a per-sub
    // `secret` (or server-wide HMAC override). Supply one so the
    // SSRF guard is the gate this test pins, not the HMAC check.
    // Private IP range: http:// to non-loopback requires https
    let body = serde_json::json!({
        "url": "http://10.0.0.1/webhook",
        "events": "*",
        "secret": "test-sub-secret",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscriptions")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "alice")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    // The error could be about private IPs or about non-https for non-loopback
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let error_msg = v["error"].as_str().unwrap();
    assert!(
        error_msg.contains("private")
            || error_msg.contains("link-local")
            || error_msg.contains("https")
            || error_msg.contains("non-loopback")
    );
}

#[tokio::test]
async fn subscribe_rejects_file_url() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscriptions", axum_post(subscribe))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "url": "file:///etc/passwd",
        "events": "*",
        "secret": "test-sub-secret",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscriptions")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "alice")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn subscribe_accepts_localhost_loopback() {
    // Localhost is explicitly allowed for S33 namespace-subscribe pattern
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscriptions", axum_post(subscribe))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "url": "https://localhost/webhook",
        "events": "*",
        "secret": "test-sub-secret",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscriptions")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "alice")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    // Should succeed or fail gracefully (may fail if DB insert fails, but not SSRF)
    // Localhost is explicitly allowed for S33
    assert!(resp.status() == StatusCode::CREATED || resp.status() == StatusCode::OK);
}

// ---- notify validation errors ----

#[tokio::test]
async fn notify_rejects_missing_payload() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/notify", axum_post(notify))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "target_agent_id": "bob",
        "title": "A message"
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/notify")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "alice")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        v["error"].as_str().unwrap().contains("payload")
            || v["error"].as_str().unwrap().contains("content")
    );
}

// ---- governance rejection (Task 1.9) ----
// Note: Full governance enforcement requires DB setup with actual governance
// policies. These tests verify the handler path exists and returns 422/403.
// Skipped here due to complexity — documented in escape hatch.

// ---- Content-Type negotiation ----

#[tokio::test]
async fn create_memory_handles_missing_content_type() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "test",
        "title": "Test",
        "content": "body",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {}
    });
    // Omit content-type header
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .method("POST")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    // Should fail (Axum rejects without content-type)
    assert!(resp.status() != StatusCode::CREATED);
}

// ---- Pagination edge cases ----

#[tokio::test]
async fn list_memories_handles_limit_zero() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum::routing::get(list_memories))
        .with_state(test_app_state(state));

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories?limit=0")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // Should succeed with default limit (not error)
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn list_memories_clamps_oversized_limit() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum::routing::get(list_memories))
        .with_state(test_app_state(state));

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories?limit=10000") // way over normal max
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // Should succeed with clamped limit
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn search_memories_handles_negative_limit() {
    let state = test_state();
    let app = Router::new()
        .route(
            "/api/v1/memories/search",
            axum::routing::get(search_memories),
        )
        .with_state(test_app_state(state));

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/search?query=test&limit=-1")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // Should not crash; may be treated as 0 or clamped
    assert!(resp.status() == StatusCode::OK || resp.status() == StatusCode::BAD_REQUEST);
}

// ---- API Key authentication errors ----

#[tokio::test]
async fn api_key_missing_when_required_rejects() {
    let app = auth_app(Some("secret123"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .method("GET")
                // No x-api-key header
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_key_wrong_value_rejects() {
    let app = auth_app(Some("secret123"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories")
                .method("GET")
                .header("x-api-key", "wrong_secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// ---- Archive lifecycle edge cases ----

#[tokio::test]
async fn http_list_archive_rejects_limit_zero() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive", axum::routing::get(list_archive))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive?limit=0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["error"].as_str().unwrap().contains("limit"));
}

#[tokio::test]
async fn http_list_archive_clamps_oversized_limit() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive", axum::routing::get(list_archive))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive?limit=99999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}
