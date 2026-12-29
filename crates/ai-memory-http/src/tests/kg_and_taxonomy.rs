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
async fn http_check_duplicate_rejects_invalid_namespace() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/check_duplicate", axum_post(check_duplicate))
        .with_state(test_app_state(state));
    // Namespace with disallowed characters fails validation.
    let body = serde_json::json!({
        "title": "ok",
        "content": "ok content",
        "namespace": "BAD NAMESPACE WITH SPACES",
    });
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
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_check_duplicate_503_when_no_embedder() {
    // Without an embedder, check_duplicate cannot run (returns 503).
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/check_duplicate", axum_post(check_duplicate))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"title": "anchor", "content": "some long enough content"});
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

// ---- entity_register / entity_get_by_alias (handlers.rs ~L2058-2205) ----

#[tokio::test]
async fn http_entity_register_creates_then_idempotent_returns_200() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/entities", axum_post(entity_register))
        .with_state(test_app_state(state.clone()));
    // First call: 201 CREATED.
    let body = serde_json::json!({
        "canonical_name": "Acme Corp",
        "namespace": "kg-test",
        "aliases": ["acme", "Acme"],
        "metadata": {"region": "us"},
    });
    let resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/entities")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "alice")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Second call by the same owner with same canonical_name+namespace:
    // 200 OK + created=false (#8557: only the recorded owner may merge).
    let resp2 = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/entities")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "alice")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
}

#[tokio::test]
async fn http_entity_register_rejects_invalid_canonical_name() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/entities", axum_post(entity_register))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "canonical_name": "",
        "namespace": "kg-test",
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
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_entity_register_rejects_invalid_namespace() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/entities", axum_post(entity_register))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "canonical_name": "Acme",
        "namespace": "BAD NS!",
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
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_entity_register_rejects_invalid_agent_id_header() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/entities", axum_post(entity_register))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "canonical_name": "Acme",
        "namespace": "kg-test",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/entities")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "BAD AGENT!")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_entity_register_collision_with_non_entity_returns_409() {
    // Pre-seed a non-entity memory at (namespace, title), then attempt
    // entity_register with the same canonical_name+namespace.
    let state = test_state();
    let now = Utc::now().to_rfc3339();
    {
        let lock = state.lock().await;
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "collide-ns".into(),
            title: "Acme Squat".into(),
            content: "this is a regular memory".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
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
        db::insert(&lock.0, &mem).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/entities", axum_post(entity_register))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "canonical_name": "Acme Squat",
        "namespace": "collide-ns",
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
    assert_eq!(resp.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn http_entity_get_by_alias_blank_alias_rejected() {
    let state = test_state();
    let app = Router::new()
        .route(
            "/api/v1/entities/by_alias",
            axum::routing::get(entity_get_by_alias),
        )
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/entities/by_alias?alias=%20%20")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_entity_get_by_alias_invalid_namespace_rejected() {
    let state = test_state();
    let app = Router::new()
        .route(
            "/api/v1/entities/by_alias",
            axum::routing::get(entity_get_by_alias),
        )
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/entities/by_alias?alias=acme&namespace=BAD%20NS!")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_entity_get_by_alias_returns_found_false_when_unknown() {
    let state = test_state();
    let app = Router::new()
        .route(
            "/api/v1/entities/by_alias",
            axum::routing::get(entity_get_by_alias),
        )
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/entities/by_alias?alias=nonexistent")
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
    assert_eq!(v["found"], serde_json::json!(false));
}

#[tokio::test]
async fn http_entity_get_by_alias_returns_found_true_after_register() {
    // Pre-register an entity, then look it up by alias.
    let state = test_state();
    {
        let lock = state.lock().await;
        db::entity_register(
            &lock.0,
            "Acme Corp",
            "kg-lookup",
            &["acme".to_string(), "ACME".to_string()],
            &serde_json::json!({}),
            Some("alice"),
        )
        .unwrap();
    }
    let app = Router::new()
        .route(
            "/api/v1/entities/by_alias",
            axum::routing::get(entity_get_by_alias),
        )
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/entities/by_alias?alias=acme&namespace=kg-lookup")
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
    assert_eq!(v["found"], serde_json::json!(true));
    assert_eq!(v["canonical_name"], serde_json::json!("Acme Corp"));
}

// ---- kg_timeline (handlers.rs ~L2219-2284) ----

#[tokio::test]
async fn http_kg_timeline_rejects_invalid_source_id() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/kg/timeline", axum::routing::get(kg_timeline))
        .with_state(test_app_state(state.clone()));
    // Empty source_id is rejected by validate_id.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/kg/timeline?source_id=")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_kg_timeline_rejects_invalid_since() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/kg/timeline", axum::routing::get(kg_timeline))
        .with_state(test_app_state(state.clone()));
    let id = Uuid::new_v4().to_string();
    let uri = format!("/api/v1/kg/timeline?source_id={id}&since=NOT-A-TIMESTAMP");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(&uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_kg_timeline_rejects_invalid_until() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/kg/timeline", axum::routing::get(kg_timeline))
        .with_state(test_app_state(state.clone()));
    let id = Uuid::new_v4().to_string();
    let uri = format!("/api/v1/kg/timeline?source_id={id}&until=garbage");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(&uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_kg_timeline_returns_empty_for_unlinked_source() {
    // Valid source_id with no outbound links → 200 + count=0.
    let state = test_state();
    let id = {
        let lock = state.lock().await;
        let now = Utc::now().to_rfc3339();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "kg-tl".into(),
            title: "anchor".into(),
            content: "anchor body".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            // #910 / PR 9390 M1 — stamp `scope=collective` so the visibility
            // filter admits this anonymous-caller fixture.
            metadata: serde_json::json!({"scope": "collective"}),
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
        .route("/api/v1/kg/timeline", axum::routing::get(kg_timeline))
        .with_state(test_app_state(state.clone()));
    let uri = format!("/api/v1/kg/timeline?source_id={id}");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(&uri)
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
    assert_eq!(v["count"], serde_json::json!(0));
    assert!(v["events"].is_array());
}

// ---- kg_invalidate (handlers.rs ~L2300-2365) ----

#[tokio::test]
async fn http_kg_invalidate_rejects_invalid_link() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/kg/invalidate", axum_post(kg_invalidate))
        .with_state(test_app_state(state.clone()));
    // Self-link: source_id == target_id → validate_link rejects.
    let body = serde_json::json!({
        "source_id": "11111111-1111-4111-8111-111111111111",
        "target_id": "11111111-1111-4111-8111-111111111111",
        "relation": "related_to",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/kg/invalidate")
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
async fn http_kg_invalidate_rejects_invalid_valid_until() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/kg/invalidate", axum_post(kg_invalidate))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "source_id": "11111111-1111-4111-8111-111111111111",
        "target_id": "22222222-2222-4222-8222-222222222222",
        "relation": "related_to",
        "valid_until": "garbage",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/kg/invalidate")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    // Bad valid_until is the second validation gate; the (UUID, UUID,
    // related_to) link itself is well-formed.
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_kg_invalidate_404_when_link_missing() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/kg/invalidate", axum_post(kg_invalidate))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "source_id": "11111111-1111-4111-8111-111111111111",
        "target_id": "22222222-2222-4222-8222-222222222222",
        "relation": "related_to",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/kg/invalidate")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_kg_invalidate_marks_link_as_invalidated() {
    // Pre-seed two memories + an outbound link, then invalidate.
    let state = test_state();
    let (a_id, b_id) = {
        let lock = state.lock().await;
        let now = Utc::now().to_rfc3339();
        let mk = |title: &str| Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "kg-inv".into(),
            title: title.into(),
            content: format!("{title} body"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now.clone(),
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
        let a = db::insert(&lock.0, &mk("source-a")).unwrap();
        let b = db::insert(&lock.0, &mk("target-b")).unwrap();
        db::create_link(&lock.0, &a, &b, "related_to").unwrap();
        (a, b)
    };
    let app = Router::new()
        .route("/api/v1/kg/invalidate", axum_post(kg_invalidate))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "source_id": a_id,
        "target_id": b_id,
        "relation": "related_to",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/kg/invalidate")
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
    assert_eq!(v["found"], serde_json::json!(true));
}

// ---- kg_query (handlers.rs ~L2387-2484) ----

#[tokio::test]
async fn http_kg_query_rejects_invalid_source_id() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/kg/query", axum_post(kg_query))
        .with_state(test_app_state(state.clone()));
    // Empty source_id is rejected by validate_id.
    let body = serde_json::json!({"source_id": ""});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/kg/query")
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
async fn http_kg_query_rejects_invalid_valid_at() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/kg/query", axum_post(kg_query))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "source_id": "11111111-1111-4111-8111-111111111111",
        "valid_at": "not-a-timestamp",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/kg/query")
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
async fn http_kg_query_rejects_invalid_allowed_agent() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/kg/query", axum_post(kg_query))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "source_id": "11111111-1111-4111-8111-111111111111",
        "allowed_agents": ["BAD AGENT!"],
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/kg/query")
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
async fn http_kg_query_returns_422_for_oversized_max_depth() {
    // The DB layer rejects max_depth > supported with an error whose
    // message contains "max_depth"; the handler must return 422.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/kg/query", axum_post(kg_query))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "source_id": "11111111-1111-4111-8111-111111111111",
        "max_depth": 999_usize,
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/kg/query")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn http_kg_query_returns_422_for_zero_max_depth() {
    // The DB layer rejects max_depth=0 with "max_depth must be >= 1";
    // handler routes that to 422.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/kg/query", axum_post(kg_query))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "source_id": "11111111-1111-4111-8111-111111111111",
        "max_depth": 0_usize,
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/kg/query")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn http_kg_query_returns_empty_for_unlinked_source() {
    // Real source memory but no links → 200 with count=0.
    let state = test_state();
    let id = {
        let lock = state.lock().await;
        let now = Utc::now().to_rfc3339();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "kg-q".into(),
            title: "anchor".into(),
            content: "anchor body".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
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
        .route("/api/v1/kg/query", axum_post(kg_query))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "source_id": id,
        "max_depth": 1_usize,
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/kg/query")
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
    assert_eq!(v["count"], serde_json::json!(0));
    assert_eq!(v["max_depth"], serde_json::json!(1));
}

#[tokio::test]
async fn http_kg_query_short_circuits_empty_allowed_agents() {
    // Empty allowed_agents → DB layer short-circuits with empty result.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/kg/query", axum_post(kg_query))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "source_id": "11111111-1111-4111-8111-111111111111",
        "allowed_agents": [],
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/kg/query")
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
    assert_eq!(v["count"], serde_json::json!(0));
}

// ---- delete_link / get_links / forget_memories / list_namespaces ----

#[tokio::test]
async fn http_delete_link_rejects_self_link() {
    // delete_link reuses validate_link → self-link rejected with 400.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/links", axum::routing::delete(delete_link))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "source_id": "11111111-1111-4111-8111-111111111111",
        "target_id": "11111111-1111-4111-8111-111111111111",
        "relation": "related_to",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/links")
                .method("DELETE")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_delete_link_returns_404_not_found_when_missing_8994() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/links", axum::routing::delete(delete_link))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "source_id": "11111111-1111-4111-8111-111111111111",
        "target_id": "22222222-2222-4222-8222-222222222222",
        "relation": "related_to",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/links")
                .method("DELETE")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    // #9466 E-1 — neither endpoint exists: return the same 200 {"deleted": false}
    // shape as a missing edge (no existence oracle, no DELETE, parity with PG).
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v, serde_json::json!({"deleted": false}));
}

#[tokio::test]
async fn http_get_links_for_unknown_id_returns_empty_array() {
    // Unknown ID (well-formed but no row) → 200 OK + empty links.
    // validate_id only rejects empty/oversized/control-char strings,
    // so an unrecognised but well-formed id still reaches the DB layer.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/{id}/links", axum::routing::get(get_links))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/nonexistent-id/links")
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
    assert!(v["links"].is_array());
    assert_eq!(v["links"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn http_get_links_returns_empty_array_for_unlinked_id() {
    let state = test_state();
    let id = {
        let lock = state.lock().await;
        let now = Utc::now().to_rfc3339();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "links-test".into(),
            title: "anchor".into(),
            content: "no links yet".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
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
        .route("/api/v1/memories/{id}/links", axum::routing::get(get_links))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}/links"))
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
    assert!(v["links"].is_array());
    assert_eq!(v["links"].as_array().unwrap().len(), 0);
}
