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
async fn http_consolidate_max_id_count_cap_exceeded_400() {
    // validate_consolidate caps at 100 ids.
    let state = test_state();
    let ids: Vec<String> = (0..101).map(|_| Uuid::new_v4().to_string()).collect();
    let app = Router::new()
        .route("/api/v1/consolidate", axum_post(consolidate_memories))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "ids": ids,
        "title": "too-many",
        "summary": "x",
        "namespace": "merge-ns"
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/consolidate")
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
async fn http_consolidate_missing_source_404() {
    // #3380: missing sources are refused with the same 404 envelope as
    // hidden sources, before summary generation or the write transaction.
    let state = test_state();
    let id_a = Uuid::new_v4().to_string();
    let id_b = Uuid::new_v4().to_string();
    let app = Router::new()
        .route("/api/v1/consolidate", axum_post(consolidate_memories))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "ids": [id_a, id_b],
        "title": "merge",
        "summary": "x",
        "namespace": "merge-ns"
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/consolidate")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

// ---- detect_contradictions (GET /api/v1/contradictions) ----------------

#[tokio::test]
async fn http_contradictions_empty_no_pairs() {
    // namespace exists in the URL but no memories → empty memories,
    // empty links. Still a 200.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/contradictions", axum_get(detect_contradictions))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/contradictions?namespace=empty-ns")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["memories"].as_array().unwrap().len(), 0);
    assert_eq!(v["links"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn http_contradictions_synthesizes_links_for_same_title() {
    // Two memories with the same TITLE but different content in a
    // namespace produce a synthesized contradicts link.
    let state = test_state();
    let now = Utc::now().to_rfc3339();
    {
        let lock = state.lock().await;
        // Same title forces UPSERT collapse, so vary metadata.topic for grouping.
        let mk = |title: &str, content: &str| Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "contradict-ns".into(),
            title: title.into(),
            content: content.into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "api".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now.clone(),
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({"topic": "earth-shape"}),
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
        db::insert(&lock.0, &mk("alice-says", "earth is round")).unwrap();
        db::insert(&lock.0, &mk("bob-says", "earth is flat")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/contradictions", axum_get(detect_contradictions))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/contradictions?namespace=contradict-ns&topic=earth-shape")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let memories = v["memories"].as_array().unwrap();
    assert_eq!(memories.len(), 2);
    let links = v["links"].as_array().unwrap();
    assert!(links.iter().any(|l| {
        l["relation"].as_str() == Some("contradicts") && l["synthesized"].as_bool() == Some(true)
    }));
}

#[tokio::test]
async fn http_contradictions_namespace_filter_isolates_results() {
    // Memories in ns-A vs ns-B — querying ns-A only returns its rows
    // even though ns-B has a same-titled candidate.
    let state = test_state();
    let now = Utc::now().to_rfc3339();
    {
        let lock = state.lock().await;
        let mk = |ns: &str, content: &str| Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: ns.into(),
            title: "shared-topic".into(),
            content: content.into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "api".into(),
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
        db::insert(&lock.0, &mk("ns-iso-a", "first opinion")).unwrap();
        db::insert(&lock.0, &mk("ns-iso-b", "different opinion")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/contradictions", axum_get(detect_contradictions))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/contradictions?namespace=ns-iso-a")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let memories = v["memories"].as_array().unwrap();
    assert_eq!(memories.len(), 1, "ns filter must isolate results");
    assert_eq!(memories[0]["namespace"], "ns-iso-a");
}

#[tokio::test]
async fn http_contradictions_invalid_namespace_400() {
    // A namespace string with a space fails validate_namespace
    // before any DB read.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/contradictions", axum_get(detect_contradictions))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/contradictions?namespace=bad%20ns")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- get_capabilities (GET /api/v1/capabilities) -----------------------

#[tokio::test]
async fn http_capabilities_returns_expected_shape() {
    // Confirm the response includes tier/version/features/models —
    // the four top-level keys our scenarios depend on.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/capabilities", axum_get(get_capabilities))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/capabilities")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v.get("tier").is_some(), "missing `tier`");
    assert!(v.get("version").is_some(), "missing `version`");
    assert!(v.get("features").is_some(), "missing `features`");
    assert!(v.get("models").is_some(), "missing `models`");
    // The Keyword tier defaults: keyword_search=true, no LLM features.
    assert_eq!(v["features"]["keyword_search"], true);
    assert_eq!(v["features"]["semantic_search"], false);
    assert_eq!(v["features"]["query_expansion"], false);
}

/// v0.6.3.1 (capabilities schema v2 — P1 honesty patch).
/// HTTP surface mirrors the MCP shape: every new top-level block is
/// present, `schema_version="2"`, and dropped fields are absent.
#[tokio::test]
async fn http_capabilities_v2_schema_includes_all_blocks() {
    // v0.7.0 K3: serialize against the gate-mode atomic and clear
    // any sibling-test override so `permissions.mode` reflects
    // the documented zero-state default (`advisory`).
    let _gate = crate::config::lock_permissions_mode_for_test();
    crate::config::clear_permissions_mode_override_for_test();
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/capabilities", axum_get(get_capabilities))
        .with_state(test_app_state(state));
    // v0.7.0 A5: HTTP `/capabilities` defaults to v3 now; pin v2
    // explicitly via `Accept-Capabilities` to keep this test
    // exercising the v2 backward-compat contract. v2 wire shape
    // stays unchanged indefinitely; this test is the proof.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/capabilities")
                .header("accept-capabilities", "v2")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(v["schema_version"], "2");

    // permissions block present with a well-formed `mode`; active_rules
    // live, no rule_summary. NB: this is a SCHEMA-structure test. The
    // exact zero-state mode is process-wide governance state
    // (`ACTIVE_PERMISSIONS_MODE`) that sibling gate tests mutate under
    // parallel execution, so we assert a VALID mode value rather than a
    // specific one to avoid cross-test isolation flake. The zero-state
    // fallback value itself is pinned deterministically by the config
    // unit tests (`UNINITIALIZED_PERMISSIONS_MODE_FALLBACK` == Advisory).
    assert!(v["permissions"].is_object());
    let permissions_mode = v["permissions"]["mode"]
        .as_str()
        .expect("permissions.mode must be a string");
    assert!(
        matches!(permissions_mode, "advisory" | "enforce"),
        "permissions.mode must be a valid gate mode, got {permissions_mode:?}"
    );
    assert!(v["permissions"]["active_rules"].is_number());
    assert!(v["permissions"].get("rule_summary").is_none());
    // v0.6.3.1 (P4, audit G1): inheritance posture surfaced.
    assert_eq!(v["permissions"]["inheritance"], "enforced");

    // hooks: registered_count live, no by_event
    assert!(v["hooks"].is_object());
    assert!(v["hooks"]["registered_count"].is_number());
    assert!(v["hooks"].get("by_event").is_none());

    // compaction: #2400 shipped-feature shape (v0.8.0 #1749); planned=false at
    // the current package version, enabled reflects the opt-in runtime state.
    assert!(v["compaction"].is_object());
    assert_eq!(v["compaction"]["planned"], false);
    assert_eq!(v["compaction"]["enabled"], false);
    assert_eq!(v["compaction"]["version"], env!("CARGO_PKG_VERSION"));

    // approval: pending_requests live, no subscribers/timeout
    assert!(v["approval"].is_object());
    assert!(v["approval"]["pending_requests"].is_number());
    assert!(v["approval"].get("subscribers").is_none());
    assert!(v["approval"].get("default_timeout_seconds").is_none());

    // v0.7.0 #1324 — transcripts substrate shipped at v0.7.0.
    // Capability flag reads `planned: false, enabled: false` at
    // zero-state (no rows in memory_transcripts yet).
    assert!(v["transcripts"].is_object());
    assert_eq!(v["transcripts"]["planned"], false);
    assert_eq!(v["transcripts"]["enabled"], false);

    // P1: live recall/reranker mode tags present (default tier
    // here is keyword with no embedder → disabled / off).
    assert_eq!(v["features"]["recall_mode_active"], "disabled");
    assert_eq!(v["features"]["reranker_active"], "off");
    // memory_reflection reshaped to a planned object. v0.7.0
    // recursive-learning (issue #655) Tasks 1-6 shipped the
    // primitive, so the flag now reports `planned=false,
    // enabled=true`.
    assert_eq!(v["features"]["memory_reflection"]["planned"], false);
    assert_eq!(v["features"]["memory_reflection"]["enabled"], true);
}

#[tokio::test]
async fn http_capabilities_version_matches_pkg_version() {
    // version must equal CARGO_PKG_VERSION — operators pin scenarios
    // by this string, regressions here break upgrade tooling.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/capabilities", axum_get(get_capabilities))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/capabilities")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["tier"], "keyword");
}

// --- get_namespace_standard_qs --------------------------------------

#[tokio::test]
async fn http_get_namespace_standard_qs_returns_standard_for_existing_ns() {
    // Pre-seed a namespace standard via the inner DB call so we can
    // assert the QS handler reads it back. We use the path-form set
    // handler with no federation so the write is local-only.
    let state = test_state();
    let app_state = test_app_state(state.clone());
    let set_router = Router::new()
        .route(
            "/api/v1/namespaces/{ns}/standard",
            axum_post(set_namespace_standard),
        )
        .with_state(app_state);
    let resp = set_router
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces/qs-existing/standard")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&json!({})).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Now fetch via the QS form. Should return 200 with the standard
    // payload (namespace + standard_id).
    let get_router = Router::new()
        .route(
            "/api/v1/namespaces",
            axum::routing::get(get_namespace_standard_qs),
        )
        .with_state(test_app_state(state.clone()));
    let resp = get_router
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces?namespace=qs-existing")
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
    assert_eq!(v["namespace"], "qs-existing");
    assert!(v["standard_id"].is_string(), "standard_id must be set");
}

#[tokio::test]
async fn http_get_namespace_standard_qs_returns_null_for_missing_ns_record() {
    // A namespace that has never had a standard set returns the same
    // `{namespace, standard_id: null}` envelope the path-form does —
    // the MCP handler differentiates by `standard_id == null`.
    let state = test_state();
    let app = Router::new()
        .route(
            "/api/v1/namespaces",
            axum::routing::get(get_namespace_standard_qs),
        )
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces?namespace=qs-never-set")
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
    assert_eq!(v["namespace"], "qs-never-set");
    assert!(
        v["standard_id"].is_null(),
        "standard_id must be null for an unset namespace"
    );
}

#[tokio::test]
async fn http_get_namespace_standard_qs_falls_through_to_list_on_missing_param() {
    // The QS-form GET deliberately reuses the bare /api/v1/namespaces
    // route — when `?namespace=` is absent it must delegate to
    // `list_namespaces`, NOT 400. This pins the chained-route contract
    // documented inline at the handler.
    let state = test_state();
    let app = Router::new()
        .route(
            "/api/v1/namespaces",
            axum::routing::get(get_namespace_standard_qs),
        )
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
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
    assert!(
        v["namespaces"].is_array(),
        "fallthrough must produce the list shape, got {v:?}"
    );
}

#[tokio::test]
async fn http_get_namespace_standard_qs_inherit_flag_returns_chain() {
    // Cover the `?inherit=true` arm, which routes through the
    // `chain` / `standards` branch of `handle_namespace_get_standard`.
    let state = test_state();
    let app = Router::new()
        .route(
            "/api/v1/namespaces",
            axum::routing::get(get_namespace_standard_qs),
        )
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces?namespace=child&inherit=true")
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
    assert!(v["chain"].is_array(), "inherit must surface the chain");
    assert!(v["standards"].is_array());
}

#[tokio::test]
async fn http_get_namespace_standard_qs_invalid_namespace_returns_400() {
    // Ultrareview #337 — URL-decoded namespace flows through
    // `validate_namespace`. A namespace with disallowed bytes must
    // surface as 400 from the handler, not 500.
    let state = test_state();
    let app = Router::new()
        .route(
            "/api/v1/namespaces",
            axum::routing::get(get_namespace_standard_qs),
        )
        .with_state(test_app_state(state.clone()));
    // Spaces decode out of `%20` and fail `validate_namespace`.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces?namespace=bad%20ns")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// --- set_namespace_standard_qs --------------------------------------

#[tokio::test]
async fn http_set_namespace_standard_qs_happy_path_creates_placeholder() {
    // Body carries `namespace` (S34 shape, no URL segment). With no
    // federation configured the inner fn auto-seeds a placeholder
    // standard memory and returns 201 CREATED.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(test_app_state(state.clone()));
    let body = json!({"namespace": "qs-set-happy"});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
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
    assert_eq!(v["namespace"], "qs-set-happy");
    assert_eq!(v["set"], true);
    assert!(v["standard_id"].is_string());
}

#[tokio::test]
async fn http_set_namespace_standard_qs_missing_namespace_returns_400() {
    // No `namespace` in body and no nested `standard.namespace` —
    // the QS-form set handler bails with 400 before touching the DB.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(test_app_state(state));
    let body = json!({"governance": {"approver": "human"}});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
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
        v["error"].as_str().unwrap_or("").contains("namespace"),
        "error must mention the missing namespace, got {v:?}"
    );
}

#[tokio::test]
async fn http_set_namespace_standard_qs_query_string_is_not_read_3416() {
    // #3416 — POST /api/v1/namespaces takes namespace from the JSON
    // body only. A query-string `?namespace=` does not rescue a body
    // that omits it (S34 is body-shaped; DELETE is the QS verb).
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(test_app_state(state));
    let body = json!({"governance": {"approver": "human"}});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces?namespace=from-qs")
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
        v["error"].as_str().unwrap_or("").contains("namespace"),
        "query-string namespace must not be treated as the subject, got {v:?}"
    );
}

#[tokio::test]
async fn http_set_namespace_standard_qs_invalid_governance_returns_400() {
    // Pre-seed a real memory we can target by id, so we get past the
    // placeholder branch and into `validate_governance_policy`.
    let state = test_state();
    let mem_id = {
        let lock = state.lock().await;
        let now = Utc::now().to_rfc3339();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "qs-set-bad-policy".into(),
            title: "anchor".into(),
            content: "anchor".into(),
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
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(test_app_state(state));
    // `consensus: 0` is always invalid (validator rejects it).
    let body = json!({
        "namespace": "qs-set-bad-policy",
        "id": mem_id,
        "governance": {
            "approver": {"consensus": 0},
            "write": "approve",
            "promote": "log",
            "delete": "log"
        }
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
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
async fn http_set_namespace_standard_qs_nested_standard_payload_works() {
    // S34's body shape nests fields under `standard: { … }`. The
    // QS-form set handler must read either `body.namespace` or
    // `body.standard.namespace`. This exercises the second arm.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(test_app_state(state));
    let body = json!({"standard": {"namespace": "qs-nested-ns"}});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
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
    assert_eq!(v["namespace"], "qs-nested-ns");
}

// --- clear_namespace_standard_qs ------------------------------------

#[tokio::test]
async fn http_clear_namespace_standard_qs_happy_path_after_set() {
    // Set then clear. Clear must return 200 with `{cleared: true|…}`.
    let state = test_state();
    let app_state = test_app_state(state.clone());
    let set_router = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(app_state.clone());
    let _ = set_router
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                // #2719 (CB-6) — the clear path now runs the #1777 owner gate,
                // so the standard must be OWNED by a resolvable identity that
                // the clear then presents. Keyless (no X-Agent-Id) stamps an
                // unresolvable owner the keyless clear can never match. Present
                // a stable owner on BOTH set + clear so this happy-path test
                // exercises an OWNER clearing its OWN standard.
                .header(crate::HEADER_AGENT_ID, "ai:qs-clear-owner")
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-clear-happy"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let clear_router = Router::new()
        .route(
            "/api/v1/namespaces",
            axum::routing::delete(clear_namespace_standard_qs),
        )
        .with_state(app_state);
    let resp = clear_router
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces?namespace=qs-clear-happy")
                .method("DELETE")
                // #2719 (CB-6) — same owner as the set above → owner gate passes.
                .header(crate::HEADER_AGENT_ID, "ai:qs-clear-owner")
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
    assert_eq!(v["namespace"], "qs-clear-happy");
}

#[tokio::test]
async fn http_clear_namespace_standard_qs_idempotent_on_unset() {
    // Clearing a namespace that has no standard set is a no-op
    // success (idempotency). The MCP handler returns
    // `{cleared: <bool>, namespace}` rather than 404.
    let state = test_state();
    let app = Router::new()
        .route(
            "/api/v1/namespaces",
            axum::routing::delete(clear_namespace_standard_qs),
        )
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces?namespace=qs-clear-noop")
                .method("DELETE")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn http_clear_namespace_standard_qs_missing_namespace_returns_400() {
    // No `?namespace=…` → 400 BadRequest with an `error` payload that
    // names the missing field.
    let state = test_state();
    let app = Router::new()
        .route(
            "/api/v1/namespaces",
            axum::routing::delete(clear_namespace_standard_qs),
        )
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("DELETE")
                .body(Body::empty())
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
        v["error"].as_str().unwrap_or("").contains("namespace"),
        "error must mention namespace, got {v:?}"
    );
}

// --- fanout_or_pending / quorum_not_met error matrix --------------------

#[tokio::test]
async fn http_set_qs_fanout_202_when_all_peers_down() {
    // Single peer, W=2 (local + 1 peer required). Peer 500s on every
    // POST → cannot meet quorum → `202 Accepted` + `quorum_met:false`.
    let state = test_state();
    let (peer_url, _count) = h8d_spawn_mock_peer(H8dPeerBehaviour::Fail500).await;
    let app_state = h8d_app_state_with_fed(state, vec![peer_url], 2, 1500);
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(app_state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-fed-down"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
}

#[tokio::test]
async fn http_set_qs_fanout_202_payload_shape_includes_quorum_fields() {
    // The 202 body must carry `quorum_met=false`, `acks`, `needed`, `reason`
    // (the `under_replicated_response` shape built from `QuorumNotMetPayload`).
    // Single peer down @ W=2 → got=1 (local), needed=2, reason names
    // the failure (unreachable / 500 → "unreachable").
    let state = test_state();
    let (peer_url, _count) = h8d_spawn_mock_peer(H8dPeerBehaviour::Fail500).await;
    let app_state = h8d_app_state_with_fed(state, vec![peer_url], 2, 1500);
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(app_state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-503-shape"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["quorum_met"], false);
    assert!(v["acks"].as_u64().is_some(), "got must be a number");
    assert!(v["needed"].as_u64().is_some(), "needed must be a number");
    assert!(v["reason"].is_string(), "reason must be a string");
    // Local always commits → got >= 1; needed must equal W=2.
    assert_eq!(v["needed"].as_u64().unwrap(), 2);
}

#[tokio::test]
async fn http_set_qs_fanout_202_no_retry_after_header_w3() {
    // W3/G12: a durable-but-under-replicated write is 202 Accepted with
    // the replication state in the BODY — NOT a 503 with a Retry-After
    // header (the sync daemon + push-DLQ drive convergence, so the client
    // does not retry). Pins that the legacy Retry-After: 2 header is gone.
    let state = test_state();
    let (peer_url, _count) = h8d_spawn_mock_peer(H8dPeerBehaviour::Fail500).await;
    let app_state = h8d_app_state_with_fed(state, vec![peer_url], 2, 1500);
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(app_state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-202-no-retry-after"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    assert!(
        resp.headers().get("retry-after").is_none(),
        "W3: a durable 202 must NOT carry the legacy Retry-After header"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["quorum_met"], false, "body must report replication state");
    assert_eq!(
        v["durability"], "local",
        "body must affirm local durability"
    );
}

#[tokio::test]
async fn http_set_qs_fanout_quorum_met_with_one_peer_down() {
    // N=3, W=2 (majority). One peer 500s, one peer acks → quorum
    // met → 201 CREATED. Exercises the quorum-not-all-fail success
    // branch of `fanout_or_pending` (`Ok(_) => None`).
    let state = test_state();
    let (peer_up, _) = h8d_spawn_mock_peer(H8dPeerBehaviour::Ack).await;
    let (peer_down, _) = h8d_spawn_mock_peer(H8dPeerBehaviour::Fail500).await;
    let app_state = h8d_app_state_with_fed(state, vec![peer_up, peer_down], 2, 1500);
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(app_state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-quorum-met"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn http_set_qs_fanout_quorum_not_met_strict_n_equals_w() {
    // N=2, W=2 (all-or-nothing). Single peer down → 1/2 acks → 503.
    // This is the "strict" all-acks-required posture (W=N).
    let state = test_state();
    let (peer_url, _) = h8d_spawn_mock_peer(H8dPeerBehaviour::Fail500).await;
    let app_state = h8d_app_state_with_fed(state, vec![peer_url], 2, 1500);
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(app_state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-strict-quorum"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["needed"].as_u64().unwrap(), 2);
    // got must be < needed in the failure case.
    assert!(v["acks"].as_u64().unwrap() < v["needed"].as_u64().unwrap());
}

#[tokio::test]
async fn http_set_qs_fanout_quorum_w_equals_one_any_success_writes_succeed() {
    // W=1 → local commit alone is enough; peer down doesn't 503.
    // This exercises the `K=1` (any-success) row in the matrix.
    let state = test_state();
    let (peer_url, _) = h8d_spawn_mock_peer(H8dPeerBehaviour::Fail500).await;
    let app_state = h8d_app_state_with_fed(state, vec![peer_url], 1, 1500);
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(app_state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-w1-any"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn http_set_qs_fanout_202_when_peer_hangs_past_deadline() {
    // Hanging peer + tight deadline → quorum_not_met with reason
    // "timeout" or "unreachable" (depending on whether the request
    // returned an error before the deadline). Either way → 503.
    let state = test_state();
    let (peer_url, _) = h8d_spawn_mock_peer(H8dPeerBehaviour::Hang).await;
    let app_state = h8d_app_state_with_fed(state, vec![peer_url], 2, 200);
    let app = Router::new()
        .route("/api/v1/namespaces", axum_post(set_namespace_standard_qs))
        .with_state(app_state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/namespaces")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(
                    serde_json::to_vec(&json!({"namespace": "qs-hang"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let reason = v["reason"].as_str().unwrap_or("");
    assert!(
        reason == "timeout" || reason == "unreachable",
        "expected timeout/unreachable, got {reason:?}"
    );
}
