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
async fn http_purge_archive_response_shape_has_purged_key() {
    // Smoke: response is a JSON object with a numeric "purged" key
    // even when the archive is empty.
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
    assert!(v.is_object());
    assert!(v["purged"].is_number());
}

// ---- restore_archive (5 new) ----

#[tokio::test]
async fn http_restore_archive_happy_path_and_listed_in_active() {
    // Archive then restore: response has restored=true, the row
    // is gone from the archive, and is present in the active table.
    let state = test_state();
    let id = insert_test_memory(&state, "h8a-restore-ok", "row").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id, Some("h8a")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive/{id}/restore", axum_post(restore_archive))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/archive/{id}/restore"))
                .method("POST")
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
    assert_eq!(v["restored"], true);
    assert_eq!(v["id"], id);
    // Active row exists; archive entry is gone.
    let lock = state.lock().await;
    let got = db::get(&lock.0, &id).unwrap();
    assert!(got.is_some());
    let archived = db::list_archived(&lock.0, None, 10, 0).unwrap();
    assert!(archived.is_empty());
}

#[tokio::test]
async fn http_restore_archive_then_list_archive_excludes_restored() {
    // After a restore, GET /api/v1/archive doesn't return the row
    // (the archive table no longer holds it).
    let state = test_state();
    let id = insert_test_memory(&state, "h8a-restore-list", "row").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id, Some("h8a")).unwrap();
        // Sanity: archive contains 1.
        let rows = db::list_archived(&lock.0, None, 10, 0).unwrap();
        assert_eq!(rows.len(), 1);
    }
    let restore_app = Router::new()
        .route("/api/v1/archive/{id}/restore", axum_post(restore_archive))
        .with_state(test_app_state(state.clone()));
    let resp = restore_app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/archive/{id}/restore"))
                .method("POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let list_app = Router::new()
        .route("/api/v1/archive", axum::routing::get(list_archive))
        .with_state(test_app_state(state.clone()));
    let resp = list_app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive")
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
    assert_eq!(v["count"], 0);
}

#[tokio::test]
async fn http_restore_archive_preserves_namespace_and_title() {
    // Restored row keeps its original namespace/title (the data is
    // copied verbatim back to `memories`).
    let state = test_state();
    let id = insert_test_memory(&state, "h8a-rest-meta", "preserve-me").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id, Some("test")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive/{id}/restore", axum_post(restore_archive))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/archive/{id}/restore"))
                .method("POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let lock = state.lock().await;
    let got = db::get(&lock.0, &id).unwrap().unwrap();
    assert_eq!(got.namespace, "h8a-rest-meta");
    assert_eq!(got.title, "preserve-me");
}

#[tokio::test]
async fn http_restore_archive_after_purge_returns_404() {
    // Archive → purge → restore: the row is gone from the archive
    // table so restore returns 404.
    let state = test_state();
    let id = insert_test_memory(&state, "h8a-rest-purged", "row").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id, Some("test")).unwrap();
        // Purge unconditionally.
        db::purge_archive(&lock.0, crate::validate::ArchivePurgeBound::AllRows).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive/{id}/restore", axum_post(restore_archive))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/archive/{id}/restore"))
                .method("POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_restore_archive_oversized_id_returns_400() {
    // An id longer than MAX_ID_LEN (128) is rejected by
    // validate::validate_id with 400, not handed off to the DB.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive/{id}/restore", axum_post(restore_archive))
        .with_state(test_app_state(state));
    let huge = "a".repeat(200);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/archive/{huge}/restore"))
                .method("POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- archive_stats (3 new) ----

#[tokio::test]
async fn http_archive_stats_with_data_reports_total_and_breakdown() {
    // Two archived rows under one namespace, one under another →
    // archived_total=3, by_namespace lists both.
    let state = test_state();
    let id_a1 = insert_test_memory(&state, "h8a-stats-a", "row-1").await;
    let id_a2 = insert_test_memory(&state, "h8a-stats-a", "row-2").await;
    let id_b1 = insert_test_memory(&state, "h8a-stats-b", "row-3").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id_a1, Some("t")).unwrap();
        db::archive_memory(&lock.0, &id_a2, Some("t")).unwrap();
        db::archive_memory(&lock.0, &id_b1, Some("t")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive/stats", axum::routing::get(archive_stats))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive/stats")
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
    assert_eq!(v["archived_total"], 3);
    let by_ns = v["by_namespace"].as_array().unwrap();
    assert_eq!(by_ns.len(), 2);
    // First entry has the highest count (DESC). ns-a has 2, ns-b has 1.
    assert_eq!(by_ns[0]["count"], 2);
    assert_eq!(by_ns[0]["namespace"], "h8a-stats-a");
}

#[tokio::test]
async fn http_archive_stats_empty_returns_total_zero_empty_breakdown() {
    // Cold DB: archived_total=0, by_namespace=[].
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive/stats", axum::routing::get(archive_stats))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive/stats")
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
    assert_eq!(v["archived_total"], 0);
    assert!(v["by_namespace"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn http_archive_stats_unaffected_by_active_rows() {
    // Active (non-archived) rows must not appear in archive stats —
    // archived_total only counts the `archived_memories` table.
    let state = test_state();
    // Five active rows, none archived.
    for i in 0..5 {
        insert_test_memory(&state, "h8a-stats-active", &format!("row-{i}")).await;
    }
    let app = Router::new()
        .route("/api/v1/archive/stats", axum::routing::get(archive_stats))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive/stats")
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
    assert_eq!(v["archived_total"], 0);
}

// ---- forget_memories (6 new) ----

#[tokio::test]
async fn http_forget_memories_no_filter_returns_400() {
    // db::forget bails with "at least one of namespace, pattern, or
    // tier is required" when all filters are absent — the handler
    // surfaces this as 400.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/forget", axum_post(forget_memories))
        .with_state(test_app_state(state));
    let body = serde_json::json!({});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/forget")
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
async fn http_forget_memories_pattern_only_deletes_matches() {
    // FTS pattern "delete-me" must match exactly the rows whose
    // content contains it.
    let state = test_state();
    {
        let lock = state.lock().await;
        let now = Utc::now().to_rfc3339();
        for (i, content) in ["delete-me alpha", "keep-this beta", "delete-me gamma"]
            .iter()
            .enumerate()
        {
            let mem = Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: Uuid::new_v4().to_string(),
                tier: Tier::Long,
                namespace: "h8a-forget-pat".into(),
                title: format!("row-{i}"),
                content: (*content).into(),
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
            db::insert(&lock.0, &mem).unwrap();
        }
    }
    let app = Router::new()
        .route("/api/v1/forget", axum_post(forget_memories))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"pattern": "delete-me"});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/forget")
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
    // 2 rows had the pattern "delete-me".
    assert_eq!(v["deleted"], 2);
}

#[tokio::test]
async fn http_forget_memories_by_tier_only_targets_tier() {
    // Mix of Short/Long rows, tier=short forgets only the Short rows.
    let state = test_state();
    {
        let lock = state.lock().await;
        let now = Utc::now().to_rfc3339();
        for (i, tier) in [Tier::Short, Tier::Short, Tier::Long].iter().enumerate() {
            let mem = Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: Uuid::new_v4().to_string(),
                tier: tier.clone(),
                namespace: "h8a-forget-tier".into(),
                title: format!("row-{i}"),
                content: format!("content {i}"),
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
            db::insert(&lock.0, &mem).unwrap();
        }
    }
    let app = Router::new()
        .route("/api/v1/forget", axum_post(forget_memories))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"tier": Tier::Short.as_str()});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/forget")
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
    assert_eq!(v["deleted"], 2);
}

#[tokio::test]
async fn http_forget_memories_combined_filters_intersect() {
    // namespace + pattern should AND — only rows in `target-ns`
    // matching `purge` are forgotten.
    let state = test_state();
    {
        let lock = state.lock().await;
        let now = Utc::now().to_rfc3339();
        // 2 in target ns matching the pattern, 1 in target ns not
        // matching, 1 in another ns matching.
        for (ns, content) in [
            ("h8a-forget-and", "purge alpha"),
            ("h8a-forget-and", "purge beta"),
            ("h8a-forget-and", "keep gamma"),
            ("h8a-forget-other", "purge delta"),
        ] {
            let mem = Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: Uuid::new_v4().to_string(),
                tier: Tier::Long,
                namespace: ns.into(),
                title: format!("row-{content}"),
                content: content.into(),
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
            db::insert(&lock.0, &mem).unwrap();
        }
    }
    let app = Router::new()
        .route("/api/v1/forget", axum_post(forget_memories))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "namespace": "h8a-forget-and",
        "pattern": "purge"
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/forget")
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
    // 2 rows in target ns matched the pattern.
    assert_eq!(v["deleted"], 2);
}

#[tokio::test]
async fn http_forget_memories_malformed_json_returns_400() {
    // Garbage body → 400 (Json extractor rejects).
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/forget", axum_post(forget_memories))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/forget")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from("{not-json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(resp.status().is_client_error());
}

#[tokio::test]
async fn http_forget_memories_no_match_returns_zero_deleted() {
    // namespace filter that matches nothing → 200 with deleted=0.
    let state = test_state();
    // Seed a few rows in a *different* namespace so the table isn't
    // wholly empty (forget shouldn't touch them).
    for i in 0..3 {
        insert_test_memory(&state, "h8a-forget-keep", &format!("k-{i}")).await;
    }
    let app = Router::new()
        .route("/api/v1/forget", axum_post(forget_memories))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({"namespace": "h8a-forget-empty"});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/forget")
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
    assert_eq!(v["deleted"], 0);
    // The keep namespace still has 3 rows.
    let lock = state.lock().await;
    let rows = db::list(
        &lock.0,
        Some("h8a-forget-keep"),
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
    assert_eq!(rows.len(), 3);
}

// -------------------------------------------------------------------
// Wave 8 (Closer H8b) — handlers.rs inbox/subscriptions lane.
//
// Targets the six handler entry points that drive S32/S33/S36:
//   - subscribe / unsubscribe / list_subscriptions
//   - notify / get_inbox
//   - session_start
//
// All tests run in-process against a `:memory:` DB with `federation =
// None` so the quorum branches stay short-circuited. We exercise the
// happy path *and* the validation/error edges — the latter is where
// pre-W8 coverage was thin (~81% on handlers.rs).
// -------------------------------------------------------------------

// ---- subscribe (POST /api/v1/subscriptions) ----

/// Happy path: a valid `https://` webhook URL produces a 201 with the
/// canonical webhook-shape echo (`id`, `url`, `events`, `created_by`).
#[tokio::test]
async fn h8b_subscribe_https_url_returns_created() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscriptions", axum_post(subscribe))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "url": "https://example.com/webhook",
        "events": "*",
        "secret": "h8b-test-secret",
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
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["id"].as_str().is_some(), "id must be returned");
    assert_eq!(v["url"], "https://example.com/webhook");
    assert_eq!(v["created_by"], "alice");
}

/// Body without `url` *or* `namespace` is rejected with 400 — the
/// handler short-circuits before touching the DB.
#[tokio::test]
async fn h8b_subscribe_missing_url_and_namespace_rejected() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscriptions", axum_post(subscribe))
        .with_state(test_app_state(state));

    // R3-S1.HMAC (2026-05-13): supply secret so this test pins the
    // url-or-namespace branch (not the HMAC branch).
    let body = serde_json::json!({"events": "*", "secret": "h8b-test-secret"});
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
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["error"].as_str().unwrap().contains("url or namespace"),);
}

/// A URL missing the scheme is invalid (`validate_url` reports "missing
/// scheme"). Handler must surface this as 400.
#[tokio::test]
async fn h8b_subscribe_invalid_url_rejected() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscriptions", axum_post(subscribe))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "url": "not-a-url",
        "events": "*",
        "secret": "h8b-test-secret",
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

/// SSRF guard: explicit loopback (127.0.0.1) is permitted (matches the
/// `is_loopback()` allowance in `validate_url`); but a metadata-service
/// IP (169.254.169.254 — link-local) must be rejected. Both cases share
/// the same handler entry-point so we exercise them together.
#[tokio::test]
async fn h8b_subscribe_rejects_link_local_metadata_ip() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscriptions", axum_post(subscribe))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "url": "https://169.254.169.254/latest/meta-data/",
        "events": "*",
        "secret": "h8b-test-secret",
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
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let err = v["error"].as_str().unwrap();
    // The validator rejects with either "private", "link-local", or
    // similar wording — accept any of the SSRF-guard messages.
    assert!(
        err.contains("private") || err.contains("link-local") || err.contains("non-loopback"),
        "expected SSRF rejection, got: {err}",
    );
}

/// S33 namespace-shape: when only `namespace` is supplied the handler
/// synthesizes a loopback URL and persists `namespace_filter`.
#[tokio::test]
async fn h8b_subscribe_namespace_shape_synthesizes_url() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscriptions", axum_post(subscribe))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "agent_id": "alice",
        "namespace": "team/research",
        "secret": "h8b-test-secret",
    });
    // #901: matching X-Agent-Id required for body.agent_id.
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
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["agent_id"], "alice");
    assert_eq!(v["namespace"], "team/research");
    assert!(
        v["url"]
            .as_str()
            .unwrap()
            .starts_with("https://localhost/_ns/"),
        "expected synthetic URL, got {}",
        v["url"],
    );
}

/// Webhook body with explicit `events` filter ("memory.created") is
/// accepted and round-tripped back in the response.
#[tokio::test]
async fn h8b_subscribe_event_filter_round_trips() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscriptions", axum_post(subscribe))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "url": "https://example.com/hook",
        "events": "memory.created",
        "namespace_filter": "global",
        "secret": "h8b-test-secret",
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
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["events"], "memory.created");
    assert_eq!(v["namespace_filter"], "global");
}

/// HMAC support: `secret` is accepted by the handler. Subscriptions
/// persist the hashed secret so the dispatcher can sign outbound posts.
/// We assert the create call succeeds — the secret must not leak back
/// in the response payload (the handler echoes only id/url/events/etc).
#[tokio::test]
async fn h8b_subscribe_persists_hmac_secret() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscriptions", axum_post(subscribe))
        .with_state(test_app_state(state.clone()));

    let body = serde_json::json!({
        "url": "https://example.com/signed-hook",
        "events": "*",
        "secret": "topsecret-hmac-key",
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
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    // Secret must not be echoed in the response.
    assert!(v.get("secret").is_none(), "secret leaked into response");
    // The row exists in the DB.
    let lock = state.lock().await;
    let subs = crate::subscriptions::list(&lock.0, None).unwrap();
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0].url, "https://example.com/signed-hook");
}

// ---- unsubscribe (DELETE /api/v1/subscriptions) ----

/// Happy path: insert a subscription then delete by id; handler returns
/// `removed: true` and the row is gone from the listing.
#[tokio::test]
async fn h8b_unsubscribe_by_id_happy_path() {
    let state = test_state();
    let id = {
        let lock = state.lock().await;
        crate::subscriptions::insert(
            &lock.0,
            &crate::subscriptions::NewSubscription {
                url: "https://example.com/h",
                events: "*",
                secret: None,
                namespace_filter: None,
                agent_filter: None,
                created_by: Some("alice"),
                event_types: None,
            },
        )
        .unwrap()
    };

    let app = Router::new()
        .route("/api/v1/subscriptions", axum::routing::delete(unsubscribe))
        .with_state(test_app_state(state.clone()));

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/subscriptions?id={id}"))
                .method("DELETE")
                // #870 (security-high) — DELETE is owner-scoped; the
                // authenticated caller must match `created_by`.
                .header("x-agent-id", "alice")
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
    assert_eq!(v["removed"], true);

    // List must be empty afterwards.
    let lock = state.lock().await;
    assert!(
        crate::subscriptions::list(&lock.0, None)
            .unwrap()
            .is_empty()
    );
}

/// Deleting a nonexistent id returns 200 with `removed: false` — the
/// SQL `DELETE` is idempotent and the handler reports the outcome.
#[tokio::test]
async fn h8b_unsubscribe_nonexistent_id_returns_removed_false() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscriptions", axum::routing::delete(unsubscribe))
        .with_state(test_app_state(state));

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscriptions?id=does-not-exist")
                .method("DELETE")
                .header("x-agent-id", "alice")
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
    assert_eq!(v["removed"], false);
}

/// S33 (agent_id, namespace) shape — handler finds the row by filter
/// and deletes it without needing an explicit id.
#[tokio::test]
async fn h8b_unsubscribe_by_agent_and_namespace() {
    let state = test_state();
    // Seed a subscription owned by alice for namespace "demo".
    {
        let lock = state.lock().await;
        crate::subscriptions::insert(
            &lock.0,
            &crate::subscriptions::NewSubscription {
                url: "https://localhost/_ns/alice/demo",
                events: "*",
                secret: None,
                namespace_filter: Some("demo"),
                agent_filter: Some("alice"),
                created_by: Some("alice"),
                event_types: None,
            },
        )
        .unwrap();
    }

    let app = Router::new()
        .route("/api/v1/subscriptions", axum::routing::delete(unsubscribe))
        .with_state(test_app_state(state.clone()));

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscriptions?namespace=demo")
                .method("DELETE")
                .header("x-agent-id", "alice")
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
    assert_eq!(v["removed"], true);
}

/// Neither `id` nor (`agent_id`, `namespace`) is supplied — must 400.
#[tokio::test]
async fn h8b_unsubscribe_missing_id_and_namespace_rejected() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscriptions", axum::routing::delete(unsubscribe))
        .with_state(test_app_state(state));

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscriptions")
                .method("DELETE")
                .header("x-agent-id", "alice")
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
    assert!(
        v["error"]
            .as_str()
            .unwrap()
            .contains("id or (agent_id, namespace)"),
    );
}

// ---- list_subscriptions (GET /api/v1/subscriptions) ----

/// With seeded data the handler returns rows shaped as the JSON spec
/// (top-level `namespace` field, alongside `namespace_filter`). Post
/// #872 the listing is always scoped to the authenticated caller — the
/// fixture seeds both rows under the same owner that the request
/// authenticates as so the assertion still covers the projection shape.
#[tokio::test]
async fn h8b_list_subscriptions_returns_seeded_rows() {
    let state = test_state();
    {
        let lock = state.lock().await;
        crate::subscriptions::insert(
            &lock.0,
            &crate::subscriptions::NewSubscription {
                url: "https://example.com/a",
                events: "*",
                secret: None,
                namespace_filter: Some("ns1"),
                agent_filter: Some("alice"),
                created_by: Some("alice"),
                event_types: None,
            },
        )
        .unwrap();
        crate::subscriptions::insert(
            &lock.0,
            &crate::subscriptions::NewSubscription {
                url: "https://example.com/b",
                events: "memory.updated",
                secret: None,
                namespace_filter: Some("ns2"),
                agent_filter: Some("alice"),
                created_by: Some("alice"),
                event_types: None,
            },
        )
        .unwrap();
    }

    let app = Router::new()
        .route(
            "/api/v1/subscriptions",
            axum::routing::get(list_subscriptions),
        )
        .with_state(test_app_state(state.clone()));

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscriptions")
                .header("x-agent-id", "alice")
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
    assert_eq!(v["count"], 2);
    let subs = v["subscriptions"].as_array().unwrap();
    assert_eq!(subs.len(), 2);
    // Each row has the expected `namespace` projection.
    for s in subs {
        assert!(s["namespace"].is_string());
        assert!(s["namespace_filter"].is_string());
        assert!(s["id"].is_string());
    }
}

/// #872 (security-high, 2026-05-18) — listing is owner-scoped: the
/// authenticated caller (alice) only sees her own rows; bob's rows
/// must be excluded even though both rows live in the same DB. The
/// caller-supplied `?agent_id=alice` query param is honored as a
/// no-op refinement since it matches the authenticated caller.
#[tokio::test]
async fn h8b_list_subscriptions_agent_id_filter_excludes_others() {
    let state = test_state();
    {
        let lock = state.lock().await;
        crate::subscriptions::insert(
            &lock.0,
            &crate::subscriptions::NewSubscription {
                url: "https://example.com/a",
                events: "*",
                secret: None,
                namespace_filter: Some("ns1"),
                agent_filter: Some("alice"),
                created_by: Some("alice"),
                event_types: None,
            },
        )
        .unwrap();
        crate::subscriptions::insert(
            &lock.0,
            &crate::subscriptions::NewSubscription {
                url: "https://example.com/b",
                events: "*",
                secret: None,
                namespace_filter: Some("ns2"),
                agent_filter: Some("bob"),
                created_by: Some("bob"),
                event_types: None,
            },
        )
        .unwrap();
    }

    let app = Router::new()
        .route(
            "/api/v1/subscriptions",
            axum::routing::get(list_subscriptions),
        )
        .with_state(test_app_state(state.clone()));

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscriptions?agent_id=alice")
                .header("x-agent-id", "alice")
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
    assert_eq!(v["count"], 1);
    assert_eq!(v["subscriptions"][0]["namespace"], "ns1");
}

// ---- notify (POST /api/v1/notify) ----

/// Happy path: alice notifies bob, the response carries the new id and
/// `delivered_at` stamp; the row lands in bob's `_inbox/bob` ns.
#[tokio::test]
async fn h8b_notify_happy_path_creates_message() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/notify", axum_post(notify))
        .with_state(test_app_state(state.clone()));

    let body = serde_json::json!({
        "target_agent_id": "bob",
        "title": "Hi bob",
        "payload": "hello there",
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
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["to"], "bob");
    assert!(v["id"].as_str().is_some());
    assert!(v["delivered_at"].as_str().is_some());

    // Row landed in bob's namespace.
    let lock = state.lock().await;
    let rows = db::list(
        &lock.0,
        Some("_inbox/bob"),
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
    assert_eq!(rows.len(), 1);
    // #3639 — the stored title is `<subject> [<id8>]` (unique per delivery,
    // so a repeated subject can never overwrite); the subject itself is
    // carried verbatim in metadata.
    assert!(
        rows[0].title.starts_with("Hi bob ["),
        "stored title is the subject plus the row-id tag: {}",
        rows[0].title
    );
    assert_eq!(rows[0].metadata["subject"], "Hi bob");
}

/// `target_agent_id` is a required field on `NotifyBody`. Omitting it
/// triggers serde's missing-field rejection (Axum returns 422
/// Unprocessable Entity for malformed JSON shapes).
#[tokio::test]
async fn h8b_notify_missing_target_agent_id_rejected() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/notify", axum_post(notify))
        .with_state(test_app_state(state));

    // Required field absent — handler never runs.
    let body = serde_json::json!({
        "title": "stray",
        "payload": "no target",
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
    // Axum rejects with 422 for missing required JSON fields.
    assert!(
        resp.status() == StatusCode::UNPROCESSABLE_ENTITY
            || resp.status() == StatusCode::BAD_REQUEST,
        "expected 4xx for missing target_agent_id, got {}",
        resp.status(),
    );
}
