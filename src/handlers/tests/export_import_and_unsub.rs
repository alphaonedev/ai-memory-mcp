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

// v0.7.0 fix-campaign A3 (LINK-PARITY, #690) — HTTP create_link
// must refuse a write that the K9 permission pipeline denies,
// with 403 FORBIDDEN. Before A3 the K9 gate only ran in the MCP
// handler.
#[tokio::test]
async fn http_create_link_respects_governance() {
    use crate::config::{
        PermissionsMode, lock_permissions_mode_for_test, override_active_permissions_mode_for_test,
    };
    use crate::permissions::{
        PermissionRule, RuleDecision, clear_active_permission_rules_for_test,
        set_active_permission_rules,
    };
    let _gate = lock_permissions_mode_for_test();
    override_active_permissions_mode_for_test(PermissionsMode::Enforce);
    clear_active_permission_rules_for_test();
    set_active_permission_rules(vec![PermissionRule {
        namespace_pattern: "a3-http-gov/**".to_string(),
        op: "memory_link".to_string(),
        agent_pattern: "*".to_string(),
        decision: RuleDecision::Deny,
        reason: Some("test: A3 http governance deny".to_string()),
    }]);

    let state = test_state();
    let src = insert_test_memory(&state, "a3-http-gov/zone", "src").await;
    let tgt = insert_test_memory(&state, "a3-http-gov/zone", "tgt").await;
    let app = Router::new()
        .route("/api/v1/links", axum_post(create_link))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "source_id": src,
        "target_id": tgt,
        "relation": "related_to",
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
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let err = v["error"].as_str().unwrap_or_default();
    assert!(
        err.starts_with(db::LINK_PERMISSION_DENIED_ERR_PREFIX),
        "expected permission-denied prefix, got: {err}"
    );

    clear_active_permission_rules_for_test();
    override_active_permissions_mode_for_test(PermissionsMode::Advisory);
}

#[tokio::test]
async fn http_create_link_invalid_link_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/links", axum_post(create_link))
        .with_state(test_app_state(state));
    // self-link is rejected by validate_link
    let body = serde_json::json!({
        "source_id": "abc",
        "target_id": "abc",
        "relation": "related_to",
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
}

#[tokio::test]
async fn http_get_links_invalid_id_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/{id}/links", axum_get(get_links))
        .with_state(test_app_state(state));
    let big = "x".repeat(200);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{big}/links"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_get_links_after_create_returns_link() {
    let state = test_state();
    let src = insert_test_memory(&state, "ns-getlinks", "src").await;
    let tgt = insert_test_memory(&state, "ns-getlinks", "tgt").await;
    {
        let lock = state.lock().await;
        db::create_link(&lock.0, &src, &tgt, "related_to").unwrap();
    }
    let app = Router::new()
        .route("/api/v1/memories/{id}/links", axum_get(get_links))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{src}/links"))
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
    let links = v["links"].as_array().expect("links array");
    assert!(!links.is_empty());
}

#[tokio::test]
async fn http_delete_link_after_create_returns_deleted_true() {
    let state = test_state();
    let src = insert_test_memory(&state, "ns-dellink", "src").await;
    let tgt = insert_test_memory(&state, "ns-dellink", "tgt").await;
    {
        let lock = state.lock().await;
        db::create_link(&lock.0, &src, &tgt, "related_to").unwrap();
    }
    let app = Router::new()
        .route("/api/v1/links", axum::routing::delete(delete_link))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "source_id": src,
        "target_id": tgt,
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
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["deleted"], true);
}

// ---- get_stats / run_gc / export_memories happy paths ----

#[tokio::test]
async fn http_get_stats_with_data_returns_total() {
    let state = test_state();
    let _ = insert_test_memory(&state, "ns-stats", "t1").await;
    let _ = insert_test_memory(&state, "ns-stats", "t2").await;
    let app = Router::new()
        .route("/api/v1/stats", axum_get(get_stats))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/stats")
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
    assert_eq!(v["total"], 2);
}

#[tokio::test]
async fn http_get_stats_summary_omits_by_namespace() {
    let state = test_state();
    let _ = insert_test_memory(&state, "ns-a", "t1").await;
    let _ = insert_test_memory(&state, "ns-b", "t2").await;
    let app = Router::new()
        .route("/api/v1/stats", axum_get(get_stats))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/stats?summary=1")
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
    assert_eq!(v["total"], 2);
    assert_eq!(v["summary"], true);
    assert!(
        v.get("by_namespace").is_none(),
        "summary must drop inventory: {v}"
    );
}

#[tokio::test]
async fn http_get_stats_caps_by_namespace_with_others() {
    let state = test_state();
    for i in 0..25 {
        let _ = insert_test_memory(&state, &format!("cap-{i:02}"), "t").await;
    }
    let app = Router::new()
        .route("/api/v1/stats", axum_get(get_stats))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/stats")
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
    assert_eq!(v["total"], 25, "memory totals unchanged: {v}");
    let by_ns = v["by_namespace"].as_array().expect("by_namespace list");
    assert_eq!(by_ns.len(), 20);
    assert_eq!(v["by_namespace_total"], 25);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["others"][crate::models::field_names::NAMESPACE_COUNT], 5);
    assert_eq!(v["others"]["count"], 5);
}

#[tokio::test]
async fn http_get_stats_invalid_summary_is_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/stats", axum_get(get_stats))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/stats?summary=maybe")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_export_memories_with_data_returns_count() {
    // #957 — endpoint is admin-gated; the count happy path runs
    // through the admin allowlist. Non-admin rejection covered by
    // `tests/export_memories_admin_gate_957.rs`.
    let state = test_state();
    let _ = insert_test_memory(&state, "ns-export", "t1").await;
    let _ = insert_test_memory(&state, "ns-export", "t2").await;
    let app = Router::new()
        .route("/api/v1/export", axum_get(export_memories))
        .with_state(test_app_state_with_admin(state, "ops:admin"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/export")
                .header("x-agent-id", "ops:admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 256 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["count"], 2);
    assert!(v["exported_at"].is_string());
}

#[tokio::test]
async fn http_export_memories_screens_forbidden_class_row() {
    // v1.0.0 G28 (#1838) — the sqlite `export_memories` branch must run the
    // corpus through the export confidentiality screen: a producer-tagged biometric
    // embedding row is DROPPED from the export artifact, a signed
    // `export.forbidden_class_refused` row is emitted (sqlite path holds the
    // audit connection), and the clean rows still export.
    let state = test_state();
    let _ = insert_test_memory(&state, "ns-g28", "clean-1").await;
    let _ = insert_test_memory(&state, "ns-g28", "clean-2").await;
    let forbidden_id = insert_test_memory_with_metadata(
        &state,
        "ns-g28",
        "biometric-row",
        serde_json::json!({"scope": "collective", "embedding_class": "biometric"}),
    )
    .await;

    let app = Router::new()
        .route("/api/v1/export", axum_get(export_memories))
        .with_state(test_app_state_with_admin(state.clone(), "ops:admin"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/export")
                .header("x-agent-id", "ops:admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 256 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    // Only the two clean rows survive the screen.
    assert_eq!(
        v["count"], 2,
        "the forbidden-class row must be screened out"
    );
    let exported_ids: Vec<&str> = v["memories"]
        .as_array()
        .expect("memories array")
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert!(
        !exported_ids.contains(&forbidden_id.as_str()),
        "the biometric-tagged row must be absent from the export artifact"
    );

    // The sqlite path emitted a signed refusal witnessing the redaction.
    let lock = state.lock().await;
    let refusals: i64 = lock
        .0
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            rusqlite::params![crate::signed_events::event_types::EXPORT_FORBIDDEN_CLASS_REFUSED],
            |r| r.get(0),
        )
        .expect("count refusal rows");
    assert_eq!(refusals, 1, "one signed export refusal row emitted");
}

// ---- import_memories happy path ----

#[tokio::test]
async fn http_import_memories_inserts_valid_rows() {
    // #956 — `/api/v1/import` is admin-gated; route through
    // `test_app_state_with_admin` + matching `X-Agent-Id`.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/import", axum_post(import_memories))
        .with_state(test_app_state_with_admin(state, "ops:admin"));
    let now = Utc::now().to_rfc3339();
    let mem = serde_json::json!({
        "id": Uuid::new_v4().to_string(),
        "tier": Tier::Long.as_str(),
        "namespace": "imported",
        "title": "imported-row",
        "content": "imported content",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "import",
        "access_count": 0,
        "created_at": now,
        "updated_at": now,
        "last_accessed_at": null,
        "expires_at": null,
        "metadata": {},
    });
    let body = serde_json::json!({"memories": [mem]});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/import")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "ops:admin")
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
    assert_eq!(v["imported"], 1);
}

// ---- recall edge cases ----

#[tokio::test]
async fn http_recall_get_invalid_as_agent_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/recall", axum_get(recall_memories_get))
        .with_state(test_app_state(state));
    // as_agent goes through validate_namespace which rejects spaces.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/recall?context=hello&as_agent=bad%20agent")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_recall_post_invalid_as_agent_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/recall", axum_post(recall_memories_post))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"context": "x", "as_agent": "bad agent"});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/recall")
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
async fn http_recall_post_zero_budget_tokens_returns_200() {
    // Phase P6 (R1): budget_tokens=0 returns 200 with an empty
    // memories list — see recall_post_zero_budget_tokens_returns_empty
    // for the matching unit-tested handler-level test.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/recall", axum_post(recall_memories_post))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"context": "x", "budget_tokens": 0});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/recall")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// ---- search_memories with as_agent invalid ----

#[tokio::test]
async fn http_search_invalid_as_agent_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/search", axum_get(search_memories))
        .with_state(test_app_state(state));
    // validate_namespace rejects spaces.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/search?q=hello&as_agent=bad%20agent")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- forget_memories happy and noop ----

#[tokio::test]
async fn http_forget_memories_with_nothing_to_match_returns_zero() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/forget", axum_post(forget_memories))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"namespace": "no-such-ns"});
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
}

// ---- run_gc happy ----

#[tokio::test]
async fn http_run_gc_after_insert_returns_zero_when_nothing_expired() {
    let state = test_state();
    let _ = insert_test_memory(&state, "gc-ns", "title").await;
    let app = Router::new()
        .route("/api/v1/gc", axum_post(run_gc))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/gc")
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
    assert_eq!(v["expired_deleted"], 0);
}

// ---- list_pending limit clamp + happy ----

#[tokio::test]
async fn http_list_pending_default_limit_returns_count_zero_for_empty() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/pending", axum_get(list_pending))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/pending")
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

// ---- restore_archive edge cases (no federation) ----

#[tokio::test]
async fn http_restore_archive_invalid_id_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive/{id}/restore", axum_post(restore_archive))
        .with_state(test_app_state(state));
    let big = "r".repeat(200);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/archive/{big}/restore"))
                .method("POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_restore_archive_unknown_id_returns_404() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive/{id}/restore", axum_post(restore_archive))
        .with_state(test_app_state(state));
    let id = "0123456701234567012345670123456a";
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
async fn http_restore_archive_happy_path_returns_restored_true() {
    let state = test_state();
    let id = insert_test_memory(&state, "ns-restore", "row").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id, Some("test")).unwrap();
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
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["restored"], true);
}

// ---- entity_get_by_alias edge cases ----

#[tokio::test]
async fn http_entity_get_by_alias_with_namespace_filter_returns_found_false() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/entities/by_alias", axum_get(entity_get_by_alias))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/entities/by_alias?alias=Acme&namespace=corp")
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
    assert_eq!(v["found"], false);
}

// ---- kg_timeline returns_empty_for_unlinked_source covered, add since/until variants ----

#[tokio::test]
async fn http_kg_timeline_with_valid_since_and_until_succeeds() {
    let state = test_state();
    let id = insert_test_memory(&state, "kg-tl", "src").await;
    let app = Router::new()
        .route("/api/v1/kg/timeline", axum_get(kg_timeline))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!(
                    "/api/v1/kg/timeline?source_id={id}&since=2020-01-01T00:00:00Z&until=2030-01-01T00:00:00Z&limit=100"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// ---- session_start happy path ----

#[tokio::test]
async fn http_session_start_with_namespace_returns_session_id() {
    let state = test_state();
    let _ = insert_test_memory(&state, "session-ns", "row").await;
    let app = Router::new()
        .route("/api/v1/session/start", axum_post(session_start))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"namespace": "session-ns", "limit": 5, "agent_id": "ai:tester"});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/session/start")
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
    assert!(v["session_id"].is_string());
    assert_eq!(v["agent_id"], "ai:tester");
}

// ---- notify rejects empty payload+content ----

#[tokio::test]
async fn http_notify_missing_payload_and_content_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/notify", axum_post(notify))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "target_agent_id": "ai:bob",
        "title": "ping",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/notify")
                .method("POST")
                .header("x-agent-id", "ai:alice")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_notify_with_payload_field_returns_201() {
    let state = test_state();
    // Pre-register sender so the inbox handler accepts the write.
    {
        let lock = state.lock().await;
        db::register_agent(&lock.0, "ai:alice", "ai:human", &[]).unwrap();
        db::register_agent(&lock.0, "ai:bob", "ai:human", &[]).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/notify", axum_post(notify))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "target_agent_id": "ai:bob",
        "title": "ping",
        "payload": "hi bob",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/notify")
                .method("POST")
                .header("x-agent-id", "ai:alice")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
}

// ---- subscribe / unsubscribe / list_subscriptions edge cases ----

#[tokio::test]
async fn http_subscribe_missing_url_and_namespace_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscribe", axum_post(subscribe))
        .with_state(test_app_state(state));
    // Neither url nor namespace — handler rejects.
    // #901: matching X-Agent-Id required for body.agent_id.
    let body = serde_json::json!({"agent_id": "ai:alice"});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscribe")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "ai:alice")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_subscribe_with_namespace_synthesizes_loopback_url_and_returns_201() {
    // R3-S1.HMAC (2026-05-13): subscribe requires per-sub or
    // server-wide HMAC secret.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscribe", axum_post(subscribe))
        .with_state(test_app_state(state));
    // #901: matching X-Agent-Id required for body.agent_id.
    let body = serde_json::json!({"agent_id": "ai:alice", "namespace": "team/alice", "secret": "ns-test-secret"});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscribe")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "ai:alice")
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
    assert_eq!(v["namespace"], "team/alice");
    assert_eq!(v["agent_id"], "ai:alice");
}

#[tokio::test]
async fn http_unsubscribe_missing_id_and_namespace_returns_400() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/subscribe", axum::routing::delete(unsubscribe))
        .with_state(test_app_state(state));
    // x-agent-id header set; but neither id nor namespace — 400.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscribe")
                .method("DELETE")
                .header("x-agent-id", "ai:alice")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_unsubscribe_by_agent_namespace_after_subscribe_returns_removed() {
    // R3-S1.HMAC (2026-05-13): subscribe requires HMAC secret.
    let state = test_state();
    // Subscribe via the handler so the row lands consistent with the
    // unsubscribe lookup.
    let sub_app = Router::new()
        .route("/api/v1/subscribe", axum_post(subscribe))
        .with_state(test_app_state(state.clone()));
    // #901: matching X-Agent-Id required for body.agent_id.
    let body = serde_json::json!({"agent_id": "ai:alice", "namespace": "team/alice", "secret": "ns-test-secret"});
    let resp = sub_app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscribe")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "ai:alice")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let app = Router::new()
        .route("/api/v1/subscribe", axum::routing::delete(unsubscribe))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscribe?agent_id=ai:alice&namespace=team/alice")
                .method("DELETE")
                // #870 / #874 (security-high/medium) — DELETE is
                // owner-scoped; authenticated caller comes from header.
                .header("x-agent-id", "ai:alice")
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
    assert_eq!(v["removed"], true);
}

// ---- list_subscriptions baseline ----

#[tokio::test]
async fn http_list_subscriptions_returns_subscription_rows() {
    // R3-S1.HMAC (2026-05-13): subscribe requires HMAC secret.
    let state = test_state();
    // Drop one subscription via the subscribe handler.
    let sub_app = Router::new()
        .route("/api/v1/subscribe", axum_post(subscribe))
        .with_state(test_app_state(state.clone()));
    // #901: matching X-Agent-Id required for body.agent_id.
    let body = serde_json::json!({"agent_id": "ai:carol", "namespace": "team/carol", "secret": "ns-test-secret"});
    let resp = sub_app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscribe")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "ai:carol")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let app = Router::new()
        .route("/api/v1/subscriptions", axum_get(list_subscriptions))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/subscriptions")
                // #872 (security-high) — listing is owner-scoped to the
                // authenticated header; provide it so the seeded
                // `ai:carol` row is returned.
                .header("x-agent-id", "ai:carol")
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
    assert!(v["count"].as_u64().unwrap() >= 1);
}

// ---- kg_query happy path with results ----

#[tokio::test]
async fn http_kg_query_after_create_link_returns_node() {
    let state = test_state();
    let src = insert_test_memory(&state, "kg-q", "src").await;
    let tgt = insert_test_memory(&state, "kg-q", "tgt").await;
    {
        let lock = state.lock().await;
        db::create_link(&lock.0, &src, &tgt, "related_to").unwrap();
    }
    let app = Router::new()
        .route("/api/v1/kg/query", axum_post(kg_query))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({"source_id": src, "max_depth": 1, "limit": 10});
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
    assert_eq!(v["source_id"], src);
    let mems = v["memories"].as_array().expect("memories array");
    assert!(!mems.is_empty());
}

#[tokio::test]
async fn http_kg_invalidate_round_trip_marks_link() {
    let state = test_state();
    let src = insert_test_memory(&state, "kg-inv", "src").await;
    let tgt = insert_test_memory(&state, "kg-inv", "tgt").await;
    {
        let lock = state.lock().await;
        db::create_link(&lock.0, &src, &tgt, "related_to").unwrap();
    }
    let app = Router::new()
        .route("/api/v1/kg/invalidate", axum_post(kg_invalidate))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "source_id": src,
        "target_id": tgt,
        "relation": "related_to",
        "valid_until": "2030-01-01T00:00:00Z",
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
    assert_eq!(v["found"], true);
}

// ---- list_archive happy with seeded data ----

#[tokio::test]
async fn http_list_archive_returns_archived_rows() {
    let state = test_state();
    let id = insert_test_memory(&state, "ns-archive", "row").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id, Some("test")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive", axum_get(list_archive))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive?namespace=ns-archive&limit=10&offset=0")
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
    assert!(v["count"].as_u64().unwrap() >= 1);
}

// ---- archive_by_ids with reason field ----

#[tokio::test]
async fn http_archive_by_ids_with_explicit_reason_records_it() {
    let state = test_state();
    let id = insert_test_memory(&state, "ns-arch", "row").await;
    let app = Router::new()
        .route("/api/v1/archive", axum_post(archive_by_ids))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"ids": [id], "reason": "user requested"});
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
    assert_eq!(v["reason"], "user requested");
    assert_eq!(v["count"], 1);
}

#[test]
fn http_sync_push_oversize_deletions_returns_400() {
    with_legacy_push_env("http_sync_push_oversize_deletions_returns_400", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        let state = test_state();
        let app = Router::new()
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(test_app_state(state));
        let body = serde_json::json!({
            "sender_agent_id": "ai:peer",
            "memories": [],
            "deletions": over_max_string_vec(MAX_BULK_SIZE + 1),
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
                .contains("deletions per request"),
            "{v:?}"
        );
    });
}
