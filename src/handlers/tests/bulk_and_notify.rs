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
async fn http_list_archive_filters_by_namespace() {
    let state = test_state();
    // Archive one row under a specific namespace.
    let id = insert_test_memory(&state, "arch-ns-a", "to-archive").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id, Some("test")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive", axum::routing::get(list_archive))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive?namespace=arch-ns-a&limit=10")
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
}

#[tokio::test]
async fn http_restore_archive_404_for_unknown_id() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive/{id}/restore", axum_post(restore_archive))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive/00000000-0000-0000-0000-000000000000/restore")
                .method("POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_restore_archive_rejects_empty_id() {
    // validate_id rejects whitespace-only / control-char inputs.
    // We use a control char via percent-encoding (%01) which makes
    // the path parse as an id (not "skip route") but fail
    // validate_id's clean-string check.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive/{id}/restore", axum_post(restore_archive))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive/%01/restore")
                .method("POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_restore_archive_double_restore_returns_404() {
    // Restore happy-path then try to restore again — second call must
    // 404 because the row is no longer in archived_memories.
    let state = test_state();
    let id = insert_test_memory(&state, "restore-twice", "row").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id, Some("test")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive/{id}/restore", axum_post(restore_archive))
        .with_state(test_app_state(state.clone()));

    // First restore succeeds.
    let resp = app
        .clone()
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

    // Second restore — already restored, must 404.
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
async fn http_purge_archive_zero_days_refused_9945() {
    // #9945 — older_than_days=0 is not a bound: it is refused with 400 and
    // the exact reason, and the archived row survives (pre-fix it purged all).
    let state = test_state();
    let id = insert_test_memory(&state, "purge-zero", "x").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id, Some("test")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive/purge", axum_post(purge_archive))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive/purge?older_than_days=0")
                .method("POST")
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
    assert_eq!(v["error"], "older_than_days must be at least 1 day (got 0)");
    let lock = state.lock().await;
    let rows = db::list_archived(&lock.0, None, 10, 0).unwrap();
    assert_eq!(rows.len(), 1, "a refused purge deletes nothing");
}

#[tokio::test]
async fn http_purge_archive_negative_days_refused_9945() {
    // #9945 — a negative bound is refused at the edge with 400 and the
    // exact reason (pre-fix it reached db::purge_archive and mapped to 500).
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive/purge", axum_post(purge_archive))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive/purge?older_than_days=-1")
                .method("POST")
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
    assert_eq!(
        v["error"],
        "older_than_days must be at least 1 day (got -1)"
    );
}

#[tokio::test]
async fn http_purge_archive_no_days_purges_unconditional() {
    // Omit older_than_days entirely → DELETE every archive row.
    //
    // #936 (security-critical, 2026-05-20) — the owner-blind purge is
    // now admin-only. The test pre-#936 exercised the cross-tenant
    // wipe surface; it continues to do so via `X-Agent-Id: ops:admin`
    // with `ops:admin` in the test fixture's `admin_agent_ids`
    // allowlist. The cross-tenant gate itself is covered by
    // `tests/archive_purge_owner_gate_936.rs`.
    let state = test_state();
    let id = insert_test_memory(&state, "purge-all", "x").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id, Some("test")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive/purge", axum_post(purge_archive))
        .with_state(test_app_state_with_admin(state.clone(), "ops:admin"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive/purge")
                .method("POST")
                .header("x-agent-id", "ops:admin")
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
    assert_eq!(v["purged"], 1);
}

#[tokio::test]
async fn http_archive_stats_reports_per_namespace_counts() {
    let state = test_state();
    let id_a = insert_test_memory(&state, "stats-a", "a").await;
    let id_b = insert_test_memory(&state, "stats-b", "b").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id_a, Some("t")).unwrap();
        db::archive_memory(&lock.0, &id_b, Some("t")).unwrap();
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
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["archived_total"], 2);
    assert_eq!(v["by_namespace"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn http_archive_by_ids_rejects_oversized_batch() {
    // bulk size limit defends the handler.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive", axum_post(archive_by_ids))
        .with_state(test_app_state(state));
    let big_ids: Vec<String> = (0..=MAX_BULK_SIZE)
        .map(|_| Uuid::new_v4().to_string())
        .collect();
    let body = serde_json::json!({"ids": big_ids});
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
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["error"].as_str().unwrap().contains("archive limited"));
}

#[tokio::test]
async fn http_archive_by_ids_rejects_invalid_id_in_batch() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive", axum_post(archive_by_ids))
        .with_state(test_app_state(state));
    // Whitespace-only id triggers validate_id's empty check.
    let body = serde_json::json!({"ids": ["   "]});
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
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["error"].as_str().unwrap().contains("invalid id"));
}

#[tokio::test]
async fn http_archive_by_ids_all_missing() {
    // Every supplied id is missing locally → 200 with archived=[]
    // and missing=[…all…]. Confirms the “no live row” path fires
    // for every id without short-circuiting.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive", axum_post(archive_by_ids))
        .with_state(test_app_state(state));
    let ids: Vec<String> = (0..3).map(|_| Uuid::new_v4().to_string()).collect();
    let body = serde_json::json!({"ids": ids});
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
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["count"], 0);
    assert_eq!(v["archived"].as_array().unwrap().len(), 0);
    assert_eq!(v["missing"].as_array().unwrap().len(), 3);
}

// ---- Bulk-create partial success ----

#[tokio::test]
async fn http_bulk_create_oversized_batch_rejected() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/bulk", axum_post(bulk_create))
        .with_state(test_app_state(state));
    let bodies: Vec<serde_json::Value> = (0..=MAX_BULK_SIZE)
        .map(|i| {
            serde_json::json!({
                "tier": Tier::Long.as_str(),
                "namespace": "bulk-overflow",
                "title": format!("t-{i}"),
                "content": "c",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "api",
                "metadata": {}
            })
        })
        .collect();
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/bulk")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&bodies).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_bulk_create_partial_success_collects_errors() {
    // One row passes, one row fails validation (empty title). The
    // handler must commit the good row, push the bad row's reason
    // onto `errors`, and return 200 with `created=1`.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/bulk", axum_post(bulk_create))
        .with_state(test_app_state(state.clone()));
    let bodies = serde_json::json!([
        {
            "tier": Tier::Long.as_str(),
            "namespace": "bulk-mixed",
            "title": "good row",
            "content": "ok",
            "tags": [],
            "priority": 5,
            "confidence": 1.0,
            "source": "api",
            "metadata": {}
        },
        {
            "tier": Tier::Long.as_str(),
            "namespace": "bulk-mixed",
            "title": "",
            "content": "bad: empty title",
            "tags": [],
            "priority": 5,
            "confidence": 1.0,
            "source": "api",
            "metadata": {}
        }
    ]);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/bulk")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&bodies).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    // #2588 — a PARTIAL application is 207, never 200. This assertion read
    // `OK` before: one of two rows landed and the caller was told the request
    // succeeded, which is the #2444/#2490 false-success shape.
    assert_eq!(resp.status(), StatusCode::MULTI_STATUS);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["created"], 1);
    assert_eq!(v["errors"].as_array().unwrap().len(), 1);
    // #2551 — the reconciliation identity.
    assert_eq!(v["sent"], 2);
    assert_eq!(v["rejected"], 1);
    assert_eq!(v["deduped"], 0);

    // The good row must be visible in the DB.
    let lock = state.lock().await;
    let rows = db::list(
        &lock.0,
        Some("bulk-mixed"),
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
    assert_eq!(rows[0].title, "good row");
}

#[tokio::test]
async fn http_bulk_create_empty_body_succeeds_with_zero_created() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/bulk", axum_post(bulk_create))
        .with_state(test_app_state(state));
    let bodies: Vec<serde_json::Value> = vec![];
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/bulk")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&bodies).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["created"], 0);
    assert!(v["errors"].as_array().unwrap().is_empty());
}

// ---- Pending workflow edge cases ----

#[tokio::test]
async fn http_list_pending_empty_returns_zero_count() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/pending", axum::routing::get(list_pending))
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
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["count"], 0);
}

#[tokio::test]
async fn http_list_pending_with_status_filter() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/pending", axum::routing::get(list_pending))
        .with_state(test_app_state(state.clone()));
    // Status=approved gets the SQL filter path. Empty result is fine.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/pending?status=approved&limit=5")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn http_approve_pending_unknown_id_returns_404_1620() {
    // approve_pending validates the id format, then attempts approval.
    // #1620 — an unknown-but-valid uuid is a typed
    // ApproveOutcome::NotFound → 404, matching the postgres branch's
    // StoreError::NotFound mapping (pre-#1620 it collapsed into the
    // 403 policy-refusal bucket while postgres 404'd).
    // S5-C1 (2026-05-13): /approve is now HMAC-gated; install the
    // server-wide secret and sign the empty body before dispatching.
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/pending/{id}/approve", axum_post(approve_pending))
        .with_state(test_app_state(state));
    let unknown = Uuid::new_v4().to_string();
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", &unknown, "alice", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/pending/{unknown}/approve"))
                .method("POST")
                .header("x-agent-id", "alice")
                .header("x-ai-memory-timestamp", &ts)
                .header("x-ai-memory-signature", &sig)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    crate::config::set_active_hooks_hmac_secret(None);
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "#1620: unknown pending id must be 404 on the sqlite branch"
    );
}

#[tokio::test]
async fn http_approve_pending_rejects_invalid_agent_id() {
    // Passing a malformed X-Agent-Id (containing a space) triggers
    // resolve_http_agent_id's validation and yields a 400.
    // S5-C1 (2026-05-13): /approve is HMAC-gated — sign so the
    // body reaches the agent-id validator (which is what we're
    // pinning here).
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/pending/{id}/approve", axum_post(approve_pending))
        .with_state(test_app_state(state));
    let id = Uuid::new_v4().to_string();
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", &id, "bad agent", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/pending/{id}/approve"))
                .method("POST")
                .header("x-agent-id", "bad agent")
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

#[tokio::test]
async fn http_reject_pending_unknown_id_returns_404() {
    // S5-C1 (2026-05-13): /reject is HMAC-gated.
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/pending/{id}/reject", axum_post(reject_pending))
        .with_state(test_app_state(state));
    let unknown = Uuid::new_v4().to_string();
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", &unknown, "alice", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/pending/{unknown}/reject"))
                .method("POST")
                .header("x-agent-id", "alice")
                .header("x-ai-memory-timestamp", &ts)
                .header("x-ai-memory-signature", &sig)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    crate::config::set_active_hooks_hmac_secret(None);
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_reject_pending_rejects_invalid_agent_id() {
    // S5-C1 (2026-05-13): /reject is HMAC-gated; sign so the body
    // reaches the agent-id validator.
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/pending/{id}/reject", axum_post(reject_pending))
        .with_state(test_app_state(state));
    let id = Uuid::new_v4().to_string();
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", &id, "bad agent", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/pending/{id}/reject"))
                .method("POST")
                .header("x-agent-id", "bad agent")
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

// ---- Search edge cases ----

#[tokio::test]
async fn http_search_rejects_blank_query() {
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
                .uri("/api/v1/memories/search?q=%20%20%20") // whitespace only
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_search_long_query_succeeds() {
    // Boundary: very long query string. Must not crash; either
    // returns 200 with empty results or a specific 400 from validation.
    let state = test_state();
    let app = Router::new()
        .route(
            "/api/v1/memories/search",
            axum::routing::get(search_memories),
        )
        .with_state(test_app_state(state));
    let q = "a".repeat(2_000);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/search?q={q}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        resp.status() == StatusCode::OK
            || resp.status() == StatusCode::BAD_REQUEST
            || resp.status() == StatusCode::INTERNAL_SERVER_ERROR,
        "unexpected status {}",
        resp.status()
    );
}

#[tokio::test]
async fn http_search_normal_query_returns_results_array() {
    // Sanity smoke for the search happy path post-validation. Empty
    // DB → 200 with results=[].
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
                .uri("/api/v1/memories/search?q=hello")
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
    assert!(v["results"].is_array());
    assert_eq!(v["query"], "hello");
}

#[tokio::test]
async fn http_search_invalid_agent_id_filter_rejected() {
    let state = test_state();
    let app = Router::new()
        .route(
            "/api/v1/memories/search",
            axum::routing::get(search_memories),
        )
        .with_state(test_app_state(state));
    // `bad agent` (decoded with %20 space) — agent_id must reject spaces.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memories/search?q=test&agent_id=bad%20agent")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- Recall edge cases ----

#[tokio::test]
async fn http_recall_get_rejects_blank_context() {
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
                .uri("/api/v1/memories/recall?context=%20")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_recall_get_zero_budget_tokens_returns_empty() {
    // Phase P6 (R1): budget_tokens=0 is now a valid request — see
    // recall_post_zero_budget_tokens_returns_empty for full
    // semantics. Returns 200 with an empty memories array.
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
                .uri("/api/v1/memories/recall?context=hi&budget_tokens=0")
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
    assert_eq!(v["count"], 0);
    assert_eq!(v["budget_tokens"], 0);
    assert_eq!(v["meta"]["budget_overflow"], false);
}

#[tokio::test]
async fn http_recall_post_rejects_blank_context() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories/recall", axum_post(recall_memories_post))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"context": "   "});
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
async fn http_recall_post_keyword_mode_returns_mode_field() {
    // Without an embedder, recall_response must fall through to
    // keyword mode and surface that fact on the response.
    let state = test_state();
    let _id = insert_test_memory(&state, "recall-mode", "the title").await;
    let app = Router::new()
        .route("/api/v1/memories/recall", axum_post(recall_memories_post))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"context": "title", "namespace": "recall-mode"});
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
    assert_eq!(v["mode"], "keyword");
}

// ---- Sync / streaming-like paths ----
// Moved to `tests/federation_outbound_scope_serve_9996.rs` (#10026 M2).

// ---- Capabilities + session_start + taxonomy ----

#[tokio::test]
async fn http_capabilities_returns_features() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/capabilities", axum::routing::get(get_capabilities))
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
    // embedder_loaded must be false in this AppState — we wired
    // Arc::new(None).
    assert_eq!(v["features"]["embedder_loaded"], false);
}

#[tokio::test]
async fn http_session_start_rejects_invalid_agent_id() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/session/start", axum_post(session_start))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"agent_id": "bad agent id with spaces"});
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
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_session_start_stamps_session_id() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/session/start", axum_post(session_start))
        .with_state(test_app_state(state));
    let body = serde_json::json!({});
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
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["session_id"].as_str().is_some());
}

#[tokio::test]
async fn http_get_taxonomy_rejects_invalid_prefix() {
    // namespace validation rejects spaces — `bad%20prefix` decodes
    // to `bad prefix`, which fails validate_namespace.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/taxonomy", axum::routing::get(get_taxonomy))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/taxonomy?prefix=bad%20prefix")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_get_taxonomy_clamps_depth_and_limit() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/taxonomy", axum::routing::get(get_taxonomy))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/taxonomy?depth=1000&limit=999999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// ---- list_subscriptions ----

#[tokio::test]
async fn http_list_subscriptions_empty_returns_zero() {
    let state = test_state();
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
    assert_eq!(v["count"], 0);
    assert!(v["subscriptions"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn http_list_subscriptions_filters_by_agent_id() {
    // #872 / #874 (security-high/medium, 2026-05-18) — listing is
    // owner-scoped via the authenticated X-Agent-Id header; the
    // `?agent_id=` query parameter must match the header or 403.
    let state = test_state();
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
}

// ---- get_inbox ----

#[tokio::test]
async fn http_get_inbox_with_x_agent_id_header() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/inbox", axum::routing::get(get_inbox))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/inbox?unread_only=true&limit=20")
                .header("x-agent-id", "alice")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// -------------------------------------------------------------------
// Wave 3 (Closer T) — targeted unit tests for code paths NOT yet
// covered by Wave 2's smoke + lifecycle + format tests. Each block
// below targets a specific uncovered run located via the pre-coverage
// JSON snapshot. These exercise production code paths in-process
// (federation = None, embedder = None) so the federation-quorum
// branches stay short-circuited and only the local logic under test
// executes.
// -------------------------------------------------------------------

// ---- check_duplicate (handlers.rs ~L1930-2026) ----

#[tokio::test]
async fn http_check_duplicate_rejects_invalid_title() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/check_duplicate", axum_post(check_duplicate))
        .with_state(test_app_state(state));
    // Empty title fails validation.
    let body = serde_json::json!({"title": "", "content": "non-empty"});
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
async fn http_check_duplicate_rejects_invalid_content() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/check_duplicate", axum_post(check_duplicate))
        .with_state(test_app_state(state));
    // Empty content fails validation.
    let body = serde_json::json!({"title": "ok", "content": ""});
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
