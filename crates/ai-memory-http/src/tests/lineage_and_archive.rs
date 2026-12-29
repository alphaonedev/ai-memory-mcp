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
async fn http_lineage_ancestors_walks_provenance_edge_1859() {
    let (state, a, r) = seed_lineage_pair().await;
    let app = lineage_router(state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{r}/lineage"))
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
    assert_eq!(v["direction"], "ancestors");
    assert_eq!(v["count"], 1);
    assert_eq!(v["nodes"][0]["id"], serde_json::json!(a));
    assert_eq!(v["nodes"][0]["relation"], "reflects_on");
    assert_eq!(v["nodes"][0]["depth"], 1);
}

#[tokio::test]
async fn http_lineage_descendants_reverse_walk_1859() {
    let (state, a, r) = seed_lineage_pair().await;
    let app = lineage_router(state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!(
                    "/api/v1/memories/{a}/lineage?direction=descendants&max_depth=3"
                ))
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
    assert_eq!(v["direction"], "descendants");
    assert_eq!(v["nodes"][0]["id"], serde_json::json!(r));
}

#[tokio::test]
async fn http_lineage_invalid_direction_is_400_1859() {
    let (state, _a, r) = seed_lineage_pair().await;
    let app = lineage_router(state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{r}/lineage?direction=sideways"))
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
        v["error"].as_str().unwrap().contains("invalid direction"),
        "got: {v}"
    );
}

#[tokio::test]
async fn http_lineage_depth_budget_violations_are_400_1859() {
    let (state, _a, r) = seed_lineage_pair().await;
    let app = lineage_router(state);
    for q in ["max_depth=0", "max_depth=99"] {
        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!("/api/v1/memories/{r}/lineage?{q}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "query {q}");
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            v["error"].as_str().unwrap().contains("max_depth"),
            "query {q}: {v}"
        );
    }
}

#[tokio::test]
async fn http_lineage_malformed_id_is_400_1859() {
    let state = test_state();
    let app = lineage_router(state);
    // validate_id rejects oversized ids; 300 chars is over the cap.
    let long_id = "a".repeat(300);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{long_id}/lineage"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_lineage_private_root_refused_for_stranger_1859() {
    // #1800/#959 discipline — a scope=private root owned by someone else
    // must refuse the walk (403) rather than leak its provenance
    // neighborhood; the OWNER walks it fine.
    let state = test_state();
    let now = "2026-03-01T00:00:00+00:00";
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "http-lineage-1859".into(),
        title: "private-root".into(),
        content: "private lineage root".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: now.into(),
        updated_at: now.into(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({"agent_id": "ai:owner", "scope": "private"}),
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
    let id = {
        let lock = state.lock().await;
        db::insert(&lock.0, &mem).unwrap()
    };
    // `test_app_state` seeds the cfg(test)-only `"*"` admin wildcard,
    // which would bypass the visibility gate — pin a CLOSED allowlist so
    // the stranger is a genuine non-admin (the production posture).
    let app = Router::new()
        .route(
            crate::handlers::routes::MEMORIES_ID_LINEAGE,
            axum::routing::get(get_lineage),
        )
        .with_state(test_app_state_with_admin(state, "ai:someadmin"));
    let resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}/lineage"))
                .header(crate::HEADER_AGENT_ID, "ai:stranger")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // #8994 — an unreadable root answers exactly like an absent one
    // (pre-fix: 403 {"error": CALLER_NOT_SOURCE_MEMORY_OWNER}).
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "error": crate::errors::msg::SOURCE_MEMORY_NOT_FOUND,
            "id": id,
        })
    );

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}/lineage"))
                .header(crate::HEADER_AGENT_ID, "ai:owner")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "owner may walk own lineage");
}

#[tokio::test]
async fn http_lineage_tombstoned_root_conserved_for_owner_refused_for_stranger_3303() {
    // #3303 / #3270 (sqlite lane) — regression pin for the total `db::get_any`
    // gate. #3235 made `db::get` HIDE tombstoned rows (`Ok(None)`), so the
    // pre-#3270 `if let Ok(Some(mem))` chain SKIPPED the owner check for a
    // tombstoned root and a NON-OWNER walked its conserved provenance. The fix
    // reads UNFILTERED via `db::get_any`, so:
    //   * a stranger is refused (403 — no leak of the hidden root's lineage);
    //   * the OWNER keeps access to their own tombstoned root's conserved
    //     lineage (200), the #3270 stated intent.
    let state = test_state();
    let mk = |title: &str, at: &str, meta: serde_json::Value| Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "http-lineage-3303".into(),
        title: title.into(),
        content: "tombstoned lineage fixture".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: at.into(),
        updated_at: at.into(),
        last_accessed_at: None,
        expires_at: None,
        metadata: meta,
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
    let owner_meta = serde_json::json!({"agent_id": "ai:owner", "scope": "private"});
    let (root, ancestor) = {
        let lock = state.lock().await;
        let _lineage = crate::test_support::no_lineage_dag_guard();
        let a = db::insert(
            &lock.0,
            &mk(
                "tomb-ancestor",
                crate::test_support::LINEAGE_FIXTURE_OLDER_AT,
                owner_meta.clone(),
            ),
        )
        .unwrap();
        let r = db::insert(
            &lock.0,
            &mk(
                "tomb-root",
                crate::test_support::LINEAGE_FIXTURE_NEWER_AT,
                owner_meta.clone(),
            ),
        )
        .unwrap();
        db::create_link(&lock.0, &r, &a, "reflects_on").unwrap();
        // Logically delete the root: `db::get` now hides it, `db::get_any`
        // does not — exactly the #3235 condition that made the gate skippable.
        lock.0
            .execute(
                "UPDATE memories SET lifecycle_state = 'tombstoned' WHERE id = ?1",
                rusqlite::params![r],
            )
            .unwrap();
        (r, a)
    };
    // A CLOSED admin allowlist so the stranger is a genuine non-admin (the
    // production posture); the cfg(test) `"*"` wildcard would otherwise bypass.
    let app = Router::new()
        .route(
            crate::handlers::routes::MEMORIES_ID_LINEAGE,
            axum::routing::get(get_lineage),
        )
        .with_state(test_app_state_with_admin(state, "ai:someadmin"));

    // Stranger: the tombstoned root's provenance must NOT leak (403).
    let resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{root}/lineage"))
                .header(crate::HEADER_AGENT_ID, "ai:stranger")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // #8994 — refused with the ONE not-found shape an absent root gets
    // (pre-fix: 403, which confirmed the tombstoned root exists).
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "stranger must be refused a hidden root's lineage"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "error": crate::errors::msg::SOURCE_MEMORY_NOT_FOUND,
            "id": root,
        })
    );

    // Owner: conserved lineage of their own tombstoned root (200 + ancestor).
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{root}/lineage"))
                .header(crate::HEADER_AGENT_ID, "ai:owner")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "owner keeps conserved lineage of own tombstoned root"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["count"], 1, "conserved ancestor present: {v}");
    assert_eq!(v["nodes"][0]["id"], serde_json::json!(ancestor), "{v}");
}

#[tokio::test]
async fn http_list_namespaces_returns_empty_for_fresh_db() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/namespaces", axum::routing::get(list_namespaces))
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
    assert!(v["namespaces"].is_array());
}

#[tokio::test]
async fn http_forget_memories_with_namespace_filter_returns_count() {
    // Pre-seed two rows in a target namespace, then POST forget.
    let state = test_state();
    {
        let lock = state.lock().await;
        let now = Utc::now().to_rfc3339();
        for i in 0..3 {
            let mem = Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: Uuid::new_v4().to_string(),
                tier: Tier::Long,
                namespace: "forget-target".into(),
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
    let body = serde_json::json!({"namespace": "forget-target"});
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
    // count of deleted rows is reported under "deleted"
    assert!(v["deleted"].as_u64().is_some());
}

// ---- archive_stats / archive_by_ids zero-id batch ----

#[tokio::test]
async fn http_archive_stats_empty_db_returns_zero() {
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
}

#[tokio::test]
async fn http_purge_archive_returns_zero_for_empty_archive() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive/purge", axum_post(purge_archive))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive/purge")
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
    assert_eq!(v["purged"], serde_json::json!(0));
}

// ---- run_gc / export_memories / import_memories ----

#[tokio::test]
async fn http_run_gc_returns_zero_for_clean_db() {
    let state = test_state();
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
}

#[tokio::test]
async fn http_export_memories_empty_returns_zero_count() {
    // #957 (security-critical, 2026-05-20) — `/api/v1/export` is now
    // admin-gated. The empty-corpus happy path still needs to fire so
    // the test passes an admin caller via `test_app_state_with_admin`
    // and the matching `X-Agent-Id` header. The non-admin rejection
    // surface is covered by `tests/export_memories_admin_gate_957.rs`.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/export", axum::routing::get(export_memories))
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
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["count"], serde_json::json!(0));
}

#[tokio::test]
async fn http_import_memories_oversized_batch_rejected() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/import", axum_post(import_memories))
        .with_state(test_app_state(state));
    // MAX_BULK_SIZE+1 stub rows. We use minimal Memory payloads so
    // serialisation is cheap.
    let many: Vec<serde_json::Value> = (0..=MAX_BULK_SIZE)
        .map(|i| {
            serde_json::json!({
                "id": format!("11111111-1111-4111-8111-{:012}", i),
                "tier": Tier::Long.as_str(),
                "namespace": "imp",
                "title": format!("t-{i}"),
                "content": "x",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "access_count": 0,
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
                "last_accessed_at": null,
                "expires_at": null,
                "metadata": {},
            })
        })
        .collect();
    let body = serde_json::json!({"memories": many});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/import")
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
async fn http_import_memories_skips_invalid_rows() {
    // One valid + one invalid (missing required fields) → 200 with errors.
    // #956 (security-medium, 2026-05-20) — `/api/v1/import` is now
    // admin-gated; route through `test_app_state_with_admin` + matching
    // `X-Agent-Id` header. Non-admin rejection surface covered by
    // `tests/import_memories_admin_gate_956.rs`.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/import", axum_post(import_memories))
        .with_state(test_app_state_with_admin(state, "ops:admin"));
    let valid = serde_json::json!({
        "id": Uuid::new_v4().to_string(),
        "tier": Tier::Long.as_str(),
        "namespace": "imp",
        "title": "ok-row",
        "content": "valid content",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "import",
        "access_count": 0,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
        "last_accessed_at": null,
        "expires_at": null,
        "metadata": {},
    });
    // Empty title is rejected by validate_memory.
    let invalid = serde_json::json!({
        "id": Uuid::new_v4().to_string(),
        "tier": Tier::Long.as_str(),
        "namespace": "imp",
        "title": "",
        "content": "x",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "import",
        "access_count": 0,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
        "last_accessed_at": null,
        "expires_at": null,
        "metadata": {},
    });
    let body = serde_json::json!({"memories": [valid, invalid]});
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
    // Valid row imported = 1; errors array contains the invalid row.
    assert_eq!(v["imported"], serde_json::json!(1));
    assert!(!v["errors"].as_array().unwrap().is_empty());
}

// ---- get_stats / get_taxonomy / sync_push pending+meta paths ----

#[tokio::test]
async fn http_get_stats_empty_db() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/stats", axum::routing::get(get_stats))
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
}

#[test]
fn http_sync_push_namespace_meta_clears_garbage_skipped() {
    with_legacy_push_env(
        "http_sync_push_namespace_meta_clears_garbage_skipped",
        async {
            // #1789 — downstream-intent test; opt back to permissive enrollment.
            let _fed = PermissiveFedEnv::new();
            // namespace_meta_clears with a malformed namespace must be skipped
            // (not crash, not cleared).
            let state = test_state();
            let app = Router::new()
                .route("/api/v1/sync/push", axum_post(sync_push))
                .with_state(test_app_state(state));
            let body = serde_json::json!({
                "sender_agent_id": "peer-x",
                "memories": [],
                "namespace_meta_clears": ["BAD NAMESPACE!"],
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
        },
    );
}

#[test]
fn http_sync_push_pending_decision_invalid_id_skipped() {
    with_legacy_push_env(
        "http_sync_push_pending_decision_invalid_id_skipped",
        async {
            // #1789 — downstream-intent test; opt back to permissive enrollment.
            let _fed = PermissiveFedEnv::new();
            // pending_decisions with an invalid id must be skipped (not crash).
            let state = test_state();
            let app = Router::new()
                .route("/api/v1/sync/push", axum_post(sync_push))
                .with_state(test_app_state(state));
            let body = serde_json::json!({
                "sender_agent_id": "peer-x",
                "memories": [],
                "pending_decisions": [
                    {"id": "BAD ID!", "approved": true, "decider": "alice"}
                ],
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
        },
    );
}

#[test]
fn http_sync_push_namespace_meta_invalid_skipped() {
    with_legacy_push_env("http_sync_push_namespace_meta_invalid_skipped", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        // namespace_meta with an invalid namespace OR invalid standard_id
        // should be skipped (incremented under skipped, not applied).
        let state = test_state();
        let app = Router::new()
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(test_app_state(state));
        let body = serde_json::json!({
            "sender_agent_id": "peer-x",
            "memories": [],
            "namespace_meta": [
                {"namespace": "BAD NS!", "standard_id": "11111111-1111-4111-8111-111111111111", "parent_namespace": null}
            ],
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
    });
}

#[test]
fn http_sync_push_dry_run_namespace_meta_no_apply() {
    with_legacy_push_env("http_sync_push_dry_run_namespace_meta_no_apply", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        // dry_run: namespace_meta entries are counted as noop, not applied.
        let state = test_state();
        let app = Router::new()
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(test_app_state(state.clone()));
        let body = serde_json::json!({
            "sender_agent_id": "peer-x",
            "memories": [],
            "dry_run": true,
            "namespace_meta_clears": ["preview-ns"],
            "pending_decisions": [
                {"id": "11111111-1111-4111-8111-111111111111", "approved": true, "decider": "alice"}
            ],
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
    });
}

// ----------------------------------------------------------------
// W8 / H8a — archive lane sweep. ~30 tests covering the 6 archive
// handlers (list_archive, archive_by_ids, purge_archive,
// restore_archive, archive_stats, forget_memories) past the
// existing happy-path and validation suites. Reuses
// `test_state`, `test_app_state`, and `insert_test_memory`.
// ----------------------------------------------------------------

// ---- list_archive (5 new) ----

#[tokio::test]
async fn http_list_archive_empty_returns_empty_array() {
    // Cold DB: response shape is `{archived: [], count: 0}` with 200.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive", axum::routing::get(list_archive))
        .with_state(test_app_state(state.clone()));
    let resp = app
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
    assert_eq!(v["archived"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn http_list_archive_with_items_returns_them() {
    // Two archived rows must appear in the listing.
    let state = test_state();
    let id_a = insert_test_memory(&state, "h8a-list-items", "row-a").await;
    let id_b = insert_test_memory(&state, "h8a-list-items", "row-b").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id_a, Some("test")).unwrap();
        db::archive_memory(&lock.0, &id_b, Some("test")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive", axum::routing::get(list_archive))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive?limit=10")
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
    assert_eq!(v["count"], 2);
}

#[tokio::test]
async fn http_list_archive_pagination_offset_skips() {
    // Insert+archive 3 rows; limit=1&offset=1 returns 1 row (the
    // middle one by archived_at DESC ordering).
    let state = test_state();
    let id1 = insert_test_memory(&state, "h8a-page", "row-1").await;
    let id2 = insert_test_memory(&state, "h8a-page", "row-2").await;
    let id3 = insert_test_memory(&state, "h8a-page", "row-3").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id1, Some("p")).unwrap();
        db::archive_memory(&lock.0, &id2, Some("p")).unwrap();
        db::archive_memory(&lock.0, &id3, Some("p")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive", axum::routing::get(list_archive))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive?limit=1&offset=1")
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
    assert_eq!(v["count"], 1);
}

#[tokio::test]
async fn http_list_archive_namespace_filter_excludes_others() {
    // Archive rows in two namespaces; filtering by one returns
    // only that namespace's rows.
    let state = test_state();
    let id_a = insert_test_memory(&state, "h8a-ns-a", "row-a").await;
    let id_b = insert_test_memory(&state, "h8a-ns-b", "row-b").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id_a, Some("t")).unwrap();
        db::archive_memory(&lock.0, &id_b, Some("t")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive", axum::routing::get(list_archive))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive?namespace=h8a-ns-a&limit=10")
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
    assert_eq!(v["count"], 1);
    let entries = v["archived"].as_array().unwrap();
    assert_eq!(entries[0]["namespace"], "h8a-ns-a");
}

#[tokio::test]
async fn http_list_archive_namespace_filter_unknown_returns_empty() {
    // Filtering by a namespace with nothing archived yields count=0
    // and an empty array (not 404).
    let state = test_state();
    let id_a = insert_test_memory(&state, "h8a-ns-known", "row-a").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id_a, Some("t")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive", axum::routing::get(list_archive))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive?namespace=h8a-no-such-ns")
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

// ---- archive_by_ids (5 new) ----

#[tokio::test]
async fn http_archive_by_ids_single_id_success() {
    // One id, no fanout — happy path returns 200 with archived=[id].
    let state = test_state();
    let id = insert_test_memory(&state, "h8a-aby-single", "row").await;
    let app = Router::new()
        .route("/api/v1/archive", axum_post(archive_by_ids))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({"ids": [id], "reason": "h8a-single"});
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
    assert_eq!(v["count"], 1);
    assert_eq!(v["missing"].as_array().unwrap().len(), 0);
    assert_eq!(v["reason"], "h8a-single");
}

#[tokio::test]
async fn http_archive_by_ids_bulk_success() {
    // Three live ids in one request — all archived, none missing.
    let state = test_state();
    let id1 = insert_test_memory(&state, "h8a-bulk", "row-1").await;
    let id2 = insert_test_memory(&state, "h8a-bulk", "row-2").await;
    let id3 = insert_test_memory(&state, "h8a-bulk", "row-3").await;
    let app = Router::new()
        .route("/api/v1/archive", axum_post(archive_by_ids))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({"ids": [id1, id2, id3]});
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
    assert_eq!(v["count"], 3);
    assert_eq!(v["missing"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn http_archive_by_ids_empty_array_returns_ok_zero_count() {
    // Empty `ids` array is not an error — returns 200 with zero
    // archived and zero missing. (No batch-size violation, no rows.)
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive", axum_post(archive_by_ids))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({"ids": []});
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
    assert_eq!(v["count"], 0);
    assert_eq!(v["archived"].as_array().unwrap().len(), 0);
    assert_eq!(v["missing"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn http_archive_by_ids_missing_ids_field_returns_400() {
    // Missing required `ids` field → 400 (axum Json extractor rejects
    // body that doesn't deserialize).
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive", axum_post(archive_by_ids))
        .with_state(test_app_state(state));
    let body = serde_json::json!({"reason": "no-ids-field"});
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
    assert!(resp.status().is_client_error());
}

#[tokio::test]
async fn http_archive_by_ids_malformed_json_returns_400() {
    // Garbage bytes for the body → 400.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/archive", axum_post(archive_by_ids))
        .with_state(test_app_state(state));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from("not-valid-json{{"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(resp.status().is_client_error());
}

// ---- purge_archive (4 new) ----

#[tokio::test]
async fn http_purge_archive_older_than_keeps_recent() {
    // older_than_days=365 against archived rows whose archived_at is
    // "now" must purge zero rows (none are older than a year).
    let state = test_state();
    let id = insert_test_memory(&state, "h8a-purge-recent", "row").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id, Some("recent")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive", axum::routing::delete(purge_archive))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive?older_than_days=365")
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
    // Row still in archive.
    let lock = state.lock().await;
    let rows = db::list_archived(&lock.0, None, 10, 0).unwrap();
    assert_eq!(rows.len(), 1);
}

#[tokio::test]
async fn http_purge_archive_unfiltered_purges_everything() {
    // No `older_than_days` query → purge all archived rows.
    //
    // #936 (security-critical, 2026-05-20) — uses the admin path
    // (X-Agent-Id matches `admin_agent_ids`) so the destructive
    // cross-tenant wipe still runs. The non-admin owner-scoped
    // restriction is covered by `tests/archive_purge_owner_gate_936.rs`.
    let state = test_state();
    for i in 0..3 {
        let id = insert_test_memory(&state, "h8a-purge-all", &format!("row-{i}")).await;
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id, Some("all")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive", axum::routing::delete(purge_archive))
        .with_state(test_app_state_with_admin(state.clone(), "ops:admin"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive")
                .method("DELETE")
                .header("x-agent-id", "ops:admin")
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
    assert_eq!(v["purged"], 3);
    let lock = state.lock().await;
    let rows = db::list_archived(&lock.0, None, 10, 0).unwrap();
    assert!(rows.is_empty());
}

#[tokio::test]
async fn http_purge_archive_zero_days_admin_refused_9945() {
    // #9945 — older_than_days=0 is refused on the admin path too: the
    // cross-tenant wipe is only the explicit no-bound call, never a zero.
    let state = test_state();
    let id = insert_test_memory(&state, "h8a-purge-zero", "row").await;
    {
        let lock = state.lock().await;
        db::archive_memory(&lock.0, &id, Some("zero")).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/archive", axum::routing::delete(purge_archive))
        .with_state(test_app_state_with_admin(state.clone(), "ops:admin"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/archive?older_than_days=0")
                .method("DELETE")
                .header("x-agent-id", "ops:admin")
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
    assert_eq!(v["error"], "older_than_days must be at least 1 day (got 0)");
    let lock = state.lock().await;
    let rows = db::list_archived(&lock.0, None, 10, 0).unwrap();
    assert_eq!(rows.len(), 1, "a refused admin purge deletes nothing");
}
