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
async fn http_approve_pending_invalid_id_format_400() {
    // validate_id rejects ids with embedded control chars — handler
    // returns 400 BEFORE touching the DB. We use %01 (SOH) which
    // is_clean_string flags as invalid.
    // S5-C1 (2026-05-13): /approve is HMAC-gated; sign so the
    // body reaches validate_id (which is what we're pinning).
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/pending/{id}/approve", axum_post(approve_pending))
        .with_state(test_app_state(state));
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", "bad\x01id", "alice", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/pending/bad%01id/approve")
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
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_approve_pending_already_approved_is_rejected() {
    // Once an action is decided, a follow-up approve must NOT execute
    // again — it returns FORBIDDEN with `approve rejected: already decided`.
    // S5-C1 (2026-05-13): /approve is HMAC-gated.
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    use crate::models::GovernedAction;
    let state = test_state();
    let pid = {
        let lock = state.lock().await;
        let id = db::queue_pending_action(
            &lock.0,
            GovernedAction::Store,
            "double-approve",
            None,
            "alice",
            &serde_json::json!({
                "tier": Tier::Long.as_str(),
                "namespace": "double-approve",
                "title": "store",
                "content": "x",
                "tags": [], "priority": 5, "confidence": 1.0,
                "source": "api", "metadata": {}
            }),
        )
        .unwrap();
        db::decide_pending_action(&lock.0, &id, true, "alice").unwrap();
        id
    };
    let app = Router::new()
        .route("/api/v1/pending/{id}/approve", axum_post(approve_pending))
        .with_state(test_app_state(state));
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", &pid, "alice", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/pending/{pid}/approve"))
                .method("POST")
                .header("x-agent-id", "alice")
                .header("x-ai-memory-timestamp", &ts)
                .header("x-ai-memory-signature", &sig)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    crate::config::set_active_hooks_hmac_secret(None);
    assert_eq!(status, StatusCode::FORBIDDEN);
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let err = v["error"].as_str().unwrap_or("");
    assert!(
        err.contains("already decided") || err.contains("rejected"),
        "expected already-decided message, got {err}"
    );
}

#[tokio::test]
async fn http_approve_pending_executor_records_decided_by() {
    // After a successful approve the row's decided_by is the same id
    // we passed via X-Agent-Id, not the requester. This is the
    // executor-records-approval invariant.
    // S5-C1 (2026-05-13): /approve is HMAC-gated.
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    use crate::models::GovernedAction;
    let state = test_state();
    let now_rfc = Utc::now().to_rfc3339();
    let pid = {
        let lock = state.lock().await;
        // #1796 (5-agent vote 4d3ea1c5) — HTTP approve surface enforces the
        // Human-arm gate UNCONDITIONALLY: register the distinct "executor-claude".
        db::register_agent(&lock.0, "executor-claude", "ai:generic", &[]).ok();
        db::queue_pending_action(
            &lock.0,
            GovernedAction::Store,
            "executor-ns",
            None,
            "requester-bob",
            &serde_json::json!({
                "id": Uuid::new_v4().to_string(),
                "tier": Tier::Long.as_str(),
                "namespace": "executor-ns",
                "title": "e",
                "content": "y",
                "tags": [], "priority": 5, "confidence": 1.0,
                "source": "api",
                "access_count": 0,
                "created_at": now_rfc,
                "updated_at": now_rfc,
                "metadata": {}
            }),
        )
        .unwrap()
    };
    let app = Router::new()
        .route("/api/v1/pending/{id}/approve", axum_post(approve_pending))
        .with_state(test_app_state(state.clone()));
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", &pid, "executor-claude", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/pending/{pid}/approve"))
                .method("POST")
                .header("x-agent-id", "executor-claude")
                .header("x-ai-memory-timestamp", &ts)
                .header("x-ai-memory-signature", &sig)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    crate::config::set_active_hooks_hmac_secret(None);
    assert_eq!(resp.status(), StatusCode::OK);
    let lock = state.lock().await;
    let pa = db::get_pending_action(&lock.0, &pid).unwrap().unwrap();
    assert_eq!(pa.requested_by, "requester-bob");
    assert_eq!(pa.decided_by.as_deref(), Some("executor-claude"));
    assert_eq!(pa.status, "approved");
}

#[tokio::test]
async fn http_approve_pending_returns_memory_id_for_store_payload() {
    // happy-path Store: the response carries a memory_id and that
    // memory is queryable via db::get.
    use crate::models::GovernedAction;
    let state = test_state();
    let now_rfc = Utc::now().to_rfc3339();
    let pid = {
        let lock = state.lock().await;
        // #1796 (5-agent vote 4d3ea1c5) — HTTP approve surface enforces the
        // Human-arm gate UNCONDITIONALLY (no self-approval; registered approver).
        // Requester "alice" queues; a distinct registered "approver-store" decides.
        db::register_agent(&lock.0, "approver-store", "ai:generic", &[]).ok();
        db::queue_pending_action(
            &lock.0,
            GovernedAction::Store,
            "executed-write",
            None,
            "alice",
            &serde_json::json!({
                "id": Uuid::new_v4().to_string(),
                "tier": Tier::Long.as_str(),
                "namespace": "executed-write",
                "title": "executed-mem",
                "content": "this exists after approval",
                "tags": [], "priority": 5, "confidence": 1.0,
                "source": "api",
                "access_count": 0,
                "created_at": now_rfc,
                "updated_at": now_rfc,
                "metadata": {}
            }),
        )
        .unwrap()
    };
    let app = Router::new()
        .route("/api/v1/pending/{id}/approve", axum_post(approve_pending))
        .with_state(test_app_state(state.clone()));
    // S5-C1 (2026-05-13): /approve is HMAC-gated.
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", &pid, "approver-store", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/pending/{pid}/approve"))
                .method("POST")
                .header("x-agent-id", "approver-store")
                .header("x-ai-memory-timestamp", &ts)
                .header("x-ai-memory-signature", &sig)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    crate::config::set_active_hooks_hmac_secret(None);
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let mem_id = v["memory_id"].as_str().expect("memory_id present");
    let lock = state.lock().await;
    let mem = db::get(&lock.0, mem_id).unwrap().expect("memory exists");
    assert_eq!(mem.title, "executed-mem");
    assert_eq!(mem.namespace, "executed-write");
}

// ---- reject_pending (POST /api/v1/pending/{id}/reject) -----------------

#[tokio::test]
async fn http_reject_pending_happy_path_marks_rejected_no_execution() {
    // Reject path: row goes to status='rejected', decided_by stamped,
    // and NO underlying memory is created.
    // S5-C1 (2026-05-13): /reject is HMAC-gated.
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    use crate::models::GovernedAction;
    let state = test_state();
    let pid = {
        let lock = state.lock().await;
        // v1.0.0 #3448 — the HTTP reject surface now enforces the SAME approver
        // eligibility approve does (`ApproveSurface::Http`, unconditional), so
        // the decider must be a REGISTERED agent distinct from the requester.
        // Mirrors `http_approve_pending_happy_path_executes_store` (#1796).
        db::register_agent(&lock.0, "rejector-alice", "ai:generic", &[]).ok();
        db::queue_pending_action(
            &lock.0,
            GovernedAction::Store,
            "reject-ns",
            None,
            "alice",
            &serde_json::json!({
                "tier": Tier::Long.as_str(),
                "namespace": "reject-ns",
                "title": "blocked",
                "content": "must not be created",
                "tags": [], "priority": 5, "confidence": 1.0,
                "source": "api", "metadata": {}
            }),
        )
        .unwrap()
    };
    let app = Router::new()
        .route("/api/v1/pending/{id}/reject", axum_post(reject_pending))
        .with_state(test_app_state(state.clone()));
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", &pid, "rejector-alice", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/pending/{pid}/reject"))
                .method("POST")
                .header("x-agent-id", "rejector-alice")
                .header("x-ai-memory-timestamp", &ts)
                .header("x-ai-memory-signature", &sig)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    crate::config::set_active_hooks_hmac_secret(None);
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["rejected"], true);
    assert_eq!(v["decided_by"], "rejector-alice");
    let lock = state.lock().await;
    let pa = db::get_pending_action(&lock.0, &pid).unwrap().unwrap();
    assert_eq!(pa.status, "rejected");
    // Confirm no memory landed in `reject-ns`.
    let rows = db::list(
        &lock.0,
        Some("reject-ns"),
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
    assert!(
        rows.is_empty(),
        "rejection must not execute the queued payload"
    );
}

/// v1.0.0 #3448 DENIED — the REQUESTER may not veto their own queued action
/// on the HTTP surface. Pre-#3448 `reject_pending` called the raw structural
/// `decide_pending_action(.., false, ..)`, which asks nothing about who is
/// deciding, while `approve_pending` refuses exactly this caller (#1796).
#[tokio::test]
async fn http_reject_pending_refuses_requester_self_veto_3448() {
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    use crate::models::GovernedAction;
    let state = test_state();
    let pid = {
        let lock = state.lock().await;
        // Registered, so the ONLY thing standing between this caller and the
        // veto is the separation-of-duties rule.
        db::register_agent(&lock.0, "self-vetoer-3448", "ai:generic", &[]).ok();
        db::queue_pending_action(
            &lock.0,
            GovernedAction::Store,
            "reject-self-3448",
            None,
            "self-vetoer-3448",
            &serde_json::json!({
                "tier": Tier::Long.as_str(),
                "namespace": "reject-self-3448",
                "title": "own request",
                "content": "x",
                "tags": [], "priority": 5, "confidence": 1.0,
                "source": "api", "metadata": {}
            }),
        )
        .unwrap()
    };
    let app = Router::new()
        .route("/api/v1/pending/{id}/reject", axum_post(reject_pending))
        .with_state(test_app_state(state.clone()));
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", &pid, "self-vetoer-3448", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/pending/{pid}/reject"))
                .method("POST")
                .header("x-agent-id", "self-vetoer-3448")
                .header("x-ai-memory-timestamp", &ts)
                .header("x-ai-memory-signature", &sig)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    crate::config::set_active_hooks_hmac_secret(None);
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the requester must not be able to veto their own action"
    );
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let err = v["error"].as_str().unwrap_or_default();
    assert!(err.contains("reject refused"), "body={v}");
    assert!(
        err.contains(crate::errors::msg::SELF_APPROVAL_REFUSED),
        "the refusal must carry the shared separation-of-duties reason, body={v}"
    );
    // The refusal is INERT: the row is untouched.
    let lock = state.lock().await;
    let pa = db::get_pending_action(&lock.0, &pid).unwrap().unwrap();
    assert_eq!(pa.status, "pending", "a refused veto must not decide");
    assert!(pa.decided_by.is_none(), "no decider may be recorded");
}

/// v1.0.0 #3448 DENIED — an UNREGISTERED non-requester may not veto. This is
/// the cross-tenant sabotage shape: pre-fix any `X-Agent-Id` string with a
/// valid HMAC could kill any tenant's queue entry.
#[tokio::test]
async fn http_reject_pending_refuses_unregistered_approver_3448() {
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    use crate::models::GovernedAction;
    let state = test_state();
    let pid = {
        let lock = state.lock().await;
        db::queue_pending_action(
            &lock.0,
            GovernedAction::Store,
            "reject-unreg-3448",
            None,
            "requester-3448",
            &serde_json::json!({
                "tier": Tier::Long.as_str(),
                "namespace": "reject-unreg-3448",
                "title": "victim request",
                "content": "x",
                "tags": [], "priority": 5, "confidence": 1.0,
                "source": "api", "metadata": {}
            }),
        )
        .unwrap()
    };
    let app = Router::new()
        .route("/api/v1/pending/{id}/reject", axum_post(reject_pending))
        .with_state(test_app_state(state.clone()));
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", &pid, "mallory-3448", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/pending/{pid}/reject"))
                .method("POST")
                // Never registered by the operator.
                .header("x-agent-id", "mallory-3448")
                .header("x-ai-memory-timestamp", &ts)
                .header("x-ai-memory-signature", &sig)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    crate::config::set_active_hooks_hmac_secret(None);
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "an unregistered agent must not be able to veto another tenant's action"
    );
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        v["error"]
            .as_str()
            .unwrap_or_default()
            .contains("is not a registered agent"),
        "body={v}"
    );
    let lock = state.lock().await;
    let pa = db::get_pending_action(&lock.0, &pid).unwrap().unwrap();
    assert_eq!(pa.status, "pending", "a refused veto must not decide");
    assert!(pa.decided_by.is_none(), "no decider may be recorded");
}

#[tokio::test]
async fn http_reject_pending_already_rejected_returns_404() {
    // Once decided, decide_pending_action returns false; the handler
    // surfaces this as 404 ("not found or already decided").
    // S5-C1 (2026-05-13): /reject is HMAC-gated.
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    use crate::models::GovernedAction;
    let state = test_state();
    let pid = {
        let lock = state.lock().await;
        let id = db::queue_pending_action(
            &lock.0,
            GovernedAction::Store,
            "double-reject",
            None,
            "alice",
            &serde_json::json!({
                "tier": Tier::Long.as_str(),
                "namespace": "double-reject",
                "title": "x",
                "content": "x",
                "tags": [], "priority": 5, "confidence": 1.0,
                "source": "api", "metadata": {}
            }),
        )
        .unwrap();
        db::decide_pending_action(&lock.0, &id, false, "alice").unwrap();
        id
    };
    let app = Router::new()
        .route("/api/v1/pending/{id}/reject", axum_post(reject_pending))
        .with_state(test_app_state(state));
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", &pid, "alice", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/pending/{pid}/reject"))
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
async fn http_reject_pending_invalid_id_format_400() {
    // validate_id flags ids containing control chars; %01 hits that
    // arm and returns 400 before any DB lookup.
    // S5-C1 (2026-05-13): /reject is HMAC-gated.
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/pending/{id}/reject", axum_post(reject_pending))
        .with_state(test_app_state(state));
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", "bad\x01id", "alice", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/pending/bad%01id/reject")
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
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- consolidate_memories (POST /api/v1/consolidate) -------------------

#[tokio::test]
async fn http_consolidate_two_into_one_happy_path() {
    // Insert two memories, consolidate them, expect 201 with a new
    // memory id and the originals removed.
    let state = test_state();
    let now = Utc::now().to_rfc3339();
    let (id_a, id_b) = {
        let lock = state.lock().await;
        let mk = |title: &str| Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "merge-ns".into(),
            title: title.into(),
            content: format!("body for {title}"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now.clone(),
            last_accessed_at: None,
            expires_at: None,
            // #3380: the successful consolidator must own each source.
            metadata: serde_json::json!({"agent_id": "consolidator"}),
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
        let a = db::insert(&lock.0, &mk("draft-a")).unwrap();
        let b = db::insert(&lock.0, &mk("draft-b")).unwrap();
        (a, b)
    };
    let app = Router::new()
        .route("/api/v1/consolidate", axum_post(consolidate_memories))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "ids": [id_a, id_b],
        "title": "merged-result",
        "summary": "a merge of two drafts",
        "namespace": "merge-ns",
        "tier": Tier::Long.as_str()
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/consolidate")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "consolidator")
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
    assert_eq!(v["consolidated"], 2);
    let new_id = v["id"].as_str().unwrap();
    let lock = state.lock().await;
    let merged = db::get(&lock.0, new_id).unwrap().unwrap();
    assert_eq!(merged.title, "merged-result");
    assert_eq!(merged.namespace, "merge-ns");
    // Originals removed.
    assert!(db::get(&lock.0, &id_a).unwrap().is_none());
    assert!(db::get(&lock.0, &id_b).unwrap().is_none());
}

#[tokio::test]
async fn http_consolidate_fans_out_to_peer_1552() {
    crate::governance::wire_check::ensure_installed_for_test();
    // #1552 — the consolidate write path must broadcast the merged memory +
    // source deletions to the federation quorum (shared `consolidate_fanout`
    // helper, exercised here through the sqlite branch). With W=2 and one
    // Ack-ing peer the quorum is met → 201, and the peer's `/sync/push` must
    // have received at least one fanout POST.
    use std::sync::atomic::Ordering;
    let state = test_state();
    let now = Utc::now().to_rfc3339();
    let (id_a, id_b) = {
        let lock = state.lock().await;
        let mk = |title: &str| Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "merge-fed-ns".into(),
            title: title.into(),
            content: format!("body for {title}"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now.clone(),
            last_accessed_at: None,
            expires_at: None,
            // #3380: the successful consolidator must own each source.
            metadata: serde_json::json!({"agent_id": "consolidator"}),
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
        let a = db::insert(&lock.0, &mk("fed-draft-a")).unwrap();
        let b = db::insert(&lock.0, &mk("fed-draft-b")).unwrap();
        (a, b)
    };
    let (peer_url, count) = h8d_spawn_mock_peer(H8dPeerBehaviour::Ack).await;
    let app_state = h8d_app_state_with_fed(state.clone(), vec![peer_url], 2, 1500);
    let app = Router::new()
        .route("/api/v1/consolidate", axum_post(consolidate_memories))
        .with_state(app_state);
    let body = serde_json::json!({
        "ids": [id_a, id_b],
        "title": "fed-merged-result",
        "summary": "a merge of two drafts that must federate",
        "namespace": "merge-fed-ns",
        "tier": Tier::Long.as_str()
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/consolidate")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "consolidator")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert!(
        count.load(Ordering::Relaxed) >= 1,
        "consolidate must broadcast the merged memory to the federation quorum"
    );
}

#[tokio::test]
async fn http_consolidate_under_replicated_returns_created_id_2856() {
    crate::governance::wire_check::ensure_installed_for_test();
    // #2856 (federation data-integrity, 5-agent vote `4d3ea1c5`, Option A) —
    // a consolidation is a substrate-derived write the origin daemon cannot
    // sign as the tenant consolidator, so a strict-write-sig peer refuses it
    // (returns 2xx but `skipped:1`) and the W=2 quorum MISSES. The origin must
    // then fail LOUD, NOT return a success-shaped 2xx that hides what diverged:
    // the `202` under-replication body MUST carry the created memory `id` (+
    // `quorum_met:false` / `durability:"local"`) so the caller can DISCOVER +
    // reconcile the local-only row. Pre-#2856 the bare under-replication body
    // omitted the `id` — the North-Star "success-shaped while silently
    // diverging" defect. The local write stays durable (202, not 5xx: W3/G12).
    use std::sync::atomic::Ordering;
    let state = test_state();
    let now = Utc::now().to_rfc3339();
    let (id_a, id_b) = {
        let lock = state.lock().await;
        let mk = |title: &str| Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "merge-fed-skip-ns".into(),
            title: title.into(),
            content: format!("body for {title}"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now.clone(),
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({"agent_id": "consolidator"}),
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
        let a = db::insert(&lock.0, &mk("fed-skip-draft-a")).unwrap();
        let b = db::insert(&lock.0, &mk("fed-skip-draft-b")).unwrap();
        (a, b)
    };
    // The peer returns 2xx but SKIPS the item (the strict-write-sig refusal) →
    // NON-ack → W=2 quorum miss.
    let (peer_url, count) = h8d_spawn_mock_peer(H8dPeerBehaviour::Skip).await;
    let app_state = h8d_app_state_with_fed(state.clone(), vec![peer_url], 2, 1500);
    let app = Router::new()
        .route("/api/v1/consolidate", axum_post(consolidate_memories))
        .with_state(app_state);
    let body = serde_json::json!({
        "ids": [id_a, id_b],
        "title": "fed-skip-merged-result",
        "summary": "a merge that a strict peer refuses to replicate",
        "namespace": "merge-fed-skip-ns",
        "tier": Tier::Long.as_str()
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/consolidate")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "consolidator")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    // Durable-but-under-replicated: 202, never a 5xx (W3/G12), never a bare
    // success that hides the divergence.
    assert_eq!(
        resp.status(),
        StatusCode::ACCEPTED,
        "a refused-by-peer consolidation must surface as 202 under-replicated"
    );
    assert!(
        count.load(Ordering::Relaxed) >= 1,
        "consolidate must have attempted the fanout to the refusing peer"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    // North-Star: the response is LOUD (quorum not met) AND RECONCILABLE (the
    // created id is returned so the caller can find the local-only row).
    assert_eq!(v["quorum_met"], serde_json::json!(false), "body={v}");
    assert_eq!(v["durability"], serde_json::json!("local"), "body={v}");
    let created_id = v["id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            panic!("consolidate 202 must return the created memory id (#2856); body={v}")
        });
    // The returned id must resolve to the durably-committed local row.
    {
        let lock = state.lock().await;
        let got = db::get(&lock.0, created_id).unwrap();
        assert!(
            got.is_some(),
            "the returned consolidate id must be a durable local row (#2856)"
        );
    }
}

#[tokio::test]
async fn http_reflect_fans_out_to_peer_1552() {
    // #1552 — the reflect write path must broadcast the new reflection memory
    // (and its `reflects_on` edges) to the federation quorum (shared
    // `reflect_fanout` helper, exercised here through the sqlite branch).
    // Previously the reflect handler returned WITHOUT any fanout, leaving the
    // reflection to converge only via async catch-up. With W=2 and one Ack-ing
    // peer the quorum is met → 200, and the peer must have received ≥1 POST.
    use std::sync::atomic::Ordering;
    let state = test_state();
    let now = Utc::now().to_rfc3339();
    let base_id = {
        let lock = state.lock().await;
        let base = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "reflect-fed-ns".into(),
            title: "reflect-base".into(),
            content: "base observation to reflect upon".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now.clone(),
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({"agent_id": "alice"}),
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
        db::insert(&lock.0, &base).unwrap()
    };
    let (peer_url, count) = h8d_spawn_mock_peer(H8dPeerBehaviour::Ack).await;
    let app_state = h8d_app_state_with_fed(state.clone(), vec![peer_url], 2, 1500);
    let app = Router::new()
        .route("/api/v1/memory_reflect", axum_post(handle_reflect_http))
        .with_state(app_state);
    let body = serde_json::json!({
        "source_ids": [base_id],
        "title": "reflection-1",
        "content": "a reflection on the base observation",
        "namespace": "reflect-fed-ns",
        "agent_id": "alice",
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/memory_reflect")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "alice")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        count.load(Ordering::Relaxed) >= 1,
        "reflect must broadcast the reflection to the federation quorum"
    );
}

#[tokio::test]
async fn http_consolidate_single_id_400() {
    // validate_consolidate requires ≥2 ids — single-id calls are
    // rejected up front with 400.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/consolidate", axum_post(consolidate_memories))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "ids": [Uuid::new_v4().to_string()],
        "title": "lone-merge",
        "summary": "only one source",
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
async fn http_consolidate_invalid_namespace_400() {
    // Namespace with a space fails validate_namespace.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/consolidate", axum_post(consolidate_memories))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "ids": [Uuid::new_v4().to_string(), Uuid::new_v4().to_string()],
        "title": "merge",
        "summary": "x",
        "namespace": "bad ns"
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
async fn http_consolidate_invalid_agent_id_400() {
    // X-Agent-Id with a space → identity::resolve_http_agent_id error → 400.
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
                .header("x-agent-id", "bad agent id")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}
