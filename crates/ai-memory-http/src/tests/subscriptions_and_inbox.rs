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

/// `target_agent_id` containing illegal characters (spaces) is rejected
/// downstream by `validate_agent_id` inside `handle_notify`.
#[tokio::test]
async fn h8b_notify_invalid_target_agent_id_rejected() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/notify", axum_post(notify))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "target_agent_id": "bob with spaces",
        "title": "Hi",
        "payload": "hello",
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
}

/// Oversized payload ( > MAX_CONTENT_SIZE bytes) is rejected by
/// `validate::validate_content` inside `handle_notify`.
#[tokio::test]
async fn h8b_notify_oversized_payload_rejected() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/notify", axum_post(notify))
        .with_state(test_app_state(state));

    // MAX_CONTENT_SIZE is 65_536; allocate one over.
    let big = "a".repeat(65_537);
    let body = serde_json::json!({
        "target_agent_id": "bob",
        "title": "huge",
        "payload": big,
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
    // Issue #851: the notify endpoint now uses bad_request_opaque,
    // returning the constant sanitized envelope rather than the
    // upstream validate "exceeds max" template. Status-code invariant
    // preserved (BAD_REQUEST above); body asserted on the sanitized
    // constant. The raw "exceeds max" detail is still emitted via
    // tracing::warn for operator visibility.
    assert_eq!(
        v["error"].as_str().unwrap(),
        "invalid request",
        "expected sanitized envelope, got {:?}",
        v["error"],
    );
}

/// `content` is accepted as an alias for `payload` (S32 scenario uses
/// this shape). The notify completes and lands in the target's inbox.
#[tokio::test]
async fn h8b_notify_accepts_content_alias_for_payload() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/notify", axum_post(notify))
        .with_state(test_app_state(state));

    let body = serde_json::json!({
        "target_agent_id": "bob",
        "title": "alias",
        "content": "via the content field",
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
}

// ---- get_inbox (GET /api/v1/inbox) ----

/// Empty inbox returns 200 with `count: 0` and an empty `messages` array.
#[tokio::test]
async fn h8b_get_inbox_empty_returns_zero() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/inbox", axum::routing::get(get_inbox))
        .with_state(test_app_state(state));

    // #901: matching X-Agent-Id required for ?agent_id= query.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/inbox?agent_id=alice")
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
    assert_eq!(v["count"], 0);
    assert_eq!(v["messages"].as_array().unwrap().len(), 0);
}

/// After a notify, the inbox surfaces the message with `from`/`title`
/// fields populated; `read=false` indicates the recipient hasn't
/// touched it yet.
#[tokio::test]
async fn h8b_get_inbox_returns_pending_after_notify() {
    let state = test_state();

    // Seed via the notify handler so the full stack is exercised.
    let notify_app = Router::new()
        .route("/api/v1/notify", axum_post(notify))
        .with_state(test_app_state(state.clone()));
    let notify_body = serde_json::json!({
        "target_agent_id": "bob",
        "title": "ping",
        "payload": "wake up",
    });
    let resp = notify_app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/notify")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", "alice")
                .body(Body::from(serde_json::to_vec(&notify_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Now fetch bob's inbox.
    let inbox_app = Router::new()
        .route("/api/v1/inbox", axum::routing::get(get_inbox))
        .with_state(test_app_state(state));
    // #901: matching X-Agent-Id required for ?agent_id= query.
    let resp = inbox_app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/inbox?agent_id=bob")
                .header("x-agent-id", "bob")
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
    let msg = &v["messages"][0];
    // #3639 — a caller reads the SUBJECT in `title` (the unique stored form is
    // internal): this assertion is the head's, unchanged.
    assert_eq!(msg["title"], "ping");
    // `from` is the resolved sender — `handle_notify` calls
    // `identity::resolve_agent_id(None, mcp_client)` which synthesizes the
    // durable `ai:<client>@<host>` form when only `mcp_client` is set
    // (#1720 B1 — pid-free for restart-stable ownership). We accept both the
    // bare and synthesized forms.
    let from = msg["from"].as_str().unwrap();
    assert!(
        from == "alice" || from.starts_with("ai:alice@"),
        "unexpected sender: {from}",
    );
    // #3730 — no `read` field: the inbox carries no read marker.
    assert!(msg.get("read").is_none(), "got {msg}");
}

/// #3730 — `unread_only=true` narrows NOTHING: a touched row (`access_count`
/// bumped, the old "read" marker) is still listed, because a touch is not a
/// handling. Was `h8b_get_inbox_unread_only_filter_excludes_read`.
#[tokio::test]
async fn h8b_get_inbox_unread_only_still_lists_touched_rows_3730() {
    let state = test_state();
    // Seed two messages — one read, one unread — directly via db::insert.
    {
        let lock = state.lock().await;
        let now = Utc::now().to_rfc3339();
        let unread = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: "_inbox/alice".into(),
            title: "unread".into(),
            content: "u".into(),
            tags: vec!["notify".into()],
            priority: 5,
            confidence: 1.0,
            source: "notify".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now.clone(),
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({"agent_id": "bob"}),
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
        let read = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: "_inbox/alice".into(),
            title: "read".into(),
            content: "r".into(),
            tags: vec!["notify".into()],
            priority: 5,
            confidence: 1.0,
            source: "notify".into(),
            access_count: 5,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({"agent_id": "bob"}),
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
        db::insert(&lock.0, &unread).unwrap();
        db::insert(&lock.0, &read).unwrap();
    }

    let app = Router::new()
        .route("/api/v1/inbox", axum::routing::get(get_inbox))
        .with_state(test_app_state(state));
    // #901: matching X-Agent-Id required for ?agent_id= query.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/inbox?agent_id=alice&unread_only=true")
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
    assert_eq!(
        v["count"], 2,
        "both rows list: touched is not handled; got {v}"
    );
    assert_eq!(v["unread_count"], 2);
    assert_eq!(v["unread_only"], true);
}

/// `limit` query param caps the returned list. Insert 3, ask for 2.
#[tokio::test]
async fn h8b_get_inbox_limit_clamps_returned_count() {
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
                tier: Tier::Mid,
                namespace: "_inbox/alice".into(),
                title: format!("msg-{i}"),
                content: "c".into(),
                tags: vec!["notify".into()],
                priority: 5,
                confidence: 1.0,
                source: "notify".into(),
                access_count: 0,
                created_at: now.clone(),
                updated_at: now.clone(),
                last_accessed_at: None,
                expires_at: None,
                metadata: serde_json::json!({"agent_id": "carol"}),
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
        .route("/api/v1/inbox", axum::routing::get(get_inbox))
        .with_state(test_app_state(state));
    // #901: matching X-Agent-Id required for ?agent_id= query.
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/inbox?agent_id=alice&limit=2")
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
}

/// Invalid `agent_id` (illegal char) on the query string is rejected
/// upstream by `resolve_caller_agent_id`. Post-#901 the handler
/// authenticates the X-Agent-Id header FIRST; we send the same
/// invalid id in both header + query so the resolver's
/// `validate_agent_id` returns 400 before any match-check fires.
#[tokio::test]
async fn h8b_get_inbox_invalid_agent_id_rejected() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/inbox", axum::routing::get(get_inbox))
        .with_state(test_app_state(state));

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/inbox?agent_id=bad%20agent")
                .header("x-agent-id", "bad agent")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ---- session_start (POST /api/v1/session/start) ----

/// Happy path with a valid agent_id: stamps a `session_id` and echoes
/// the agent_id back.
#[tokio::test]
async fn h8b_session_start_with_valid_agent_id_echoes() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/session/start", axum_post(session_start))
        .with_state(test_app_state(state));

    let body = serde_json::json!({"agent_id": "alice"});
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
    assert_eq!(v["agent_id"], "alice");
}

/// `namespace` filter narrows the recent-context preload to that ns.
#[tokio::test]
async fn h8b_session_start_namespace_filter() {
    let state = test_state();
    // Seed two memories, one in `target-ns` and one elsewhere.
    {
        let lock = state.lock().await;
        let now = Utc::now().to_rfc3339();
        for (ns, title) in [("target-ns", "in-scope"), ("other-ns", "out")] {
            let mem = Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: Uuid::new_v4().to_string(),
                tier: Tier::Long,
                namespace: ns.into(),
                title: title.into(),
                content: "body".into(),
                tags: vec![],
                priority: 5,
                confidence: 1.0,
                source: "api".into(),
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
            db::insert(&lock.0, &mem).unwrap();
        }
    }

    let app = Router::new()
        .route("/api/v1/session/start", axum_post(session_start))
        .with_state(test_app_state(state));
    // v0.7.0 #1420 — pass agent_id=alice so the post-list visibility
    // filter admits the seeded alice-owned rows. Pre-#1420 the test
    // ran without a caller and the un-filtered db::list returned
    // everyone's rows.
    let body = serde_json::json!({"namespace": "target-ns", "limit": 5, "agent_id": "alice"});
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
    // Only the target-ns memory is in the recent set.
    let mems = v["memories"].as_array().unwrap();
    assert_eq!(mems.len(), 1);
    assert_eq!(mems[0]["title"], "in-scope");
}

/// session_start with no body fields still succeeds — agent_id is
/// optional and the handler stamps a uuid session_id regardless.
#[tokio::test]
async fn h8b_session_start_returns_session_id_without_agent() {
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
    // session_id present; uuid v4 is 36 chars long.
    let sid = v["session_id"].as_str().unwrap();
    assert_eq!(sid.len(), 36);
    // No explicit agent_id field is added when caller didn't supply one.
    assert!(v.get("agent_id").is_none() || v["agent_id"].is_null());
    assert_eq!(v["mode"], "session_start");
}

/// session_start preloads recent memories from all namespaces when no
/// `namespace` filter is supplied. Verifies the include-all branch.
#[tokio::test]
async fn h8b_session_start_preloads_recent_context() {
    let state = test_state();
    {
        let lock = state.lock().await;
        let now = Utc::now().to_rfc3339();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "global".into(),
            title: "preload-me".into(),
            content: "context".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "api".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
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
        db::insert(&lock.0, &mem).unwrap();
    }

    let app = Router::new()
        .route("/api/v1/session/start", axum_post(session_start))
        .with_state(test_app_state(state));
    // v0.7.0 #1420 — pass agent_id=alice so the post-list visibility
    // filter admits the seeded alice-owned row.
    let body = serde_json::json!({"limit": 50, "agent_id": "alice"});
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
    let mems = v["memories"].as_array().unwrap();
    assert!(
        mems.iter().any(|m| m["title"] == "preload-me"),
        "session_start must preload recent memories",
    );
}

// ========================================================================
// W8/H8c — handlers.rs gap-closing for agents/pending/consolidate.
//
// Coverage targets:
//   list_agents, register_agent, list_pending, approve_pending,
//   reject_pending, consolidate_memories, detect_contradictions,
//   get_capabilities.
//
// All tests drive the real Axum handler via `tower::ServiceExt::oneshot`
// and assert on (status, body) to hit handler arms — including the
// post-validation success paths that earlier W7 tests skipped.
// ========================================================================

// ---- list_agents (GET /api/v1/agents) ----------------------------------

#[tokio::test]
async fn http_list_agents_empty_returns_zero_count() {
    // Empty `_agents` namespace: count=0, agents=[].
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/agents", axum_get(list_agents))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/agents")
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
    assert_eq!(v["agents"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn http_list_agents_returns_registered_rows() {
    // Pre-register two agents directly via db::register_agent and
    // confirm both surface through the list handler.
    let state = test_state();
    {
        let lock = state.lock().await;
        db::register_agent(&lock.0, "alice", "human", &["read".into(), "write".into()]).unwrap();
        db::register_agent(&lock.0, "bob", "ai:claude-opus-4.7", &["recall".into()]).unwrap();
    }
    let app = Router::new()
        .route("/api/v1/agents", axum_get(list_agents))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/agents")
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
    let agents = v["agents"].as_array().unwrap();
    let ids: Vec<&str> = agents
        .iter()
        .filter_map(|a| a["agent_id"].as_str())
        .collect();
    assert!(ids.contains(&"alice"));
    assert!(ids.contains(&"bob"));
}

#[tokio::test]
async fn http_list_agents_includes_types_and_capabilities() {
    // The serialized agent rows must surface agent_type AND the
    // capability list back to the caller — not just agent_id.
    let state = test_state();
    {
        let lock = state.lock().await;
        db::register_agent(
            &lock.0,
            "alpha",
            "ai:claude-opus-4.7",
            &["read".into(), "store".into(), "recall".into()],
        )
        .unwrap();
    }
    let app = Router::new()
        .route("/api/v1/agents", axum_get(list_agents))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/agents")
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
    let agents = v["agents"].as_array().unwrap();
    assert_eq!(agents.len(), 1);
    let a = &agents[0];
    assert_eq!(a["agent_id"], "alpha");
    assert_eq!(a["agent_type"], "ai:claude-opus-4.7");
    let caps = a["capabilities"].as_array().unwrap();
    assert_eq!(caps.len(), 3);
    let cap_strs: Vec<&str> = caps.iter().filter_map(|c| c.as_str()).collect();
    assert!(cap_strs.contains(&"read"));
    assert!(cap_strs.contains(&"store"));
    assert!(cap_strs.contains(&"recall"));
}

// ---- register_agent (POST /api/v1/agents) ------------------------------

#[tokio::test]
async fn http_register_agent_happy_path_returns_created() {
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/agents", axum_post(register_agent))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "agent_id": "alice",
        "agent_type": "human",
        "capabilities": ["read", "write"]
    });
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/agents")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                // #3398 — the route binds the registered principal to the
                // authenticated caller, so the happy path is a SELF-register.
                // Without the header the caller resolves to a synthesized
                // `anonymous:req-…` id, which is a cross-register of `alice`
                // and is now refused.
                .header(crate::HEADER_AGENT_ID, "alice")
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
    assert_eq!(v["registered"], true);
    assert_eq!(v["agent_id"], "alice");
    assert_eq!(v["agent_type"], "human");
    // Row landed in `_agents` namespace.
    let lock = state.lock().await;
    let agents = db::list_agents(&lock.0).unwrap();
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0].agent_id, "alice");
}

#[tokio::test]
async fn http_register_agent_missing_agent_type_400() {
    // Missing `agent_type` on the JSON body — Axum's Json extractor
    // rejects with 4xx (422 from serde-error wrapping).
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/agents", axum_post(register_agent))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "agent_id": "alice"
        // no agent_type, no capabilities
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
    assert!(
        resp.status().is_client_error(),
        "expected 4xx for missing agent_type, got {}",
        resp.status()
    );
}

#[tokio::test]
async fn http_register_agent_invalid_agent_id_with_space_400() {
    // validate_agent_id rejects spaces.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/agents", axum_post(register_agent))
        .with_state(test_app_state(state));
    let body = serde_json::json!({
        "agent_id": "bad agent",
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
async fn http_register_agent_duplicate_register_idempotent_preserves_registered_at() {
    // Re-registering the same agent_id is allowed (UPSERT-style on
    // (namespace, title)). Both calls return 201; registered_at is
    // preserved across the second call (db::register_agent reads it back).
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/agents", axum_post(register_agent))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "agent_id": "twice",
        "agent_type": "human",
        "capabilities": ["read"]
    });
    let r1 = app
        .clone()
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
    assert_eq!(r1.status(), StatusCode::CREATED);
    let r2 = app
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
    assert_eq!(r2.status(), StatusCode::CREATED);
    // Only one row for this agent_id (LWW on title=agent:twice).
    let lock = state.lock().await;
    let agents = db::list_agents(&lock.0).unwrap();
    let twice: Vec<_> = agents.iter().filter(|a| a.agent_id == "twice").collect();
    assert_eq!(
        twice.len(),
        1,
        "duplicate register must collapse to one row"
    );
}

#[tokio::test]
async fn http_register_agent_capabilities_array_preserved() {
    // The full `capabilities` array round-trips through register +
    // list. Specifically: order-insensitive coverage of all members.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/agents", axum_post(register_agent))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({
        "agent_id": "capper",
        "agent_type": "ai:claude-opus-4.7",
        "capabilities": ["search", "store", "recall", "consolidate"]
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
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let echoed = v["capabilities"].as_array().unwrap();
    assert_eq!(echoed.len(), 4);
    // And persisted shape matches.
    let lock = state.lock().await;
    let agents = db::list_agents(&lock.0).unwrap();
    let me = agents.iter().find(|a| a.agent_id == "capper").unwrap();
    assert_eq!(me.capabilities.len(), 4);
    assert!(me.capabilities.contains(&"search".to_string()));
    assert!(me.capabilities.contains(&"store".to_string()));
    assert!(me.capabilities.contains(&"recall".to_string()));
    assert!(me.capabilities.contains(&"consolidate".to_string()));
}

// ---- list_pending (GET /api/v1/pending) --------------------------------

#[tokio::test]
async fn http_list_pending_with_pending_actions_returns_them() {
    // Queue two pending actions and confirm both surface.
    // #958 (security-medium, 2026-05-20) — `/api/v1/pending` is now
    // caller-gated. To exercise the legacy cross-requester listing
    // semantic this test was written for, route through
    // `test_app_state_with_admin("ops:admin")` + the matching
    // `X-Agent-Id` header so the admin allowlist bypass admits the
    // cross-tenant view. The non-admin filter contract is covered by
    // `tests/list_pending_owner_gate_958.rs`.
    use crate::models::GovernedAction;
    let state = test_state();
    {
        let lock = state.lock().await;
        db::queue_pending_action(
            &lock.0,
            GovernedAction::Store,
            "ns-a",
            None,
            "alice",
            &serde_json::json!({"title": "first", "content": "c1"}),
        )
        .unwrap();
        db::queue_pending_action(
            &lock.0,
            GovernedAction::Store,
            "ns-b",
            None,
            "bob",
            &serde_json::json!({"title": "second", "content": "c2"}),
        )
        .unwrap();
    }
    let app = Router::new()
        .route("/api/v1/pending", axum_get(list_pending))
        .with_state(test_app_state_with_admin(state.clone(), "ops:admin"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/pending")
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
    assert_eq!(v["count"], 2);
    assert_eq!(v["pending"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn http_list_pending_filters_by_status_pending() {
    // #958 — list_pending caller-gated. Route through the admin
    // bypass + `X-Agent-Id: ops:admin` so the status filter under
    // test (status=pending) is exercised on the unfiltered queue.
    // Caller-scoped filtering is covered by
    // `tests/list_pending_owner_gate_958.rs`.
    use crate::models::GovernedAction;
    let state = test_state();
    let kept_id = {
        let lock = state.lock().await;
        // One pending action that stays pending.
        let id = db::queue_pending_action(
            &lock.0,
            GovernedAction::Store,
            "ns-keep",
            None,
            "alice",
            &serde_json::json!({"title": "stay", "content": "x"}),
        )
        .unwrap();
        // One that we mark rejected.
        let other = db::queue_pending_action(
            &lock.0,
            GovernedAction::Store,
            "ns-reject",
            None,
            "alice",
            &serde_json::json!({"title": "out", "content": "x"}),
        )
        .unwrap();
        db::decide_pending_action(&lock.0, &other, false, "alice").unwrap();
        id
    };
    let app = Router::new()
        .route("/api/v1/pending", axum_get(list_pending))
        .with_state(test_app_state_with_admin(state.clone(), "ops:admin"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/pending?status=pending")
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
    let items = v["pending"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], kept_id);
    assert_eq!(items[0]["status"], "pending");
}

#[tokio::test]
async fn http_list_pending_filters_by_status_rejected() {
    // #958 — list_pending caller-gated. Admin bypass + matching
    // header so the `status=rejected` query path is exercised on
    // the unfiltered queue.
    use crate::models::GovernedAction;
    let state = test_state();
    {
        let lock = state.lock().await;
        let id = db::queue_pending_action(
            &lock.0,
            GovernedAction::Store,
            "ns-r",
            None,
            "alice",
            &serde_json::json!({"title": "rejected", "content": "x"}),
        )
        .unwrap();
        db::decide_pending_action(&lock.0, &id, false, "alice").unwrap();
        // Pending one to verify it doesn't leak through.
        db::queue_pending_action(
            &lock.0,
            GovernedAction::Store,
            "ns-p",
            None,
            "alice",
            &serde_json::json!({"title": "pending", "content": "x"}),
        )
        .unwrap();
    }
    let app = Router::new()
        .route("/api/v1/pending", axum_get(list_pending))
        .with_state(test_app_state_with_admin(state.clone(), "ops:admin"));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/pending?status=rejected&limit=10")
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
    let items = v["pending"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["status"], "rejected");
}

#[tokio::test]
async fn http_list_pending_limit_clamped_to_1000() {
    // Pass a deliberately-large limit; handler clamps to 1000 but
    // still returns 200 (we just verify the ceiling path executes).
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/pending", axum_get(list_pending))
        .with_state(test_app_state(state.clone()));
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/pending?limit=99999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// ---- approve_pending (POST /api/v1/pending/{id}/approve) ---------------

#[tokio::test]
async fn http_approve_pending_happy_path_executes_store() {
    // Queue a Store payload, approve it, expect 200 + executed=true +
    // a memory_id we can fetch back.
    // S5-C1 (2026-05-13): /approve is now HMAC-gated.
    let _g = APPROVE_HMAC_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::config::set_active_hooks_hmac_secret(Some("a1-test-secret".to_string()));
    use crate::models::GovernedAction;
    let state = test_state();
    let now_rfc = Utc::now().to_rfc3339();
    let pending_id = {
        let lock = state.lock().await;
        // #1796 (5-agent vote 4d3ea1c5) — HTTP approve surface enforces the
        // Human-arm gate UNCONDITIONALLY: register the distinct "approver-alice".
        db::register_agent(&lock.0, "approver-alice", "ai:generic", &[]).ok();
        db::queue_pending_action(
            &lock.0,
            GovernedAction::Store,
            "approve-ns",
            None,
            "alice",
            &serde_json::json!({
                "id": Uuid::new_v4().to_string(),
                "tier": Tier::Long.as_str(),
                "namespace": "approve-ns",
                "title": "approved-store",
                "content": "executed via approval",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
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
    let (ts, sig) = sign_approve_body("a1-test-secret", "POST", &pending_id, "approver-alice", b"");
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/pending/{pending_id}/approve"))
                .method("POST")
                .header("x-agent-id", "approver-alice")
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
    assert_eq!(v["approved"], true);
    assert_eq!(v["executed"], true);
    assert_eq!(v["decided_by"], "approver-alice");
    // Status is now 'approved' in the row.
    let lock = state.lock().await;
    let pa = db::get_pending_action(&lock.0, &pending_id)
        .unwrap()
        .unwrap();
    assert_eq!(pa.status, "approved");
    assert_eq!(pa.decided_by.as_deref(), Some("approver-alice"));
}
