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
async fn store_and_retrieve_via_state() {
    let state = test_state();
    let lock = state.lock().await;
    let now = Utc::now();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "test".into(),
        title: "Handler test".into(),
        content: "Testing handlers.".into(),
        tags: vec!["test".into()],
        priority: 7,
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
    let id = db::insert(&lock.0, &mem).unwrap();
    let got = db::get(&lock.0, &id).unwrap().unwrap();
    assert_eq!(got.title, "Handler test");
}

#[tokio::test]
async fn recall_via_state() {
    let state = test_state();
    let lock = state.lock().await;
    let now = Utc::now();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "test".into(),
        title: "Recall handler test".into(),
        content: "Content for recall.".into(),
        tags: vec![],
        priority: 8,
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
    db::insert(&lock.0, &mem).unwrap();
    let (results, _outcome) = db::recall(
        &lock.0,
        "recall handler",
        Some("test"),
        10,
        None,
        None,
        None,
        crate::models::SHORT_TTL_EXTEND_SECS,
        crate::models::MID_TTL_EXTEND_SECS,
        None,
        None,
        false,
        None,
        None, // #1720 caller
        None, // #1834 valid_at
    )
    .unwrap();
    assert!(!results.is_empty());
    assert!(results[0].1 > 0.0); // has score
}

#[tokio::test]
async fn stats_via_state() {
    let state = test_state();
    let lock = state.lock().await;
    let path = std::path::Path::new(":memory:");
    let s = db::stats(&lock.0, path).unwrap();
    assert_eq!(s.total, 0);
}

#[tokio::test]
async fn bulk_size_limit() {
    assert_eq!(MAX_BULK_SIZE, 1000);
}

#[tokio::test]
async fn list_empty_namespace() {
    let state = test_state();
    let lock = state.lock().await;
    let results = db::list(
        &lock.0,
        Some("nonexistent"),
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
    assert!(results.is_empty());
}

#[tokio::test]
async fn create_and_update_with_metadata() {
    let state = test_state();
    let lock = state.lock().await;
    let now = Utc::now();

    // Create with metadata
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "test".into(),
        title: "HTTP metadata test".into(),
        content: "Testing metadata through handler layer.".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "api".into(),
        access_count: 0,
        created_at: now.to_rfc3339(),
        updated_at: now.to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({"http_test": true, "version": 1}),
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
    let id = db::insert(&lock.0, &mem).unwrap();

    // Verify metadata persisted
    let got = db::get(&lock.0, &id).unwrap().unwrap();
    assert_eq!(got.metadata["http_test"], true);
    assert_eq!(got.metadata["version"], 1);

    // Update metadata via db::update (same path as update_memory handler)
    let new_meta = serde_json::json!({"http_test": true, "version": 2, "updated_by": "handler"});
    let (found, _) = db::update(
        &lock.0,
        &id,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&new_meta),
    )
    .unwrap();
    assert!(found);

    // Verify updated metadata
    let got = db::get(&lock.0, &id).unwrap().unwrap();
    assert_eq!(got.metadata["version"], 2);
    assert_eq!(got.metadata["updated_by"], "handler");
}

// --- AppState wiring tests (issue #219) ---

#[tokio::test]
async fn http_create_memory_uses_appstate_and_persists() {
    // Issue #219 regression — HTTP write path must reach `create_memory`
    // via `State<AppState>` and return 201 CREATED. Previously the daemon
    // held only `Db` and had no path to the embedder/vector index.
    let state = test_state();
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state.clone()));

    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "http-embed-test",
        "title": "Semantic-ready via HTTP",
        "content": "HTTP-authored memories must now participate in semantic recall.",
        "tags": ["issue-219"],
        "priority": 7,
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
                .header("x-agent-id", "alice")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // And the row is present in the DB.
    let lock = state.lock().await;
    let rows = db::list(
        &lock.0,
        Some("http-embed-test"),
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
    assert!(!rows.is_empty(), "HTTP-authored memory must be persisted");
    assert_eq!(rows[0].title, "Semantic-ready via HTTP");
}

/// v0.7.0 L5 (field renamed under #2587) — `create_memory` must remain a
/// success path when no LLM is wired on `AppState`. Auto-tag is a soft
/// hook: a daemon running the keyword/semantic tier (no `llm_model` in
/// `TierConfig`) or a smart/autonomous tier with Ollama down
/// (`llm = Arc::new(None)`) MUST still return 201 CREATED, must not
/// insert any `auto_tagging` field in the response, and must round-trip
/// operator-supplied tags untouched.
#[tokio::test]
async fn http_create_memory_succeeds_when_llm_is_absent_l5() {
    let state = test_state();
    // `test_app_state` populates `llm: Arc::new(None)`, `autonomous_hooks:
    // false`, and uses the keyword tier (no `llm_model`) — every gate in
    // `auto_tag_eligible` short-circuits to `false` so the store is a
    // no-op for the LLM path (and no job is ever enqueued).
    let app = Router::new()
        .route("/api/v1/memories", axum_post(create_memory))
        .with_state(test_app_state(state.clone()));

    let body = serde_json::json!({
        "tier": Tier::Long.as_str(),
        "namespace": "l5-no-llm",
        "title": "L5 soft-hook absence",
        "content": "Auto-tag must remain a soft hook when no LLM is wired; \
                    the store must still succeed and the operator's tags \
                    must round-trip unchanged through the response.",
        "tags": ["op-tag-a", "op-tag-b"],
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
                .header("x-agent-id", "alice")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "L5: store must succeed even when no LLM client is wired"
    );

    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        payload.get("auto_tagging").is_none(),
        "L5: auto_tagging must be absent in the response when no LLM ran (got {payload})"
    );

    let lock = state.lock().await;
    let rows = db::list(
        &lock.0,
        Some("l5-no-llm"),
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
    assert_eq!(rows.len(), 1, "L5: row must be persisted");
    assert_eq!(
        rows[0].tags,
        vec!["op-tag-a".to_string(), "op-tag-b".to_string()],
        "L5: operator tags must round-trip unchanged when LLM hook was a no-op"
    );
}

/// #2587 (was v0.7.0 L5 `maybe_auto_tag` gate matrix) — `auto_tag_eligible`
/// gate matrix. Asserts each short-circuit condition returns `false`
/// without ever touching the (absent) LLM client, mirroring MCP's
/// skip-reason ladder at `crate::mcp::handle_store` (admin-allowlist
/// ladder). `auto_tag_eligible` is a pure sync function (no `.await` —
/// the #2587 fix moved the LLM call itself off this gate entirely).
#[test]
fn auto_tag_eligible_gate_matrix_l5() {
    let state = test_state();
    let mut app = test_app_state(state);

    // 0. (#2587) `autonomous_hooks=false` (the `test_app_state` default)
    //    → skip, even with otherwise-fully-permissive args. This is the
    //    defect #2587 fixed: pre-#2587 this gate did not exist, so an
    //    untagged write fired the LLM call regardless of
    //    AI_MEMORY_AUTONOMOUS_HOOKS.
    assert!(
        !crate::handlers::http::auto_tag_eligible(&app, &[], &"x".repeat(200), "ns"),
        "#2587: autonomous_hooks=false must skip auto_tag"
    );

    // The remaining cases flip `autonomous_hooks=true` so each of the
    // OTHER gates is exercised independently (test_app_state's Keyword
    // tier has no llm_model either way, so case 4 below is reached last
    // regardless — case 1-3 fail earlier via short-circuit `&&`).
    app.autonomous_hooks = true;

    // 1. Operator supplied tags → skip.
    assert!(
        !crate::handlers::http::auto_tag_eligible(
            &app,
            &["op".to_string()],
            &"x".repeat(200),
            "ns"
        ),
        "L5: operator-supplied tags must skip auto_tag"
    );

    // 2. Content below AUTO_TAG_MIN_CONTENT_LEN → skip.
    assert!(
        !crate::handlers::http::auto_tag_eligible(&app, &[], "short", "ns"),
        "L5: short content must skip auto_tag"
    );

    // 3. Internal namespace → skip.
    assert!(
        !crate::handlers::http::auto_tag_eligible(&app, &[], &"x".repeat(200), "_internal"),
        "L5: internal namespace must skip auto_tag"
    );

    // 4. Keyword-tier AppState has `llm_model.is_none()` → skip even
    //    when autonomous_hooks + content + tags + namespace are all
    //    permissive.
    assert!(
        !crate::handlers::http::auto_tag_eligible(&app, &[], &"x".repeat(200), "ns"),
        "L5: tier with no llm_model must skip auto_tag"
    );
}

#[tokio::test]
async fn http_update_memory_uses_appstate() {
    // Issue #219 — update path must also route via `AppState` so the
    // embedder and vector index are reachable for content-change refresh.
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
            namespace: "http-embed-test".into(),
            title: "Before update".into(),
            content: "Original content.".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.to_rfc3339(),
            updated_at: now.to_rfc3339(),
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
        .route("/api/v1/memories/{id}", axum::routing::put(update_memory))
        .with_state(test_app_state(state.clone()));

    let patch = serde_json::json!({"content": "Updated content for semantic refresh."});
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/api/v1/memories/{id}"))
                .method("PUT")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .body(Body::from(serde_json::to_vec(&patch).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn http_update_memory_enforces_lifecycle_transition_1726() {
    // #1726 — PUT /api/v1/memories/{id} with a `lifecycle_state` target must
    // enforce the transition machine. Legal `open → active` → 200 + persists;
    // illegal `open → done` (skips active) → 409 CONFLICT + row untouched.
    let state = test_state();
    let now = Utc::now().to_rfc3339();
    let mk = |title: &str| Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "http-lc-1726".into(),
        title: title.into(),
        content: "lifecycle http fixture".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now.clone(),
        last_accessed_at: None,
        expires_at: None,
        // #910 / PR 9390 M1 — stamp `scope=collective` so the visibility
        // filter admits this anonymous-caller fixture.
        metadata: serde_json::json!({"scope": "collective"}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Goal,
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
    let (legal_id, illegal_id) = {
        let lock = state.lock().await;
        (
            db::insert(&lock.0, &mk("lc-legal")).unwrap(),
            db::insert(&lock.0, &mk("lc-illegal")).unwrap(),
        )
    };

    let app = Router::new()
        .route("/api/v1/memories/{id}", axum::routing::put(update_memory))
        .with_state(test_app_state(state.clone()));

    let put = |id: &str, target: &str| {
        let body = serde_json::json!({ "lifecycle_state": target });
        axum::http::Request::builder()
            .uri(format!("/api/v1/memories/{id}"))
            .method("PUT")
            .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    };

    // Legal: open -> active.
    let resp = app.clone().oneshot(put(&legal_id, "active")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "open->active must be 200");
    {
        let lock = state.lock().await;
        assert_eq!(
            db::get(&lock.0, &legal_id)
                .unwrap()
                .unwrap()
                .lifecycle_state,
            crate::models::LifecycleState::Active,
        );
    }

    // Illegal: open -> done.
    let resp = app.oneshot(put(&illegal_id, "done")).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::CONFLICT,
        "open->done must be 409 CONFLICT"
    );
    {
        let lock = state.lock().await;
        assert_eq!(
            db::get(&lock.0, &illegal_id)
                .unwrap()
                .unwrap()
                .lifecycle_state,
            crate::models::LifecycleState::Open,
            "a rejected transition must leave the row untouched"
        );
    }
}

#[tokio::test]
async fn http_update_illegal_edge_rolls_the_content_patch_back_3152() {
    // #3152 — a PUT carrying a content patch AND an illegal lifecycle edge is
    // refused as a whole: 409, and the row keeps its original content and
    // version. Before #3152 the patch committed before the edge was checked,
    // so the 409 came back over a row that had already been rewritten.
    let state = test_state();
    let now = Utc::now().to_rfc3339();
    let original = Memory {
        id: Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "http-atomicity-3152".into(),
        title: "http atomicity 3152".into(),
        content: "http atomicity 3152 original body".into(),
        source: "test".into(),
        created_at: now.clone(),
        updated_at: now,
        // #910 / PR 9390 M1 — stamp `scope=collective` so the visibility
        // filter admits this anonymous-caller fixture.
        metadata: serde_json::json!({"scope": "collective"}),
        memory_kind: crate::models::MemoryKind::Goal,
        ..Memory::default()
    };
    let id = {
        let lock = state.lock().await;
        db::insert(&lock.0, &original).unwrap()
    };
    let app = Router::new()
        .route("/api/v1/memories/{id}", axum::routing::put(update_memory))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({ "content": "rewritten body", "lifecycle_state": "done" });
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
    assert_eq!(
        resp.status(),
        StatusCode::CONFLICT,
        "open->done must be 409"
    );
    let lock = state.lock().await;
    let row = db::get(&lock.0, &id).unwrap().unwrap();
    assert_eq!(row.content, original.content, "the patch must roll back");
    assert_eq!(row.lifecycle_state, crate::models::LifecycleState::Open);
    assert_eq!(row.version, 1, "no version bump may survive the refusal");
}

use super::harness::with_legacy_push_env;

// --- Phase 3 foundation HTTP sync tests (issue #224) ---

#[test]
fn http_sync_push_applies_and_advances_clock() {
    with_legacy_push_env("http_sync_push_applies_and_advances_clock", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        // Smoke test for POST /api/v1/sync/push — memories land in the
        // receiver's DB and the vector clock records the sender's latest
        // `updated_at`. Full CRDT semantics are the v0.8.0 follow-up.
        let state = test_state();
        let app = Router::new()
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(test_app_state(state.clone()));

        let now = Utc::now().to_rfc3339();
        let body = serde_json::json!({
            "sender_agent_id": "peer-alice",
            "sender_clock": {"entries": {}},
            "memories": [{
                "id": Uuid::new_v4().to_string(),
                "tier": Tier::Long.as_str(),
                "namespace": "sync-smoke",
                "title": "From peer",
                "content": "Pushed via HTTP sync endpoint.",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "api",
                "access_count": 0,
                "created_at": now,
                "updated_at": now,
                "last_accessed_at": null,
                "expires_at": null,
                "metadata": {"agent_id": "peer-alice"}
            }],
            "dry_run": false
        });
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/sync/push")
                    .method("POST")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .header("x-agent-id", "local-receiver")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Row landed.
        let lock = state.lock().await;
        let rows = db::list(
            &lock.0,
            Some("sync-smoke"),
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
        // Clock advanced — peer-alice registered against local-receiver.
        let clock = db::sync_state_load(&lock.0, "local-receiver").unwrap();
        assert!(
            clock.latest_from("peer-alice").is_some(),
            "push must record sender in sync_state; got: {:?}",
            clock.entries
        );
    });
}

#[test]
fn http_sync_push_links_over_cap_rejected_1556() {
    with_legacy_push_env("http_sync_push_links_over_cap_rejected_1556", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        // #1556 — `links` was the sole /sync/push subcollection missing the
        // max_page_size cap, leaving an unbounded per-link insert+verify loop under
        // the shared write Mutex (DoS). A body with > max_page_size links must be
        // rejected with 400 BEFORE the lock is taken, like every sibling collection.
        let state = test_state();
        let app_state = test_app_state(state.clone());
        let cap = app_state.max_page_size;
        let app = Router::new()
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(app_state);
        let link_created_at = Utc::now().to_rfc3339();
        let over_cap: Vec<serde_json::Value> = (0..=cap)
            .map(|i| {
                serde_json::json!({
                    "source_id": format!("s{i}"),
                    "target_id": format!("t{i}"),
                    "relation": "related_to",
                    "created_at": link_created_at,
                })
            })
            .collect();
        let body = serde_json::json!({
            "sender_agent_id": "peer-alice",
            "sender_clock": {"entries": {}},
            "memories": [],
            "links": over_cap,
            "dry_run": false
        });
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/sync/push")
                    .method("POST")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .header("x-agent-id", "local-receiver")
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
                .unwrap_or_default()
                .contains("links per request"),
            "expected links-cap rejection; got: {v}"
        );
    });
}

#[test]
fn http_sync_push_applies_archives() {
    with_legacy_push_env("http_sync_push_applies_archives", async {
        // #1789 — downstream-intent test; opt back to permissive enrollment.
        let _fed = PermissiveFedEnv::new();
        // S29 — sync_push must accept an `archives` field and move matching
        // rows from `memories` to `archived_memories` via
        // `db::archive_memory`. Missing ids no-op. The response exposes a
        // new `archived` counter.
        let state = test_state();
        // Seed one row that the peer will ask us to archive; one id that
        // doesn't exist here (must no-op, not error).
        let id = {
            let lock = state.lock().await;
            let now = Utc::now().to_rfc3339();
            let mem = Memory {
                cid: None,
                valid_from: None,
                valid_until: None,
                id: Uuid::new_v4().to_string(),
                tier: Tier::Long,
                namespace: "s29".into(),
                title: "Archive M1".into(),
                content: "body".into(),
                tags: vec![],
                priority: 5,
                confidence: 1.0,
                source: "api".into(),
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
            .route("/api/v1/sync/push", axum_post(sync_push))
            .with_state(test_app_state(state.clone()));

        let body = serde_json::json!({
            "sender_agent_id": "peer-a",
            "sender_clock": {"entries": {}},
            "memories": [],
            "archives": [id, "missing-on-peer"],
            "dry_run": false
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
        let bytes = axum::body::to_bytes(resp.into_body(), crate::TEST_BODY_READ_CAP)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["archived"], 1, "live row must be archived");
        assert_eq!(v["noop"], 1, "missing id must no-op");

        // Row is gone from active memories, present in archive, with the
        // correct `sync_push` reason.
        let lock = state.lock().await;
        assert!(db::get(&lock.0, &id).unwrap().is_none());
        let archived = db::list_archived(&lock.0, None, 10, 0).unwrap();
        assert_eq!(archived.len(), 1);
        assert_eq!(archived[0]["id"], id);
        assert_eq!(archived[0]["archive_reason"], "sync_push");
    });
}

#[tokio::test]
async fn http_archive_by_ids_happy_path() {
    // S29 — POST /api/v1/archive with `{ids:[...]}` soft-moves each
    // live row to the archive table with the supplied reason.
    // Missing ids are reported in a `missing` array, not an error.
    let state = test_state();
    let live_id = {
        let lock = state.lock().await;
        let now = Utc::now().to_rfc3339();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "s29".into(),
            title: "Live for archive".into(),
            content: "will be archived".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "api".into(),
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
        .route("/api/v1/archive", axum_post(archive_by_ids))
        .with_state(test_app_state(state.clone()));

    let body = serde_json::json!({
        "ids": [live_id, "does-not-exist"],
        "reason": "scenario_s29"
    });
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
    assert_eq!(v["count"], 1);
    assert_eq!(v["archived"].as_array().unwrap().len(), 1);
    assert_eq!(v["missing"].as_array().unwrap().len(), 1);
    assert_eq!(v["reason"], "scenario_s29");

    // Row is gone from active, present in archive with caller's reason.
    let lock = state.lock().await;
    assert!(db::get(&lock.0, &live_id).unwrap().is_none());
    let archived = db::list_archived(&lock.0, None, 10, 0).unwrap();
    assert_eq!(archived.len(), 1);
    assert_eq!(archived[0]["id"], live_id);
    assert_eq!(archived[0]["archive_reason"], "scenario_s29");
}

#[tokio::test]
async fn http_archive_by_ids_default_reason() {
    // When `reason` is omitted the response + archive row must record
    // the default "archive" reason (matches `db::archive_memory`).
    let state = test_state();
    let live_id = {
        let lock = state.lock().await;
        let now = Utc::now().to_rfc3339();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "s29-default".into(),
            title: "Default reason".into(),
            content: "c".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "api".into(),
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
        .route("/api/v1/archive", axum_post(archive_by_ids))
        .with_state(test_app_state(state.clone()));
    let body = serde_json::json!({"ids": [live_id]});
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
    assert_eq!(v["reason"], "archive");
    let lock = state.lock().await;
    let archived = db::list_archived(&lock.0, None, 10, 0).unwrap();
    assert_eq!(archived[0]["archive_reason"], "archive");
}
