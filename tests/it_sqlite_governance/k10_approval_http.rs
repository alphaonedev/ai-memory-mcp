// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// consolidated: promoted inner attribute to parent module
// clippy allows (test scaffolding): pedantic lints with no behavioral impact.
// consolidated: promoted inner attribute to parent module
//! v0.7.0 K10 — `POST /api/v1/approvals/{pending_id}` HMAC gate.
//!
//! Pins:
//!   - With a valid `X-AI-Memory-Signature` (and a server-wide
//!     `[hooks.subscription].hmac_secret` configured) the endpoint
//!     accepts the body and approves the pending row → 200.
//!   - Without the signature header, the endpoint rejects with 401
//!     even when the body would otherwise be valid.
//!   - Without ANY server-wide HMAC secret configured, the endpoint
//!     fails closed (rejects every inbound request → 401), matching
//!     the K10 spec contract that the K7 secret is the only
//!     authentication mode for write-side approval traffic.

// `await_holding_lock` lints fire on `std::sync::Mutex` — the lock
// here is purely a test-serialisation primitive (the global HMAC
// secret state is itself thread-safe). Allow at the file level.
// consolidated: promoted inner attribute to parent module

use ai_memory::config::set_active_hooks_hmac_secret;
use ai_memory::models::ConfidenceSource;
use axum::body::Body;
use axum::http::{Request, StatusCode};
#[cfg(feature = "sal")]
#[allow(unused_imports)]
use common::tmp_retain;
use serde_json::json;
use std::sync::Mutex;
use tower::ServiceExt as _;

// v0.7.0 refactor PR-5 (#793) — shared K10 HMAC fixture lives in
// `tests/common/mod.rs`. The legacy in-file `sign()` helper below
// (which binds the #8495 layout-v2 `<ts>.POST.<n>:<pending_id>@<m>:<approver>.<body>`
// canonical) is preserved as a facade that delegates to the common
// helper so this file's call-sites do not churn.
#[allow(unused_imports)]
use crate::common;

// TEST-2 (med/low review batch) — module-scoped mutex rationale.
// The K10 approval-flow HTTP tests in this file exercise process-global
// state (the synthetic-rule registry under `ai_memory::approvals`, plus
// the pending-action / approvals HMAC fixture that mutates env-derived
// configuration via `tests/common/mod.rs::ENV_LOCK`). Serial execution
// keeps the registry deterministic across the multi-step
// `seed → POST /approvals/* → assert` flows below. Same idiom as
// `tests/dispatch_integration.rs` (audit-chain singleton) and
// `tests/security_admin_wildcard_980.rs` (env-mutation).
static K10_HTTP_LOCK: Mutex<()> = Mutex::new(());

/// Build the router from a shared `Db` so the test body can both
/// hit HTTP routes AND seed `pending_actions` rows directly.
fn build_router_with_db() -> (axum::Router, ai_memory::handlers::Db) {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).unwrap();
    let path = std::path::PathBuf::from(":memory:");
    let db: ai_memory::handlers::Db = std::sync::Arc::new(tokio::sync::Mutex::new((
        conn,
        path,
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    // v0.7.0 Wave-3 — populate a tempfile-backed SqliteStore for the
    // SAL trait handle. The legacy `db` connection lives in `:memory:`
    // and the trait handle's tempfile is disjoint; this k10 test
    // exercises only the legacy direct-rusqlite path so the disjoint
    // backing file is harmless.
    #[cfg(feature = "sal")]
    let store: std::sync::Arc<dyn ai_memory::store::MemoryStore> = {
        let tmp = crate::tmp_retain::SidecarTempFile::new().expect("tempfile for SqliteStore");
        let p = tmp.path().to_path_buf();
        tmp_retain::retain(tmp);
        std::sync::Arc::new(
            ai_memory::store::sqlite::SqliteStore::open(&p).expect("open SqliteStore"),
        )
    };
    let app_state = ai_memory::handlers::AppState {
        db: db.clone(),
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: std::sync::Arc::new(None),
        vector_index: std::sync::Arc::new(tokio::sync::RwLock::new(None)),
        federation: std::sync::Arc::new(None),
        tier_config: std::sync::Arc::new(ai_memory::config::FeatureTier::Keyword.config()),
        scoring: std::sync::Arc::new(ai_memory::config::ResolvedScoring::default()),
        profile: std::sync::Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: std::sync::Arc::new(None),
        active_keypair: std::sync::Arc::new(None),
        family_embeddings: std::sync::Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: ai_memory::handlers::StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store,
        llm: std::sync::Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: std::sync::Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
        replay_cache: std::sync::Arc::new(ai_memory::identity::replay::ReplayCache::default()),

        verify_require_nonce: false,
        federation_nonce_cache: std::sync::Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: std::sync::Arc::new(None),
        deferred_audit_queue: std::sync::Arc::new(None),
        admin_agent_ids: std::sync::Arc::new(Vec::new()),
        rule_cache: std::sync::Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: std::sync::Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ai_memory::handlers::ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    let router = ai_memory::build_router(api_key_state, app_state);
    (router, db)
}

async fn seed_pending_row_via_db(
    db: &ai_memory::handlers::Db,
    namespace: &str,
    requested_by: &str,
) -> String {
    // Seed a real memory and queue a delete-pending row that targets
    // it. The delete branch of `db::execute_pending_action` only needs
    // a valid `memory_id`, so the test doesn't have to forge a full
    // store payload.
    let lock = db.lock().await;
    let mem = ai_memory::models::Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: ai_memory::models::Tier::Long,
        namespace: namespace.to_string(),
        title: "k10-test".into(),
        content: "from K10 HTTP test".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 0,
        memory_kind: ai_memory::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        ..ai_memory::models::Memory::default()
    };
    let mem_id = ai_memory::db::insert(&lock.0, &mem).expect("insert memory");
    // #1796 (5-agent vote 4d3ea1c5) — the HTTP approve surface enforces the
    // Human-arm gate UNCONDITIONALLY (registered, non-requester approver). The
    // K10 HTTP tests approve as the distinct "operator-1"; register it here.
    ai_memory::db::register_agent(&lock.0, "operator-1", "ai:generic", &[]).ok();
    let payload = json!({"reason": "k10-test"});
    ai_memory::db::queue_pending_action(
        &lock.0,
        ai_memory::models::GovernedAction::Delete,
        namespace,
        Some(&mem_id),
        requested_by,
        &payload,
    )
    .expect("queue_pending_action")
}

/// Compute the K7-style HMAC signature header value for a request body.
///
/// v0.7.0 refactor PR-5 (#793) — thin facade over
/// [`common::sign_canonical_envelope`]. The historical K10 fixture only
/// fires `POST` against the approval endpoint, so the method is
/// hard-coded here to keep call-sites unchanged.
fn sign(secret: &str, timestamp: &str, pending_id: &str, body: &str) -> String {
    let _ = common::sign_canonical_envelope; // keep the facade reference live
    let key_hash = common::sha256_hex(secret);
    // P1 (#628 agent-4): canonical request now binds method + pending_id
    // so a captured signature can't be redirected to a different row.
    // #8495 layout v2: the approver ("operator-1", the only decider these
    // tests send) is inside the signed subject.
    let subject = ai_memory::handlers::agent_api_key::approval_subject(pending_id, "operator-1");
    let canonical = format!("{timestamp}.POST.{subject}.{body}");
    let sig = common::hmac_sha256_hex(&key_hash, &canonical);
    format!("sha256={sig}")
}

#[tokio::test]
async fn http_approve_with_valid_hmac_returns_200() {
    let _g = K10_HTTP_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    set_active_hooks_hmac_secret(Some("k10-test-secret".to_string()));
    let (router, db) = build_router_with_db();
    let pending_id = seed_pending_row_via_db(&db, "scratch", "alice").await;

    let body = json!({"decision": "approve", "remember": "once"}).to_string();
    let timestamp = chrono::Utc::now().timestamp().to_string();
    let sig = sign("k10-test-secret", &timestamp, &pending_id, &body);

    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/approvals/{pending_id}"))
        .header("content-type", "application/json")
        .header("x-ai-memory-timestamp", &timestamp)
        .header("x-ai-memory-signature", sig)
        .header("x-agent-id", "operator-1")
        .body(Body::from(body))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    assert_eq!(
        status,
        StatusCode::OK,
        "expected 200 with valid HMAC; got {status} body={json}"
    );
    assert_eq!(json["approved"], json!(true));
    assert_eq!(json["remember"], json!("once"));
    set_active_hooks_hmac_secret(None);
}

#[tokio::test]
async fn http_approve_without_hmac_returns_401() {
    let _g = K10_HTTP_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    set_active_hooks_hmac_secret(Some("k10-test-secret".to_string()));
    let (router, db) = build_router_with_db();
    let pending_id = seed_pending_row_via_db(&db, "scratch", "alice").await;

    let body = json!({"decision": "approve", "remember": "once"}).to_string();
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/approvals/{pending_id}"))
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "expected 401 without signature header"
    );
    set_active_hooks_hmac_secret(None);
}

#[tokio::test]
async fn http_approve_without_server_secret_returns_401() {
    let _g = K10_HTTP_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    // Explicitly clear the server-wide secret. Without it the endpoint
    // MUST refuse all inbound approvals — fail-closed posture.
    set_active_hooks_hmac_secret(None);
    let (router, db) = build_router_with_db();
    let pending_id = seed_pending_row_via_db(&db, "scratch", "alice").await;

    // Even with a "looks-valid" signature, no server secret → 401.
    let body = json!({"decision": "approve", "remember": "once"}).to_string();
    let timestamp = chrono::Utc::now().timestamp().to_string();
    let sig = sign(
        "anything-since-no-server-secret",
        &timestamp,
        &pending_id,
        &body,
    );
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/approvals/{pending_id}"))
        .header("content-type", "application/json")
        .header("x-ai-memory-timestamp", &timestamp)
        .header("x-ai-memory-signature", sig)
        .body(Body::from(body))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "expected 401 when server has no HMAC secret configured"
    );
}

#[tokio::test]
async fn http_approve_with_wrong_signature_returns_401() {
    let _g = K10_HTTP_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    set_active_hooks_hmac_secret(Some("real-secret".to_string()));
    let (router, db) = build_router_with_db();
    let pending_id = seed_pending_row_via_db(&db, "scratch", "alice").await;

    let body = json!({"decision": "approve", "remember": "once"}).to_string();
    let timestamp = chrono::Utc::now().timestamp().to_string();
    // Sign with the wrong key — must be rejected even though header
    // is well-formed.
    let sig = sign("wrong-secret", &timestamp, &pending_id, &body);
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/approvals/{pending_id}"))
        .header("content-type", "application/json")
        .header("x-ai-memory-timestamp", &timestamp)
        .header("x-ai-memory-signature", sig)
        .body(Body::from(body))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "expected 401 when signature does not match the configured secret"
    );
    set_active_hooks_hmac_secret(None);
}

#[tokio::test]
async fn http_approve_forever_is_refused_nothing_recorded_3394() {
    let _g = K10_HTTP_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    set_active_hooks_hmac_secret(Some("k10-test-secret".to_string()));
    ai_memory::approvals::clear_synthetic_rules_for_test();
    let (router, db) = build_router_with_db();
    let pending_id = seed_pending_row_via_db(&db, "scratch-forever", "alice").await;

    let body = json!({"decision": "approve", "remember": "forever"}).to_string();
    let timestamp = chrono::Utc::now().timestamp().to_string();
    let sig = sign("k10-test-secret", &timestamp, &pending_id, &body);
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/approvals/{pending_id}"))
        .header("content-type", "application/json")
        .header("x-ai-memory-timestamp", &timestamp)
        .header("x-ai-memory-signature", sig)
        .header("x-agent-id", "operator-1")
        .body(Body::from(body))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    assert_eq!(status, StatusCode::BAD_REQUEST, "body={v}");
    assert_eq!(
        v["error"],
        json!(ai_memory::errors::msg::REMEMBER_FOREVER_UNHONOURABLE)
    );

    let lock = db.lock().await;
    let row = ai_memory::db::get_pending_action(&lock.0, &pending_id)
        .expect("read")
        .expect("row present");
    assert_eq!(row.status, "pending");
    assert_eq!(
        ai_memory::approvals::list_synthetic_rules(),
        [] as [ai_memory::approvals::SyntheticPermissionRule; 0]
    );
    set_active_hooks_hmac_secret(None);
}

#[tokio::test]
async fn http_approve_session_records_rule_3394() {
    let _g = K10_HTTP_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    set_active_hooks_hmac_secret(Some("k10-test-secret".to_string()));
    ai_memory::approvals::clear_synthetic_rules_for_test();
    let (router, db) = build_router_with_db();
    let pending_id = seed_pending_row_via_db(&db, "scratch-session", "alice").await;

    let body = json!({"decision": "approve", "remember": "session"}).to_string();
    let timestamp = chrono::Utc::now().timestamp().to_string();
    let sig = sign("k10-test-secret", &timestamp, &pending_id, &body);
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/approvals/{pending_id}"))
        .header("content-type", "application/json")
        .header("x-ai-memory-timestamp", &timestamp)
        .header("x-ai-memory-signature", sig)
        .header("x-agent-id", "operator-1")
        .body(Body::from(body))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    assert_eq!(status, StatusCode::OK, "body={v}");
    assert_eq!(v["approved"], json!(true));
    assert_eq!(v["remember"], json!("session"));
    let snap = ai_memory::approvals::list_synthetic_rules();
    assert!(
        snap.iter().any(|r| r.namespace == "scratch-session"),
        "session must record a synthetic rule; got {snap:?}"
    );
    set_active_hooks_hmac_secret(None);
}
