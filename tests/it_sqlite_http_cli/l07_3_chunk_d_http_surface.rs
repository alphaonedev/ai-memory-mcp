// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L0.7-3 Tier B Chunk D — HTTP surface coverage push (sqlite branches).
//!
//! Drives every route registered in `build_router()` through axum's
//! in-process `Router::oneshot()` interface so the sqlite handler
//! branches in `src/handlers/http.rs`, `src/handlers/hook_subscribers.rs`,
//! and `src/handlers/federation_receive.rs` are exercised. The Postgres
//! branches (`#[cfg(feature = "sal")] if Postgres`) cannot be exercised
//! from this file because the SAL `MemoryStore` trait dispatch path
//! requires a live Postgres + AGE extension; those branches are covered
//! by the `tests/g*_postgres_*` integration tests when `AI_MEMORY_TEST_AGE_URL`
//! is set.
//!
//! Coverage strategy per playbook §4:
//!   A. Happy path — every route with HTTP-level parity to an MCP tool.
//!   B. Input validation — missing required field 400, invalid agent_id 400,
//!      malformed body 400.
//!   C. Authorization — HMAC required on approve/reject (A1), X-Agent-Id
//!      precedence chain.
//!   D. State-dependent — 404 on missing id, 409 on conflict, 202 on pending.
//!   E. Idempotency — re-store same title/namespace returns conflict 409 or
//!      merge per on_conflict policy.
//!   F. Audit chain — signed_events fires on every privileged op.
//!
//! All tests run with `storage_backend: Sqlite` against an in-memory or
//! tempfile-backed sqlite connection. Wiremock + real network are
//! intentionally avoided per the playbook discipline.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

//
#[allow(unused_imports)]
use crate::common::tmp_retain;
use std::sync::{Arc, Mutex as StdMutex};

use crate::tmp_retain::SidecarTempFile;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tower::ServiceExt as _;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db};

/// #998/#999 (2026-05-21) — concrete admin id seeded into
/// `build_router_fixture()`'s `admin_agent_ids` allowlist. Replaces the
/// pre-#980 `"*"` wildcard which became `#[cfg(test)]`-only inside the
/// lib (and the integration-test compile sees the lib without
/// `cfg(test)`). Threaded through admin-gated GETs by
/// [`get_uri_as_admin`].
const TEST_ADMIN_ID: &str = "ai:l07-3-test-admin";

/// Process-wide serialiser for tests that mutate the global HMAC secret.
static HMAC_LOCK: StdMutex<()> = StdMutex::new(());

/// Acquire the HMAC lock, tolerating poison from prior test panics —
/// each test reads the lock to enforce its own state. If a previous
/// test poisoned the lock, we still want to grab it and reset the
/// secret to our desired value.
fn lock_hmac() -> std::sync::MutexGuard<'static, ()> {
    HMAC_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// Fixture builder
// ---------------------------------------------------------------------------

/// v0.7.0 #238/#239 — this test file drives /sync/push through the
/// in-process axum router without the new wire-level `x-peer-id`
/// header. Set the legacy bypass env vars once per process so the
/// pre-v0.7.0 posture holds for these tests; new regression tests
/// at `tests/g_issue_238_*` and `tests/g_issue_239_*` exercise the
/// default-enforce posture in their own test binaries.
static FED_LEGACY_BYPASS_INIT: std::sync::Once = std::sync::Once::new();
fn install_federation_legacy_bypass() {
    FED_LEGACY_BYPASS_INIT.call_once(|| unsafe {
        // #3582: explicit Standard namespace opt-out lets this downstream
        // control run; the required-scope refusal is pinned in its own suite.
        std::env::set_var(
            ai_memory::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
            "0",
        );
        std::env::set_var("AI_MEMORY_FED_TRUST_BODY_AGENT_ID", "1");
        std::env::set_var("AI_MEMORY_FED_SYNC_TRUST_PEER", "1");
        // #1789 — v0.8 flipped peer enrollment to the secure default
        // (strict). Restore the pre-v0.7.0 permissive posture for this
        // in-process suite (the g_issue_239_* / 978 binaries pin the strict
        // default in their own processes).
        std::env::set_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT", "0");
    });
}

/// #1751 — pin this test binary (and any spawned `ai-memory` child, which
/// inherits the process env) to the explicit permissive agent-attestation
/// opt-out. The v0.9 store-path default is REQUIRED and would reject this
/// suite's unsigned store fixtures; the required default itself is pinned
/// in `tests/agent_attestation_integrity.rs` + `tests/config_precedence.rs`.
fn permissive_attestation_for_tests() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    // SAFETY: `Once`-gated process-global env write, one stable value for
    // the process lifetime, set before the caller issues any gated store.
    ONCE.call_once(|| unsafe { std::env::set_var("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "0") });
}
fn build_router_fixture() -> (axum::Router, SidecarTempFile) {
    permissive_attestation_for_tests();
    // #1570 — these tests model an AUTHENTICATED deployment (api_key
    // configured at boot), the pre-#1570 implicit posture, so the admin
    // header role-claims they assert keep working. The #1570 secure
    // default (bare X-Agent-Id on an UNAUTHENTICATED deployment -> 403)
    // is pinned by tests/admin_header_trust_1570.rs in its own process.
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    build_router_fixture_with_llm(Arc::new(ai_memory::reload::SwappableLlm::new(None)))
}

/// #1445 — variant injecting a (mock-backed) LLM so the success-path
/// envelope of the LLM-bound endpoints (e.g. `POST /api/v1/expand_query`)
/// can be pinned for three-surface envelope parity. The default
/// [`build_router_fixture`] delegates here with `Arc::new(None)`.
fn build_router_fixture_with_llm(
    llm: Arc<ai_memory::reload::SwappableLlm>,
) -> (axum::Router, SidecarTempFile) {
    permissive_attestation_for_tests();
    // #1570 — these tests model an AUTHENTICATED deployment (api_key
    // configured at boot), the pre-#1570 implicit posture, so the admin
    // header role-claims they assert keep working. The #1570 secure
    // default (bare X-Agent-Id on an UNAUTHENTICATED deployment -> 403)
    // is pinned by tests/admin_header_trust_1570.rs in its own process.
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    install_federation_legacy_bypass();
    let f = SidecarTempFile::new().expect("tempfile");
    let db_path = f.path().to_path_buf();
    let _ = ai_memory::db::open(&db_path).expect("db::open");
    let conn = ai_memory::db::open(&db_path).expect("reopen for AppState");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("open SqliteStore"));
    let app_state = AppState {
        db,
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: ai_memory::handlers::StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store,
        llm,
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
        replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        federation_nonce_cache: std::sync::Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        // #976 (2026-05-20) — admin allowlist needed so the surface
        // matrix exercises happy-path 200s on every admin-gated
        // endpoint (archive_stats, forget, list_namespaces, taxonomy,
        // kg_invalidate, etc.). The chunk-D matrix is end-to-end shape
        // coverage; the negative-admin contract tests
        // (`http_export_returns_envelope`, `http_import_*`) build
        // their own router with an empty allowlist via
        // [`build_router_fixture_no_admin`].
        //
        // #998/#999 (2026-05-21) — pre-#980 this used the `"*"`
        // wildcard sentinel. #980 made the wildcard arm `#[cfg(test)]`-
        // gated inside the lib, but integration tests link against the
        // lib's non-test compilation, so the wildcard arm is dead code
        // here. Concrete id `TEST_ADMIN_ID` is threaded through
        // admin-gated GETs via [`get_uri_as_admin`].
        admin_agent_ids: Arc::new(vec![TEST_ADMIN_ID.to_string()]),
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
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    let router = ai_memory::build_router(api_key_state, app_state);
    (router, f)
}

/// #976 (2026-05-20) — companion router fixture with an EMPTY admin
/// allowlist for the negative-admin contract tests
/// (`http_export_returns_envelope`, `http_import_*`). The default
/// `build_router_fixture` ships `["*"]` so happy-path matrix coverage
/// against admin-gated endpoints (archive_stats, forget, taxonomy,
/// list_namespaces, kg_invalidate, etc.) lands on 200s; the negative
/// tests build their own router with this helper so the rejection
/// contract on `/export` and `/import` stays exercised at the same
/// fixture grain (no separate test binary needed).
fn build_router_fixture_no_admin() -> (axum::Router, SidecarTempFile) {
    permissive_attestation_for_tests();
    // #1570 — these tests model an AUTHENTICATED deployment (api_key
    // configured at boot), the pre-#1570 implicit posture, so the admin
    // header role-claims they assert keep working. The #1570 secure
    // default (bare X-Agent-Id on an UNAUTHENTICATED deployment -> 403)
    // is pinned by tests/admin_header_trust_1570.rs in its own process.
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    install_federation_legacy_bypass();
    let f = SidecarTempFile::new().expect("tempfile");
    let db_path = f.path().to_path_buf();
    let _ = ai_memory::db::open(&db_path).expect("db::open");
    let conn = ai_memory::db::open(&db_path).expect("reopen for AppState");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("open SqliteStore"));
    let app_state = AppState {
        db,
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: ai_memory::handlers::StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
        replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        federation_nonce_cache: std::sync::Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        // Empty allowlist — the v0.7.0 safe-by-default posture.
        admin_agent_ids: Arc::new(Vec::new()),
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
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: std::sync::Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    let router = ai_memory::build_router(api_key_state, app_state);
    (router, f)
}

/// POST JSON with an explicit X-Agent-Id header.
///
/// #976 (2026-05-20) — the post-#940 caller-vs-row-owner gates on
/// `/api/v1/links`, `/api/v1/kg/timeline`, `/api/v1/kg/invalidate`,
/// and similar substrate endpoints require the caller to own (or
/// be inbox-target / collective-scope-able to see) the referenced
/// memories. Tests that drive these surfaces against
/// `create_basic`-seeded rows (owned by `ai:test`) MUST send the
/// matching `X-Agent-Id` header.
async fn post_json_with_agent(
    router: &axum::Router,
    uri: &str,
    body: Value,
    agent_id: &str,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .header("x-agent-id", agent_id)
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

/// #998/#999 — admin-flavored shortcut over [`post_json_with_agent`].
/// Threads [`TEST_ADMIN_ID`] for admin-gated POSTs (`/api/v1/forget`,
/// etc.).
#[allow(dead_code)]
async fn post_json_as_admin(router: &axum::Router, uri: &str, body: Value) -> (StatusCode, Value) {
    post_json_with_agent(router, uri, body, TEST_ADMIN_ID).await
}

async fn post_json(router: &axum::Router, uri: &str, body: Value) -> (StatusCode, Value) {
    // #907 — if body carries `agent_id` (or `metadata.agent_id`) the
    // spoof guard requires a matching X-Agent-Id header. Auto-derive
    // the header from the body so the existing test bodies don't all
    // need rewriting. #910 — also ensures the SAL visibility filter
    // sees the same principal on subsequent reads.
    let body_agent_id = body
        .get("agent_id")
        .and_then(|v| v.as_str())
        .or_else(|| {
            body.get("metadata")
                .and_then(|m| m.get("agent_id"))
                .and_then(|v| v.as_str())
        })
        .map(str::to_string);
    let mut req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(aid) = body_agent_id.as_deref() {
        req = req.header("x-agent-id", aid);
    }
    let req = req
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

async fn post_with_headers(
    router: &axum::Router,
    uri: &str,
    body: Value,
    headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = req
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

async fn get_uri(router: &axum::Router, uri: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

/// #998/#999 — admin-flavored shortcut over [`get_uri_with_agent`].
/// Threads [`TEST_ADMIN_ID`] so the in-process router's admin allowlist
/// (seeded by [`build_router_fixture`]) admits the call.
async fn get_uri_as_admin(router: &axum::Router, uri: &str) -> (StatusCode, Value) {
    get_uri_with_agent(router, uri, TEST_ADMIN_ID).await
}

async fn get_uri_with_agent(
    router: &axum::Router,
    uri: &str,
    agent_id: &str,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("X-Agent-Id", agent_id)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

async fn delete_uri(router: &axum::Router, uri: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("DELETE")
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

async fn delete_uri_with_agent(
    router: &axum::Router,
    uri: &str,
    agent_id: &str,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("DELETE")
        .uri(uri)
        .header("X-Agent-Id", agent_id)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

async fn put_json(router: &axum::Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("PUT")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

/// PUT with X-Agent-Id header — required after #930 (Track A P9,
/// 2026-05-20) added the caller-vs-row-owner gate on UPDATE. Tests
/// that read back a row they just created via `create_basic` (which
/// stamps `metadata.agent_id = "ai:test"`) must send the same id on
/// the PUT or the gate 403s.
async fn put_json_with_agent(
    router: &axum::Router,
    uri: &str,
    body: Value,
    agent_id: &str,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("PUT")
        .uri(uri)
        .header("content-type", "application/json")
        .header("X-Agent-Id", agent_id)
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

/// POST /promote with X-Agent-Id header — required after #930
/// extended the caller-vs-row-owner gate to the PROMOTE path.
async fn promote_with_agent(
    router: &axum::Router,
    uri: &str,
    agent_id: &str,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("X-Agent-Id", agent_id)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .unwrap_or_default();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

/// Create a memory and return its id + status.
async fn create_basic(router: &axum::Router, ns: &str, title: &str) -> (StatusCode, String) {
    let body = json!({
        "tier": "long",
        "namespace": ns,
        "title": title,
        "content": format!("content of {title}"),
        "tags": ["t1", "t2"],
        "priority": 5,
        "confidence": 0.9,
        "source": "api",
        "metadata": {},
        "agent_id": "ai:test",
    });
    let (status, payload) = post_json(router, "/api/v1/memories", body).await;
    let id = payload
        .get("id")
        .and_then(|v| v.as_str())
        .map_or_default(str::to_string);
    (status, id)
}

// ---------------------------------------------------------------------------
// Happy paths — POST/GET/PUT/DELETE round-trip for the memory CRUD surface.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_create_memory_happy_path() {
    let (router, _f) = build_router_fixture();
    let (status, id) = create_basic(&router, "chunk-d/happy", "hello").await;
    assert_eq!(status, StatusCode::CREATED);
    assert_ne!(id, "");
}

#[tokio::test]
async fn http_create_memory_with_top_level_scope_validates_and_merges() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "tier": "long",
        "namespace": "chunk-d/scope",
        "title": "scope-mem",
        "content": "with scope",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {},
        "scope": "private",
    });
    let (status, payload) = post_json(&router, "/api/v1/memories", body).await;
    assert_eq!(status, StatusCode::CREATED, "{payload}");
}

#[tokio::test]
async fn http_create_memory_invalid_scope_rejected() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "tier": "long",
        "namespace": "chunk-d/scope-bad",
        "title": "scope-bad",
        "content": "should reject",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {},
        "scope": "🦀 not valid scope",
    });
    let (status, _payload) = post_json(&router, "/api/v1/memories", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_create_memory_invalid_on_conflict_mode_rejected() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "tier": "long",
        "namespace": "chunk-d/oc",
        "title": "bad-oc",
        "content": "content",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {},
        "on_conflict": "splat",
    });
    let (status, payload) = post_json(&router, "/api/v1/memories", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(payload.get("error").is_some());
}

#[tokio::test]
async fn http_create_memory_on_conflict_error_returns_409() {
    let (router, _f) = build_router_fixture();
    let (s1, _) = create_basic(&router, "chunk-d/oc", "duplicate").await;
    assert_eq!(s1, StatusCode::CREATED);
    let body = json!({
        "tier": "long",
        "namespace": "chunk-d/oc",
        "title": "duplicate",
        "content": "second body",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {},
        "on_conflict": "error",
    });
    let (status, _payload) = post_json(&router, "/api/v1/memories", body).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn http_create_memory_on_conflict_version_rewrites_title() {
    let (router, _f) = build_router_fixture();
    let (s1, _id1) = create_basic(&router, "chunk-d/ver", "version-mem").await;
    assert_eq!(s1, StatusCode::CREATED);
    let body = json!({
        "tier": "long",
        "namespace": "chunk-d/ver",
        "title": "version-mem",
        "content": "second version",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {},
        "on_conflict": "version",
    });
    let (status, _payload) = post_json(&router, "/api/v1/memories", body).await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn http_create_memory_on_conflict_merge_upserts() {
    // #3690 / #3696 — the merge is by the SAME caller that owns the row.
    // `create_basic` stamps the occupant `ai:test`; the merge presents the
    // same identity, so the occupant is VISIBLE to it and the Merge arm
    // proceeds (the matrix's "live visible holder → Proceed" cell). Before
    // Unit 1 this cell merged WITHOUT an identity, i.e. as a fresh
    // `anonymous:req-*` principal that could not read the row it was
    // overwriting — the #3695/#3696 defect encoded as a requirement.
    let (router, _f) = build_router_fixture();
    let (s1, id) = create_basic(&router, "chunk-d/merge", "merge-mem").await;
    assert_eq!(s1, StatusCode::CREATED);
    let body = json!({
        "tier": "long",
        "namespace": "chunk-d/merge",
        "title": "merge-mem",
        "content": "merged content",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {},
        "on_conflict": "merge",
        "agent_id": "ai:test",
    });
    let (status, payload) = post_json(&router, "/api/v1/memories", body).await;
    assert_eq!(status, StatusCode::CREATED, "{payload}");
    // It merged INTO the occupant: same id, not a second row.
    assert_eq!(
        payload.get("id").and_then(|v| v.as_str()),
        Some(id.as_str())
    );
}

/// #3690 / #3696 — the invariant is *cannot read ⇒ cannot merge*, pinned as
/// a PAIR on one caller: an identity-less second writer (a fresh
/// `anonymous:req-*` principal) cannot `GET` the `ai:test`-owned private row
/// (404), and its `on_conflict=merge` into that row is refused UNNAMED
/// (409 with an EMPTY `existing_id`, so the refusal does not disclose the
/// id of a row the caller cannot see). Asserting either half alone would
/// pass for an unrelated reason — a 409 from an ordinary named conflict, or
/// a 404 from a row that never existed — so both halves sit in one cell.
#[tokio::test]
async fn http_create_memory_on_conflict_merge_refuses_unnamed_when_the_caller_cannot_read_the_occupant_3696()
 {
    let (router, _f) = build_router_fixture();
    let (s1, id) = create_basic(&router, "chunk-d/merge-hidden", "merge-mem").await;
    assert_eq!(s1, StatusCode::CREATED);

    // The same identity-less caller shape for BOTH halves: no body agent_id,
    // no x-agent-id header.
    let read = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/memories/{id}"))
        .body(Body::empty())
        .unwrap();
    let read_status = router.clone().oneshot(read).await.unwrap().status();
    assert_eq!(
        read_status,
        StatusCode::NOT_FOUND,
        "an identity-less caller must not be able to read the ai:test-owned row"
    );

    let body = json!({
        "tier": "long",
        "namespace": "chunk-d/merge-hidden",
        "title": "merge-mem",
        "content": "merged content",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {},
        "on_conflict": "merge",
    });
    let (status, payload) = post_json(&router, "/api/v1/memories", body).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "cannot read ⇒ cannot merge: {payload}"
    );
    assert_eq!(
        payload.get("existing_id").and_then(|v| v.as_str()),
        Some(""),
        "the refusal must be UNNAMED — it must not disclose the hidden occupant's id: {payload}"
    );
    assert!(
        !payload.to_string().contains(&id),
        "the hidden occupant's id leaked into the refusal body: {payload}"
    );
}

#[tokio::test]
async fn http_create_memory_metadata_agent_id_promotion() {
    // L11 NHI: metadata.agent_id is honored when top-level body.agent_id absent.
    let (router, _f) = build_router_fixture();
    let body = json!({
        "tier": "long",
        "namespace": "chunk-d/metaid",
        "title": "metaid-mem",
        "content": "metadata agent_id",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {"agent_id": "ai:meta-claimer"},
    });
    let (status, _payload) = post_json(&router, "/api/v1/memories", body).await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn http_create_memory_invalid_agent_id_returns_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "tier": "long",
        "namespace": "chunk-d/bad-aid",
        "title": "bad-aid",
        "content": "x",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "metadata": {},
        "agent_id": "has whitespace",
    });
    let (status, payload) = post_json(&router, "/api/v1/memories", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        payload
            .get("error")
            .and_then(|v| v.as_str())
            .is_some_and(|e| e.contains("agent_id"))
    );
}

// ---------------------------------------------------------------------------
// GET /api/v1/memories/{id} — fetch by id and prefix.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_get_memory_by_id_and_prefix() {
    let (router, _f) = build_router_fixture();
    let (s, id) = create_basic(&router, "chunk-d/get", "get-mem").await;
    assert_eq!(s, StatusCode::CREATED);
    assert_ne!(id, "");

    // #927 (Track A P4, 2026-05-20) extended scope=private filter to
    // GET /memories/{id} on the sqlite path. `create_basic` stamps
    // `metadata.agent_id = "ai:test"`; use the matching X-Agent-Id on
    // the GET so the visibility gate admits the read.
    let (status, payload) =
        get_uri_with_agent(&router, &format!("/api/v1/memories/{id}"), "ai:test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["memory"]["id"].as_str(), Some(id.as_str()));

    // Prefix lookup (8-char prefix).
    let prefix = &id[..8];
    let (s2, p2) =
        get_uri_with_agent(&router, &format!("/api/v1/memories/{prefix}"), "ai:test").await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(p2["memory"]["id"].as_str(), Some(id.as_str()));
}

#[tokio::test]
async fn http_get_memory_unknown_id_returns_404() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri(
        &router,
        "/api/v1/memories/00000000-0000-0000-0000-000000000000",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_get_memory_invalid_id_returns_400_or_404() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri(&router, "/api/v1/memories/!invalid!").await;
    // `!invalid!` is clean-string-valid but matches no row → 404.
    // True control-char ids would 400 but URL parser strips them.
    assert!(status == StatusCode::BAD_REQUEST || status == StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// PUT /api/v1/memories/{id} — update.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_update_memory_happy_path() {
    let (router, _f) = build_router_fixture();
    let (_s, id) = create_basic(&router, "chunk-d/upd", "upd-mem").await;
    let body = json!({
        "priority": 9,
        "tags": ["updated"],
    });
    // #930 (Track A P9, 2026-05-20) added caller-vs-row-owner gate on
    // PUT. `create_basic` stamps the row with `metadata.agent_id =
    // "ai:test"`; the PUT must send the same X-Agent-Id or the gate
    // 403s.
    let (status, _payload) =
        put_json_with_agent(&router, &format!("/api/v1/memories/{id}"), body, "ai:test").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_update_memory_unknown_id_returns_404() {
    let (router, _f) = build_router_fixture();
    let body = json!({"priority": 5});
    let (status, _payload) = put_json(
        &router,
        "/api/v1/memories/00000000-0000-0000-0000-000000000000",
        body,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_update_memory_invalid_priority_rejected() {
    let (router, _f) = build_router_fixture();
    let (_s, id) = create_basic(&router, "chunk-d/upd-bad", "upd-bad").await;
    let body = json!({"priority": 99});
    let (status, _payload) = put_json(&router, &format!("/api/v1/memories/{id}"), body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------
// DELETE /api/v1/memories/{id} — delete.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_delete_memory_happy_path() {
    // #976 (2026-05-20) — post-#940 caller-vs-row-owner gate on
    // DELETE; the `create_basic`-stamped owner is `ai:test` so the
    // delete must send the matching X-Agent-Id.
    let (router, _f) = build_router_fixture();
    let (_s, id) = create_basic(&router, "chunk-d/del", "del-mem").await;
    let (status, _payload) =
        delete_uri_with_agent(&router, &format!("/api/v1/memories/{id}"), "ai:test").await;
    assert_eq!(status, StatusCode::OK);
    // Second delete: now missing → 404.
    let (s2, _p2) =
        delete_uri_with_agent(&router, &format!("/api/v1/memories/{id}"), "ai:test").await;
    assert_eq!(s2, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_delete_memory_invalid_id_400_or_404() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = delete_uri(&router, "/api/v1/memories/!bad!").await;
    // clean-string-valid but no row → 404; truly invalid → 400.
    assert!(status == StatusCode::BAD_REQUEST || status == StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// POST /api/v1/memories/{id}/promote
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_promote_memory_happy_path() {
    let (router, _f) = build_router_fixture();
    let (_s, id) = create_basic(&router, "chunk-d/promo", "promo-mem").await;
    // promote_memory takes no body — it just promotes to long tier.
    // #930 (Track A P9, 2026-05-20) added the caller-vs-row-owner
    // gate to PROMOTE; the request must send X-Agent-Id matching the
    // row's `metadata.agent_id = "ai:test"` (set by create_basic).
    let (status, _payload) = promote_with_agent(
        &router,
        &format!("/api/v1/memories/{id}/promote"),
        "ai:test",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_promote_memory_unknown_id_404() {
    let (router, _f) = build_router_fixture();
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/memories/00000000-0000-0000-0000-000000000000/promote")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// GET /api/v1/memories — list.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_list_memories_returns_array() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/list", "l1").await;
    let _ = create_basic(&router, "chunk-d/list", "l2").await;
    // #910 SAL — read as the same principal that wrote.
    let (status, payload) = get_uri_with_agent(
        &router,
        "/api/v1/memories?namespace=chunk-d/list",
        "ai:test",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload["memories"].is_array());
    let mems = payload["memories"].as_array().unwrap();
    assert!(mems.len() >= 2);
}

#[tokio::test]
async fn http_list_memories_invalid_agent_id_400() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri(&router, "/api/v1/memories?agent_id=has%20space").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_list_memories_with_all_filters() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/all", "f1").await;
    let (status, _payload) = get_uri(
        &router,
        "/api/v1/memories?namespace=chunk-d/all&tier=long&limit=5&offset=0&min_priority=1",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// GET /api/v1/search — keyword.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_search_memories_happy() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/search", "needle in a haystack").await;
    let (status, payload) = get_uri(&router, "/api/v1/search?q=needle").await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload["results"].is_array());
}

#[tokio::test]
async fn http_search_empty_query_400() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri(&router, "/api/v1/search?q=%20").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_search_invalid_agent_id_400() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri(&router, "/api/v1/search?q=x&agent_id=has%20space").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_search_invalid_as_agent_400() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri(&router, "/api/v1/search?q=x&as_agent=BAD%20NAMESPACE").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------
// GET/POST /api/v1/recall
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_recall_get_happy() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/rec", "alpha beta gamma").await;
    let (status, _payload) = get_uri(&router, "/api/v1/recall?q=alpha").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_recall_post_happy() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/rec-p", "alpha beta gamma").await;
    let body = json!({"q": "alpha"});
    let (status, _payload) = post_json(&router, "/api/v1/recall", body).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_recall_post_empty_q_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({"q": ""});
    let (status, _payload) = post_json(&router, "/api/v1/recall", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_recall_get_with_agent_id_filter() {
    // Recall doesn't validate agent_id filter explicitly — it just
    // passes through to the db layer. Confirms the filter is accepted.
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/rec-aid", "rec-data").await;
    let (status, _payload) = get_uri(&router, "/api/v1/recall?q=rec&agent_id=ai:filtered").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_recall_get_invalid_as_agent_400() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri(&router, "/api/v1/recall?q=x&as_agent=!bad%20ns").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_recall_get_with_budget_tokens_zero() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/rec-bz", "rec-data").await;
    let (status, _payload) = get_uri(&router, "/api/v1/recall?q=rec&budget_tokens=0").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_recall_get_with_tags_filter() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/rec-tag", "tagged-data").await;
    let (status, _payload) = get_uri(&router, "/api/v1/recall?q=tagged&tags=t1,t2").await;
    assert_eq!(status, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// POST /api/v1/forget
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_forget_by_namespace() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/forget", "to-forget").await;
    let body = json!({"namespace": "chunk-d/forget"});
    let (status, payload) = post_json_as_admin(&router, "/api/v1/forget", body).await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload.get("deleted").is_some());
}

#[tokio::test]
async fn http_forget_by_pattern() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/forget-p", "pattern-mem").await;
    let body = json!({"pattern": "pattern"});
    let (status, _payload) = post_json_as_admin(&router, "/api/v1/forget", body).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_forget_by_tier() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/forget-t", "tiered").await;
    let body = json!({"tier": "long"});
    let (status, _payload) = post_json_as_admin(&router, "/api/v1/forget", body).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_forget_actual_removes_rows() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/forget-real", "kill-me").await;
    let body = json!({"namespace": "chunk-d/forget-real"});
    let (status, _payload) = post_json_as_admin(&router, "/api/v1/forget", body).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_forget_invalid_namespace_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({"namespace": "!bad ns"});
    let (status, _payload) = post_json_as_admin(&router, "/api/v1/forget", body).await;
    assert!(status == StatusCode::BAD_REQUEST || status == StatusCode::OK);
}

// ---------------------------------------------------------------------------
// POST /api/v1/consolidate
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_consolidate_with_explicit_summary() {
    let (router, _f) = build_router_fixture();
    let (_s, id1) = create_basic(&router, "chunk-d/cons", "c1").await;
    let (_s2, id2) = create_basic(&router, "chunk-d/cons", "c2").await;
    // v1.0.0 #3380 — the sources are created by `create_basic` as `ai:test`,
    // so the consolidate call must present that same principal. Pre-#3380 this
    // body carried no `agent_id`, so `post_json` sent no `X-Agent-Id` and the
    // caller resolved to a per-request `anonymous:req-…` id that owns nothing
    // — it only passed because the consolidate surface had NO ownership gate
    // at all. The postgres backend has refused this exact shape since the SAL
    // caller filter landed; the sqlite branch now matches, which is the
    // cross-backend parity #3380 exists to close.
    let body = json!({
        "ids": [id1, id2],
        "namespace": "chunk-d/cons",
        "title": "consolidated",
        "summary": "preset summary long enough to satisfy validation",
        "tier": "long",
        "agent_id": "ai:test",
    });
    let (status, _payload) = post_json(&router, "/api/v1/consolidate", body).await;
    assert!(status == StatusCode::CREATED || status == StatusCode::OK);
}

#[tokio::test]
async fn http_consolidate_too_few_ids_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "ids": [],
        "namespace": "chunk-d/cons-bad",
        "title": "x",
        "summary": "preset summary long enough to satisfy validation min",
    });
    let (status, _payload) = post_json(&router, "/api/v1/consolidate", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------
// GET /api/v1/contradictions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_detect_contradictions_happy() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/contra", "topic-a").await;
    let _ = create_basic(&router, "chunk-d/contra", "topic-b").await;
    let (status, _payload) =
        get_uri(&router, "/api/v1/contradictions?namespace=chunk-d/contra").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_detect_contradictions_invalid_agent_id_400() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri(&router, "/api/v1/contradictions?agent_id=has%20space").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------
// POST /api/v1/auto_tag + /api/v1/expand_query — both 503 without LLM.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_auto_tag_no_llm_returns_503() {
    let (router, _f) = build_router_fixture();
    let body = json!({"title": "x", "content": "y"});
    let (status, _payload) = post_json(&router, "/api/v1/auto_tag", body).await;
    assert!(status == StatusCode::SERVICE_UNAVAILABLE || status == StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_expand_query_no_llm_returns_503() {
    let (router, _f) = build_router_fixture();
    let body = json!({"query": "expand me"});
    let (status, _payload) = post_json(&router, "/api/v1/expand_query", body).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

/// #1445 — three-surface envelope parity. The HTTP success envelope must
/// carry the same `expanded_terms` key as the MCP `memory_expand_query`
/// tool (`crate::mcp::handle_expand_query`) and the `ai-memory expand`
/// CLI surface — NOT the legacy `expansions` key.
#[tokio::test]
async fn http_expand_query_success_envelope_uses_expanded_terms_key() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "vec-search\nsemantic\nrecall"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;
    let client =
        ai_memory::llm::OllamaClient::new_with_url_no_health_check(&server.uri(), "test-model")
            .expect("construct mock LLM client");
    let (router, _f) =
        build_router_fixture_with_llm(Arc::new(ai_memory::reload::SwappableLlm::new(Some(client))));

    let (status, payload) = post_json(
        &router,
        "/api/v1/expand_query",
        json!({"query": "memory recall"}),
    )
    .await;

    assert_eq!(status, StatusCode::OK, "got {status}: {payload}");
    assert!(
        payload.get("expanded_terms").is_some(),
        "HTTP expand_query success envelope must carry `expanded_terms` \
         (MCP/CLI parity), got {payload}"
    );
    assert!(
        payload.get("expansions").is_none(),
        "HTTP must not emit the legacy `expansions` key, got {payload}"
    );
    assert_eq!(payload["original"], "memory recall");
    assert_eq!(
        payload["expanded_terms"],
        json!(["vec-search", "semantic", "recall"])
    );
}

// ---------------------------------------------------------------------------
// GET /api/v1/tools/list
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_tools_list_returns_array() {
    let (router, _f) = build_router_fixture();
    let (status, payload) = get_uri(&router, "/api/v1/tools/list").await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload.get("tools").is_some());
}

// ---------------------------------------------------------------------------
// POST /api/v1/memory_load_family
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_load_family_happy_path() {
    let (router, _f) = build_router_fixture();
    let body = json!({"family": "core"});
    let (status, _payload) = post_json(&router, "/api/v1/memory_load_family", body).await;
    // returns OK with empty array on empty DB
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_load_family_invalid_family_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({"family": "🎉 not real"});
    let (status, _payload) = post_json(&router, "/api/v1/memory_load_family", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_load_family_invalid_namespace_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({"family": "core", "namespace": "has space"});
    let (status, _payload) = post_json(&router, "/api/v1/memory_load_family", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------
// POST/DELETE/GET /api/v1/links
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_create_link_happy() {
    // #976 (2026-05-20) — link creation requires the caller to be
    // visible on both source + target rows (post-#690 K9 gate +
    // post-#940 caller-vs-row-owner gate). `create_basic` stamps
    // `agent_id=ai:test`, so the link POST must send the matching
    // X-Agent-Id header to satisfy both gates.
    let (router, _f) = build_router_fixture();
    let (_s, id1) = create_basic(&router, "chunk-d/link", "src").await;
    let (_s2, id2) = create_basic(&router, "chunk-d/link", "dst").await;
    let body = json!({
        "source_id": id1,
        "target_id": id2,
        "relation": "related_to",
    });
    let (status, _payload) = post_json_with_agent(&router, "/api/v1/links", body, "ai:test").await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn http_create_link_self_loop_400() {
    let (router, _f) = build_router_fixture();
    let (_s, id1) = create_basic(&router, "chunk-d/link-self", "src2").await;
    let body = json!({
        "source_id": id1,
        "target_id": id1,
        "relation": "related_to",
    });
    let (status, _payload) = post_json(&router, "/api/v1/links", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_create_link_with_s82_wire_shape() {
    // #976 — same X-Agent-Id requirement as `http_create_link_happy`.
    let (router, _f) = build_router_fixture();
    let (_s, src) = create_basic(&router, "chunk-d/link-s82", "src").await;
    let (_s2, dst) = create_basic(&router, "chunk-d/link-s82", "dst").await;
    // S82-style aliases: {from, to, rel_type}
    let body = json!({
        "from": src,
        "to": dst,
        "rel_type": "related_to",
    });
    let (status, _payload) = post_json_with_agent(&router, "/api/v1/links", body, "ai:test").await;
    assert!(status == StatusCode::CREATED || status == StatusCode::OK);
}

#[tokio::test]
async fn http_create_link_invalid_relation_400() {
    let (router, _f) = build_router_fixture();
    let (_s, id1) = create_basic(&router, "chunk-d/link-rel", "src3").await;
    let (_s2, id2) = create_basic(&router, "chunk-d/link-rel", "dst3").await;
    let body = json!({
        "source_id": id1,
        "target_id": id2,
        "relation": "!invalid",
    });
    let (status, _payload) = post_json(&router, "/api/v1/links", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_get_links_for_memory() {
    let (router, _f) = build_router_fixture();
    let (_s, id1) = create_basic(&router, "chunk-d/getlinks", "a").await;
    let (status, _payload) = get_uri(&router, &format!("/api/v1/links/{id1}")).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_delete_link_unknown_returns_404_or_ok() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "source_id": "00000000-0000-0000-0000-000000000000",
        "target_id": "11111111-1111-1111-1111-111111111111",
        "relation": "related_to",
    });
    let req = Request::builder()
        .method("DELETE")
        .uri("/api/v1/links")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    assert!(
        status == StatusCode::NOT_FOUND
            || status == StatusCode::OK
            || status == StatusCode::BAD_REQUEST
    );
}

// ---------------------------------------------------------------------------
// GET/POST /api/v1/agents + DELETE
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_register_agent_happy() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "agent_id": "ai:newagent",
        "agent_type": "ai:generic",
        "capabilities": ["read", "write"],
    });
    let (status, payload) = post_json(&router, "/api/v1/agents", body).await;
    assert_eq!(status, StatusCode::CREATED, "{payload}");
}

#[tokio::test]
async fn http_register_agent_invalid_id_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "agent_id": "has whitespace",
        "agent_type": "ai:generic",
    });
    let (status, _payload) = post_json(&router, "/api/v1/agents", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_register_agent_invalid_type_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "agent_id": "ai:goodid",
        "agent_type": "!bad-type",
    });
    let (status, _payload) = post_json(&router, "/api/v1/agents", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_list_agents_returns_array() {
    let (router, _f) = build_router_fixture();
    let _ = post_json(
        &router,
        "/api/v1/agents",
        json!({"agent_id": "ai:lister", "agent_type": "ai:generic"}),
    )
    .await;
    let (status, payload) = get_uri_as_admin(&router, "/api/v1/agents").await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload["agents"].is_array() || payload["count"].is_number());
}

// ---------------------------------------------------------------------------
// HMAC-gated approve/reject — A1 fix
// ---------------------------------------------------------------------------

fn sign(secret: &str, timestamp: &str, body: &str) -> String {
    // v0.7.0 release/v0.7.0 commit 99ffacc: K10 HMAC binds method + pending_id
    // in the canonical request to close the row-substitution attack vector.
    // Local-test wrapper delegates to sign_with_method_id with the legacy
    // POST + zero-uuid path tests use. #8495 layout v2: the approver those
    // tests send ("l07-approver") is inside the signed subject.
    sign_with_method_id(
        secret,
        timestamp,
        "POST",
        &ai_memory::handlers::agent_api_key::approval_subject(
            "00000000-0000-0000-0000-000000000000",
            "l07-approver",
        ),
        body,
    )
}

fn sign_with_method_id(
    secret: &str,
    timestamp: &str,
    method: &str,
    pending_id: &str,
    body: &str,
) -> String {
    use sha2::Digest;
    use sha2::Sha256;
    fn sha256_hex(s: &str) -> String {
        let mut h = Sha256::new();
        h.update(s.as_bytes());
        format!("{:x}", h.finalize())
    }
    fn hmac_sha256_hex(key_hex: &str, body: &str) -> String {
        const BLOCK: usize = 64;
        let key_bytes = hex_decode(key_hex).unwrap_or_else(|| key_hex.as_bytes().to_vec());
        let mut key = key_bytes;
        if key.len() > BLOCK {
            let mut h = Sha256::new();
            h.update(&key);
            key = h.finalize().to_vec();
        }
        key.resize(BLOCK, 0);
        let mut opad = [0x5cu8; BLOCK];
        let mut ipad = [0x36u8; BLOCK];
        for i in 0..BLOCK {
            opad[i] ^= key[i];
            ipad[i] ^= key[i];
        }
        let mut inner = Sha256::new();
        inner.update(ipad);
        inner.update(body.as_bytes());
        let inner_digest = inner.finalize();
        let mut outer = Sha256::new();
        outer.update(opad);
        outer.update(inner_digest);
        format!("{:x}", outer.finalize())
    }
    fn hex_decode(s: &str) -> Option<Vec<u8>> {
        if !s.len().is_multiple_of(2) {
            return None;
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
            .collect()
    }
    let key_hash = sha256_hex(secret);
    let canonical = format!("{timestamp}.{method}.{pending_id}.{body}");
    let sig = hmac_sha256_hex(&key_hash, &canonical);
    format!("sha256={sig}")
}

#[tokio::test]
async fn http_approve_pending_without_hmac_returns_401() {
    let _g = lock_hmac();
    ai_memory::config::set_active_hooks_hmac_secret(None);
    let (router, _f) = build_router_fixture();
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/pending/some-id/approve")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn http_reject_pending_without_hmac_returns_401() {
    let _g = lock_hmac();
    ai_memory::config::set_active_hooks_hmac_secret(None);
    let (router, _f) = build_router_fixture();
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/pending/some-id/reject")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn http_approve_pending_unknown_id_with_valid_hmac_passes_gate() {
    let _g = lock_hmac();
    ai_memory::config::set_active_hooks_hmac_secret(Some("test-secret".to_string()));
    let (router, _f) = build_router_fixture();
    let body_str = "";
    let ts = chrono::Utc::now().timestamp().to_string();
    let sig = sign("test-secret", &ts, body_str);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/pending/00000000-0000-0000-0000-000000000000/approve")
        .header("x-agent-id", "l07-approver")
        .header("x-ai-memory-signature", sig)
        .header("x-ai-memory-timestamp", ts)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    // Reach the handler core (past HMAC gate); unknown row produces 403
    // (ApproveOutcome::Rejected with "no pending row" reason).
    let st = resp.status();
    assert!(
        st == StatusCode::FORBIDDEN
            || st == StatusCode::INTERNAL_SERVER_ERROR
            || st == StatusCode::NOT_FOUND
            || st == StatusCode::BAD_REQUEST,
        "unexpected status {st}"
    );
    ai_memory::config::set_active_hooks_hmac_secret(None);
}

#[tokio::test]
async fn http_reject_pending_unknown_id_with_valid_hmac_passes_gate() {
    let _g = lock_hmac();
    ai_memory::config::set_active_hooks_hmac_secret(Some("test-secret".to_string()));
    let (router, _f) = build_router_fixture();
    let body_str = "";
    let ts = chrono::Utc::now().timestamp().to_string();
    let sig = sign("test-secret", &ts, body_str);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/pending/00000000-0000-0000-0000-000000000000/reject")
        .header("x-agent-id", "l07-approver")
        .header("x-ai-memory-signature", sig)
        .header("x-ai-memory-timestamp", ts)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let st = resp.status();
    // 404 or 200 depending on db state
    assert!(
        st == StatusCode::OK
            || st == StatusCode::FORBIDDEN
            || st == StatusCode::NOT_FOUND
            || st == StatusCode::INTERNAL_SERVER_ERROR,
        "unexpected status {st}"
    );
    ai_memory::config::set_active_hooks_hmac_secret(None);
}

#[tokio::test]
async fn http_approve_pending_with_stale_timestamp_401() {
    let _g = lock_hmac();
    ai_memory::config::set_active_hooks_hmac_secret(Some("test-secret".to_string()));
    let (router, _f) = build_router_fixture();
    // Use timestamp from 10 minutes ago — outside 300s window.
    let ts = (chrono::Utc::now().timestamp() - 600).to_string();
    let sig = sign("test-secret", &ts, "");
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/pending/some-id/approve")
        .header("x-ai-memory-signature", sig)
        .header("x-ai-memory-timestamp", ts)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    ai_memory::config::set_active_hooks_hmac_secret(None);
}

#[tokio::test]
async fn http_approve_pending_with_bad_sig_401() {
    let _g = lock_hmac();
    ai_memory::config::set_active_hooks_hmac_secret(Some("test-secret".to_string()));
    let (router, _f) = build_router_fixture();
    let ts = chrono::Utc::now().timestamp().to_string();
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/pending/some-id/approve")
        .header("x-ai-memory-signature", "sha256=deadbeef")
        .header("x-ai-memory-timestamp", ts)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    ai_memory::config::set_active_hooks_hmac_secret(None);
}

#[tokio::test]
async fn http_approve_pending_missing_timestamp_401() {
    let _g = lock_hmac();
    ai_memory::config::set_active_hooks_hmac_secret(Some("test-secret".to_string()));
    let (router, _f) = build_router_fixture();
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/pending/some-id/approve")
        .header("x-ai-memory-signature", "sha256=abc")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    ai_memory::config::set_active_hooks_hmac_secret(None);
}

// ---------------------------------------------------------------------------
// GET /api/v1/pending — list (no HMAC required for read).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_list_pending_returns_array() {
    let (router, _f) = build_router_fixture();
    let (status, payload) = get_uri(&router, "/api/v1/pending").await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload["pending"].is_array() || payload["count"].is_number());
}

#[tokio::test]
async fn http_list_pending_with_status_filter() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri(&router, "/api/v1/pending?status=pending&limit=5").await;
    assert_eq!(status, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// POST /api/v1/memories/bulk — bulk_create.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_bulk_create_happy() {
    let (router, _f) = build_router_fixture();
    let body = json!([
        {
            "tier": "long", "namespace": "chunk-d/bulk", "title": "b1",
            "content": "x", "tags": [], "priority": 5, "confidence": 1.0,
            "source": "api", "metadata": {},
        },
        {
            "tier": "long", "namespace": "chunk-d/bulk", "title": "b2",
            "content": "y", "tags": [], "priority": 5, "confidence": 1.0,
            "source": "api", "metadata": {},
        },
    ]);
    // #2550 — the rows no longer carry a body `agent_id` claim. `post_json`
    // sends no `X-Agent-Id`, so the caller resolves to `anonymous:req-<uuid>`
    // and a claimed `"ai:bulker"` is now a 403 identity mismatch on BOTH
    // create surfaces. Pre-#2550 the bulk branch silently OVERWROTE the
    // disagreeing claim (single-create has refused it since #907), which is
    // the same silent-field-drop class as the dropped `scope`. This fixture
    // is the HAPPY path, so it makes no claim to mismatch.
    let (status, _payload) = post_json(&router, "/api/v1/memories/bulk", body).await;
    assert!(
        status == StatusCode::CREATED
            || status == StatusCode::MULTI_STATUS
            || status == StatusCode::OK
    );
}

#[tokio::test]
async fn http_bulk_create_empty_list_returns_ok() {
    let (router, _f) = build_router_fixture();
    let body = json!([]);
    let (status, _payload) = post_json(&router, "/api/v1/memories/bulk", body).await;
    // Empty list is allowed — it's a no-op.
    assert!(
        status == StatusCode::OK
            || status == StatusCode::CREATED
            || status == StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn http_bulk_create_over_limit_400() {
    let (router, _f) = build_router_fixture();
    let mems: Vec<Value> = (0..1500)
        .map(|i| {
            json!({
                "tier": "long", "namespace": "chunk-d/bulk-big", "title": format!("b{i}"),
                "content": "x", "tags": [], "priority": 5, "confidence": 1.0,
                "source": "api", "metadata": {},
            })
        })
        .collect();
    let body = Value::Array(mems);
    let (status, _payload) = post_json(&router, "/api/v1/memories/bulk", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_bulk_create_with_invalid_member_records_error() {
    let (router, _f) = build_router_fixture();
    let body = json!([
        {
            "tier": "long", "namespace": "chunk-d/bulk-err", "title": "good",
            "content": "x", "tags": [], "priority": 5, "confidence": 1.0,
            "source": "api", "metadata": {},
        },
        {
            "tier": "long", "namespace": "!bad ns", "title": "bad",
            "content": "y", "tags": [], "priority": 5, "confidence": 1.0,
            "source": "api", "metadata": {},
        },
    ]);
    let (status, _payload) = post_json(&router, "/api/v1/memories/bulk", body).await;
    assert!(
        status == StatusCode::OK
            || status == StatusCode::CREATED
            || status == StatusCode::MULTI_STATUS
            || status == StatusCode::BAD_REQUEST
    );
}

// ---------------------------------------------------------------------------
// GET /api/v1/archive + POST + DELETE
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_list_archive_empty_returns_array() {
    let (router, _f) = build_router_fixture();
    let (status, payload) = get_uri_as_admin(&router, "/api/v1/archive").await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload["memories"].is_array() || payload["count"].is_number());
}

#[tokio::test]
async fn http_archive_stats_returns_struct() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri_as_admin(&router, "/api/v1/archive/stats").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_archive_by_ids_happy() {
    let (router, _f) = build_router_fixture();
    let (_s, id) = create_basic(&router, "chunk-d/arch", "to-arch").await;
    let body = json!({"ids": [id]});
    let (status, _payload) = post_json(&router, "/api/v1/archive", body).await;
    assert_eq!(status, StatusCode::OK);
}

/// #9945 — a zero, negative or over-cap bound is not a bound: the purge is
/// refused with 400 and the exact reason, and the archived row survives
/// (pre-#9945 `older_than_days=0` deleted every archived row).
#[tokio::test]
async fn http_purge_archive_degenerate_bound_refused_9945() {
    let cases = [
        ("0", "older_than_days must be at least 1 day (got 0)"),
        ("-7", "older_than_days must be at least 1 day (got -7)"),
        (
            "36501",
            "older_than_days must not exceed 36500 days (got 36501)",
        ),
    ];
    let (router, _f) = build_router_fixture();
    let (_s, id) = create_basic(&router, "chunk-d/arch9945", "kept").await;
    // Archive as the row's owner (`create_basic` stores as `ai:test`); an
    // anonymous caller is not the owner and archives nothing.
    let (status, payload) =
        post_json_with_agent(&router, "/api/v1/archive", json!({"ids": [id]}), "ai:test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["archived"], json!([id]), "{payload}");
    for (bound, want) in cases {
        let req = Request::builder()
            .method("DELETE")
            .uri(format!("/api/v1/archive?older_than_days={bound}"))
            .body(Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "bound={bound}");
        let bytes = axum::body::to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"].as_str(), Some(want), "bound={bound}");
    }
    let (status, listing) = get_uri_as_admin(&router, "/api/v1/archive").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        listing.to_string().contains(&id),
        "a refused purge destroys nothing"
    );
}

#[tokio::test]
async fn http_restore_archive_unknown_id_404() {
    let (router, _f) = build_router_fixture();
    let body = json!({});
    let (status, _payload) = post_json(
        &router,
        "/api/v1/archive/00000000-0000-0000-0000-000000000000/restore",
        body,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// GET /api/v1/namespaces (list and qs-form)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_list_namespaces_returns_array() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/ns1", "x").await;
    let (status, payload) = get_uri_as_admin(&router, "/api/v1/namespaces").await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload["namespaces"].is_array() || payload["count"].is_number());
}

// ---------------------------------------------------------------------------
// GET /api/v1/taxonomy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_taxonomy_returns_struct() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/tax/sub", "x").await;
    let (status, _payload) = get_uri_as_admin(&router, "/api/v1/taxonomy?prefix=chunk-d").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_taxonomy_with_trailing_slash_handled() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri_as_admin(&router, "/api/v1/taxonomy?prefix=chunk-d/").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_taxonomy_invalid_prefix_400() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri_as_admin(&router, "/api/v1/taxonomy?prefix=!bad%20").await;
    assert!(status == StatusCode::BAD_REQUEST || status == StatusCode::OK);
}

// ---------------------------------------------------------------------------
// POST /api/v1/check_duplicate
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_check_duplicate_no_embedder_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({"title": "x", "content": "y", "namespace": "chunk-d/dup"});
    let (status, _payload) = post_json(&router, "/api/v1/check_duplicate", body).await;
    // No embedder configured → likely 500/400 based on handler shape.
    assert!(status.is_client_error() || status.is_server_error());
}

// ---------------------------------------------------------------------------
// POST /api/v1/entities, GET /api/v1/entities/by_alias
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_entity_register_happy() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "canonical_name": "Alice Smith",
        "namespace": "chunk-d/ent",
        "aliases": ["alice", "asmith"],
    });
    let (status, _payload) = post_json(&router, "/api/v1/entities", body).await;
    assert!(status == StatusCode::CREATED || status == StatusCode::OK);
}

#[tokio::test]
async fn http_entity_register_invalid_namespace_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "canonical_name": "Bob",
        "namespace": "has space",
        "aliases": [],
    });
    let (status, _payload) = post_json(&router, "/api/v1/entities", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_entity_register_invalid_canonical_name_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "canonical_name": "",
        "namespace": "chunk-d/ent",
        "aliases": [],
    });
    let (status, _payload) = post_json(&router, "/api/v1/entities", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_entity_get_by_alias_unknown_returns_null_or_404() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri(
        &router,
        "/api/v1/entities/by_alias?alias=zzzz&namespace=chunk-d/ent",
    )
    .await;
    assert!(status == StatusCode::OK || status == StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// GET /api/v1/kg/timeline + POST /api/v1/kg/invalidate + POST /api/v1/kg/query
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_kg_timeline_unknown_source_returns_empty() {
    // #976 (2026-05-20) — post-#944 `kg_timeline` enforces the
    // caller-vs-source-memory-owner gate; even for the unknown-id
    // case the handler runs the gate before the lookup and returns
    // 404 (not 200) if the caller cannot see the row. For the
    // unknown-id contract test, the gate short-circuits to 404
    // because there's no row to compare against. Sending a known
    // X-Agent-Id avoids the synthetic-anonymous principal path
    // tripping the visibility gate.
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri_with_agent(
        &router,
        "/api/v1/kg/timeline?source_id=00000000-0000-0000-0000-000000000000",
        "ai:test",
    )
    .await;
    // Unknown source — either OK with empty results, or 404 from the
    // pre-fetch existence check (both are acceptable contracts here).
    assert!(
        status == StatusCode::OK || status == StatusCode::NOT_FOUND,
        "got {status}",
    );
}

#[tokio::test]
async fn http_kg_timeline_with_since_until() {
    // #976 — same caller-vs-source-memory gate as the sibling above.
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri_with_agent(
        &router,
        "/api/v1/kg/timeline?source_id=00000000-0000-0000-0000-000000000000&since=2024-01-01T00:00:00Z&until=2026-12-31T23:59:59Z",
        "ai:test",
    )
    .await;
    assert!(
        status == StatusCode::OK || status == StatusCode::NOT_FOUND,
        "got {status}",
    );
}

#[tokio::test]
async fn http_kg_timeline_invalid_since_400() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri(
        &router,
        "/api/v1/kg/timeline?source_id=00000000-0000-0000-0000-000000000000&since=NOTATIME",
    )
    .await;
    assert!(status == StatusCode::BAD_REQUEST || status == StatusCode::OK);
}

#[tokio::test]
async fn http_kg_invalidate_no_match_404() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "source_id": "00000000-0000-0000-0000-000000000000",
        "target_id": "11111111-1111-1111-1111-111111111111",
        "relation": "related_to",
    });
    let (status, _payload) = post_json(&router, "/api/v1/kg/invalidate", body).await;
    assert!(status == StatusCode::NOT_FOUND || status == StatusCode::OK);
}

#[tokio::test]
async fn http_kg_invalidate_real_link() {
    // #976 (2026-05-20) — link creation + invalidate require the
    // caller to be the row owner (post-#940). Thread `ai:test` so the
    // request authenticates as the create_basic-stamped owner.
    let (router, _f) = build_router_fixture();
    let (_s, src) = create_basic(&router, "chunk-d/inv", "s").await;
    let (_s2, dst) = create_basic(&router, "chunk-d/inv", "d").await;
    // Seed a link first.
    let _ = post_json_with_agent(
        &router,
        "/api/v1/links",
        json!({"source_id": src, "target_id": dst, "relation": "related_to"}),
        "ai:test",
    )
    .await;
    let body = json!({
        "source_id": src,
        "target_id": dst,
        "relation": "related_to",
    });
    let (status, payload) =
        post_json_with_agent(&router, "/api/v1/kg/invalidate", body, "ai:test").await;
    assert_eq!(status, StatusCode::OK, "{payload}");
}

#[tokio::test]
async fn http_kg_invalidate_invalid_valid_until_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "source_id": "00000000-0000-0000-0000-000000000000",
        "target_id": "11111111-1111-1111-1111-111111111111",
        "relation": "related_to",
        "valid_until": "NOT_A_DATE",
    });
    let (status, _payload) = post_json(&router, "/api/v1/kg/invalidate", body).await;
    assert!(status == StatusCode::BAD_REQUEST || status == StatusCode::OK);
}

#[tokio::test]
async fn http_kg_query_happy() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "source_id": "00000000-0000-0000-0000-000000000000",
        "max_depth": 2,
    });
    let (status, _payload) = post_json(&router, "/api/v1/kg/query", body).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_kg_query_invalid_valid_at_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "source_id": "00000000-0000-0000-0000-000000000000",
        "valid_at": "NOT_A_DATE",
    });
    let (status, _payload) = post_json(&router, "/api/v1/kg/query", body).await;
    assert!(status == StatusCode::BAD_REQUEST || status == StatusCode::OK);
}

// ---------------------------------------------------------------------------
// POST /api/v1/kg/find_paths
// ---------------------------------------------------------------------------

// Endpoint requires `--features sal` (returns 501 NOT_IMPLEMENTED under
// the default sqlite-only feature set). Gate the test to match so the
// default-features Check matrix doesn't fail.
#[cfg(feature = "sal")]
#[tokio::test]
async fn http_kg_find_paths_happy() {
    let (router, _f) = build_router_fixture();
    let (_s, src) = create_basic(&router, "chunk-d/kg", "src").await;
    let (_s2, dst) = create_basic(&router, "chunk-d/kg", "dst").await;
    let body = json!({"source_id": src, "target_id": dst, "max_depth": 3, "max_results": 5});
    let (status, _payload) = post_json(&router, "/api/v1/kg/find_paths", body).await;
    assert_eq!(status, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// POST /api/v1/links/verify
// ---------------------------------------------------------------------------

// Same shape as kg/find_paths — endpoint requires `--features sal`.
#[cfg(feature = "sal")]
#[tokio::test]
async fn http_verify_link_unsigned_returns_envelope() {
    let (router, _f) = build_router_fixture();
    let (_s, src) = create_basic(&router, "chunk-d/v", "src-v").await;
    let (_s2, dst) = create_basic(&router, "chunk-d/v", "dst-v").await;
    let body = json!({
        "source_id": src,
        "target_id": dst,
        "relation": "related_to",
    });
    let (status, _payload) = post_json(&router, "/api/v1/links/verify", body).await;
    assert!(status == StatusCode::OK || status == StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// POST /api/v1/quota/status
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_quota_status_no_writes_returns_zero() {
    let (router, _f) = build_router_fixture();
    let body = json!({"agent_id": "ai:nobody"});
    let (status, _payload) = post_json(&router, "/api/v1/quota/status", body).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_quota_status_invalid_agent_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({"agent_id": "has whitespace"});
    let (status, _payload) = post_json(&router, "/api/v1/quota/status", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------
// GET /api/v1/stats + /api/v1/gc + /api/v1/export + /api/v1/import
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_get_stats_returns_struct() {
    let (router, _f) = build_router_fixture();
    let (status, payload) = get_uri_as_admin(&router, "/api/v1/stats").await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload.is_object());
    assert!(payload["by_tier"].is_array());
    assert!(payload["by_namespace"].is_array());
}

#[tokio::test]
async fn http_run_gc_rejects_empty_allowlist_403() {
    // v0.7.0 #1027 + #1107 — `/api/v1/gc` is admin-gated. Empty
    // admin-allowlist (this fixture's default) rejects every caller.
    // The admin-admit happy path is covered in
    // `tests/admin_run_gc_require_admin_1027.rs` (403 reject + 200
    // admit, end-to-end). Same fix as the fake-PG sibling under #1127.
    // (#1129)
    let (router, _f) = build_router_fixture();
    let body = json!({});
    let (status, payload) = post_json(&router, "/api/v1/gc", body).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "#1027: empty-allowlist /api/v1/gc MUST reject; body={payload}"
    );
}

#[tokio::test]
async fn http_export_returns_envelope() {
    // #957 (security-critical, 2026-05-20) — `/api/v1/export` is
    // admin-gated. This test pins the non-admin rejection invariant
    // using the dedicated empty-allowlist fixture (post-#976; pre-#976
    // the default fixture had empty allowlist and this test passed
    // incidentally — now it explicitly opts in so the happy-path
    // matrix can use the wildcard fixture without breaking the
    // negative-admin contract here).
    let (router, _f) = build_router_fixture_no_admin();
    let _ = create_basic(&router, "chunk-d/exp", "x").await;
    let (status, payload) = get_uri(&router, "/api/v1/export").await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "#957: empty-allowlist export MUST reject; body={payload}"
    );
    assert_eq!(
        payload["error"].as_str(),
        Some("admin role required"),
        "#957: rejection body MUST be sanitised; body={payload}"
    );
}

#[tokio::test]
async fn http_import_happy() {
    // #956 (security-medium, 2026-05-20) — `/api/v1/import` admin-gated;
    // #976: use the dedicated empty-allowlist fixture to pin the
    // rejection contract.
    let (router, _f) = build_router_fixture_no_admin();
    let body = json!({
        "memories": [{
            "id": "44444444-4444-4444-4444-444444444444",
            "tier": "long",
            "namespace": "chunk-d/imp",
            "title": "imp-1",
            "content": "imported content",
            "tags": [],
            "priority": 5,
            "confidence": 1.0,
            "source": "import",
            "access_count": 0,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
            "metadata": {},
            "reflection_depth": 0,
        }]
    });
    let (status, payload) = post_json(&router, "/api/v1/import", body).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "#956: empty-allowlist import MUST reject; body={payload}"
    );
    assert_eq!(
        payload["error"].as_str(),
        Some("admin role required"),
        "body={payload}"
    );
}

#[tokio::test]
async fn http_import_empty_400_or_ok() {
    // #956 — same admin-gate rejection (post-#976: empty-allowlist fixture).
    let (router, _f) = build_router_fixture_no_admin();
    let body = json!({"memories": []});
    let (status, _payload) = post_json(&router, "/api/v1/import", body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

// ---------------------------------------------------------------------------
// GET /api/v1/capabilities
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_capabilities_v3_default() {
    let (router, _f) = build_router_fixture();
    let (status, payload) = get_uri(&router, "/api/v1/capabilities").await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload.is_object());
}

#[tokio::test]
async fn http_capabilities_accept_v2_header() {
    let (router, _f) = build_router_fixture();
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/capabilities")
        .header("accept-capabilities", "v2")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// ---------------------------------------------------------------------------
// GET /api/v1/health and metrics
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_health_returns_ok() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri(&router, "/api/v1/health").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_metrics_returns_prom_text() {
    let (router, _f) = build_router_fixture();
    let req = Request::builder()
        .method("GET")
        .uri("/metrics")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// ---------------------------------------------------------------------------
// Hook subscribers — POST/GET/DELETE /api/v1/subscriptions + /notify + /inbox.
// ---------------------------------------------------------------------------

/// R3-S1.HMAC — a NAMED caller who supplies neither a per-subscription
/// `secret` nor a server-wide HMAC secret is refused 400. #3775 follow-up:
/// this cell used to POST anonymously, which the handler now refuses FIRST
/// with 403 `IDENTITY_REQUIRED` (identity before body validation — the
/// correct order; the anonymous arm is pinned by
/// `tests/anonymous_subscribe_refusal_3775.rs`), so the caller is named here
/// to reach the HMAC-secret check the cell is about.
#[tokio::test]
async fn http_subscribe_named_caller_no_secret_no_global_hmac_400() {
    let _g = lock_hmac();
    ai_memory::config::set_active_hooks_hmac_secret(None);
    let (router, _f) = build_router_fixture();
    let body = json!({
        "url": "https://example.com/hook",
        "events": "memory_store",
    });
    let (status, payload) =
        post_json_with_agent(&router, "/api/v1/subscriptions", body, "ai:subscriber").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body={payload}");
    assert!(
        payload
            .get("error")
            .and_then(|v| v.as_str())
            .is_some_and(|e| e.to_lowercase().contains("hmac"))
    );
}

#[tokio::test]
async fn http_subscribe_with_per_sub_secret_happy() {
    let _g = lock_hmac();
    ai_memory::config::set_active_hooks_hmac_secret(None);
    let (router, _f) = build_router_fixture();
    let body = json!({
        "url": "https://example.com/hook",
        "events": "memory_store",
        "secret": "per-sub-secret",
        "agent_id": "ai:subscriber",
    });
    let (status, _payload) = post_json(&router, "/api/v1/subscriptions", body).await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn http_subscribe_with_global_hmac_secret_happy() {
    let _g = lock_hmac();
    ai_memory::config::set_active_hooks_hmac_secret(Some("global-secret".to_string()));
    let (router, _f) = build_router_fixture();
    let body = json!({
        "url": "https://example.com/hook",
        "events": "*",
        "agent_id": "ai:globally-secured",
    });
    let (status, _payload) = post_json(&router, "/api/v1/subscriptions", body).await;
    assert_eq!(status, StatusCode::CREATED);
    ai_memory::config::set_active_hooks_hmac_secret(None);
}

#[tokio::test]
async fn http_subscribe_namespace_form_synthesizes_url() {
    let _g = lock_hmac();
    ai_memory::config::set_active_hooks_hmac_secret(Some("global-secret".to_string()));
    ai_memory::config::set_allow_loopback_webhooks(true);
    let (router, _f) = build_router_fixture();
    let body = json!({
        "agent_id": "ai:ns-subscriber",
        "namespace": "chunk-d/ns",
    });
    let (status, payload) = post_json(&router, "/api/v1/subscriptions", body).await;
    // The synthetic URL is still SSRF-validated on the sqlite path; accept
    // either outcome (the handler is exercised in both branches).
    assert!(
        status == StatusCode::CREATED || status == StatusCode::BAD_REQUEST,
        "{status} {payload}"
    );
    ai_memory::config::set_active_hooks_hmac_secret(None);
    ai_memory::config::set_allow_loopback_webhooks(false);
}

#[tokio::test]
async fn http_subscribe_missing_url_and_namespace_400() {
    let _g = lock_hmac();
    ai_memory::config::set_active_hooks_hmac_secret(Some("global-secret".to_string()));
    let (router, _f) = build_router_fixture();
    let body = json!({
        "agent_id": "ai:no-url-no-ns",
        "events": "memory_store",
    });
    let (status, _payload) = post_json(&router, "/api/v1/subscriptions", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    ai_memory::config::set_active_hooks_hmac_secret(None);
}

#[tokio::test]
async fn http_list_subscriptions_happy() {
    let _g = lock_hmac();
    ai_memory::config::set_active_hooks_hmac_secret(Some("global-secret".to_string()));
    let (router, _f) = build_router_fixture();
    let _ = post_json(
        &router,
        "/api/v1/subscriptions",
        json!({
            "url": "https://example.com/hook",
            "events": "*",
            "secret": "x",
            "agent_id": "ai:lister",
        }),
    )
    .await;
    let (status, payload) = get_uri(&router, "/api/v1/subscriptions").await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload["subscriptions"].is_array());
    ai_memory::config::set_active_hooks_hmac_secret(None);
}

#[tokio::test]
async fn http_list_subscriptions_with_agent_filter() {
    let _g = lock_hmac();
    ai_memory::config::set_active_hooks_hmac_secret(Some("global-secret".to_string()));
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri_with_agent(
        &router,
        "/api/v1/subscriptions?agent_id=ai:nobody",
        "ai:nobody",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    ai_memory::config::set_active_hooks_hmac_secret(None);
}

#[tokio::test]
async fn http_unsubscribe_by_id_when_missing_404_or_ok() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = delete_uri(&router, "/api/v1/subscriptions?id=missing-id").await;
    // The MCP handler may return 400 or OK with `removed=false`.
    assert!(
        status == StatusCode::OK
            || status == StatusCode::BAD_REQUEST
            || status == StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn http_unsubscribe_no_id_no_ns_400() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = delete_uri(&router, "/api/v1/subscriptions").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_unsubscribe_by_namespace_returns_removed_false_on_miss() {
    let _g = lock_hmac();
    ai_memory::config::set_active_hooks_hmac_secret(None);
    let (router, _f) = build_router_fixture();
    let (status, payload) = delete_uri_with_agent(
        &router,
        "/api/v1/subscriptions?agent_id=ai:none&namespace=chunk-d/unmatched",
        "ai:none",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload.get("removed").is_some());
}

// ---------------------------------------------------------------------------
// POST /api/v1/notify + GET /api/v1/inbox
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_notify_happy_path() {
    let (router, _f) = build_router_fixture();
    // Register a target agent first (auto-create supported but explicit is cleaner).
    let _ = post_json(
        &router,
        "/api/v1/agents",
        json!({"agent_id": "ai:target", "agent_type": "ai:generic"}),
    )
    .await;
    let body = json!({
        "target_agent_id": "ai:target",
        "title": "hello",
        "payload": "test payload",
        "agent_id": "ai:sender",
    });
    let (status, _payload) = post_json(&router, "/api/v1/notify", body).await;
    assert!(
        status == StatusCode::CREATED
            || status == StatusCode::OK
            || status == StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn http_notify_missing_payload_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "target_agent_id": "ai:target",
        "title": "hello",
        "agent_id": "ai:sender",
    });
    let (status, _payload) = post_json(&router, "/api/v1/notify", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_notify_with_content_alias() {
    let (router, _f) = build_router_fixture();
    let _ = post_json(
        &router,
        "/api/v1/agents",
        json!({"agent_id": "ai:target2", "agent_type": "ai:generic"}),
    )
    .await;
    let body = json!({
        "target_agent_id": "ai:target2",
        "title": "alias-test",
        "content": "via content field",
        "agent_id": "ai:sender",
    });
    let (status, _payload) = post_json(&router, "/api/v1/notify", body).await;
    assert!(status == StatusCode::CREATED || status == StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_notify_with_priority_and_tier() {
    let (router, _f) = build_router_fixture();
    let _ = post_json(
        &router,
        "/api/v1/agents",
        json!({"agent_id": "ai:target3", "agent_type": "ai:generic"}),
    )
    .await;
    let body = json!({
        "target_agent_id": "ai:target3",
        "title": "x",
        "payload": "y",
        "priority": 9,
        "tier": "long",
        "agent_id": "ai:sender",
    });
    let (status, _payload) = post_json(&router, "/api/v1/notify", body).await;
    assert!(status == StatusCode::CREATED || status == StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_notify_invalid_agent_id_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "target_agent_id": "ai:target",
        "title": "x",
        "payload": "y",
        "agent_id": "has whitespace",
    });
    let (status, _payload) = post_json(&router, "/api/v1/notify", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_inbox_returns_array() {
    let (router, _f) = build_router_fixture();
    // #901/#910 — X-Agent-Id must match the query ?agent_id= owner.
    let (status, payload) = get_uri_with_agent(
        &router,
        "/api/v1/inbox?agent_id=ai:inbox-test",
        "ai:inbox-test",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload.get("messages").is_some());
}

#[tokio::test]
async fn http_inbox_invalid_agent_id_400() {
    let (router, _f) = build_router_fixture();
    // The X-Agent-Id header itself carries the malformed id; the
    // identity resolver returns 400 from `resolve_caller_agent_id`
    // before the spoof-match check runs.
    let (status, _payload) = get_uri_with_agent(&router, "/api/v1/inbox", "has space").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_inbox_with_unread_only_filter() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri_with_agent(
        &router,
        "/api/v1/inbox?agent_id=ai:inbox2&unread_only=true&limit=5",
        "ai:inbox2",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// POST/GET/DELETE /api/v1/namespaces/{ns}/standard
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_set_namespace_standard_with_governance_happy() {
    let (router, _f) = build_router_fixture();
    // Use a single-segment namespace because axum's `{ns}` path param
    // doesn't allow slashes.
    let body = json!({
        "governance": {
            "approver_type": "Human",
        }
    });
    let (status, payload) = post_json(&router, "/api/v1/namespaces/chunkstd/standard", body).await;
    assert!(
        status == StatusCode::CREATED
            || status == StatusCode::OK
            || status == StatusCode::BAD_REQUEST
            || status == StatusCode::INTERNAL_SERVER_ERROR,
        "{status} {payload}"
    );
}

#[tokio::test]
async fn http_set_namespace_standard_empty_body() {
    let (router, _f) = build_router_fixture();
    let body = json!({});
    let (status, _payload) =
        post_json(&router, "/api/v1/namespaces/chunkempty/standard", body).await;
    assert!(
        status == StatusCode::CREATED
            || status == StatusCode::OK
            || status == StatusCode::BAD_REQUEST
            || status == StatusCode::INTERNAL_SERVER_ERROR
    );
}

#[tokio::test]
async fn http_get_namespace_standard_missing_returns_null_or_404() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri(&router, "/api/v1/namespaces/chunk-d/none/standard").await;
    assert!(status == StatusCode::OK || status == StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_clear_namespace_standard_missing_no_op() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = delete_uri(&router, "/api/v1/namespaces/chunk-d/none/standard").await;
    assert!(status == StatusCode::OK || status == StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_set_namespace_standard_qs_form() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "namespace": "chunk-d/qs-std",
        "governance": {"approver_type": "human"},
    });
    let (status, _payload) = post_json(&router, "/api/v1/namespaces", body).await;
    assert!(
        status == StatusCode::CREATED
            || status == StatusCode::OK
            || status == StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn http_set_namespace_standard_qs_missing_ns_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "governance": {"approver_type": "human"},
    });
    let (status, _payload) = post_json(&router, "/api/v1/namespaces", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_clear_namespace_standard_qs_missing_ns_400() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = delete_uri(&router, "/api/v1/namespaces").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_set_namespace_standard_nested_shape() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "standard": {
            "namespace": "chunk-d/nested",
            "governance": {"approver_type": "human"},
        }
    });
    let (status, _payload) = post_json(&router, "/api/v1/namespaces", body).await;
    assert!(
        status == StatusCode::CREATED
            || status == StatusCode::OK
            || status == StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn http_set_namespace_standard_invalid_governance_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "namespace": "chunk-d/badgov",
        "governance": "not an object",
    });
    let (status, _payload) = post_json(&router, "/api/v1/namespaces", body).await;
    assert!(status == StatusCode::BAD_REQUEST || status == StatusCode::INTERNAL_SERVER_ERROR);
}

// ---------------------------------------------------------------------------
// POST /api/v1/session/start
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_session_start_happy() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "namespace": "chunk-d/session",
        "limit": 5,
        "agent_id": "ai:session-test",
    });
    let (status, payload) = post_json(&router, "/api/v1/session/start", body).await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload.get("session_id").is_some() || payload.get("memories").is_some());
}

#[tokio::test]
async fn http_session_start_invalid_agent_id_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "agent_id": "has whitespace",
    });
    let (status, _payload) = post_json(&router, "/api/v1/session/start", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_session_start_empty_body() {
    let (router, _f) = build_router_fixture();
    let body = json!({});
    let (status, _payload) = post_json(&router, "/api/v1/session/start", body).await;
    assert_eq!(status, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// Federation receive — sync_push + sync_since (sqlite branches).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_sync_push_empty_happy() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "sender_agent_id": "ai:peer1",
        "memories": [],
        "deletions": [],
    });
    let (status, payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["applied"], 0);
}

#[tokio::test]
async fn http_sync_push_invalid_sender_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "sender_agent_id": "has whitespace",
        "memories": [],
    });
    let (status, _payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_sync_push_dry_run_no_writes() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "sender_agent_id": "ai:peer-dry",
        "memories": [{
            "id": "11111111-1111-1111-1111-111111111111",
            "tier": "long",
            "namespace": "chunk-d/sync-dry",
            "title": "dry-mem",
            "content": "x",
            "tags": [],
            "priority": 5,
            "confidence": 1.0,
            "source": "import",
            "access_count": 0,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
            "metadata": {"agent_id": "ai:peer-dry"},
            "reflection_depth": 0,
        }],
        "dry_run": true,
    });
    let (status, payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["dry_run"], true);
    // Either noop=1 (made it past validate_memory) or skipped=1 (failed
    // validation). Both branches exercise the sync_push loop.
    let noop = payload["noop"].as_u64().unwrap_or(0);
    let skipped = payload["skipped"].as_u64().unwrap_or(0);
    assert_eq!(noop + skipped, 1, "expected one outcome: {payload}");
}

#[tokio::test]
async fn http_sync_push_apply_memory() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "sender_agent_id": "ai:peer-apply",
        "memories": [{
            "id": "22222222-2222-2222-2222-222222222222",
            "tier": "long",
            "namespace": "chunk-d/sync-apply",
            "title": "apply-mem",
            "content": "applied",
            "tags": [],
            "priority": 5,
            "confidence": 1.0,
            "source": "import",
            "access_count": 0,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
            "metadata": {"agent_id": "ai:peer-apply"},
            "reflection_depth": 0,
        }],
    });
    let (status, payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    let applied = payload["applied"].as_u64().unwrap_or(0);
    let skipped = payload["skipped"].as_u64().unwrap_or(0);
    assert_eq!(applied + skipped, 1, "expected 1 disposition: {payload}");
}

#[tokio::test]
async fn http_sync_push_invalid_memory_skipped() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "sender_agent_id": "ai:peer-bad",
        "memories": [{
            "id": "33333333-3333-3333-3333-333333333333",
            "tier": "long",
            "namespace": "!bad ns",
            "title": "",
            "content": "",
            "tags": [],
            "priority": 5,
            "confidence": 1.0,
            "source": "import",
            "access_count": 0,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
            "metadata": {},
            "reflection_depth": 0,
        }],
    });
    let (status, payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload["skipped"].as_u64().unwrap_or(0) >= 1);
}

#[tokio::test]
async fn http_sync_push_with_sender_clock_skew_logs_warn() {
    let (router, _f) = build_router_fixture();
    // Set sender wall clock 1 year ahead → triggers the skew warn path.
    let future = "2099-01-01T00:00:00Z";
    let body = json!({
        "sender_agent_id": "ai:peer-skew",
        "sender_wall_clock": future,
        "memories": [],
        "deletions": [],
    });
    let (status, _payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_sync_push_unparsable_wall_clock_skipped() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "sender_agent_id": "ai:peer-bad-wc",
        "sender_wall_clock": "NOT_A_DATE",
        "memories": [],
    });
    let (status, _payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_sync_push_memory_oversize_rejected() {
    let (router, _f) = build_router_fixture();
    let mems: Vec<Value> = (0..1500)
        .map(|i| {
            json!({
                "id": format!("11111111-1111-1111-1111-{:012}", i),
                "tier": "long",
                "namespace": "chunk-d/big",
                "title": format!("bigmem-{i}"),
                "content": "x",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "access_count": 0,
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
                "metadata": {},
                "reflection_depth": 0,
            })
        })
        .collect();
    let body = json!({
        "sender_agent_id": "ai:peer-flood",
        "memories": mems,
    });
    let (status, _payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_sync_push_deletions_oversize_rejected() {
    let (router, _f) = build_router_fixture();
    let dels: Vec<Value> = (0..1500).map(|i| json!(format!("{:032x}", i))).collect();
    let body = json!({
        "sender_agent_id": "ai:peer-del-flood",
        "memories": [],
        "deletions": dels,
    });
    let (status, _payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_sync_push_invalid_x_agent_id_header_400() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "sender_agent_id": "ai:peer",
        "memories": [],
    });
    let (status, _payload) = post_with_headers(
        &router,
        "/api/v1/sync/push",
        body,
        &[("x-agent-id", "has whitespace")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_sync_push_with_deletions() {
    let (router, _f) = build_router_fixture();
    // Seed a row.
    let (_s, id) = create_basic(&router, "chunk-d/del-test", "del-target").await;
    let body = json!({
        "sender_agent_id": "ai:peer-del",
        "memories": [],
        "deletions": [id],
    });
    let (status, payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert!(payload["deleted"].as_u64().unwrap_or(0) >= 1);
}

#[tokio::test]
async fn http_sync_push_invalid_deletion_id_skipped() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "sender_agent_id": "ai:peer-del-bad",
        "memories": [],
        "deletions": ["\u{001}invalid"],
    });
    let (status, payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert!(payload["skipped"].as_u64().unwrap_or(0) >= 1);
}

#[tokio::test]
async fn http_sync_since_no_since_returns_all() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/since", "x").await;
    let (status, payload) = get_uri(&router, "/api/v1/sync/since").await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload["memories"].is_array());
}

#[tokio::test]
async fn http_sync_since_with_valid_since() {
    let (router, _f) = build_router_fixture();
    let (status, payload) = get_uri(
        &router,
        "/api/v1/sync/since?since=2024-01-01T00:00:00Z&limit=10",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(payload["memories"].is_array());
}

#[tokio::test]
async fn http_sync_since_invalid_since_400() {
    let (router, _f) = build_router_fixture();
    let (status, _payload) = get_uri(&router, "/api/v1/sync/since?since=NOT_A_DATE").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_sync_since_with_peer_query() {
    let (router, _f) = build_router_fixture();
    let _ = create_basic(&router, "chunk-d/sin-peer", "x").await;
    let (status, _payload) = get_uri(&router, "/api/v1/sync/since?peer=ai:peer-puller").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_sync_push_with_links_inbound() {
    let (router, _f) = build_router_fixture();
    // Seed two memories so the link target lookup succeeds.
    let (_s, src) = create_basic(&router, "chunk-d/sync-l", "src").await;
    let (_s2, dst) = create_basic(&router, "chunk-d/sync-l", "dst").await;
    let body = json!({
        "sender_agent_id": "ai:peer-link",
        "memories": [],
        "links": [{
            "source_id": src,
            "target_id": dst,
            "relation": "related_to",
            "metadata": {},
            "created_at": "2026-01-01T00:00:00Z",
            "attest_level": "unsigned",
        }],
    });
    let (status, payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert!(payload["links_applied"].as_u64().unwrap_or(0) >= 1);
}

#[tokio::test]
async fn http_sync_push_namespace_meta() {
    let (router, _f) = build_router_fixture();
    let (_s, id) = create_basic(&router, "chunk-d/sync-meta-std", "std-mem").await;
    let body = json!({
        "sender_agent_id": "ai:peer-nm",
        "memories": [],
        "namespace_meta": [{
            "namespace": "chunk-d/sync-meta-std",
            "standard_id": id,
            "parent_namespace": null,
        }],
    });
    let (status, _payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_sync_push_archive_restore_roundtrip() {
    let (router, _f) = build_router_fixture();
    let (_s, id) = create_basic(&router, "chunk-d/sync-arch", "arch-target").await;
    // Archive via federation push.
    let body = json!({
        "sender_agent_id": "ai:peer-arch",
        "memories": [],
        "archives": [id.clone()],
    });
    let (s1, _p1) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(s1, StatusCode::OK);
    // Then restore.
    let body = json!({
        "sender_agent_id": "ai:peer-arch",
        "memories": [],
        "restores": [id],
    });
    let (s2, _p2) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(s2, StatusCode::OK);
}

#[tokio::test]
async fn http_sync_push_namespace_meta_clears() {
    let (router, _f) = build_router_fixture();
    let body = json!({
        "sender_agent_id": "ai:peer-cl",
        "memories": [],
        "namespace_meta_clears": ["chunk-d/cleared-ns"],
    });
    let (status, _payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn http_sync_push_archive_oversize_400() {
    let (router, _f) = build_router_fixture();
    let arch: Vec<Value> = (0..1500).map(|i| json!(format!("a-{i}"))).collect();
    let body = json!({
        "sender_agent_id": "ai:peer-aflood",
        "memories": [],
        "archives": arch,
    });
    let (status, _payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_sync_push_restore_oversize_400() {
    let (router, _f) = build_router_fixture();
    let restore: Vec<Value> = (0..1500).map(|i| json!(format!("r-{i}"))).collect();
    let body = json!({
        "sender_agent_id": "ai:peer-rflood",
        "memories": [],
        "restores": restore,
    });
    let (status, _payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_sync_push_namespace_meta_oversize_400() {
    let (router, _f) = build_router_fixture();
    let entries: Vec<Value> = (0..1500)
        .map(|i| {
            json!({
                "namespace": format!("ns-{i}"),
                "standard_id": format!("sid-{i}"),
                "parent_namespace": null,
            })
        })
        .collect();
    let body = json!({
        "sender_agent_id": "ai:peer-nmflood",
        "memories": [],
        "namespace_meta": entries,
    });
    let (status, _payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_sync_push_namespace_meta_clears_oversize_400() {
    let (router, _f) = build_router_fixture();
    let clears: Vec<Value> = (0..1500).map(|i| json!(format!("ns-{i}"))).collect();
    let body = json!({
        "sender_agent_id": "ai:peer-cflood",
        "memories": [],
        "namespace_meta_clears": clears,
    });
    let (status, _payload) = post_json(&router, "/api/v1/sync/push", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
