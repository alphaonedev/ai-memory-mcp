// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(dead_code, unused_imports, clippy::too_many_lines)]
// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Inline-test scaffold extracted from `src/handlers/mod.rs` as part
//! of the issue #650 file-architecture cleanup. Attached to the
//! parent module via `#[cfg(test)] #[path = "tests.rs"] mod tests;`.
//!
//! `use crate::handlers::*` pulls in the re-exported `handlers::*` surface
//! (every handler + helper from the per-domain sub-modules). The
//! explicit imports below replace the test-only `#[cfg(test)] use`
//! lines that previously sat at the top of `mod.rs`.

// #873 — large per-test scaffolding plus a few seed helpers exceed the
// 250-line budget. Test scaffolds get the same allowance as the
// production files they pin (no need to chunk a test setup helper into
// per-step closures); tracked alongside the parent #650 follow-up.

use crate::db;
use crate::handlers::*;
use crate::models::Memory;
// Axum extractors / types used by individual inline tests.
use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get as axum_get, post as axum_post};
use chrono::Utc;
use serde_json::json;
use tower::ServiceExt;
// Test-only imports — previously declared `#[cfg(test)]` in the
// pre-split mod.rs. Re-declared here at this file's top so the
// inline tests below resolve identifiers identically.
use crate::config::ResolvedTtl;
use crate::models::Tier;
use crate::profile::Family;
use chrono::Duration;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

/// v0.7.0 #238/#239 (security hardening): the lib-tier in-process
/// federation tests pre-date the `x-peer-id` attestation step and
/// don't carry the header. They model legacy peers that the
/// brief's `AI_MEMORY_FED_TRUST_BODY_AGENT_ID` /
/// `AI_MEMORY_FED_SYNC_TRUST_PEER` env bypasses are designed for
/// exactly. Set both at module-load time so every lib test sees
/// the legacy posture. Integration tests at `tests/g_issue_238_*`
/// and `tests/g_issue_239_*` exercise the default-enforce posture
/// in a separate test binary (independent process env), so this
/// flip does not contaminate the new regression tests.
static SECURITY_BYPASS_INIT: ::std::sync::Once = ::std::sync::Once::new();
#[allow(unsafe_code)]
fn install_security_bypass_for_legacy_tests() {
    SECURITY_BYPASS_INIT.call_once(|| {
        // SAFETY: serial-by-module test initialisation; the env
        // var is read by handler code only (no concurrent writer).
        unsafe {
            std::env::set_var(
                crate::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
                "1",
            );
            std::env::set_var(
                crate::federation::peer_attestation::SYNC_TRUST_PEER_ENV,
                "1",
            );
        }
        // #1570 — the lib-tier admin-gate tests model an AUTHENTICATED
        // deployment (the pre-#1570 implicit posture). Mark request
        // authn configured so the admin-role gate honors the header
        // role claims these legacy tests assert. The #1570 secure
        // default (bare header on an unauthenticated deployment →
        // 403) is pinned by `tests/admin_header_trust_1570.rs` in its
        // own process, where this marker is never set.
        crate::handlers::admin_role::mark_request_authn_configured(true);
        // Mirror the pre-extraction `cfg!(test)` default of
        // `ALLOW_LOOPBACK_WEBHOOKS` (which is now compiled in
        // `ai-memory-security` without `cfg(test)`).
        #[cfg(test)]
        crate::config::set_allow_loopback_webhooks(true);
    });
}

/// #1751 / #9730 — the one site of this file that pins the lib-test binary to
/// the explicit permissive attestation opt-out, so the unsigned HTTP create
/// fixtures keep exercising their actual subject matter (required-default
/// rejection is covered by `tests/agent_attestation_integrity.rs`). Both
/// `test_state` and `test_app_state` go through it: one helper-routed
/// environment mutation in this file, not one per caller
/// (`scripts/check-test-env-lock.sh` arm (e), #3523).
pub(super) fn pin_permissive_attestation() {
    crate::identity::attest::permissive_attestation_for_lib_tests();
}

pub fn test_state() -> Db {
    install_security_bypass_for_legacy_tests();
    // #3498 battery: isolated handler slices must install the network gate
    // before fanout, just as the federation test fixtures do (#3515).
    crate::governance::wire_check::ensure_installed_for_test();
    // #9730 — a hand-built `AppState` (no `test_app_state`) over this handle
    // reaches the HTTP-direct attestation gate, whose default is "required"
    // (403). `test_app_state` pins the permissive posture for the process;
    // pin it here too so a test that skips it does not depend on a sibling
    // having run first (nextest runs each test in its own process).
    pin_permissive_attestation();
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let path = std::path::PathBuf::from(":memory:");
    Arc::new(Mutex::new((conn, path, ResolvedTtl::default(), true)))
}

/// #9730 — class guard: every handler test obtains its handle through
/// `test_state`, so the wire-action hook and the permissive attestation pin
/// must both be in place afterwards, in a fresh process (nextest) as well as
/// in the shared `cargo test` process.
#[test]
pub(super) fn test_state_seeds_process_wide_state_9730() {
    let _db = test_state();
    assert!(
        crate::governance::wire_check::GOVERNANCE_PRE_ACTION
            .get()
            .is_some(),
        "test_state must install the wire-action hook (#9730)"
    );
    assert_eq!(
        std::env::var("AI_MEMORY_REQUIRE_AGENT_ATTESTATION").as_deref(),
        Ok("0"),
        "test_state must pin the permissive attestation posture (#9730)"
    );
}

/// #1789 — these `http_sync_push_*` / `http_sync_since_*` handler tests
/// exercise DOWNSTREAM business logic (oversize-batch 400, applies-clock,
/// skips-invalid-id, dry-run no-apply, …), NOT the peer-enrollment gate.
/// They send a sync request with NO `X-Peer-Id` header + no signature
/// (the `(None, None)` unenrolled-peer arm). Commit `6672312b` (#1789)
/// flipped `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT` to default-ON, so that
/// arm now `401 peer_not_enrolled`s BEFORE the handler reaches the logic
/// these tests assert. Opt back to permissive via the wired escape hatch
/// `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS=1` so the secure default stays
/// semantically ON while the test exercises the permissive path.
///
/// RAII: sets on `new`, restores the prior value on `Drop`. It acquires
/// the SAME crate-level lock ([`crate::handlers::fed_env_test_lock`]) the
/// strict enrollment tests in `federation_signing_check` hold, so the two
/// test sets are mutually serialised and a parallel Check-matrix run can
/// never leak the enrollment env across them.
pub struct PermissiveFedEnv {
    _guard: std::sync::MutexGuard<'static, ()>,
    prev: Option<String>,
}

#[allow(unsafe_code)]
impl PermissiveFedEnv {
    pub fn new() -> Self {
        let guard = crate::handlers::fed_env_test_lock();
        let key = "AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS";
        let prev = std::env::var(key).ok();
        // SAFETY: env mutation under the shared test-scoped lock; the var
        // is read by handler code only (no concurrent writer while held).
        unsafe {
            std::env::set_var(key, "1");
        }
        Self {
            _guard: guard,
            prev,
        }
    }
}

impl Default for PermissiveFedEnv {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(unsafe_code)]
impl Drop for PermissiveFedEnv {
    fn drop(&mut self) {
        let key = "AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS";
        // SAFETY: still holding the shared lock for the guard's lifetime.
        unsafe {
            match &self.prev {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }
}

/// S5-C1 fix campaign (2026-05-13): synthesise a K7-style
/// `(timestamp, signature)` pair for an inbound approve/reject body, signed
/// over the #8495 v2 subject `<pending_id>@<approver>`.
/// Mirrors the reference helper in `tests/k10_approval_http.rs::sign`
/// but uses the in-crate `pub(crate)` helpers so we don't redeclare
/// the HMAC primitive in two places.
pub(super) fn sign_approve_body(
    secret: &str,
    method: &str,
    pending_id: &str,
    approver: &str,
    body: &[u8],
) -> (String, String) {
    let ts = chrono::Utc::now().timestamp().to_string();
    let body_str = std::str::from_utf8(body).unwrap_or("");
    let subject = crate::handlers::agent_api_key::approval_subject(pending_id, approver);
    let canonical = format!("{ts}.{method}.{subject}.{body_str}");
    let key_hash = crate::subscriptions::sha256_hex(secret);
    let sig = crate::subscriptions::hmac_sha256_hex(&key_hash, &canonical);
    (ts, format!("sha256={sig}"))
}

/// v0.7.0 SHIP cluster (#936, 2026-05-20) — variant of
/// [`test_app_state`] that admits `agent_id` as an
/// `[admin].agent_ids` allowlist member. Used by the three
/// `http_purge_archive_*` happy-path tests which pre-#936 ran
/// against the owner-blind purge surface and need the admin
/// bypass to keep exercising the cross-tenant wipe behaviour they
/// were originally written to cover.
#[cfg(test)]
pub(super) fn test_app_state_with_admin(db: Db, agent_id: &str) -> AppState {
    let mut state = test_app_state(db);
    state.admin_agent_ids = Arc::new(vec![agent_id.to_string()]);
    state
}

/// v0.7.0 Wave-3 — test-only `Arc<dyn MemoryStore>` that wraps a
/// freshly-opened tempfile-backed SQLite database. The unit tests
/// in this module never call into `app.store`, so the disjoint
/// backing file is harmless — but a populated handle is required
/// to satisfy the `AppState` field shape.
#[cfg(feature = "sal")]
pub(super) fn test_sqlite_store_handle() -> Arc<dyn crate::store::MemoryStore> {
    let tmp =
        crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile for test SqliteStore");
    // Keep the tempfile alive for the lifetime of the process by
    // leaking the path — the OS reclaims it on exit. Tests that
    // touch the trait-routed path open their own dedicated stores.
    let path = tmp.path().to_path_buf();
    crate::test_tmp_retain::retain(tmp);
    Arc::new(
        crate::store::sqlite::SqliteStore::open(&path)
            .expect("open SqliteStore for test_app_state"),
    )
}

/// `DELETE /api/v1/links` alone over the shared test fixtures, for the
/// #9466 module. Built here (like `lineage_router`) because the #3549
/// structural pin keeps every `.route(` call in the router builder or in a
/// `tests.rs` file.
pub(super) fn delete_link_router(state: Db) -> Router {
    Router::new()
        .route("/api/v1/links", axum::routing::delete(delete_link))
        .with_state(test_app_state(state))
}

#[cfg(any(test, feature = "test-support"))]
pub(super) mod tests_3582_legacy_push {
    /// #3582: downstream push controls use the explicit Standard namespace opt-out.
    /// Each original body runs alone in a child; the parallel parent gains no env
    /// mutation or blocking guard across await (UNSAFE-01, CONCURRENCY-20).
    pub fn with_legacy_push_env(name: &str, test: impl std::future::Future<Output = ()>) {
        const REQUIRE_SCOPE: &str =
            crate::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV;
        let full_name = std::thread::current()
            .name()
            .filter(|t| t.ends_with(name))
            .map_or_else(|| format!("tests::{name}"), str::to_owned);
        let args: Vec<String> = std::env::args().collect();
        let isolated = args.iter().any(|arg| arg == "--exact")
            && args.iter().any(|arg| arg == &full_name)
            && args.iter().any(|arg| arg == "--test-threads=1")
            && std::env::var(REQUIRE_SCOPE).as_deref() == Ok("0");
        if isolated {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("legacy push test runtime")
                .block_on(test);
            return;
        }
        // These no-peer-header fixtures intentionally retain their legacy posture.
        // Namespace-enforcement matrices live in separate integration binaries.
        // #10176: the sandbox builds the env from nothing (no-config, the
        // coverage sink, private TMPDIR); only the roles are added here.
        let sandbox = crate::test_support::TestSandbox::new();
        let output = crate::test_support::SandboxedTestChild::new(
            "handlers::legacy_push_isolated_child",
            &sandbox,
        )
        .args(["--exact", &full_name, "--test-threads=1", "--nocapture"])
        // The audit latch mutators accept only an isolated child (#7321).
        .env(crate::test_support::TEST_ENV_ISOLATION_ROLE_ENV, "child")
        .env(REQUIRE_SCOPE, "0")
        .run_bounded(crate::test_support::TEST_CHILD_TIMEOUT, &full_name)
        .expect("isolated legacy push test child");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success()
                && stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
            "{full_name}: isolated child must run exactly one passing test\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr),
        );
    }
}

// --- API key auth middleware tests ---

pub(super) async fn dummy_handler() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

pub(super) fn auth_app(api_key: Option<&str>) -> Router {
    let auth_state = ApiKeyState {
        key: api_key.map(String::from),
        mtls_enforced: false,
        ..Default::default()
    };
    Router::new()
        .route("/api/v1/health", axum_get(dummy_handler))
        .route("/api/v1/memories", axum_get(dummy_handler))
        .layer(axum::middleware::from_fn_with_state(
            auth_state,
            api_key_auth,
        ))
}

// ---------------------------------------------------------------
// Wave 2 Closer Z — targeted tests for the 30% past A2's smoke
// matrix and Agent D's error arms. Focuses on lifecycle edge
// cases (archive/restore/purge), bulk partial-success, format
// negotiation, and pending workflows.
// ---------------------------------------------------------------

/// Insert a memory directly via the DB layer; returns the id.
pub(super) async fn insert_test_memory(state: &Db, namespace: &str, title: &str) -> String {
    let lock = state.lock().await;
    let now = Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: namespace.into(),
        title: title.into(),
        content: format!("content for {title}"),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        // #910 — stamp `scope=collective` on test fixtures so the
        // post-#910 visibility filter on list_memories + kg_query
        // does not silently drop them under an anonymous caller.
        // Tests that need to exercise scope=private semantics set
        // the field explicitly via `metadata` on the build path.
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
}

// ---- GET /api/v1/memories/{id}/lineage (v0.9.0 G13-mem #1859) ----

/// Fixture: A (older) <-reflects_on- R (newer); returns (state, a_id, r_id).
/// Explicit created_at stamps keep the P-wide acyclicity guard (if a
/// parallel test seeded the flag) deterministic.
pub(super) async fn seed_lineage_pair() -> (Db, String, String) {
    let state = test_state();
    let mk = |title: &str, at: &str, meta: serde_json::Value| Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "http-lineage-1859".into(),
        title: title.into(),
        content: "lineage http fixture".into(),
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
    let (a, r) = {
        let lock = state.lock().await;
        let _lineage = crate::test_support::no_lineage_dag_guard();
        let a = db::insert(
            &lock.0,
            &mk(
                "lineage-a",
                crate::test_support::LINEAGE_FIXTURE_OLDER_AT,
                serde_json::json!({}),
            ),
        )
        .unwrap();
        let r = db::insert(
            &lock.0,
            &mk(
                "lineage-r",
                crate::test_support::LINEAGE_FIXTURE_NEWER_AT,
                serde_json::json!({}),
            ),
        )
        .unwrap();
        db::create_link(&lock.0, &r, &a, "reflects_on").unwrap();
        (a, r)
    };
    (state, a, r)
}

pub(super) fn lineage_router(state: Db) -> Router {
    Router::new()
        .route(
            crate::handlers::routes::MEMORIES_ID_LINEAGE,
            axum::routing::get(get_lineage),
        )
        .with_state(test_app_state(state))
}

// ====================================================================
// W8/H8d — dual-form `*_qs` namespace handlers + `fanout_or_pending` matrix
// --------------------------------------------------------------------
// `set/get/clear_namespace_standard_qs` are the query-string twins of
// the path-form handlers used by S34/S35 (`/api/v1/namespaces?namespace=…`).
// The QS-form arms were uncovered prior to this batch — both the
// happy paths and the 400-on-missing-namespace branches needed direct
// exercise. The `fanout_or_pending` `202 Accepted` paths are exercised through the
// QS-form `set` handler (`set_namespace_standard_inner` calls
// `fanout_or_pending` for the standard memory and then
// `broadcast_namespace_meta_quorum` for the meta row); the same
// mock-peer helper used by the W3 federation tests drives both.
// ====================================================================

// --- helpers shared across the W8/H8d tests --------------------------

/// Spawn a mock peer that records every `POST /api/v1/sync/push` and
/// responds according to `behaviour`. Returns the base URL and the
/// shared call-counter so tests can both target the peer and assert
/// how many fanout POSTs reached it.
pub(super) async fn h8d_spawn_mock_peer(
    behaviour: H8dPeerBehaviour,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let count = Arc::new(AtomicUsize::new(0));
    let count_for_peer = count.clone();
    #[derive(Clone)]
    struct PeerState {
        count: Arc<AtomicUsize>,
        behaviour: H8dPeerBehaviour,
    }
    async fn handler(
        axum::extract::State(s): axum::extract::State<PeerState>,
        Json(_body): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        s.count.fetch_add(1, Ordering::Relaxed);
        match s.behaviour {
            H8dPeerBehaviour::Ack => (
                StatusCode::OK,
                Json(json!({"applied": 1, "noop": 0, "skipped": 0})),
            ),
            // #2856 — a receiver that returns 2xx but reports the item
            // SKIPPED (refused/not applied), exactly what a strict-write-sig
            // peer does to an unsigned consolidated relay. `post_and_classify`
            // classifies `skipped > 0` as a NON-ack, so the origin's quorum
            // misses.
            H8dPeerBehaviour::Skip => (
                StatusCode::OK,
                Json(json!({"applied": 0, "noop": 0, "skipped": 1})),
            ),
            H8dPeerBehaviour::Fail500 => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "stub failure"})),
            ),
            H8dPeerBehaviour::Fail503 => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error": "stub unavailable"})),
            ),
            H8dPeerBehaviour::Fail400 => (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "stub bad request"})),
            ),
            H8dPeerBehaviour::Hang => {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                (StatusCode::OK, Json(json!({"applied": 1})))
            }
        }
    }
    let app = Router::new()
        .route("/api/v1/sync/push", axum_post(handler))
        .with_state(PeerState {
            count: count_for_peer,
            behaviour,
        });
    // #3705 — the mock speaks TLS (test PKI); plaintext peers are refused.
    let base = crate::test_support::spawn_tls_mock(app).await;
    (base, count)
}

#[derive(Clone, Copy)]
pub(super) enum H8dPeerBehaviour {
    /// Always returns 200 OK with the standard ack envelope.
    Ack,
    /// #2856 — returns 200 OK but reports the item `skipped` (refused /
    /// not applied), the exact strict-write-sig receiver disposition for
    /// an unsigned consolidated relay. Counts as a NON-ack at the origin.
    Skip,
    /// Always returns 500 Internal Server Error.
    Fail500,
    /// Always returns 503 Service Unavailable.
    Fail503,
    /// Always returns 400 Bad Request.
    Fail400,
    /// Sleeps 10s before responding — exercises timeout / unreachable
    /// classification when `--quorum-timeout-ms` is shorter.
    Hang,
}

/// Build an `AppState` wired to a `FederationConfig` that points at
/// `peer_urls` with quorum width `w` and the given timeout. Mirrors
/// the construction used by `http_bulk_create_fans_out_with_federation`.
pub(super) fn h8d_app_state_with_fed(
    db: Db,
    peer_urls: Vec<String>,
    w: usize,
    timeout_ms: u64,
) -> AppState {
    let mut fed = crate::federation::FederationConfig::build(
        w,
        &peer_urls,
        std::time::Duration::from_millis(timeout_ms),
        None,
        None,
        // #3705 — the H8d mocks speak TLS; the client trusts the test CA.
        Some(crate::test_support::tls_test_pki().ca_pem.as_path()),
        "ai:h8d-test".to_string(),
        None,
    )
    .unwrap()
    .expect("federation must be built");
    // #9996 — FederationConfig::build defaults peers to fail-closed Deny;
    // opt the H8d fanout fixtures in to explicit all-namespace outbound scope.
    for peer in &mut fed.peers {
        peer.outbound_scope = crate::federation::outbound_scope::PeerOutboundScope::all_explicit();
    }
    let resolved_ttl = std::sync::Arc::new(db.try_lock().map(|g| g.2.clone()).unwrap_or_default());
    AppState {
        db,
        resolved_ttl,
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(Some(fed)),
        tier_config: Arc::new(crate::config::FeatureTier::Keyword.config()),
        scoring: Arc::new(crate::config::ResolvedScoring::default()),
        profile: Arc::new(crate::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store: test_sqlite_store_handle(),
        llm: Arc::new(crate::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(
            crate::config::DEFAULT_LLM_CALL_TIMEOUT_SECS,
        ),
        replay_cache: Arc::new(crate::identity::replay::ReplayCache::new()),
        verify_require_nonce: false,
        federation_nonce_cache: Arc::new(crate::identity::replay::FederationNonceCache::new()),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(Vec::new()),
        rule_cache: std::sync::Arc::new(crate::governance::rule_cache::RuleCache::new()),
        resolved_models: std::sync::Arc::new(crate::reload::Swappable::new(
            crate::config::ResolvedModels::default(),
        )),
        runtime: crate::runtime_context::RuntimeContext::global_arc(),
        max_page_size: crate::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: std::sync::Arc::new(
            crate::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: crate::config::HttpIdentityMode::default(),
    }
}

/// v1.0.0 G28 (#1838) — insert a fixture row with caller-chosen metadata,
/// bypassing the write-path secret screen (direct `db::insert`) so a
/// forbidden-export-CLASS row (e.g. a producer-tagged biometric embedding)
/// can be planted in the corpus to exercise the export-egress gate.
pub(super) async fn insert_test_memory_with_metadata(
    state: &Db,
    namespace: &str,
    title: &str,
    metadata: serde_json::Value,
) -> String {
    let lock = state.lock().await;
    let now = Utc::now().to_rfc3339();
    let mem = Memory {
        id: Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: namespace.into(),
        title: title.into(),
        content: format!("content for {title}"),
        source: "test".into(),
        created_at: now.clone(),
        updated_at: now,
        metadata,
        ..Memory::default()
    };
    db::insert(&lock.0, &mem).unwrap()
}

// ---- sync_push: per-field oversize rejections (sweep all guards) ----

pub(super) fn over_max_string_vec(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("id-{i:040}")).collect()
}

// ---- Governance Pending paths for create/delete/promote ----
//
// These set up an `approve` write/delete/promote policy on a namespace
// standard so the corresponding handler hits the
// `GovernanceDecision::Pending` arm — exercising the queue+202 response
// path that the federation-disabled tests cannot otherwise reach.

/// v0.7.0 K3 — pin the process-wide governance gate to
/// [`crate::config::PermissionsMode::Enforce`] so the suite's
/// historical Pending/Deny assertions still drive the strict
/// path. The K3 work flipped the v0.7.0 default to `Advisory`
/// (log + Allow) so upgrading operators do not get
/// surprise-blocked. These HTTP scenarios test the strict gate
/// behavior so they opt into Enforce explicitly.
///
/// Returns the central gate-mode Mutex guard. Hold it for the
/// duration of the test so no parallel test (in any module) can
/// flip the gate out from under this scenario. The lock is
/// process-wide because the active mode lives in a process-wide
/// atomic.
pub fn pin_governance_enforce_for_test() -> std::sync::MutexGuard<'static, ()> {
    let guard = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    guard
}

/// Seed a `_namespace_standard` memory with the supplied governance
/// policy and wire `namespace_meta` to it. Returns nothing — caller
/// just queries the namespace afterward.
pub async fn seed_governance_policy(state: &Db, ns: &str, policy: serde_json::Value) {
    let lock = state.lock().await;
    let now = Utc::now().to_rfc3339();
    let standard = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: ns.into(),
        title: format!("_standard:{ns}"),
        content: format!("standard for {ns}"),
        tags: vec!["_namespace_standard".to_string()],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({
            "agent_id": "ai:owner",
            "governance": policy,
        }),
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
    let standard_id = db::insert(&lock.0, &standard).unwrap();
    db::set_namespace_standard(&lock.0, ns, &standard_id, None).unwrap();
}

// --- #1416 — L4 `POST /api/v1/capture_turn` HTTP route tests ---
//
// The new route mirrors the MCP `memory_capture_turn` tool so
// postgres-backed daemons gain a callable L4 turn-capture surface
// (the MCP tool only ever runs against a local sqlite connection).
// These tests exercise the route end to end via `oneshot`, asserting
// the wire envelope + the RFC-0001 idempotency contract. They are
// backend-agnostic: both calls in the idempotency test share one
// `AppState` (and therefore one backing store under `--features sal`
// OR one `app.db` connection under the default build), so the
// dedup-hit assertion holds on either path.

pub(super) fn capture_turn_test_router(state: Db) -> Router {
    Router::new()
        .route("/api/v1/capture_turn", axum_post(capture_turn))
        .with_state(test_app_state(state))
}

pub async fn post_capture_turn(
    app: &Router,
    agent_id: &str,
    body: &serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/capture_turn")
                .method("POST")
                .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                .header("x-agent-id", agent_id)
                .body(Body::from(serde_json::to_vec(body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    (status, payload)
}

/// #3225 — K9 `Ask` on capture_turn is 202, not an ungated write.
/// The Deny test only exercises `Permissions::evaluate` Deny; Ask is
/// the other K9 short-circuit before namespace governance.
#[tokio::test]
pub(super) async fn http_capture_turn_k9_ask_returns_202() {
    use crate::governance::{
        PermissionRule, RuleDecision, clear_active_permission_rules_for_test,
        set_active_permission_rules,
    };
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _g = LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _mode = crate::config::lock_permissions_mode_for_test();
    clear_active_permission_rules_for_test();
    // Enforce escalates K9 Ask → Deny. Advisory is the mode where
    // `Permissions::evaluate` actually returns `Decision::Ask`, which
    // is the HTTP 202 arm Fable asked for (3712a9bc).
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Advisory,
    );
    set_active_permission_rules(vec![PermissionRule {
        namespace_pattern: "askme/*".to_string(),
        op: crate::governance::Op::MemoryStore.as_str().to_string(),
        agent_pattern: "*".to_string(),
        decision: RuleDecision::Ask,
        reason: Some("confirm HTTP capture".to_string()),
    }]);

    let state = test_state();
    let app = capture_turn_test_router(state);
    let (status, payload) = post_capture_turn(
        &app,
        "alice",
        &json!({
            "host_session_id": "sess-3225-ask",
            "host_turn_index": 0,
            "role": "user",
            "content": "please confirm this capture",
            "namespace": "askme/ops"
        }),
    )
    .await;
    clear_active_permission_rules_for_test();
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "#3225: K9 Ask on capture_turn must be 202, got {status} {payload}"
    );
    assert_eq!(payload["status"].as_str(), Some("ask"));
    assert_eq!(payload["action"].as_str(), Some("capture_turn"));
}

/// S5-C1 fix campaign (2026-05-13): tests that hit
/// `approve_pending` / `reject_pending` MUST acquire this mutex and
/// install a server-wide HMAC secret via
/// [`crate::config::set_active_hooks_hmac_secret`] before signing.
/// The process-wide secret is global state; serialising prevents
/// cross-test interleaving from flipping the secret out from under
/// an in-flight request.
pub(crate) static APPROVE_HMAC_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[tokio::test]
async fn health_returns_ok() {
    let state = test_state();
    let lock = state.lock().await;
    let ok = db::health_check(&lock.0).unwrap_or(false);
    assert!(ok);
}

pub fn test_app_state(db: Db) -> AppState {
    // #1751 — pin the lib-test binary to the explicit permissive
    // attestation opt-out so the unsigned HTTP create fixtures below
    // keep exercising their actual subject matter (required-default
    // rejection is covered by `tests/agent_attestation_integrity.rs`).
    pin_permissive_attestation();
    // v0.7.0 Wave-3 — test helper. Test fixtures use `:memory:`
    // SQLite for the legacy `db` field (no on-disk path) so the
    // trait-routed `store` field is set to a separate SqliteStore
    // opened against a fresh tempfile. Tests that exercise
    // trait-routed code paths use the dedicated `tests/`
    // harnesses (notably `serve_postgres_smoke.rs`); the unit
    // tests in this module exercise the legacy direct-rusqlite
    // path and never read `app.store`, so the disjoint backing
    // file is harmless.
    let resolved_ttl = std::sync::Arc::new(db.try_lock().map(|g| g.2.clone()).unwrap_or_default());
    AppState {
        db,
        resolved_ttl,
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(crate::config::FeatureTier::Keyword.config()),
        scoring: Arc::new(crate::config::ResolvedScoring::default()),
        profile: Arc::new(crate::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store: test_sqlite_store_handle(),
        llm: Arc::new(crate::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(
            crate::config::DEFAULT_LLM_CALL_TIMEOUT_SECS,
        ),
        replay_cache: Arc::new(crate::identity::replay::ReplayCache::new()),
        verify_require_nonce: false,
        federation_nonce_cache: Arc::new(crate::identity::replay::FederationNonceCache::new()),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        // v0.7.0 Policy-Engine Item 3 — tests don't spawn the
        // drainer; the queue is None and the storage hook is
        // intentionally absent in test_app_state scaffolds.
        deferred_audit_queue: Arc::new(None),
        // v0.7.0 #974 (lib-test rewrite, 2026-05-20) — seed the
        // `"*"` wildcard admin sentinel so legacy lib tests in this
        // module (authored before the v0.7.0 SHIP-cluster admin-role
        // gates landed) pass through `handlers::admin_role::
        // is_admin_caller` even though they build requests with
        // `Body::empty()` + no `X-Agent-Id` header. Production
        // `AdminConfig::validated_agent_ids` rejects `"*"` via
        // `validate_agent_id`, so this sentinel CANNOT leak into a
        // production deployment. Integration tests in `tests/*.rs`
        // use the closed empty allowlist (`Vec::new()`) for
        // security-gate regression coverage; the
        // `tests/*_admin_gate_*.rs` files pin both postures.
        admin_agent_ids: Arc::new(vec!["*".to_string()]),
        rule_cache: std::sync::Arc::new(crate::governance::rule_cache::RuleCache::new()),
        resolved_models: std::sync::Arc::new(crate::reload::Swappable::new(
            crate::config::ResolvedModels::default(),
        )),
        runtime: crate::runtime_context::RuntimeContext::global_arc(),
        max_page_size: crate::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: std::sync::Arc::new(
            crate::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: crate::config::HttpIdentityMode::default(),
    }
}

pub(crate) fn test_enrolled_identity_headers(
    api_key: &str,
    agent: &str,
) -> crate::handlers::identity_binding::IdentityHeaders {
    let mut hm = axum::http::HeaderMap::new();
    hm.insert("x-api-key", api_key.parse().expect("valid api key header"));
    hm.insert("x-agent-id", agent.parse().expect("valid agent id header"));
    crate::handlers::identity_binding::IdentityHeaders::from(hm)
}

pub use tests_3582_legacy_push::with_legacy_push_env;
