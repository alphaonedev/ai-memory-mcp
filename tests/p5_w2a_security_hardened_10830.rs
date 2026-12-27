// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Patch 5 (`v1.0.5`, `#10830`) Wave 2A integration & regression test suite.
//!
//! Covers all 16 Wave 2A P1 items (`SEC-P1-1..7` incl. `PERF-P1-1`,
//! `STD5-P1-1,2,4,5,6,7,8`, `SRE-P1-3,4`) on SQLite, HTTP, security-profile,
//! federation, and enterprise-posture surfaces. Live PostgreSQL coverage lives
//! in `tests/p5_w2a_pg_live_10830.rs`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use ai_memory::config::{AppConfig, FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::daemon_runtime::cert_peer_binding_boot_refusal;
use ai_memory::effective_policy::{EffectivePolicy, EnvSnapshot};
use ai_memory::enterprise_federation_posture::LivePgDataTierObservation;
use ai_memory::enterprise_federation_posture::pg_data_tier::check_data_tier;
use ai_memory::federation::inbound_attest::{
    attest_inbound_pull_memory_with_policy, sanitize_inbound_pull_memory,
};
use ai_memory::federation::inbound_taint::mark_memory_contaminated;
use ai_memory::federation::peer_attestation::PeerAttestationConfig;
use ai_memory::federation::rewind_intent::load_local_signing_key_in;
use ai_memory::handlers::federation_signing_check::resolve_peer_verifying_key_with_posture;
use ai_memory::handlers::identity_binding::{EnrolledAgentKeys, api_key_sha256_hex};
use ai_memory::handlers::record_stop_http::{
    init_app_record_stop_flag, is_read_freeze_exempt_route, refuse_if_reads_frozen,
};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::identity::keypair::generate as generate_keypair;
use ai_memory::models::{LifecycleState, Memory, MemoryKind};
use ai_memory::mtls_agent_binding::{AgentBindingMode, ClientCertAgentBinding, bind_request};
use ai_memory::secret_screen::{
    MAX_NESTED_SCREEN_DEPTH, SecretScreenMode, redact_inbound_before_attestation, set_screen_mode,
};
use ai_memory::security_profile::{PINNED_KNOB_COUNT, SecurityPosture, pinned_knobs};
use ai_memory::storage::record_stop::SCOPE_RECORD_AND_READ_PLANE;
use ai_memory::swarm_guard::{
    CODE_SWARM_GUARD_TRIPPED, MAX_TRACKED_NAMESPACES, SwarmGuard, SwarmGuardConfig, TripReason,
    global_guard,
};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt;

const HEADER_AGENT_ID: &str = "x-agent-id";

fn make_memory(id: &str, ns: &str, title: &str, content: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        namespace: ns.to_string(),
        memory_kind: MemoryKind::Observation,
        title: title.to_string(),
        content: content.to_string(),
        created_at: now.clone(),
        updated_at: now,
        ..Memory::default()
    }
}

fn build_test_app_state(
    db_path: &std::path::Path,
    enrolled: &Arc<EnrolledAgentKeys>,
) -> (AppState, Db) {
    let conn = ai_memory::db::open(db_path).expect("open sqlite");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(db_path).expect("open SqliteStore"));
    let app_state = AppState {
        db: db.clone(),
        resolved_ttl: Arc::new(ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: Duration::from_secs(30),
        replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        federation_nonce_cache: Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(vec!["admin-w2a".to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::clone(enrolled),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    init_app_record_stop_flag(&app_state);
    (app_state, db)
}

fn make_memory_with_deep_escape(id: &str) -> Memory {
    let over_depth = format!("%{}41", "25".repeat(MAX_NESTED_SCREEN_DEPTH + 2));
    make_memory(id, "ns/p1", "safe title", &over_depth)
}

/// SEC-P1-1: `redact_inbound_before_attestation` and pull sanitization MUST
/// propagate `ResidualRefusal` fail-closed instead of swallowing errors.
#[test]
fn sec_p1_1_inbound_screen_propagates_residual_refusal() {
    let prev_mode = ai_memory::secret_screen::screen_mode();
    set_screen_mode(SecretScreenMode::Redact);
    let mut mem = make_memory_with_deep_escape("mem-sec-p1-1");
    let err = redact_inbound_before_attestation(&mut mem)
        .expect_err("over-depth encoded content MUST return Err(ResidualRefusal)");
    assert!(
        err.to_string().contains("depth") || err.to_string().contains("bound"),
        "unexpected refusal message: {err}"
    );

    let mut pull_mem = make_memory_with_deep_escape("mem-sec-p1-1-pull");
    assert!(
        sanitize_inbound_pull_memory(&mut pull_mem).is_err(),
        "sanitize_inbound_pull_memory MUST fail closed on ResidualRefusal"
    );

    let mut attest_mem = make_memory_with_deep_escape("mem-sec-p1-1-attest");
    let admitted = attest_inbound_pull_memory_with_policy(
        &mut attest_mem,
        "peer-a",
        &PeerAttestationConfig::default(),
        None,
        false,
    );
    set_screen_mode(prev_mode);
    assert!(
        !admitted,
        "attest_inbound_pull_memory_with_policy MUST reject row on ResidualRefusal"
    );
}

/// SEC-P1-2: `api_key_auth` must NOT bypass authentication when `auth.key` is
/// `None` if per-agent keys are enrolled or failed to load, and mTLS cert-proven
/// principals authenticate even when no per-agent keys are enrolled.
#[tokio::test]
async fn sec_p1_2_api_key_auth_enforces_enrolled_keys_and_cert_proven_principal() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // Part A: cert-proven principal authenticates under Enforce even with empty enrolled map.
    let empty_enrolled = Arc::new(EnrolledAgentKeys::empty());
    let (app_cert, _db_cert) =
        build_test_app_state(&tmp.path().join("sec_p1_2_cert.db"), &empty_enrolled);
    let router_cert = ai_memory::build_router(
        ApiKeyState {
            key: Some("shared-transport-key".to_string()),
            mtls_enforced: true,
            enrolled_agent_keys: empty_enrolled,
            identity_mode: ai_memory::config::HttpIdentityMode::Enforce,
            ..Default::default()
        },
        app_cert,
    );
    let mut cert_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/agents/target-agent/pubkey/challenge")
        .header("x-api-key", "shared-transport-key")
        .header("content-type", "application/json")
        .header(HEADER_AGENT_ID, "admin-w2a")
        .body(Body::from(json!({}).to_string()))
        .expect("cert req");
    cert_req
        .extensions_mut()
        .insert(ClientCertAgentBinding::new(
            Some("admin-w2a".to_string()),
            AgentBindingMode::Enforce,
        ));
    let cert_resp = router_cert.oneshot(cert_req).await.expect("cert resp");
    assert!(
        cert_resp.status() != StatusCode::UNAUTHORIZED
            && cert_resp.status() != StatusCode::FORBIDDEN,
        "cert-proven admin MUST NOT get 401/403 from resolve_auth_level_in when enrolled map is empty (got {})",
        cert_resp.status()
    );

    // Part B: router with `key: None` + enrolled per-agent key rejects keyless request with 401.
    let db_path = tmp.path().join("sec_p1_2.db");
    let hash = api_key_sha256_hex("tok-secret-agent-a");
    let mut map = HashMap::new();
    map.insert(hash, "agent-a".to_string());
    let enrolled = Arc::new(EnrolledAgentKeys::from_map(map));
    let (app_state, _db) = build_test_app_state(&db_path, &enrolled);
    let router = ai_memory::build_router(
        ApiKeyState {
            key: None,
            mtls_enforced: false,
            enrolled_agent_keys: enrolled,
            identity_mode: ai_memory::config::HttpIdentityMode::Advisory,
            ..Default::default()
        },
        app_state,
    );

    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/stats")
        .body(Body::empty())
        .expect("req");
    let resp = router.clone().oneshot(req).await.expect("resp");
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "keyless request MUST be rejected when per-agent keys are enrolled even with shared key=None"
    );

    // Part C: LoadFailed enrolled registry also refuses keyless requests fail-closed.
    let load_failed = Arc::new(EnrolledAgentKeys::load_failed());
    let (app_state_lf, _db_lf) =
        build_test_app_state(&tmp.path().join("sec_p1_2_lf.db"), &load_failed);
    let router_lf = ai_memory::build_router(
        ApiKeyState {
            key: None,
            mtls_enforced: false,
            enrolled_agent_keys: load_failed,
            identity_mode: ai_memory::config::HttpIdentityMode::Advisory,
            ..Default::default()
        },
        app_state_lf,
    );
    let req_lf = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/stats")
        .body(Body::empty())
        .expect("req");
    let resp_lf = router_lf.oneshot(req_lf).await.expect("resp");
    assert_eq!(
        resp_lf.status(),
        StatusCode::UNAUTHORIZED,
        "LoadFailed enrolled registry MUST fail closed (401) when shared key=None"
    );
}

/// SEC-P1-3: `mtls_agent_binding::bind_request` MUST reject duplicate and
/// non-UTF-8 `X-Agent-Id` headers with 400 before `decide`/`set_agent_header`.
#[test]
fn sec_p1_3_mtls_agent_binding_rejects_duplicate_and_non_utf8_headers() {
    // Duplicate X-Agent-Id headers -> 400 Bad Request
    let mut dup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/memories")
        .body(Body::empty())
        .expect("req");
    dup_req
        .headers_mut()
        .append(HEADER_AGENT_ID, HeaderValue::from_static("agent-bound"));
    dup_req
        .headers_mut()
        .append(HEADER_AGENT_ID, HeaderValue::from_static("agent-spoof"));
    dup_req.extensions_mut().insert(ClientCertAgentBinding::new(
        Some("agent-bound".to_string()),
        AgentBindingMode::Enforce,
    ));
    let dup_err = bind_request(&mut dup_req).expect_err("duplicate X-Agent-Id MUST fail closed");
    assert_eq!(dup_err.status(), StatusCode::BAD_REQUEST);

    // Non-UTF-8 X-Agent-Id header -> 400 Bad Request
    let mut bad_utf8_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/memories")
        .body(Body::empty())
        .expect("req");
    bad_utf8_req.headers_mut().insert(
        HEADER_AGENT_ID,
        HeaderValue::from_bytes(&[0xff, 0xfe]).expect("non-utf8 header value"),
    );
    bad_utf8_req
        .extensions_mut()
        .insert(ClientCertAgentBinding::new(
            Some("agent-bound".to_string()),
            AgentBindingMode::Enforce,
        ));
    let utf8_err =
        bind_request(&mut bad_utf8_req).expect_err("non-UTF-8 X-Agent-Id MUST fail closed");
    assert_eq!(utf8_err.status(), StatusCode::BAD_REQUEST);
}

/// SEC-P1-4: `SwarmGuard` capacity exhaustion fails closed, `HalfOpen` bulk
/// batches cannot bypass the single-probe gate or consume the probe slot, and
/// HTTP `update_memory` and `create_link` enforce `SwarmGuard`.
#[tokio::test]
async fn sec_p1_4_swarm_guard_capacity_halfopen_and_http_gates() {
    // Part A: MAX_TRACKED_NAMESPACES saturated with tripped namespaces -> fail closed!
    let cfg = SwarmGuardConfig {
        enabled: true,
        window_secs: 60,
        max_writes_per_window: 1,
        max_tokens_per_window: 1_000_000,
        cooldown_secs: 300,
        ..SwarmGuardConfig::default()
    };
    let guard = SwarmGuard::new(cfg);
    for i in 0..MAX_TRACKED_NAMESPACES {
        let ns = format!("ns/sat-{i}");
        assert!(guard.record_write_at(&ns, 10, 1_000).is_none());
        assert!(guard.record_write_at(&ns, 10, 1_000).is_some());
    }
    let Err(snap) = guard.acquire_write_probe_for_batch_at("ns/new-attacker", 1, 1_000) else {
        panic!("saturated tripped map MUST fail closed on new namespace");
    };
    assert!(
        matches!(snap.reason, TripReason::NamespaceCapacityExhausted { .. }),
        "expected NamespaceCapacityExhausted, got {:?}",
        snap.reason
    );

    // Part B: HalfOpen rejects batch_count > 1 WITHOUT consuming the probe slot.
    let ho_guard = SwarmGuard::new(SwarmGuardConfig {
        enabled: true,
        window_secs: 60,
        max_writes_per_window: 1,
        cooldown_secs: 10,
        ..SwarmGuardConfig::default()
    });
    assert!(ho_guard.record_write_at("ns/ho", 10, 100).is_none());
    assert!(ho_guard.record_write_at("ns/ho", 10, 100).is_some());
    assert!(
        ho_guard
            .acquire_write_probe_for_batch_at("ns/ho", 2, 115)
            .is_err(),
        "HalfOpen namespace MUST refuse batch_count > 1"
    );
    assert!(
        ho_guard
            .acquire_write_probe_for_batch_at("ns/ho", 1, 115)
            .is_ok(),
        "refused batch_count > 1 MUST NOT consume the HalfOpen single probe slot"
    );

    // Part C: HTTP update_memory and create_link respect SwarmGuard.
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("sec_p1_4_http.db");
    let enrolled = Arc::new(EnrolledAgentKeys::empty());
    let (app_state, db) = build_test_app_state(&db_path, &enrolled);
    let (seeded_id, seeded_id_2) = {
        let guard_db = db.lock().await;
        let mut m = make_memory("mem-sg-seed-1", "ns/sg-http", "initial", "initial content");
        m.metadata = json!({ "agent_id": "agent-sg" });
        let id1 = m.id.clone();
        ai_memory::db::insert(&guard_db.0, &m).expect("insert seed memory 1");
        let mut m2 = make_memory("mem-sg-seed-2", "ns/sg-http", "initial-2", "second content");
        m2.metadata = json!({ "agent_id": "agent-sg" });
        let id2 = m2.id.clone();
        ai_memory::db::insert(&guard_db.0, &m2).expect("insert seed memory 2");
        (id1, id2)
    };
    let router = ai_memory::build_router(
        ApiKeyState {
            key: None,
            mtls_enforced: false,
            enrolled_agent_keys: enrolled,
            identity_mode: ai_memory::config::HttpIdentityMode::default(),
            ..Default::default()
        },
        app_state,
    );

    let _serial = global_guard().lock_for_test().await;
    let prev_cfg = global_guard().config();
    global_guard().reconfigure(SwarmGuardConfig {
        enabled: true,
        window_secs: 60,
        max_writes_per_window: 1,
        cooldown_secs: 60,
        ..SwarmGuardConfig::default()
    });
    let _ = global_guard().record_write("ns/sg-http", 10);
    let _ = global_guard().record_write("ns/sg-http", 10);

    // PUT /api/v1/memories/{id} MUST return 429 SWARM_GUARD_TRIPPED
    let put_req = Request::builder()
        .method(Method::PUT)
        .uri(format!("/api/v1/memories/{seeded_id}"))
        .header("content-type", "application/json")
        .header(HEADER_AGENT_ID, "agent-sg")
        .body(Body::from(
            json!({ "content": "mutated content" }).to_string(),
        ))
        .expect("put req");
    let put_resp = router.clone().oneshot(put_req).await.expect("put resp");
    assert_eq!(put_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let put_bytes = axum::body::to_bytes(put_resp.into_body(), 1024 * 64)
        .await
        .expect("put body");
    let put_json: Value = serde_json::from_slice(&put_bytes).expect("put json");
    assert_eq!(put_json["code"], CODE_SWARM_GUARD_TRIPPED);

    // Blocking #3 regression: moving a row OUT of a tripped namespace into an
    // untripped namespace MUST still be refused 429, and MUST NOT charge quota!
    let quota_before: i64 = {
        let guard_db = db.lock().await;
        guard_db
            .0
            .query_row(
                "SELECT COALESCE(SUM(current_storage_bytes), 0) FROM agent_quotas \
                 WHERE agent_id = 'agent-sg'",
                [],
                |r| r.get(0),
            )
            .expect("read quota before")
    };
    let move_out_req = Request::builder()
        .method(Method::PUT)
        .uri(format!("/api/v1/memories/{seeded_id}"))
        .header("content-type", "application/json")
        .header(HEADER_AGENT_ID, "agent-sg")
        .body(Body::from(
            json!({
                "namespace": "ns/untripped-dest",
                "content": "large content growth that must not leak quota on 429 refusal"
            })
            .to_string(),
        ))
        .expect("move out req");
    let move_out_resp = router
        .clone()
        .oneshot(move_out_req)
        .await
        .expect("move out resp");
    assert_eq!(
        move_out_resp.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "moving row out of tripped namespace MUST be refused 429"
    );
    let quota_after: i64 = {
        let guard_db = db.lock().await;
        guard_db
            .0
            .query_row(
                "SELECT COALESCE(SUM(current_storage_bytes), 0) FROM agent_quotas \
                 WHERE agent_id = 'agent-sg'",
                [],
                |r| r.get(0),
            )
            .expect("read quota after")
    };
    assert_eq!(
        quota_before, quota_after,
        "429 SwarmGuard refusal MUST NOT leak storage quota charge"
    );

    // Moving a row FROM an untripped namespace INTO a tripped namespace MUST also return 429!
    let untripped_id = {
        let guard_db = db.lock().await;
        let mut m = make_memory(
            "mem-sg-untripped",
            "ns/untripped-src",
            "untripped",
            "untripped content",
        );
        m.metadata = json!({ "agent_id": "agent-sg" });
        let id = m.id.clone();
        ai_memory::db::insert(&guard_db.0, &m).expect("insert untripped memory");
        id
    };
    let move_in_req = Request::builder()
        .method(Method::PUT)
        .uri(format!("/api/v1/memories/{untripped_id}"))
        .header("content-type", "application/json")
        .header(HEADER_AGENT_ID, "agent-sg")
        .body(Body::from(
            json!({ "namespace": "ns/sg-http", "content": "moving into tripped ns" }).to_string(),
        ))
        .expect("move in req");
    let move_in_resp = router
        .clone()
        .oneshot(move_in_req)
        .await
        .expect("move in resp");
    assert_eq!(
        move_in_resp.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "moving row into tripped namespace MUST be refused 429"
    );

    // POST /api/v1/links MUST return 429 SWARM_GUARD_TRIPPED
    let link_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/links")
        .header("content-type", "application/json")
        .header(HEADER_AGENT_ID, "agent-sg")
        .body(Body::from(
            json!({
                "source_id": seeded_id,
                "target_id": seeded_id_2,
                "relation": "related_to"
            })
            .to_string(),
        ))
        .expect("link req");
    let link_resp = router.clone().oneshot(link_req).await.expect("link resp");
    assert_eq!(link_resp.status(), StatusCode::TOO_MANY_REQUESTS);

    global_guard().reconfigure(prev_cfg);
}

/// SEC-P1-5 + PERF-P1-1: Central `record_stop_read_freeze_layer` blocks
/// non-exempt read routes with 503 using lock-free `AppState::record_stop_flag`
/// (even while `app.db` mutex is held!) while keeping health/admin/sync-push
/// exempt, and SAL `SqliteStore` blocks reads when `freeze_reads=true`.
#[tokio::test]
async fn sec_p1_5_and_perf_p1_1_central_lock_free_read_freeze() {
    assert!(is_read_freeze_exempt_route(&Method::GET, "/api/v1/health"));
    assert!(is_read_freeze_exempt_route(&Method::GET, "/metrics"));
    assert!(is_read_freeze_exempt_route(
        &Method::POST,
        "/api/v1/admin/record-stop"
    ));
    assert!(is_read_freeze_exempt_route(
        &Method::POST,
        "/api/v1/sync/push"
    ));
    assert!(!is_read_freeze_exempt_route(&Method::GET, "/api/v1/stats"));
    assert!(!is_read_freeze_exempt_route(&Method::GET, "/api/v1/export"));
    assert!(!is_read_freeze_exempt_route(
        &Method::GET,
        "/api/v1/sync/since"
    ));

    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("sec_p1_5.db");
    let enrolled = Arc::new(EnrolledAgentKeys::empty());
    let (app_state, db) = build_test_app_state(&db_path, &enrolled);

    {
        let guard = db.lock().await;
        ai_memory::storage::record_stop::actuate_sqlite(
            &guard.0,
            true,
            "operator-p5",
            SCOPE_RECORD_AND_READ_PLANE,
        )
        .expect("engage freeze_reads");
    }

    // PERF-P1-1 proof: hold `app.db` lock across the await point;
    // `refuse_if_reads_frozen` MUST return Some(503) immediately without locking `app.db`!
    let held_db_lock = db.lock().await;
    let refusal = tokio::time::timeout(
        Duration::from_millis(250),
        refuse_if_reads_frozen(&app_state),
    )
    .await
    .expect("refuse_if_reads_frozen MUST NOT block on app.db mutex")
    .expect("freeze_reads=true MUST refuse");
    assert_eq!(refusal.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Central middleware blocks non-exempt read routes with 503 even while `held_db_lock` is held!
    let router = ai_memory::build_router(
        ApiKeyState {
            key: None,
            mtls_enforced: false,
            enrolled_agent_keys: enrolled,
            identity_mode: ai_memory::config::HttpIdentityMode::default(),
            ..Default::default()
        },
        app_state.clone(),
    );
    for path in ["/api/v1/stats", "/api/v1/export", "/api/v1/sync/since"] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(path)
            .body(Body::empty())
            .expect("req");
        let resp = tokio::time::timeout(Duration::from_millis(250), router.clone().oneshot(req))
            .await
            .expect("read-freeze middleware MUST NOT block on app.db")
            .expect("resp");
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "route {path} MUST be blocked with 503 when freeze_reads=true"
        );
    }
    drop(held_db_lock);

    // Exempt route `/api/v1/health` stays live.
    let health_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/health")
        .body(Body::empty())
        .expect("req");
    let health_resp = router.oneshot(health_req).await.expect("health resp");
    assert_eq!(health_resp.status(), StatusCode::OK);

    // SAL SqliteStore read funnel MUST refuse reads when freeze_reads=true.
    #[cfg(feature = "sal")]
    {
        let ctx = ai_memory::store::CallerContext::for_agent("reader-p5");
        let err = app_state
            .store
            .list(&ctx, &ai_memory::store::Filter::default())
            .await
            .expect_err("SAL SqliteStore::list MUST refuse when freeze_reads=true");
        assert!(
            matches!(err, ai_memory::store::StoreError::Stopped { .. }),
            "expected Stopped, got {err:?}"
        );
    }

    // Blocking #2 regression: on SQLite (especially `:memory:` where `app.db`
    // and `app.store` have distinct `conn_key`s), `init_app_record_stop_flag`
    // MUST bind `app.db`'s own `conn_key`, NEVER `app.store.record_stop_flag()`.
    let mem_conn =
        ai_memory::db::open(std::path::Path::new(":memory:")).expect("open in-memory sqlite");
    let mem_db: Db = Arc::new(Mutex::new((
        mem_conn,
        std::path::PathBuf::from(":memory:"),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let other_store: Arc<dyn ai_memory::store::MemoryStore> = {
        let other_path = tmp.path().join("split_store.db");
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&other_path).expect("open other"))
    };
    let split_app = AppState {
        db: mem_db.clone(),
        #[cfg(feature = "sal")]
        store: other_store,
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        ..app_state.clone()
    };
    init_app_record_stop_flag(&split_app);
    {
        let guard = mem_db.lock().await;
        ai_memory::storage::record_stop::actuate_sqlite(
            &guard.0,
            true,
            "operator-mem",
            SCOPE_RECORD_AND_READ_PLANE,
        )
        .expect("engage freeze_reads on :memory: app.db");
    }
    let split_refusal = refuse_if_reads_frozen(&split_app)
        .await
        .expect(":memory: app.db freeze_reads MUST be observed via app.db conn_key");
    assert_eq!(split_refusal.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// SEC-P1-6: `load_local_signing_key_in` preserves corrupt `.priv` without
/// overwriting, refuses unprovisioned dirs without auto-generating (`SEC-P0-1`),
/// and repairs missing `.pub` from valid `.priv`.
#[test]
fn sec_p1_6_rewind_intent_key_loading_never_overwrites_priv() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Unprovisioned dir -> None and creates nothing.
    let empty_dir = tmp.path().join("unprovisioned");
    std::fs::create_dir_all(&empty_dir).expect("mkdir");
    assert!(
        load_local_signing_key_in(Ok(empty_dir.clone()), "node-a", false).is_none(),
        "unprovisioned key dir MUST fail closed without auto-generating"
    );
    assert!(!empty_dir.join("node-a.priv").exists());
    assert!(!empty_dir.join("node-a.pub").exists());

    // 2. Corrupt .priv -> None and NEVER overwrites the corrupt bytes!
    let corrupt_dir = tmp.path().join("corrupt");
    std::fs::create_dir_all(&corrupt_dir).expect("mkdir");
    let corrupt_priv = corrupt_dir.join("node-b.priv");
    let sentinel_bytes = b"DO-NOT-OVERWRITE-CORRUPT-KEY";
    std::fs::write(&corrupt_priv, sentinel_bytes).expect("write corrupt priv");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&corrupt_priv, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 600");
    }
    assert!(
        load_local_signing_key_in(Ok(corrupt_dir.clone()), "node-b", false).is_none(),
        "corrupt .priv MUST fail closed"
    );
    assert_eq!(
        std::fs::read(&corrupt_priv).expect("read back"),
        sentinel_bytes,
        "load_local_signing_key_in MUST NEVER overwrite an existing .priv file"
    );

    // 3. Valid .priv with missing .pub -> repairs .pub and succeeds.
    let repair_dir = tmp.path().join("repair");
    std::fs::create_dir_all(&repair_dir).expect("mkdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&repair_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    let kp = generate_keypair("node-c").expect("generate keypair");
    ai_memory::identity::keypair::save(&kp, &repair_dir).expect("save keypair");
    let pub_path = repair_dir.join("node-c.pub");
    std::fs::remove_file(&pub_path).expect("remove pub");
    let loaded = load_local_signing_key_in(Ok(repair_dir.clone()), "node-c", false)
        .expect("missing .pub with valid .priv MUST repair and load");
    assert_eq!(loaded.verifying_key().to_bytes(), kp.public.to_bytes());
    assert!(pub_path.exists(), ".pub should be repaired from .priv");
}

/// SEC-P1-7: `mark_memory_contaminated` stamps `metadata.contamination` even
/// on `Quarantined` rows (preserving `Quarantined`), and SQLite dequarantine
/// transitions `Quarantined -> Contaminated` instead of `Open`.
#[test]
fn sec_p1_7_quarantined_row_preserves_contamination_through_dequarantine_sqlite() {
    let mut mem = make_memory(
        "mem-sec-p1-7",
        "ns/taint",
        "taint title",
        "relayed suspicious fact",
    );
    mem.lifecycle_state = LifecycleState::Quarantined;
    mark_memory_contaminated(&mut mem, "root-poison-1");
    assert_eq!(
        mem.lifecycle_state,
        LifecycleState::Quarantined,
        "Quarantined state MUST remain Quarantined when contamination is stamped"
    );
    assert!(
        mem.metadata
            .get("contamination")
            .is_some_and(|v| !v.is_null()),
        "metadata.contamination MUST be stamped even when lifecycle_state == Quarantined"
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("sec_p1_7.db");
    let mut conn = ai_memory::db::open(&db_path).expect("open sqlite");
    ai_memory::db::insert(&conn, &mem).expect("insert quarantined contaminated memory");

    let released = ai_memory::storage::decontaminate::operator_dequarantine_with_key_sqlite(
        &mut conn,
        &mem.id,
        "operator-1",
        None,
    )
    .expect("operator dequarantine");
    assert!(released);
    assert!(
        ai_memory::db::get(&conn, &mem.id)
            .expect("get after")
            .is_none(),
        "Contaminated row MUST remain hidden from normal db::get reads"
    );
    let raw_state: String = conn
        .query_row(
            "SELECT lifecycle_state FROM memories WHERE id = ?1",
            rusqlite::params![&mem.id],
            |r| r.get(0),
        )
        .expect("read lifecycle_state");
    assert_eq!(
        raw_state,
        LifecycleState::Contaminated.as_str(),
        "dequarantining a contaminated row MUST transition Quarantined -> Contaminated"
    );
}

/// STD5-P1-4 + STD5-P1-5 + STD5-P2-12: `resolve_for_doctor` never fails on invalid profile
/// or below-floor knobs; `asi-hard` pins all 41 knobs incl. the 7 hatches + 2 STD5-P2-12 pins.
#[test]
fn std5_p1_4_and_p1_5_doctor_non_failing_and_39_asi_hard_pins() {
    assert_eq!(PINNED_KNOB_COUNT, 41);

    let new_hatches = [
        "AI_MEMORY_FED_TRUST_BODY_AGENT_ID",
        "AI_MEMORY_FED_SYNC_TRUST_PEER",
        "AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS",
        "AI_MEMORY_CAPABILITY_FILE_ALLOW_LAX_PERMS",
        "AI_MEMORY_ALLOW_LINEAGE_REGRESSION",
        "AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL",
        "AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS",
    ];
    let pinned = pinned_knobs();
    for hatch in new_hatches {
        assert!(
            pinned.iter().any(|(env, _)| *env == hatch),
            "asi-hard KNOBS MUST pin {hatch}"
        );
        let env =
            EnvSnapshot::from_pairs([("AI_MEMORY_SECURITY_PROFILE", "asi-hard"), (hatch, "1")]);
        assert!(
            EffectivePolicy::resolve(&AppConfig::default(), &env).is_err(),
            "asi-hard MUST reject {hatch}=1 as below floor"
        );
    }

    // STD5-P1-4: invalid profile -> resolve_for_doctor returns Ok with profile_parse_invalid=true.
    let bad_prof_env = EnvSnapshot::from_pairs([("AI_MEMORY_SECURITY_PROFILE", "bogus-profile")]);
    let doc_pol = EffectivePolicy::resolve_for_doctor(&AppConfig::default(), &bad_prof_env)
        .expect("resolve_for_doctor MUST NOT fail on invalid profile");
    assert!(doc_pol.profile_parse_invalid);

    // STD5-P1-4: asi-hard with below-floor knob -> resolve_for_doctor returns Ok (does not exit 78).
    let below_floor_env = EnvSnapshot::from_pairs([
        ("AI_MEMORY_SECURITY_PROFILE", "asi-hard"),
        ("AI_MEMORY_SECRET_SCREEN_MODE", "off"),
        ("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS", "1"),
    ]);
    let doc_pol_bf = EffectivePolicy::resolve_for_doctor(&AppConfig::default(), &below_floor_env)
        .expect("resolve_for_doctor MUST NOT fail on below-floor knobs");
    assert_eq!(doc_pol_bf.posture, SecurityPosture::AsiHard);
    assert!(
        !doc_pol_bf.allow_loopback_webhooks,
        "asi-hard MUST force allow_loopback_webhooks = false even on malformed/below-floor env"
    );
    assert!(
        EffectivePolicy::resolve(&AppConfig::default(), &below_floor_env).is_err(),
        "boot EffectivePolicy::resolve MUST still refuse below-floor escape hatches"
    );

    // Quick nit #4 regression: asi-hard MUST force allow_loopback_webhooks = false
    // even when TOML enables it and env carries a bogus unrecognised token.
    let cfg_loopback = AppConfig {
        subscriptions: Some(ai_memory::config::SubscriptionsConfig {
            allow_loopback_webhooks: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    let bogus_env = EnvSnapshot::from_pairs([
        ("AI_MEMORY_SECURITY_PROFILE", "asi-hard"),
        ("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS", "bogus"),
    ]);
    let pol_bogus = EffectivePolicy::resolve_for_doctor(&cfg_loopback, &bogus_env)
        .expect("resolve_for_doctor succeeds");
    assert!(
        !pol_bogus.allow_loopback_webhooks,
        "asi-hard MUST unconditionally disallow loopback webhooks regardless of TOML or bogus env"
    );
}

/// STD5-P1-6: under `asi-hard`, a presented `X-Memory-Cred` that fails
/// verification or is non-UTF-8 MUST fail closed (no legacy `.pub` fallback!).
#[test]
fn std5_p1_6_asi_hard_refuses_legacy_pubkey_fallback_on_bad_cred() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ca_kp = generate_keypair("root-ca").expect("generate root CA");
    std::fs::write(tmp.path().join("root-ca.pub"), ca_kp.public.as_bytes()).expect("write ca pub");
    let bundle = ai_memory::federation::identity::trust_bundle::TrustBundle::from_dir(tmp.path())
        .expect("load trust bundle");
    assert!(!bundle.is_empty(), "TrustBundle MUST load root-ca.pub");

    // Non-UTF-8 X-Memory-Cred header
    let mut bad_utf8_headers = HeaderMap::new();
    bad_utf8_headers.insert(
        "x-memory-cred",
        HeaderValue::from_bytes(&[0xff, 0xfe]).expect("bad utf8"),
    );

    let hard_res = resolve_peer_verifying_key_with_posture(
        &bad_utf8_headers,
        Some("peer-x"),
        &bundle,
        1_700_000_000,
        true,
    );
    assert!(
        hard_res.is_none(),
        "asi-hard MUST NOT fall back to legacy .pub when X-Memory-Cred is malformed/non-UTF-8"
    );

    // Invalid (unparseable) X-Memory-Cred header under asi-hard -> None!
    let mut bad_cred_headers = HeaderMap::new();
    bad_cred_headers.insert(
        "x-memory-cred",
        HeaderValue::from_static("not-a-valid-cred"),
    );
    let hard_bad = resolve_peer_verifying_key_with_posture(
        &bad_cred_headers,
        Some("peer-x"),
        &bundle,
        1_700_000_000,
        true,
    );
    assert!(
        hard_bad.is_none(),
        "asi-hard MUST fail closed when a presented X-Memory-Cred fails verification"
    );

    // Quick nit #5 regression: duplicate X-Memory-Cred headers MUST fail closed under asi-hard.
    let mut dup_cred_headers = HeaderMap::new();
    dup_cred_headers.append("x-memory-cred", HeaderValue::from_static("cred-one"));
    dup_cred_headers.append("x-memory-cred", HeaderValue::from_static("cred-two"));
    let hard_dup = resolve_peer_verifying_key_with_posture(
        &dup_cred_headers,
        Some("peer-x"),
        &bundle,
        1_700_000_000,
        true,
    );
    assert!(
        hard_dup.is_none(),
        "asi-hard MUST fail closed when duplicate X-Memory-Cred headers are presented"
    );
}

/// STD5-P1-7: `cert_peer_binding_boot_refusal` fails closed when
/// `Enforce` + `--mtls-allowlist` lacks a non-empty binding map.
#[test]
fn std5_p1_7_cert_peer_binding_enforce_requires_non_empty_map() {
    use ai_memory::tls::CertPeerBindingMode;

    assert!(
        cert_peer_binding_boot_refusal(CertPeerBindingMode::Enforce, true, false).is_some(),
        "Enforce + mTLS allowlist without non-empty binding map MUST refuse boot"
    );
    assert!(
        cert_peer_binding_boot_refusal(CertPeerBindingMode::Enforce, true, true).is_none(),
        "Enforce + mTLS allowlist with non-empty binding map MUST pass"
    );
    assert!(
        cert_peer_binding_boot_refusal(CertPeerBindingMode::Enforce, false, false).is_none(),
        "non-mTLS listener stays inert"
    );
}

/// STD5-P1-8: `SwarmGuardConfig::resolve_with_env` enforces `env > TOML > posture`
/// and defaults to `enterprise_defaults()` under `asi-hard`.
#[test]
fn std5_p1_8_swarm_guard_precedence_and_asi_hard_defaults() {
    let hard_default = SwarmGuardConfig::resolve_with_env(None, true, |_| None);
    assert!(hard_default.enabled);
    assert_eq!(hard_default, SwarmGuardConfig::enterprise_defaults());

    let toml_disabled = SwarmGuardConfig {
        enabled: false,
        max_writes_per_window: 999,
        ..SwarmGuardConfig::default()
    };
    let env_wins =
        SwarmGuardConfig::resolve_with_env(Some(&toml_disabled), false, |key| match key {
            "AI_MEMORY_SWARM_GUARD_ENABLED" => Some("1".to_string()),
            "AI_MEMORY_SWARM_GUARD_MAX_WRITES" => Some("42".to_string()),
            _ => None,
        });
    assert!(
        env_wins.enabled,
        "AI_MEMORY_SWARM_GUARD_ENABLED=1 MUST beat [swarm_guard] enabled = false"
    );
    assert_eq!(
        env_wins.max_writes_per_window, 42,
        "env MUST beat TOML max_writes_per_window"
    );
}

/// SRE-P1-3: Check #25 (`check_data_tier`) fails on missing `sslrootcert` and
/// on `synchronous_commit = off`, and passes when both are compliant.
#[test]
fn sre_p1_3_pg_data_tier_requires_sslrootcert_and_synchronous_commit() {
    let obs_ok = LivePgDataTierObservation {
        server_version: Some("19.0".to_string()),
        vector_version: Some("1.0.0".to_string()),
        age_version: Some("1.7.0".to_string()),
        synchronous_commit: Some("on".to_string()),
        row_attest_active: Some(true),
        probe_error: None,
    };

    let no_root = check_data_tier(
        Some("postgres://db.internal:5432/mem?sslmode=verify-full"),
        Some(&obs_ok),
    );
    assert!(
        !no_root.pass,
        "postgres DSN without sslrootcert MUST fail Check #25"
    );
    assert!(no_root.actual.contains("sslrootcert=missing"));

    let obs_sync_off = LivePgDataTierObservation {
        synchronous_commit: Some("off".to_string()),
        ..obs_ok.clone()
    };
    let sync_off = check_data_tier(
        Some("postgres://db.internal:5432/mem?sslmode=verify-full&sslrootcert=/etc/ca.crt"),
        Some(&obs_sync_off),
    );
    assert!(!sync_off.pass, "synchronous_commit=off MUST fail Check #25");

    let good = check_data_tier(
        Some("postgres://db.internal:5432/mem?sslmode=verify-full&sslrootcert=/etc/ca.crt"),
        Some(&obs_ok),
    );
    #[cfg(feature = "sal-postgres")]
    assert!(good.pass, "compliant PG data tier MUST pass Check #25");
    #[cfg(not(feature = "sal-postgres"))]
    assert!(
        !good.pass,
        "without sal-postgres, Check #25 must stay fail-closed (#4434)"
    );
}
