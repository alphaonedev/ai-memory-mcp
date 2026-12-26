// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10402 — Symmetric SQLite + live PostgreSQL 19.0 parity tests for the
//! single-transaction identity-lineage restore lane (`MemoryStore::import_lineage`
//! and `POST /api/v1/import`, GA Standard 4, L-1..L-6).

// consolidated: promoted inner attribute to parent module

#[allow(unused_imports)]
use crate::common;
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, StorageBackend};
use ai_memory::identity::keypair::generate;
use ai_memory::models::{AgentRegistration, Memory, field_names};
use ai_memory::portability::dto::{LineageDto, SignedEventDto};
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{CallerContext, LineageImportRequest, MemoryStore, StoreError};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt as _;

const ADMIN_AGENT: &str = "ai:admin-10402";
const ADMIN_TOKEN: &str = "lineage-10402-admin-token-0123456789abcdef";
const TEST_NS_10402: &str = "ns-10402";
const EXPORTED_AT: &str = "2026-11-28T00:00:00Z";

fn scratch_root() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs/test-10402");
    std::fs::create_dir_all(&root).expect("create scratch root");
    root
}

struct EnrolledBundle {
    agent_id: String,
    head_pubkey: String,
    agent_memory: Memory,
    agent_lineage: Vec<LineageDto>,
    signed_events: Vec<SignedEventDto>,
}

/// Enroll a real 2-epoch (genesis + rotation) identity lineage on a scratch
/// source DB and export it through the production `export_full_envelope`.
fn build_valid_two_epoch_bundle(agent_id: &str) -> EnrolledBundle {
    let dir = tempfile::tempdir_in(scratch_root()).expect("src tempdir");
    let path = dir.path().join("src-10402.db");
    let src = ai_memory::db::open(&path).expect("open src db");
    ai_memory::db::register_agent(&src, agent_id, "ai:generic", &[]).expect("register agent");
    let k0 = generate(agent_id).expect("gen k0");
    let cold = generate("ai:cold-10402").expect("gen cold");
    ai_memory::db::enroll_lineage(&src, agent_id, &k0, Some(&cold.public_base64()))
        .expect("enroll genesis");
    let k1 = generate(agent_id).expect("gen k1");
    ai_memory::db::append_succession(&src, agent_id, &k0, &k1.public_base64(), None)
        .expect("append succession");

    let env = ai_memory::portability::emit::build_full_envelope(&src, "test-10402", EXPORTED_AT)
        .expect("build_full_envelope");
    let title = ai_memory::models::agent_registration_title(agent_id);
    let agent_memory = env
        .memories
        .into_iter()
        .find(|m| m.namespace == ai_memory::models::AGENTS_NAMESPACE && m.title == title)
        .expect("exported _agents row");

    EnrolledBundle {
        agent_id: agent_id.to_string(),
        head_pubkey: k1.public_base64(),
        agent_memory,
        agent_lineage: env.agent_lineage,
        signed_events: env.signed_events,
    }
}

fn plain_memory(id: &str) -> Memory {
    let ts = "2026-11-03T10:00:00+00:00";
    serde_json::from_value(json!({
        "id": id,
        "tier": "long",
        "namespace": TEST_NS_10402,
        "title": format!("title-{id}"),
        "content": format!("content-{id}"),
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "import",
        "metadata": {},
        "access_count": 0,
        "created_at": ts,
        "updated_at": ts,
    }))
    .expect("deserialize plain memory")
}

async fn assert_lineage_roundtrip_and_refusals(store: Arc<dyn MemoryStore>, label: &str) {
    let admin = CallerContext::for_admin(ADMIN_AGENT);

    // 1. Happy path: 2-epoch enrolled lineage restores atomically and rebinds
    // `_agents` to the verified head key.
    let bundle = build_valid_two_epoch_bundle("ai:enrolled-10402");
    let out = store
        .import_lineage(
            &admin,
            LineageImportRequest {
                caller: ADMIN_AGENT.to_string(),
                memories: vec![bundle.agent_memory.clone()],
                agent_lineage: bundle.agent_lineage.clone(),
                signed_events: bundle.signed_events.clone(),
            },
        )
        .await
        .unwrap_or_else(|e| panic!("{label}: valid import_lineage failed: {e}"));
    assert_eq!(out.agent_lineage_staged, 2, "{label}: 2 epochs staged");
    assert_eq!(out.rebound, 1, "{label}: 1 agent rebound");
    assert_eq!(
        out.lineage_verdict, "not_detected",
        "{label}: verified verdict"
    );
    assert_eq!(out.warnings.len(), 1, "{label}: rebind warning emitted");

    let stored_lineage = store
        .read_lineage(&bundle.agent_id)
        .await
        .expect("read_lineage");
    assert_eq!(stored_lineage.len(), 2, "{label}: 2 lineage rows persisted");
    assert_eq!(
        stored_lineage[1].0.successor_pubkey_b64, bundle.head_pubkey,
        "{label}: head successor matches"
    );

    let flat_key = store
        .agent_pubkey(&bundle.agent_id)
        .await
        .expect("agent_pubkey");
    assert_eq!(
        flat_key.as_deref(),
        Some(bundle.head_pubkey.as_str()),
        "{label}: _agents flat binding rebound to verified head"
    );

    // Idempotent re-import of the exact same bundle succeeds with 0 new rebinds.
    let reimport = store
        .import_lineage(
            &admin,
            LineageImportRequest {
                caller: ADMIN_AGENT.to_string(),
                memories: vec![bundle.agent_memory.clone()],
                agent_lineage: bundle.agent_lineage.clone(),
                signed_events: bundle.signed_events.clone(),
            },
        )
        .await
        .unwrap_or_else(|e| panic!("{label}: idempotent re-import failed: {e}"));
    assert_eq!(
        reimport.rebound, 0,
        "{label}: idempotent re-import rebinds 0"
    );

    // 2. Refusal 1 (L-3 / V-3): fabricated genesis against an already-bound
    // destination MUST fail closed and leave the destination binding untouched.
    let bound_agent = "ai:existing-bound-10402";
    let reg_ts = "2026-11-01T00:00:00+00:00".to_string();
    store
        .register_agent(
            &admin,
            &AgentRegistration {
                agent_id: bound_agent.to_string(),
                agent_type: "ai:generic".to_string(),
                capabilities: Vec::new(),
                registered_at: reg_ts.clone(),
                last_seen_at: reg_ts,
            },
        )
        .await
        .expect("register existing agent");
    let existing_kp = generate(bound_agent).expect("existing kp");
    let proof = ai_memory::store::prove_possession_via_store(
        &*store,
        &admin,
        bound_agent,
        existing_kp.private.as_ref().expect("priv"),
    )
    .await
    .expect("prove possession");
    store
        .bind_agent_pubkey(&admin, bound_agent, &existing_kp.public_base64(), proof)
        .await
        .expect("bind existing agent");

    let fabricated = build_valid_two_epoch_bundle(bound_agent);
    let err = store
        .import_lineage(
            &admin,
            LineageImportRequest {
                caller: ADMIN_AGENT.to_string(),
                memories: vec![fabricated.agent_memory],
                agent_lineage: fabricated.agent_lineage,
                signed_events: fabricated.signed_events,
            },
        )
        .await
        .expect_err("fabricated genesis against bound destination must fail");
    assert!(
        matches!(err, StoreError::IntegrityFailed { .. }),
        "{label}: expected IntegrityFailed, got {err:?}"
    );
    assert_eq!(
        store
            .agent_pubkey(bound_agent)
            .await
            .expect("read key")
            .as_deref(),
        Some(existing_kp.public_base64().as_str()),
        "{label}: existing destination key must remain untouched"
    );
    assert!(
        store
            .read_lineage(bound_agent)
            .await
            .expect("read lineage")
            .is_empty(),
        "{label}: fabricated lineage must be rolled back"
    );

    // 3. Refusal 2 (V-1/V-2): claimed binding differs from verified lineage head
    // MUST fail closed and roll back ALL staged rows (L-1).
    let mut mismatched = build_valid_two_epoch_bundle("ai:mismatch-10402");
    let wrong_kp = generate("ai:wrong-10402").expect("wrong kp");
    mismatched.agent_memory.metadata[field_names::AGENT_PUBKEY] = json!(wrong_kp.public_base64());
    let err = store
        .import_lineage(
            &admin,
            LineageImportRequest {
                caller: ADMIN_AGENT.to_string(),
                memories: vec![mismatched.agent_memory],
                agent_lineage: mismatched.agent_lineage,
                signed_events: mismatched.signed_events,
            },
        )
        .await
        .expect_err("mismatched claimed binding must fail");
    assert!(
        matches!(err, StoreError::IntegrityFailed { .. }),
        "{label}: expected IntegrityFailed on mismatch, got {err:?}"
    );
    assert!(
        store
            .read_lineage("ai:mismatch-10402")
            .await
            .expect("read lineage")
            .is_empty(),
        "{label}: mismatched lineage must roll back completely"
    );
    assert!(
        store
            .agent_pubkey("ai:mismatch-10402")
            .await
            .expect("read key")
            .is_none(),
        "{label}: mismatched agent must not be bound"
    );
}

fn admin_enrolled_registry() -> Arc<ai_memory::handlers::identity_binding::EnrolledAgentKeys> {
    let registry = Arc::new(ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty());
    registry.mutate(|m| {
        *m = std::collections::HashMap::from([
            (
                ai_memory::handlers::identity_binding::api_key_sha256_hex(ADMIN_TOKEN),
                ADMIN_AGENT.to_string(),
            ),
            (
                ai_memory::handlers::identity_binding::api_key_sha256_hex(
                    "lineage-10402-non-admin-token",
                ),
                "ai:not-an-admin".to_string(),
            ),
        ]);
    });
    registry
}

fn build_admin_router(
    db_path: &Path,
    store: Arc<dyn MemoryStore>,
    backend: StorageBackend,
) -> axum::Router {
    let conn = ai_memory::db::open(db_path).expect("open sqlite db");
    let db = Arc::new(Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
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
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: backend,
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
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
        admin_agent_ids: Arc::new(vec![ADMIN_AGENT.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: admin_enrolled_registry(),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: Arc::clone(&app_state.enrolled_agent_keys),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    ai_memory::build_router(api_key_state, app_state)
}

async fn assert_admin_http_lineage_import(
    router: axum::Router,
    store: Arc<dyn MemoryStore>,
    label: &str,
) {
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let bundle = build_valid_two_epoch_bundle("ai:http-enrolled-10402");
    let body = json!({
        "memories": [bundle.agent_memory],
        "agent_lineage": bundle.agent_lineage,
        "signed_events": bundle.signed_events,
    });

    // Non-admin caller MUST still be rejected with 403 (#1570).
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/import")
        .header("content-type", "application/json")
        .header("x-agent-id", "ai:not-an-admin")
        .header("x-api-key", "lineage-10402-non-admin-token")
        .body(Body::from(serde_json::to_vec(&body).expect("json")))
        .expect("req");
    let resp = router.clone().oneshot(req).await.expect("resp");
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "{label}: non-admin must be rejected 403"
    );

    // Admin caller succeeds atomically and rebinds `_agents` to verified head.
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/import")
        .header("content-type", "application/json")
        .header("x-agent-id", ADMIN_AGENT)
        .header("x-api-key", ADMIN_TOKEN)
        .body(Body::from(serde_json::to_vec(&body).expect("json")))
        .expect("req");
    let resp = router.clone().oneshot(req).await.expect("resp");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("body");
    assert_eq!(
        status,
        StatusCode::OK,
        "{label}: admin import ok: {}",
        String::from_utf8_lossy(&bytes)
    );
    let receipt: Value = serde_json::from_slice(&bytes).expect("receipt json");
    assert_eq!(receipt["agent_lineage_staged"], json!(2));
    assert_eq!(receipt["lineage_rebound"], json!(1));
    assert_eq!(
        store
            .agent_pubkey(&bundle.agent_id)
            .await
            .expect("agent_pubkey")
            .as_deref(),
        Some(bundle.head_pubkey.as_str()),
        "{label}: HTTP import rebound _agents to verified head"
    );

    // L-1 atomicity: a mismatched lineage alongside a normal memory rolls back
    // BOTH the lineage AND the normal memory (400 BAD_REQUEST, 0 rows written).
    let mut bad = build_valid_two_epoch_bundle("ai:http-atomic-fail-10402");
    let wrong_kp = generate("ai:wrong-http-10402").expect("wrong kp");
    bad.agent_memory.metadata[field_names::AGENT_PUBKEY] = json!(wrong_kp.public_base64());
    let bystander = plain_memory("bystander-10402");
    let bad_body = json!({
        "memories": [bystander, bad.agent_memory],
        "agent_lineage": bad.agent_lineage,
        "signed_events": bad.signed_events,
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/import")
        .header("content-type", "application/json")
        .header("x-agent-id", ADMIN_AGENT)
        .header("x-api-key", ADMIN_TOKEN)
        .body(Body::from(serde_json::to_vec(&bad_body).expect("json")))
        .expect("req");
    let resp = router.oneshot(req).await.expect("resp");
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "{label}: invalid lineage must return 400"
    );
    let admin = CallerContext::for_admin(ADMIN_AGENT);
    assert!(
        store.get(&admin, "bystander-10402").await.is_err(),
        "{label}: bystander memory must be rolled back on lineage failure (L-1)"
    );
}

#[tokio::test]
async fn sqlite_import_lineage_roundtrip_and_refusals_10402() {
    let _sandbox = key_dir_sandbox::pin();
    let dir = tempfile::tempdir_in(scratch_root()).expect("tempdir");
    let db_path = dir.path().join("sqlite-10402.db");
    let store: Arc<dyn MemoryStore> =
        Arc::new(SqliteStore::open(&db_path).expect("open SqliteStore"));
    assert_lineage_roundtrip_and_refusals(store, "sqlite").await;

    let http_db_path = dir.path().join("sqlite-http-10402.db");
    let http_store: Arc<dyn MemoryStore> =
        Arc::new(SqliteStore::open(&http_db_path).expect("open http SqliteStore"));
    let router = build_admin_router(&http_db_path, http_store.clone(), StorageBackend::Sqlite);
    assert_admin_http_lineage_import(router, http_store, "sqlite-http").await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn postgres_import_lineage_roundtrip_and_refusals_10402() {
    let _sandbox = key_dir_sandbox::pin();
    let Some(url) = common::postgres_url() else {
        let fail_closed = std::env::var("CI").is_ok_and(|v| !v.is_empty())
            || std::env::var("AI_MEMORY_TEST_PG_ISOLATE").is_ok_and(|v| !v.is_empty())
            || std::env::var("AI_MEMORY_TEST_POSTGRES_REQUIRE").is_ok_and(|v| !v.is_empty());
        assert!(
            !fail_closed,
            "lineage_import_10402: AI_MEMORY_TEST_POSTGRES_URL must be set in CI/strict mode"
        );
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset (postgres cell)");
        return;
    };
    let scratch = common::pg_barrier::ScratchDb::create(&url, "hc10402_lin")
        .await
        .expect("create scratch database");
    let pg = ai_memory::store::postgres::PostgresStore::connect(&scratch.url())
        .await
        .expect("connect scratch database");
    let store: Arc<dyn MemoryStore> = Arc::new(pg);
    assert_lineage_roundtrip_and_refusals(store, "postgres").await;

    let scratch_http = common::pg_barrier::ScratchDb::create(&url, "hc10402_http")
        .await
        .expect("create http scratch database");
    let pg_http = ai_memory::store::postgres::PostgresStore::connect(&scratch_http.url())
        .await
        .expect("connect http scratch database");
    let http_store: Arc<dyn MemoryStore> = Arc::new(pg_http);
    let dir = tempfile::tempdir_in(scratch_root()).expect("tempdir");
    let db_path = dir.path().join("pg-router-10402.db");
    let router = build_admin_router(&db_path, http_store.clone(), StorageBackend::Postgres);
    assert_admin_http_lineage_import(router, http_store, "postgres-http").await;
}
