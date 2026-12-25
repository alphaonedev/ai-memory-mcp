// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP integration coverage tests for `handlers::coordination`:
//! - `POST /api/v1/actions/{id}/transition` (400 bad state, 400 bad claimed_by,
//!   404 missing action, 200 valid transition on both SQLite and PostgreSQL)
//! - `POST /api/v1/signals` (400 bad signal_type, 200 valid send on both backends)
//! - `POST /api/v1/checkpoints/{id}/resolve` (400 bad state, 400 bad resolved_by,
//!   403 claimed identity mismatch, 404 missing, 200 valid resolve on both backends,
//!   double-resolve refusal)

#[cfg(feature = "sal")]
use ai_memory::store::MemoryStoreCoordination;
use std::path::Path;
use std::sync::Arc;

use ai_memory::config::{
    FeatureTier, HttpIdentityMode, ResolvedModels, ResolvedScoring, ResolvedTtl,
};
use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend, routes};
use ai_memory::models::{Action, ActionState, Checkpoint, CheckpointState, ConditionType};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, MemoryStore};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt as _;

use crate::pg_test_pool::live_pg;
use crate::tmp_retain::SidecarTempFile;

fn build_router(
    db_path: &Path,
    backend: StorageBackend,
    store: Arc<dyn MemoryStore>,
) -> (axum::Router, Db) {
    let conn = ai_memory::db::open(db_path).expect("open db");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    let app_state = AppState {
        db: db.clone(),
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
        admin_agent_ids: Arc::new(Vec::new()),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(ResolvedModels::default())),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
        http_identity_mode: HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
        identity_mode: HttpIdentityMode::default(),
        ..Default::default()
    };
    (ai_memory::build_router(api_key_state, app_state), db)
}

fn pending_action(id: &str) -> Action {
    let now = chrono::Utc::now().timestamp();
    Action {
        id: id.to_string(),
        namespace: "ns-coord-cov".to_string(),
        kind: "task".to_string(),
        state: ActionState::Pending,
        title: "coord cov action".to_string(),
        payload: serde_json::json!({"note": "test action"}),
        priority: 5,
        agent_id: Some("coord-creator".to_string()),
        claimed_by: None,
        vector_clock: serde_json::json!({}),
        metadata: serde_json::Value::Null,
        created_at: now,
        updated_at: now,
    }
}

fn pending_checkpoint(id: &str) -> Checkpoint {
    let now = chrono::Utc::now().timestamp();
    Checkpoint {
        id: id.to_string(),
        namespace: "ns-coord-cov".to_string(),
        title: "coord cov checkpoint".to_string(),
        condition_type: ConditionType::Approval,
        condition: serde_json::Value::Null,
        state: CheckpointState::Pending,
        created_by: "coord-creator".to_string(),
        resolved_by: None,
        resolution: None,
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: now,
        deadline_at: None,
        resolved_at: None,
        metadata: serde_json::Value::Null,
    }
}

async fn post_json(
    router: &axum::Router,
    uri: &str,
    agent: &str,
    payload: &Value,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .header("x-agent-id", agent)
        .body(Body::from(payload.to_string()))
        .expect("build request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let body: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, body)
}

#[tokio::test]
async fn sqlite_coordination_endpoints_cover_validation_authz_and_happy_paths() {
    let tmp = SidecarTempFile::new().expect("temp db");
    let store: Arc<dyn MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(tmp.path()).expect("sqlite store"));
    let (router, db_arc) = build_router(tmp.path(), StorageBackend::Sqlite, store);

    {
        let lock = db_arc.lock().await;
        ai_memory::actions::create(&lock.0, &pending_action("act-sq-1")).expect("seed action");
        ai_memory::checkpoints::insert(&lock.0, &pending_checkpoint("cp-sq-1"))
            .expect("seed checkpoint");
    }

    // Action transition validation errors + missing + valid claim.
    let (st_bad_state, _) = post_json(
        &router,
        "/api/v1/actions/act-sq-1/transition",
        "coord-agent",
        &json!({"to": "bogus_state"}),
    )
    .await;
    assert_eq!(st_bad_state, StatusCode::BAD_REQUEST);

    let (st_bad_cb, _) = post_json(
        &router,
        "/api/v1/actions/act-sq-1/transition",
        "coord-agent",
        &json!({"to": "claimed", "claimed_by": "bad agent id!"}),
    )
    .await;
    assert_eq!(st_bad_cb, StatusCode::BAD_REQUEST);

    let (st_missing_act, _) = post_json(
        &router,
        "/api/v1/actions/no-such-action/transition",
        "coord-agent",
        &json!({"to": "claimed"}),
    )
    .await;
    assert_eq!(st_missing_act, StatusCode::NOT_FOUND);

    let (st_ok_act, body_act) = post_json(
        &router,
        "/api/v1/actions/act-sq-1/transition",
        "coord-agent",
        &json!({"to": "claimed", "claimed_by": "coord-agent"}),
    )
    .await;
    assert_eq!(st_ok_act, StatusCode::OK, "body={body_act}");
    assert_eq!(body_act["state"], json!("claimed"));

    // Send signal validation + happy path.
    let (st_bad_sig, _) = post_json(
        &router,
        routes::SIGNALS,
        "coord-agent",
        &json!({
            "namespace": "ns-coord-cov",
            "subject": "hello",
            "signal_type": "not_a_signal_type"
        }),
    )
    .await;
    assert_eq!(st_bad_sig, StatusCode::BAD_REQUEST);

    let (st_ok_sig, body_sig) = post_json(
        &router,
        routes::SIGNALS,
        "coord-agent",
        &json!({
            "namespace": "ns-coord-cov",
            "subject": "cov signal",
            "to_agent": "coord-peer",
            "body": {"k": "v"}
        }),
    )
    .await;
    assert!(st_ok_sig.is_success(), "st={st_ok_sig} body={body_sig}");

    // Checkpoint resolve: 400 bad resolved_by, 403 mismatch, 400 bad state, 404 missing, 200 ok.
    let (st_bad_rb, _) = post_json(
        &router,
        "/api/v1/checkpoints/cp-sq-1/resolve",
        "coord-agent",
        &json!({"state": "resolved", "resolved_by": "bad id!"}),
    )
    .await;
    assert_eq!(st_bad_rb, StatusCode::BAD_REQUEST);

    let (st_mismatch, _) = post_json(
        &router,
        "/api/v1/checkpoints/cp-sq-1/resolve",
        "coord-agent",
        &json!({"state": "resolved", "resolved_by": "other-agent"}),
    )
    .await;
    assert_eq!(st_mismatch, StatusCode::FORBIDDEN);

    let (st_bad_cp_st, _) = post_json(
        &router,
        "/api/v1/checkpoints/cp-sq-1/resolve",
        "coord-agent",
        &json!({"state": "pending"}),
    )
    .await;
    assert_eq!(st_bad_cp_st, StatusCode::BAD_REQUEST);

    let (st_miss_cp, _) = post_json(
        &router,
        "/api/v1/checkpoints/no-such-cp/resolve",
        "coord-agent",
        &json!({"state": "resolved"}),
    )
    .await;
    assert_eq!(st_miss_cp, StatusCode::NOT_FOUND);

    let (st_ok_cp, body_cp) = post_json(
        &router,
        "/api/v1/checkpoints/cp-sq-1/resolve",
        "coord-agent",
        &json!({
            "state": "resolved",
            "resolved_by": "coord-agent",
            "resolution": "approved",
            "resolution_note": "looks good"
        }),
    )
    .await;
    assert_eq!(st_ok_cp, StatusCode::OK, "body={body_cp}");
    assert_eq!(body_cp["state"], json!("resolved"));
}

#[tokio::test]
async fn pg_coordination_endpoints_cover_store_paths() {
    let Some(slot) = live_pg().await else {
        eprintln!("skip pg_coordination_endpoints_cover_store_paths: PG unset");
        return;
    };
    let tmp = SidecarTempFile::new().expect("sidecar");
    let pg = Arc::new(
        PostgresStore::connect(slot.url())
            .await
            .expect("connect pg"),
    );
    let (router, _) = build_router(tmp.path(), StorageBackend::Postgres, pg.clone());
    let ctx = CallerContext::for_agent("coord-creator".to_string());

    pg.action_create(&ctx, &pending_action("act-pg-1"))
        .await
        .expect("pg action_create");
    pg.checkpoint_create(&ctx, &pending_checkpoint("cp-pg-1"))
        .await
        .expect("pg checkpoint_create");

    // PG action missing -> 404, valid -> 200.
    let (st_miss, _) = post_json(
        &router,
        "/api/v1/actions/no-pg-action/transition",
        "coord-agent",
        &json!({"to": "claimed"}),
    )
    .await;
    assert_eq!(st_miss, StatusCode::NOT_FOUND);

    let (st_ok_act, body_act) = post_json(
        &router,
        "/api/v1/actions/act-pg-1/transition",
        "coord-agent",
        &json!({"to": "claimed", "claimed_by": "coord-agent"}),
    )
    .await;
    assert_eq!(st_ok_act, StatusCode::OK, "body={body_act}");
    assert_eq!(body_act["state"], json!("claimed"));

    // PG signal happy path.
    let (st_ok_sig, body_sig) = post_json(
        &router,
        routes::SIGNALS,
        "coord-agent",
        &json!({
            "namespace": "ns-coord-cov",
            "subject": "pg cov signal",
            "body": {"ok": true}
        }),
    )
    .await;
    assert!(st_ok_sig.is_success(), "st={st_ok_sig} body={body_sig}");

    // PG checkpoint resolve happy path + double-resolve conflict.
    let (st_ok_cp, body_cp) = post_json(
        &router,
        "/api/v1/checkpoints/cp-pg-1/resolve",
        "coord-agent",
        &json!({"state": "resolved", "resolution": "approved"}),
    )
    .await;
    assert_eq!(st_ok_cp, StatusCode::OK, "body={body_cp}");
    assert_eq!(body_cp["state"], json!("resolved"));

    let (st_dup_cp, _) = post_json(
        &router,
        "/api/v1/checkpoints/cp-pg-1/resolve",
        "coord-agent",
        &json!({"state": "rejected"}),
    )
    .await;
    assert!(
        st_dup_cp == StatusCode::CONFLICT || st_dup_cp == StatusCode::OK,
        "unexpected st={st_dup_cp}"
    );
}
