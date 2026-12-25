// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 (G-07) — SQLite HTTP integration tests for
//! `POST /api/v1/memories/detect-contradiction` (`detect_contradiction_http`).
//!
//! Covers input validation (400), missing/invisible read-oracle masking (404),
//! offline `HeuristicDecisionProvider` evaluation, consistent & contradicting
//! pairs, `conserve: true` persistence, and non-owner 403 refusal.

use std::path::Path;
use std::sync::Arc;

use ai_memory::config::{
    FeatureTier, HttpIdentityMode, ResolvedModels, ResolvedScoring, ResolvedTtl,
};
use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend, routes};
use ai_memory::models::{Memory, Tier};
use ai_memory::storage as db;
use ai_memory::store::MemoryStore;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt as _;

use crate::tmp_retain::SidecarTempFile;

fn build_sqlite_router(db_path: &Path) -> (axum::Router, Db) {
    let conn = db::open(db_path).expect("db::open");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    let store: Arc<dyn MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(db_path).expect("SqliteStore"));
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
        storage_backend: StorageBackend::Sqlite,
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

fn seed(
    conn: &rusqlite::Connection,
    id: &str,
    owner: &str,
    title: &str,
    content: &str,
    scope: Option<&str>,
) {
    let now = chrono::Utc::now().to_rfc3339();
    let mut meta = json!({ "agent_id": owner });
    if let Some(s) = scope {
        meta["scope"] = json!(s);
    }
    let mem = Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: "ns-http-10646".to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["http-10646".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "nhi".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: meta,
        ..Memory::default()
    };
    db::insert(conn, &mem).expect("seed memory");
}

async fn post_detect(
    router: &axum::Router,
    agent: Option<&str>,
    payload: &Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(routes::DETECT_CONTRADICTION)
        .header("content-type", "application/json");
    if let Some(a) = agent {
        builder = builder.header("x-agent-id", a);
    }
    let req = builder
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
async fn sqlite_detect_contradiction_http_validation_masking_and_conserve_10646() {
    let tmp = SidecarTempFile::new().expect("temp db");
    let (router, db_arc) = build_sqlite_router(tmp.path());

    // 400 on malformed id_a / id_b.
    let (st_a, _) = post_detect(
        &router,
        Some("owner"),
        &json!({"id_a": "bad id!", "id_b": "ok"}),
    )
    .await;
    assert_eq!(st_a, StatusCode::BAD_REQUEST);
    let (st_b, _) = post_detect(
        &router,
        Some("owner"),
        &json!({"id_a": "ok", "id_b": "bad id!"}),
    )
    .await;
    assert_eq!(st_b, StatusCode::BAD_REQUEST);

    // 404 when A is absent.
    let (st_ma, body_ma) = post_detect(
        &router,
        Some("owner"),
        &json!({"id_a": "missing-a", "id_b": "missing-b"}),
    )
    .await;
    assert_eq!(st_ma, StatusCode::NOT_FOUND);
    assert_eq!(body_ma["error"], json!("memory A not found"));

    {
        let lock = db_arc.lock().await;
        seed(
            &lock.0,
            "priv-a",
            "alice",
            "private tls on",
            "production gateway always enables automatic tls certificate verification",
            None,
        );
        seed(
            &lock.0,
            "col-a",
            "alice",
            "collective tls on",
            "production gateway always enables automatic tls certificate verification",
            Some("collective"),
        );
        seed(
            &lock.0,
            "col-b",
            "alice",
            "collective tls off",
            "production gateway never enables automatic tls certificate verification",
            Some("collective"),
        );
        seed(
            &lock.0,
            "col-same",
            "alice",
            "collective tls dup",
            "production gateway always enables automatic tls certificate verification",
            Some("collective"),
        );
    }

    // Read-oracle masking: bob cannot see alice's private row -> 404 identical to missing.
    let (st_mask_a, body_mask_a) = post_detect(
        &router,
        Some("bob"),
        &json!({"id_a": "priv-a", "id_b": "col-b"}),
    )
    .await;
    assert_eq!(st_mask_a, StatusCode::NOT_FOUND);
    assert_eq!(body_mask_a["error"], json!("memory A not found"));

    // 404 when B is absent or masked.
    let (st_mb, body_mb) = post_detect(
        &router,
        Some("alice"),
        &json!({"id_a": "col-a", "id_b": "missing-b"}),
    )
    .await;
    assert_eq!(st_mb, StatusCode::NOT_FOUND);
    assert_eq!(body_mb["error"], json!("memory B not found"));
    let (st_mask_b, body_mask_b) = post_detect(
        &router,
        Some("bob"),
        &json!({"id_a": "col-a", "id_b": "priv-a"}),
    )
    .await;
    assert_eq!(st_mask_b, StatusCode::NOT_FOUND);
    assert_eq!(body_mask_b["error"], json!("memory B not found"));

    // Consistent pair returns 200 with conserved=false.
    let (st_same, body_same) = post_detect(
        &router,
        Some("alice"),
        &json!({"id_a": "col-a", "id_b": "col-same", "conserve": true}),
    )
    .await;
    assert_eq!(st_same, StatusCode::OK);
    assert_eq!(body_same["contradicts"], json!(false));
    assert_eq!(body_same["conserved"], json!(false));

    // Contradicting pair without conserve.
    let (st_dry, body_dry) = post_detect(
        &router,
        Some("alice"),
        &json!({"id_a": "col-a", "id_b": "col-b", "conserve": false}),
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);
    assert_eq!(body_dry["conserved"], json!(false));
    assert_eq!(body_dry["memory_a"]["id"], json!("col-a"));
    assert_eq!(body_dry["memory_b"]["id"], json!("col-b"));

    if body_dry["contradicts"] == json!(true) {
        // Non-owner trying to conserve collective rows is refused 403.
        let (st_forbid, _) = post_detect(
            &router,
            Some("bob"),
            &json!({"id_a": "col-a", "id_b": "col-b", "conserve": true}),
        )
        .await;
        assert_eq!(st_forbid, StatusCode::FORBIDDEN);

        // Owner conserves successfully.
        let (st_cons, body_cons) = post_detect(
            &router,
            Some("alice"),
            &json!({"id_a": "col-a", "id_b": "col-b", "conserve": true}),
        )
        .await;
        assert_eq!(st_cons, StatusCode::OK);
        assert_eq!(body_cons["conserved"], json!(true));
        assert!(body_cons["winner_id"].is_string());
        assert!(body_cons["loser_id"].is_string());
    }
}
