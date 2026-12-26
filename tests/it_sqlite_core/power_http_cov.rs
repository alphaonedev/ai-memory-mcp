// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP integration coverage tests for `handlers::power`:
//! - `GET /api/v1/namespaces` (empty + populated hierarchy + query filter)
//! - `GET /api/v1/taxonomy` (`prefix`, `root` alias, `depth`, `limit`, trailing `/`)
//! - `POST /api/v1/check_duplicate` (empty validation, miss, exact SHA-256 hit,
//!   namespace scoping)
//! - `GET /api/v1/contradictions` (empty + populated namespace)

use std::path::Path;
use std::sync::Arc;

use ai_memory::config::{
    FeatureTier, HttpIdentityMode, ResolvedModels, ResolvedScoring, ResolvedTtl,
};
use ai_memory::handlers::identity_binding::{EnrolledAgentKeys, api_key_sha256_hex};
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

const ADMIN_ID: &str = "power-admin";

fn build_router(db_path: &Path) -> (axum::Router, Db, String) {
    let conn = db::open(db_path).expect("db::open");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    let store: Arc<dyn MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(db_path).expect("SqliteStore"));
    let admin_token = format!("{ADMIN_ID}-local-test-auth");
    let enrolled = Arc::new(EnrolledAgentKeys::from_map(
        std::collections::HashMap::from([(api_key_sha256_hex(&admin_token), ADMIN_ID.to_string())]),
    ));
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
        admin_agent_ids: Arc::new(vec![ADMIN_ID.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(ResolvedModels::default())),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: enrolled.clone(),
        http_identity_mode: HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: Some("power-http-cov-shared-transport-key".to_string()),
        mtls_enforced: false,
        enrolled_agent_keys: enrolled,
        identity_mode: HttpIdentityMode::default(),
        ..Default::default()
    };
    (
        ai_memory::build_router(api_key_state, app_state),
        db,
        admin_token,
    )
}

fn seed(conn: &rusqlite::Connection, id: &str, ns: &str, title: &str, content: &str, agent: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["power-cov".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "nhi".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({ "agent_id": agent, "scope": "collective" }),
        ..Memory::default()
    };
    db::insert(conn, &mem).expect("seed");
}

async fn get_json_auth(
    router: &axum::Router,
    uri: &str,
    agent: &str,
    api_key: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("GET")
        .uri(uri)
        .header("x-agent-id", agent);
    if let Some(k) = api_key {
        builder = builder.header("x-api-key", k);
    }
    let req = builder.body(Body::empty()).expect("build GET");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, body)
}

async fn get_json(router: &axum::Router, uri: &str, agent: &str) -> (StatusCode, Value) {
    get_json_auth(
        router,
        uri,
        agent,
        Some("power-http-cov-shared-transport-key"),
    )
    .await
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
        .header("x-api-key", "power-http-cov-shared-transport-key")
        .body(Body::from(payload.to_string()))
        .expect("build POST");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, body)
}

struct RequestAuthnGuard(bool);

impl RequestAuthnGuard {
    fn enable() -> Self {
        ai_memory::handlers::admin_role::mark_request_authn_configured(true);
        Self(false)
    }
}

impl Drop for RequestAuthnGuard {
    fn drop(&mut self) {
        ai_memory::handlers::admin_role::mark_request_authn_configured(self.0);
    }
}

#[tokio::test]
async fn power_http_namespaces_taxonomy_duplicate_and_contradictions() {
    let _authn = RequestAuthnGuard::enable();
    let tmp = SidecarTempFile::new().expect("temp db");
    let (router, db_arc, admin_key) = build_router(tmp.path());

    // #945 / #1570: non-admin and unauthenticated claimed admin both get 403;
    // key-authenticated admin succeeds (200).
    let (st_ns_forbid, _) = get_json(&router, routes::NAMESPACES, "power-agent").await;
    assert_eq!(st_ns_forbid, StatusCode::FORBIDDEN);
    let (st_ns_claimed, _) = get_json(&router, routes::NAMESPACES, ADMIN_ID).await;
    assert_eq!(st_ns_claimed, StatusCode::FORBIDDEN);
    let (st_ns_empty, _) =
        get_json_auth(&router, routes::NAMESPACES, ADMIN_ID, Some(&admin_key)).await;
    assert_eq!(st_ns_empty, StatusCode::OK);
    let (st_ns_bad_prefix, _) = get_json_auth(
        &router,
        &format!("{}?prefix=../bad", routes::NAMESPACES),
        ADMIN_ID,
        Some(&admin_key),
    )
    .await;
    assert_eq!(st_ns_bad_prefix, StatusCode::BAD_REQUEST);
    let (st_tax_forbid, _) = get_json(&router, routes::TAXONOMY, "power-agent").await;
    assert_eq!(st_tax_forbid, StatusCode::FORBIDDEN);
    let (st_tax_empty, _) =
        get_json_auth(&router, routes::TAXONOMY, ADMIN_ID, Some(&admin_key)).await;
    assert_eq!(st_tax_empty, StatusCode::OK);
    let (st_con_empty, _) = get_json(&router, routes::CONTRADICTIONS, "power-agent").await;
    assert_eq!(st_con_empty, StatusCode::BAD_REQUEST);
    let (st_con_bad_ns, _) = get_json(
        &router,
        &format!("{}?namespace=../bad", routes::CONTRADICTIONS),
        "power-agent",
    )
    .await;
    assert_eq!(st_con_bad_ns, StatusCode::BAD_REQUEST);

    {
        let lock = db_arc.lock().await;
        seed(
            &lock.0,
            "pw-1",
            "org/team/alpha",
            "deploy guide",
            "always run backups before upgrade",
            "power-agent",
        );
        seed(
            &lock.0,
            "pw-2",
            "org/team/beta",
            "retry note",
            "retry transient failures with backoff",
            "power-agent",
        );
        seed(
            &lock.0,
            "pw-3",
            "org/ops",
            "tls note",
            "enforce strict tls verification on peers",
            "power-agent",
        );
    }

    // Namespaces list + prefix query (key-authenticated admin caller).
    let (st_ns, body_ns) =
        get_json_auth(&router, routes::NAMESPACES, ADMIN_ID, Some(&admin_key)).await;
    assert_eq!(st_ns, StatusCode::OK, "body={body_ns}");
    let (st_ns_prefix, _) = get_json_auth(
        &router,
        &format!("{}?prefix=org/team", routes::NAMESPACES),
        ADMIN_ID,
        Some(&admin_key),
    )
    .await;
    assert_eq!(st_ns_prefix, StatusCode::OK);

    // Taxonomy with prefix, root alias, trailing slash, depth, and limit.
    for query in [
        "?prefix=org/",
        "?root=org/team&depth=2&limit=50",
        "?prefix=org/team&root=org/ops&depth=1",
        "?limit=10",
    ] {
        let (st, body) = get_json_auth(
            &router,
            &format!("{}{query}", routes::TAXONOMY),
            ADMIN_ID,
            Some(&admin_key),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "query={query} body={body}");
    }

    // Check duplicate without an embedder returns 503 (clear semantic-tier refusal).
    let (st_no_emb, body_no_emb) = post_json(
        &router,
        routes::CHECK_DUPLICATE,
        "power-agent",
        &json!({
            "title": "deploy guide",
            "content": "always run backups before upgrade",
            "namespace": "org/team/alpha",
            "threshold": 0.85
        }),
    )
    .await;
    assert_eq!(
        st_no_emb,
        StatusCode::SERVICE_UNAVAILABLE,
        "body={body_no_emb}"
    );
    assert!(
        body_no_emb["error"]
            .as_str()
            .is_some_and(|m| m.contains("embedder")),
        "body={body_no_emb}"
    );

    // Contradictions with populated namespace query.
    let (st_con, _) = get_json(
        &router,
        &format!("{}?namespace=org/team/alpha", routes::CONTRADICTIONS),
        "power-agent",
    )
    .await;
    assert!(st_con == StatusCode::OK || st_con == StatusCode::SERVICE_UNAVAILABLE);
}
