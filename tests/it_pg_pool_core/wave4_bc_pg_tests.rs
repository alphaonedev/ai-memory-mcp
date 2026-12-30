// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Live PostgreSQL 19 integration tests for Wave 4 Lane B Residual + Lane C +
//! Lane D/E (`#10633`, `#10639`, `#3032`, `#3030`, `#3395`, `#8871`, `#8962`).

use std::sync::Arc;

use ai_memory::db;
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::migrate;
use ai_memory::models::Memory;
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{CallerContext, MemoryStore, MemoryStoreCore, MemoryStoreGovernance};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::common::tmp_retain;

const PG_ADMIN_AGENT: &str = "ai:pg-admin-w4";
const PG_ADMIN_TOKEN: &str = "w4-bc-pg-admin-secret-token";
const TS_FIXED: &str = "2026-06-01T00:00:00.000000Z";

async fn build_pg_router_and_store(pg_url: &str) -> (axum::Router, Arc<PostgresStore>) {
    let store = Arc::new(
        PostgresStore::connect(pg_url)
            .await
            .expect("connect PostgresStore"),
    );
    let f = tmp_retain::SidecarTempFile::new().expect("scratch sqlite");
    let db_path = f.path().to_path_buf();
    let conn = db::open(&db_path).expect("db::open");
    tmp_retain::retain(f);
    let db_handle: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path,
        ai_memory::config::ResolvedTtl::default(),
        true,
    )));
    let dyn_store: Arc<dyn MemoryStore> = store.clone();
    let hash = ai_memory::handlers::identity_binding::api_key_sha256_hex(PG_ADMIN_TOKEN);
    let enrolled = Arc::new(
        ai_memory::handlers::identity_binding::EnrolledAgentKeys::from_map(
            std::collections::HashMap::from([(hash, PG_ADMIN_AGENT.to_string())]),
        ),
    );
    let app_state = AppState {
        db: db_handle,
        resolved_ttl: Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(ai_memory::config::FeatureTier::Keyword.config()),
        scoring: Arc::new(ai_memory::config::ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Postgres,
        store: dyn_store,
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
        admin_agent_ids: Arc::new(vec![PG_ADMIN_AGENT.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::clone(&enrolled),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: Some(PG_ADMIN_TOKEN.to_string()),
        mtls_enforced: false,
        enrolled_agent_keys: enrolled,
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    (ai_memory::build_router(api_key_state, app_state), store)
}

async fn send_pg(
    router: &axum::Router,
    method: &str,
    uri: &str,
    agent: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-agent-id", agent)
        .header("x-api-key", PG_ADMIN_TOKEN);
    let body = if let Some(val) = body {
        b = b.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&val).expect("json"))
    } else {
        Body::empty()
    };
    let resp = router
        .clone()
        .oneshot(b.body(body).expect("req"))
        .await
        .expect("oneshot");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 << 20)
        .await
        .expect("read body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn test_pg_url() -> Option<String> {
    std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.is_empty())
}

#[tokio::test]
async fn pg_sqlite_to_pg_migrate_copies_archived_memory_links_10639() {
    let Some(pg_url) = test_pg_url() else {
        eprintln!("skipping PG test: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let src_file = tmp_retain::SidecarTempFile::new().expect("src tempfile");
    let src_conn = db::open(src_file.path()).expect("open src");
    let uniq = uuid::Uuid::new_v4().to_string();
    let src_id = format!("pg-arch-src-{uniq}");
    let dst_id = format!("pg-arch-dst-{uniq}");
    src_conn
        .execute(
            "INSERT INTO archived_memory_links
             (source_id, target_id, relation, created_at, valid_from, valid_until,
              observed_by, signature, attest_level, archived_at, source_cid, target_cid)
             VALUES (?1, ?2, 'related_to', '2026-06-01T00:00:00.000000Z',
                     '2026-06-01T00:00:00.000000Z', NULL, 'ai:pg-obs',
                     ?3, 'agent_attested', '2026-06-02T00:00:00.000000Z',
                     'pg-cid-src', 'pg-cid-dst')",
            rusqlite::params![src_id, dst_id, b"pg-sig-10639".to_vec()],
        )
        .expect("insert sqlite archived link");
    drop(src_conn);

    let src = SqliteStore::open(src_file.path()).expect("SqliteStore");
    let dst = PostgresStore::connect(&pg_url)
        .await
        .expect("PostgresStore");

    let r1 = migrate::migrate(&src, &dst, 100, None, false).await;
    assert!(r1.errors.is_empty(), "#10639 PG errors: {:?}", r1.errors);
    assert_eq!(r1.archived_links_read, 1);
    assert_eq!(r1.archived_links_written, 1);
    assert_eq!(r1.archived_links_skipped, 0);

    // Idempotent second pass.
    let r2 = migrate::migrate(&src, &dst, 100, None, false).await;
    assert!(
        r2.errors.is_empty(),
        "#10639 PG rerun errors: {:?}",
        r2.errors
    );
    assert_eq!(r2.archived_links_read, 1);
    assert_eq!(r2.archived_links_written, 0);
    assert_eq!(r2.archived_links_skipped, 1);

    // Cleanup row.
    let _ =
        sqlx::query("DELETE FROM archived_memory_links WHERE source_id = $1 AND target_id = $2")
            .bind(&src_id)
            .bind(&dst_id)
            .execute(dst.pool())
            .await;
}

#[tokio::test]
async fn pg_http_capabilities_severed_standard_offset_and_parity_3030_3032_3395_8871_8962() {
    let Some(pg_url) = test_pg_url() else {
        eprintln!("skipping PG test: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let (router, store) = build_pg_router_and_store(&pg_url).await;
    let uniq = uuid::Uuid::new_v4().to_string();
    let ns = format!("pg-w4-bc-{uniq}");

    // 1. #8871: offset > i64::MAX returns 400 on PG endpoints.
    let huge = (i64::MAX as u64) + 1;
    for uri in [
        format!("/api/v1/memories?offset={huge}"),
        format!("/api/v1/archive?offset={huge}"),
        format!("/api/v1/namespaces?offset={huge}"),
    ] {
        let (st, body) = send_pg(&router, "GET", &uri, "ai:pg-admin-w4", None).await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "#8871 PG: {uri} expected 400; got {st} {body}"
        );
    }

    // 2. #8962: GET /api/v1/stats on PG omits asymmetric storage_backend.
    let (st, stats) = send_pg(&router, "GET", "/api/v1/stats", "ai:pg-admin-w4", None).await;
    assert_eq!(st, StatusCode::OK, "stats={stats}");
    assert!(
        stats.get("storage_backend").is_none(),
        "#8962 PG: /api/v1/stats must omit storage_backend; got: {stats}"
    );

    // 3. #3032: PG /api/v1/capabilities surfaces live governance_rules counts.
    let rule_id = format!("pg-rule-3032-{uniq}");
    sqlx::query(
        "INSERT INTO governance_rules
         (id, kind, matcher, severity, reason, namespace, created_by, created_at,
          enabled, signature, attest_level)
         VALUES ($1, 'forbid_content_pattern', 'secret', 'warn', 'pg audit 3032',
                 $2, 'ai:pg-admin-w4', 1780000000, TRUE, NULL, 'unsigned')",
    )
    .bind(&rule_id)
    .bind(format!("{ns}/*"))
    .execute(store.pool())
    .await
    .expect("seed pg governance_rules");

    let (st, caps) = send_pg(
        &router,
        "GET",
        "/api/v1/capabilities",
        "ai:pg-admin-w4",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "caps={caps}");
    assert!(
        caps["governance"]["rules_total"].as_u64().unwrap_or(0) >= 1,
        "#3032 PG: rules_total must reflect live PG governance_rules; got: {}",
        caps["governance"]
    );
    assert_eq!(caps["storage_backend"], "postgres");

    // 4. #3030 + #3395: PG namespace standard NoGovernance -> null, and severed -> severed: true.
    let std_mem = Memory {
        id: format!("pg-std-{uniq}"),
        title: format!("pg-std-title-{uniq}"),
        content: "pg standard body".to_string(),
        namespace: ns.clone(),
        created_at: TS_FIXED.to_string(),
        updated_at: TS_FIXED.to_string(),
        metadata: json!({"agent_id": "ai:pg-admin-w4"}),
        ..Memory::default()
    };
    let ctx = CallerContext::for_agent("ai:pg-admin-w4");
    store.store(&ctx, &std_mem).await.expect("store pg std");
    store
        .set_namespace_standard(&ctx, &ns, &std_mem.id, None)
        .await
        .expect("bind pg std");

    let (st, bound) = send_pg(
        &router,
        "GET",
        &format!("/api/v1/namespaces?namespace={ns}"),
        "ai:pg-admin-w4",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "bound={bound}");
    assert!(
        bound["governance"].is_null(),
        "#3395 PG: NoGovernance must serialize as null; got: {bound}"
    );

    // Sever standard by deleting the backing memory via store.delete (sets
    // namespace_meta.standard_id = NULL).
    store
        .delete(&ctx, &std_mem.id)
        .await
        .expect("delete pg std memory");

    let (st, severed) = send_pg(
        &router,
        "GET",
        &format!("/api/v1/namespaces?namespace={ns}"),
        "ai:pg-admin-w4",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "severed={severed}");
    assert_eq!(
        severed["severed"],
        json!(true),
        "#3030 PG: severed standard must report severed: true; got: {severed}"
    );
    assert!(
        severed["governance"].is_object(),
        "#3030 PG: severed standard must report Owner-floored governance; got: {severed}"
    );

    // Cleanup seeded PG rows.
    let _ = sqlx::query("DELETE FROM governance_rules WHERE id = $1")
        .bind(&rule_id)
        .execute(store.pool())
        .await;
    let _ = sqlx::query("DELETE FROM namespace_meta WHERE namespace = $1")
        .bind(&ns)
        .execute(store.pool())
        .await;
}
