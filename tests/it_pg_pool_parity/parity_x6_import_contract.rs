// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Campaign X cell X6 (#7096) — HTTP `POST /api/v1/import` failure-semantics parity.
//!
//! Pins identical behavior on SQLite (X6a) and live PostgreSQL (X6b):
//!
//! 1. **Whole-batch atomic rollback**: when a batch stages valid memories and then
//!    hits a fatal lineage-rebind failure inside the import transaction, BOTH
//!    backends roll back all staged rows (`0` live rows persisted) and return
//!    `400 Bad Request` with `code == "VALIDATION_FAILED"`.
//! 2. **Documented per-row validation contract**: when row `k` of `n` fails
//!    `validate_memory` (empty title), BOTH backends commit the `n - 1` valid
//!    rows, return `200 OK` with `imported == n - 1` and `errors.len() == 1`,
//!    and leave the exact same visible rows stored.
//! 3. **Happy-path parity**: all `n` valid rows commit identically (`200 OK`,
//!    `imported == n`, `errors == []`).
//!
//! The postgres cells are `#[ignore]` and soft-skip without
//! `AI_MEMORY_TEST_POSTGRES_URL` (fail-closed under `CI` /
//! `AI_MEMORY_TEST_POSTGRES_REQUIRE=1`).

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

#[allow(unused_imports)]
use crate::common;

use std::sync::Arc;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tower::ServiceExt as _;

const ADMIN_ID: &str = "ops:x6-admin";
const X6_NS: &str = "x6/import";
const TS: &str = "2026-09-01T00:00:00+00:00";

fn mem_json(id: &str, title: &str, content: &str) -> Value {
    json!({
        "id": id,
        "tier": "long",
        "namespace": X6_NS,
        "title": title,
        "content": content,
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "import",
        "access_count": 0,
        "created_at": TS,
        "updated_at": TS,
        "last_accessed_at": null,
        "expires_at": null,
        "metadata": { "agent_id": ADMIN_ID, "scope": "collective" },
        "reflection_depth": 0,
        "memory_kind": "observation",
    })
}

fn build_sqlite_router(db_path: &std::path::Path) -> axum::Router {
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let conn = ai_memory::db::open(db_path).expect("open sqlite");
    let db: Db = Arc::new(Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(db_path).expect("SqliteStore"));
    router_from_parts(db, store, StorageBackend::Sqlite)
}

#[cfg(feature = "sal-postgres")]
fn build_postgres_router(
    fallback_path: &std::path::Path,
    store: Arc<dyn ai_memory::store::MemoryStore>,
) -> axum::Router {
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let conn = ai_memory::db::open(fallback_path).expect("open fallback sqlite");
    let db: Db = Arc::new(Mutex::new((
        conn,
        fallback_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    router_from_parts(db, store, StorageBackend::Postgres)
}

#[allow(clippy::too_many_lines)]
fn router_from_parts(
    db: Db,
    store: Arc<dyn ai_memory::store::MemoryStore>,
    storage_backend: StorageBackend,
) -> axum::Router {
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
        storage_backend,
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
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    ai_memory::build_router(api_key_state, app_state)
}

async fn post_import(router: &axum::Router, body: &Value) -> (StatusCode, Value) {
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/import")
                .method("POST")
                .header(ai_memory::HEADER_CONTENT_TYPE, ai_memory::MIME_JSON)
                .header("x-agent-id", ADMIN_ID)
                .body(Body::from(
                    serde_json::to_vec(body).expect("serialize body"),
                ))
                .expect("build request"),
        )
        .await
        .expect("oneshot import");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .expect("read body");
    let json: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("non-json response ({status}): {e}"));
    (status, json)
}

/// Three memories (rows 1 & 3 valid, row 2 fails validation) plus a
/// `memory_atom_columns` sidecar referencing row 2. `check_bundle` admits the
/// request because row 2 is in `memories[]`, rows 1 & 3 are staged inside the
/// import transaction, and `atom_columns::apply` then fails mid-transaction
/// because row 2 was not written — proving BOTH backends roll back rows 1 & 3.
fn atomic_rollback_payload() -> Value {
    json!({
        "memories": [
            mem_json("x6-rb-1", "rollback row 1", "body 1"),
            mem_json("x6-rb-2", "", "row 2 fails validation"),
            mem_json("x6-rb-3", "rollback row 3", "body 3"),
        ],
        "memory_atom_columns": [
            {
                "id": "x6-rb-2",
                "atomised_into": 1
            }
        ]
    })
}

/// Three memories where row 2 (k = 1) has an empty title and fails
/// `validate_memory`; rows 1 and 3 are valid.
fn partial_validation_payload() -> Value {
    json!({
        "memories": [
            mem_json("x6-pv-1", "valid row 1", "body 1"),
            mem_json("x6-pv-2", "", "invalid empty title"),
            mem_json("x6-pv-3", "valid row 3", "body 3"),
        ]
    })
}

fn happy_payload() -> Value {
    json!({
        "memories": [
            mem_json("x6-ok-1", "happy row 1", "body 1"),
            mem_json("x6-ok-2", "happy row 2", "body 2"),
            mem_json("x6-ok-3", "happy row 3", "body 3"),
        ]
    })
}

fn assert_rollback_response(status: StatusCode, body: &Value, backend: &str) {
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "{backend}: lineage failure must return 400; body={body}"
    );
    assert_eq!(
        body["code"].as_str(),
        Some(ai_memory::errors::error_codes::VALIDATION_FAILED),
        "{backend}: exact error code; body={body}"
    );
}

fn assert_partial_validation_response(status: StatusCode, body: &Value, backend: &str) {
    assert_eq!(
        status,
        StatusCode::OK,
        "{backend}: per-row validation skip returns 200; body={body}"
    );
    assert_eq!(body["imported"], 2, "{backend}: 2 valid rows; body={body}");
    let errs = body["errors"].as_array().expect("errors array");
    assert_eq!(errs.len(), 1, "{backend}: 1 row error; body={body}");
}

fn assert_happy_response(status: StatusCode, body: &Value, backend: &str) {
    assert_eq!(status, StatusCode::OK, "{backend}: happy 200; body={body}");
    assert_eq!(body["imported"], 3, "{backend}: 3 rows; body={body}");
    let errs = body["errors"].as_array().expect("errors array");
    assert!(errs.is_empty(), "{backend}: 0 errors; body={body}");
}

fn sqlite_count_ns(db_path: &std::path::Path) -> i64 {
    let conn = ai_memory::db::open(db_path).expect("open count");
    conn.query_row(
        "SELECT COUNT(*) FROM memories WHERE namespace = ?1",
        [X6_NS],
        |r| r.get(0),
    )
    .expect("count")
}

#[tokio::test]
async fn x6a_sqlite_import_atomic_rollback_on_lineage_fault_7096() {
    common::permissive_attestation_for_tests();
    let dir = tempfile::tempdir_in(".local-runs").expect("scratch");
    let db_path = dir.path().join("x6a_rb.db");
    let router = build_sqlite_router(&db_path);

    let (status, body) = post_import(&router, &atomic_rollback_payload()).await;
    assert_rollback_response(status, &body, "sqlite");
    assert_eq!(
        sqlite_count_ns(&db_path),
        0,
        "sqlite: atomic rollback must leave 0 rows persisted"
    );
}

#[tokio::test]
async fn x6a_sqlite_import_per_row_validation_contract_7096() {
    common::permissive_attestation_for_tests();
    let dir = tempfile::tempdir_in(".local-runs").expect("scratch");
    let db_path = dir.path().join("x6a_pv.db");
    let router = build_sqlite_router(&db_path);

    let (status, body) = post_import(&router, &partial_validation_payload()).await;
    assert_partial_validation_response(status, &body, "sqlite");
    assert_eq!(
        sqlite_count_ns(&db_path),
        2,
        "sqlite: 2 valid rows persisted"
    );
}

#[tokio::test]
async fn x6a_sqlite_import_happy_path_7096() {
    common::permissive_attestation_for_tests();
    let dir = tempfile::tempdir_in(".local-runs").expect("scratch");
    let db_path = dir.path().join("x6a_ok.db");
    let router = build_sqlite_router(&db_path);

    let (status, body) = post_import(&router, &happy_payload()).await;
    assert_happy_response(status, &body, "sqlite");
    assert_eq!(sqlite_count_ns(&db_path), 3, "sqlite: 3 rows persisted");
}

#[cfg(feature = "sal-postgres")]
async fn pg_count_ns(pool: &sqlx::PgPool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM memories WHERE namespace = $1")
        .bind(X6_NS)
        .fetch_one(pool)
        .await
        .expect("pg count")
}

#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires AI_MEMORY_TEST_POSTGRES_URL (live postgres); run with --include-ignored"]
async fn x6b_postgres_import_atomic_rollback_on_lineage_fault_7096() {
    use ai_memory::store::postgres::PostgresStore;
    use common::postgres_env::PostgresTestEnv;

    common::permissive_attestation_for_tests();
    let Some(env) = PostgresTestEnv::new("x6_rb").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = Arc::new(PostgresStore::connect(env.url()).await.expect("connect"));
    let pool = store.pool().clone();
    let dir = tempfile::tempdir_in(".local-runs").expect("scratch");
    let router = build_postgres_router(&dir.path().join("fallback.db"), store);

    let (status, body) = post_import(&router, &atomic_rollback_payload()).await;
    assert_rollback_response(status, &body, "postgres");
    assert_eq!(
        pg_count_ns(&pool).await,
        0,
        "postgres: atomic rollback must leave 0 rows persisted"
    );
}

#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires AI_MEMORY_TEST_POSTGRES_URL (live postgres); run with --include-ignored"]
async fn x6b_postgres_import_per_row_validation_contract_7096() {
    use ai_memory::store::postgres::PostgresStore;
    use common::postgres_env::PostgresTestEnv;

    common::permissive_attestation_for_tests();
    let Some(env) = PostgresTestEnv::new("x6_pv").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = Arc::new(PostgresStore::connect(env.url()).await.expect("connect"));
    let pool = store.pool().clone();
    let dir = tempfile::tempdir_in(".local-runs").expect("scratch");
    let router = build_postgres_router(&dir.path().join("fallback.db"), store);

    let (status, body) = post_import(&router, &partial_validation_payload()).await;
    assert_partial_validation_response(status, &body, "postgres");
    assert_eq!(
        pg_count_ns(&pool).await,
        2,
        "postgres: 2 valid rows persisted"
    );
}

#[cfg(feature = "sal-postgres")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires AI_MEMORY_TEST_POSTGRES_URL (live postgres); run with --include-ignored"]
async fn x6b_postgres_import_happy_path_7096() {
    use ai_memory::store::postgres::PostgresStore;
    use common::postgres_env::PostgresTestEnv;

    common::permissive_attestation_for_tests();
    let Some(env) = PostgresTestEnv::new("x6_ok").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = Arc::new(PostgresStore::connect(env.url()).await.expect("connect"));
    let pool = store.pool().clone();
    let dir = tempfile::tempdir_in(".local-runs").expect("scratch");
    let router = build_postgres_router(&dir.path().join("fallback.db"), store);

    let (status, body) = post_import(&router, &happy_payload()).await;
    assert_happy_response(status, &body, "postgres");
    assert_eq!(pg_count_ns(&pool).await, 3, "postgres: 3 rows persisted");
}
