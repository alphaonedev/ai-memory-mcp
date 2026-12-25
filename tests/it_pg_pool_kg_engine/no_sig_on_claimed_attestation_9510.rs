// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9510 — a write signature must NEVER be persisted or admitted to the replay
//! ledger when attestation ends as `claimed` (signature present, agent has no
//! bound key, attestation not required on the surface).
//!
//! Covers every sibling write path across SQLite and live PostgreSQL 19.0:
//! 1. HTTP create (`POST /api/v1/memories`) — SQLite sync arm & PG async arm.
//! 2. HTTP bulk (`POST /api/v1/memories/bulk`) — SQLite sync arm & PG async arm.
//! 3. MCP `memory_store` (`handle_store`) — SQLite caller-signed arm.
//!
//! For each surface and backend:
//! - Signed + unbound + permissive -> lands `attest_level == "claimed"`,
//!   `metadata.write_signature` is ABSENT (including scrubbing any caller-supplied
//!   `metadata.write_signature`), and `attested_write_ledger` has 0 rows.
//! - Signed + bound -> lands `attest_level == "agent_attested"`,
//!   `metadata.write_signature` equals base64(sig), `attested_write_ledger` has
//!   1 row, and re-submitting the same signed payload is refused as replay.

// consolidated: promoted inner attribute to parent module

//
#[allow(unused_imports)]
use crate::key_dir_sandbox;
#[cfg(feature = "sal-postgres")]
//
#[allow(unused_imports)]
use crate::pg_barrier;
//
#[allow(unused_imports)]
use crate::common::tmp_retain;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tower::ServiceExt as _;

use crate::tmp_retain::SidecarTempFile;
use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::identity::attest::{
    ATTESTED_WRITE_REPLAY_CODE, ATTESTED_WRITE_REPLAY_REFUSAL,
    set_require_agent_attestation_for_test, sign_memory_write,
};
use ai_memory::identity::keypair::{AgentKeypair, generate as generate_keypair};
use ai_memory::models::field_names::{ATTEST_LEVEL, WRITE_SIGNATURE};
use ai_memory::models::{Memory, MemoryKind, Tier};
use ai_memory::store::MemoryStore;

const AGENT_UNBOUND: &str = "ai:unbound-9510@node";
const AGENT_BOUND: &str = "ai:bound-9510@node";
const NS_9510: &str = "ns9510";

fn arm_permissive() {
    let _ = key_dir_sandbox::pin();
    set_require_agent_attestation_for_test(Some(false));
}

fn build_sqlite_router(
    backend: StorageBackend,
) -> (axum::Router, SidecarTempFile, std::path::PathBuf) {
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
    let store: Arc<dyn MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("SqliteStore"));
    let router = router_for(db, store, backend);
    (router, f, db_path)
}

fn router_for(db: Db, store: Arc<dyn MemoryStore>, backend: StorageBackend) -> axum::Router {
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

fn sign_payload(
    kp: &AgentKeypair,
    agent_id: &str,
    title: &str,
    content: &str,
    created_at: &str,
) -> (Value, String) {
    let mem = Memory {
        namespace: NS_9510.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        created_at: created_at.to_string(),
        memory_kind: MemoryKind::Observation,
        tier: Tier::Long,
        ..Memory::default()
    };
    let sig = sign_memory_write(kp, &mem, agent_id).expect("sign");
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig);
    let body = json!({
        "namespace": NS_9510,
        "title": title,
        "content": content,
        "tier": Tier::Long.as_str(),
        "created_at": created_at,
        "signature": sig_b64,
        "metadata": {
            "write_signature": "smuggled-caller-signature-9510",
        },
    });
    (body, sig_b64)
}

async fn post_json(
    router: &axum::Router,
    uri: &str,
    agent_id: &str,
    body: Value,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .header("x-agent-id", agent_id)
        .body(Body::from(serde_json::to_vec(&body).expect("json")))
        .expect("req");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body");
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, v)
}

fn enroll_sqlite(db_path: &std::path::Path, agent_id: &str) -> AgentKeypair {
    let kp = generate_keypair(agent_id).expect("keypair");
    let conn = ai_memory::db::open(db_path).expect("open for enroll");
    ai_memory::storage::register_agent(&conn, agent_id, "nhi", &[]).expect("register");
    ai_memory::storage::bind_agent_pubkey_with_keypair(&conn, agent_id, &kp).expect("bind");
    kp
}

fn sqlite_ledger_count(db_path: &std::path::Path) -> i64 {
    let conn = ai_memory::db::open(db_path).expect("open for ledger count");
    conn.query_row("SELECT COUNT(*) FROM attested_write_ledger", [], |r| {
        r.get(0)
    })
    .expect("count ledger")
}

fn sqlite_memory_metadata(db_path: &std::path::Path, id: &str) -> Value {
    let conn = ai_memory::db::open(db_path).expect("open for get");
    let mem = ai_memory::db::get(&conn, id)
        .expect("db::get")
        .expect("memory row exists");
    mem.metadata
}

fn sqlite_memory_metadata_by_title(db_path: &std::path::Path, title: &str) -> Value {
    let conn = ai_memory::db::open(db_path).expect("open for find");
    let id = ai_memory::db::find_by_title_namespace(&conn, title, NS_9510, None)
        .expect("find_by_title_namespace")
        .expect("bulk memory row exists");
    sqlite_memory_metadata(db_path, &id)
}

// ===========================================================================
// 1. HTTP create — SQLite sync arm
// ===========================================================================

#[tokio::test]
async fn http_create_sqlite_claimed_stores_no_sig_and_no_ledger_9510() {
    arm_permissive();
    let (router, _f, db_path) = build_sqlite_router(StorageBackend::Sqlite);
    let unbound_kp = generate_keypair(AGENT_UNBOUND).expect("unbound kp");
    let now = ai_memory::identity::attest::now_attestable_rfc3339();

    // Unbound + signed + permissive -> claimed, NO stored write_signature, 0 ledger rows.
    let (body, _sig_b64) = sign_payload(&unbound_kp, AGENT_UNBOUND, "t-create-claimed", "c1", &now);
    let (status, resp) = post_json(&router, "/api/v1/memories", AGENT_UNBOUND, body.clone()).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "unbound claimed create: {resp}"
    );
    let id = resp["id"].as_str().expect("id");
    let meta = sqlite_memory_metadata(&db_path, id);
    assert_eq!(meta[ATTEST_LEVEL], "claimed");
    assert!(
        meta.get(WRITE_SIGNATURE).is_none(),
        "claimed row must NOT store write_signature: {meta}"
    );
    assert_eq!(
        sqlite_ledger_count(&db_path),
        0,
        "claimed write must NOT admit signature to replay ledger"
    );

    // Bound + signed -> agent_attested, stored write_signature matches, 1 ledger row, replay refused.
    let bound_kp = enroll_sqlite(&db_path, AGENT_BOUND);
    let (bound_body, bound_sig_b64) =
        sign_payload(&bound_kp, AGENT_BOUND, "t-create-attested", "c2", &now);
    let (status, resp) =
        post_json(&router, "/api/v1/memories", AGENT_BOUND, bound_body.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "bound attested create: {resp}");
    let id2 = resp["id"].as_str().expect("id2");
    let meta2 = sqlite_memory_metadata(&db_path, id2);
    assert_eq!(meta2[ATTEST_LEVEL], "agent_attested");
    assert_eq!(
        meta2[WRITE_SIGNATURE].as_str(),
        Some(bound_sig_b64.as_str()),
        "attested row must store verified write_signature"
    );
    assert_eq!(sqlite_ledger_count(&db_path), 1);

    // Delete the first attested row so title-conflict doesn't mask replay guard.
    let conn = ai_memory::db::open(&db_path).expect("open for delete");
    let _ = ai_memory::db::delete(&conn, id2).expect("delete before replay");

    let (replay_status, replay_resp) =
        post_json(&router, "/api/v1/memories", AGENT_BOUND, bound_body).await;
    assert_eq!(replay_status, StatusCode::CONFLICT, "replay: {replay_resp}");
    assert_eq!(
        replay_resp["code"].as_str(),
        Some(ATTESTED_WRITE_REPLAY_CODE)
    );
}

// ===========================================================================
// 2. HTTP bulk — SQLite sync arm
// ===========================================================================

#[tokio::test]
async fn http_bulk_sqlite_claimed_stores_no_sig_and_no_ledger_9510() {
    arm_permissive();
    let (router, _f, db_path) = build_sqlite_router(StorageBackend::Sqlite);
    let unbound_kp = generate_keypair(AGENT_UNBOUND).expect("unbound kp");
    let now = ai_memory::identity::attest::now_attestable_rfc3339();

    let (item, _sig_b64) = sign_payload(&unbound_kp, AGENT_UNBOUND, "t-bulk-claimed", "b1", &now);
    let (status, resp) = post_json(
        &router,
        "/api/v1/memories/bulk",
        AGENT_UNBOUND,
        json!([item]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "unbound bulk: {resp}");
    assert_eq!(resp["created"], 1, "unbound bulk created: {resp}");
    let meta = sqlite_memory_metadata_by_title(&db_path, "t-bulk-claimed");
    assert_eq!(meta[ATTEST_LEVEL], "claimed");
    assert!(
        meta.get(WRITE_SIGNATURE).is_none(),
        "bulk claimed row must NOT store write_signature: {meta}"
    );
    assert_eq!(
        sqlite_ledger_count(&db_path),
        0,
        "bulk claimed write must NOT admit signature to replay ledger"
    );

    let bound_kp = enroll_sqlite(&db_path, AGENT_BOUND);
    let (bound_item, bound_sig_b64) =
        sign_payload(&bound_kp, AGENT_BOUND, "t-bulk-attested", "b2", &now);
    let (status, resp) = post_json(
        &router,
        "/api/v1/memories/bulk",
        AGENT_BOUND,
        json!([bound_item.clone()]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "bound bulk: {resp}");
    assert_eq!(resp["created"], 1, "bound bulk created: {resp}");
    let meta2 = sqlite_memory_metadata_by_title(&db_path, "t-bulk-attested");
    assert_eq!(meta2[ATTEST_LEVEL], "agent_attested");
    assert_eq!(
        meta2[WRITE_SIGNATURE].as_str(),
        Some(bound_sig_b64.as_str())
    );
    assert_eq!(sqlite_ledger_count(&db_path), 1);

    // Replay of bound bulk row must be rejected.
    let (_status, replay_resp) = post_json(
        &router,
        "/api/v1/memories/bulk",
        AGENT_BOUND,
        json!([bound_item]),
    )
    .await;
    assert_eq!(
        replay_resp["created"], 0,
        "replayed bulk item must not be created: {replay_resp}"
    );
    assert_eq!(
        replay_resp["rejected"], 1,
        "replayed bulk item must be rejected: {replay_resp}"
    );
}

// ===========================================================================
// 3. MCP memory_store — SQLite caller-signed arm
// ===========================================================================

#[test]
fn mcp_store_sqlite_claimed_stores_no_sig_and_no_ledger_9510() {
    arm_permissive();
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("mcp-9510.db");
    let conn = ai_memory::db::open(&db_path).expect("db::open");
    let now = ai_memory::identity::attest::now_attestable_rfc3339();

    let unbound_kp = generate_keypair(AGENT_UNBOUND).expect("unbound kp");
    let (mut params, _sig_b64) =
        sign_payload(&unbound_kp, AGENT_UNBOUND, "t-mcp-claimed", "m1", &now);
    params["agent_id"] = json!(AGENT_UNBOUND);
    let ttl = ResolvedTtl::default();
    let out = ai_memory::mcp::tools::handle_store_for_tests(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None,
    )
    .expect("mcp store claimed");
    let id = out["id"].as_str().expect("id");
    let meta = sqlite_memory_metadata(&db_path, id);
    assert_eq!(meta[ATTEST_LEVEL], "claimed");
    assert!(
        meta.get(WRITE_SIGNATURE).is_none(),
        "MCP claimed row must NOT store write_signature: {meta}"
    );
    assert_eq!(
        sqlite_ledger_count(&db_path),
        0,
        "MCP claimed write must NOT admit signature to replay ledger"
    );

    let bound_kp = enroll_sqlite(&db_path, AGENT_BOUND);
    let (mut bound_params, bound_sig_b64) =
        sign_payload(&bound_kp, AGENT_BOUND, "t-mcp-attested", "m2", &now);
    bound_params["agent_id"] = json!(AGENT_BOUND);
    let out2 = ai_memory::mcp::tools::handle_store_for_tests(
        &conn,
        &db_path,
        &bound_params,
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
    )
    .expect("mcp store attested");
    let id2 = out2["id"].as_str().expect("id2");
    let meta2 = sqlite_memory_metadata(&db_path, id2);
    assert_eq!(meta2[ATTEST_LEVEL], "agent_attested");
    assert_eq!(
        meta2[WRITE_SIGNATURE].as_str(),
        Some(bound_sig_b64.as_str())
    );
    assert_eq!(sqlite_ledger_count(&db_path), 1);

    let replay_err = ai_memory::mcp::tools::handle_store_for_tests(
        &conn,
        &db_path,
        &bound_params,
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
    )
    .expect_err("MCP replay of attested signature must be refused");
    assert!(
        replay_err.contains(ATTESTED_WRITE_REPLAY_REFUSAL),
        "expected replay refusal, got: {replay_err}"
    );
}

// ===========================================================================
// 4. PostgreSQL parity — HTTP create + HTTP bulk (live PG 19.0 ScratchDb)
// ===========================================================================

#[cfg(feature = "sal-postgres")]
mod postgres_parity {
    use super::*;
    use ai_memory::models::AgentRegistration;
    use ai_memory::store::CallerContext;
    use ai_memory::store::postgres::PostgresStore;
    use ai_memory::store::{MemoryStoreCore, MemoryStoreIdentity};

    const PG_SCRATCH_PREFIX: &str = "no_sig_claimed_9510";

    fn pg_admin_url() -> Option<String> {
        let required = std::env::var("AI_MEMORY_TEST_POSTGRES_REQUIRE").is_ok_and(|v| v == "1");
        if let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
            && !url.trim().is_empty()
        {
            return Some(url);
        }
        assert!(
            !required,
            "AI_MEMORY_TEST_POSTGRES_REQUIRE=1 is set but AI_MEMORY_TEST_POSTGRES_URL is missing"
        );
        None
    }

    async fn open_pg_router(
        admin_url: &str,
        suffix: &str,
    ) -> (
        pg_barrier::ScratchDb,
        Arc<PostgresStore>,
        axum::Router,
        SidecarTempFile,
    ) {
        let scratch =
            pg_barrier::ScratchDb::create(admin_url, &format!("{PG_SCRATCH_PREFIX}_{suffix}"))
                .await
                .expect("ScratchDb::create");
        let pg = Arc::new(
            PostgresStore::connect(&scratch.url())
                .await
                .expect("PostgresStore::connect"),
        );
        let f = SidecarTempFile::new().expect("sqlite sidecar for AppState");
        let db_path = f.path().to_path_buf();
        let conn = ai_memory::db::open(&db_path).expect("db::open");
        let db: Db = Arc::new(Mutex::new((conn, db_path, ResolvedTtl::default(), true)));
        let store: Arc<dyn MemoryStore> = pg.clone();
        let router = router_for(db, store, StorageBackend::Postgres);
        (scratch, pg, router, f)
    }

    async fn pg_ledger_count(pg: &PostgresStore) -> i64 {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM attested_write_ledger")
            .fetch_one(pg.pool())
            .await
            .expect("count pg ledger");
        n
    }

    async fn pg_enroll(pg: &Arc<PostgresStore>, agent_id: &str) -> AgentKeypair {
        let kp = generate_keypair(agent_id).expect("keypair");
        let ctx = CallerContext::for_admin("admin-9510");
        let now = ai_memory::identity::attest::now_attestable_rfc3339();
        let reg = AgentRegistration {
            agent_id: agent_id.to_string(),
            agent_type: "nhi".to_string(),
            capabilities: Vec::new(),
            registered_at: now.clone(),
            last_seen_at: now,
        };
        pg.register_agent(&ctx, &reg)
            .await
            .expect("pg register_agent");
        let proof = ai_memory::store::prove_possession_via_store(
            pg.as_ref(),
            &ctx,
            agent_id,
            kp.private.as_ref().expect("private"),
        )
        .await
        .expect("pg prove_possession");
        pg.bind_agent_pubkey(&ctx, agent_id, &kp.public_base64(), proof)
            .await
            .expect("pg bind_agent_pubkey");
        kp
    }

    #[tokio::test]
    async fn http_create_postgres_claimed_stores_no_sig_and_no_ledger_9510() {
        arm_permissive();
        let Some(admin_url) = pg_admin_url() else {
            return;
        };
        let (_scratch, pg, router, _f) = open_pg_router(&admin_url, "create").await;
        let ctx = CallerContext::for_admin("admin-9510");
        let now = ai_memory::identity::attest::now_attestable_rfc3339();

        let unbound_kp = generate_keypair(AGENT_UNBOUND).expect("unbound kp");
        let (body, _sig_b64) =
            sign_payload(&unbound_kp, AGENT_UNBOUND, "pg-create-claimed", "c1", &now);
        let (status, resp) = post_json(&router, "/api/v1/memories", AGENT_UNBOUND, body).await;
        assert_eq!(status, StatusCode::CREATED, "pg unbound create: {resp}");
        let id = resp["id"].as_str().expect("id");
        let mem = pg.get(&ctx, id).await.expect("pg get");
        assert_eq!(mem.metadata[ATTEST_LEVEL], "claimed");
        assert!(
            mem.metadata.get(WRITE_SIGNATURE).is_none(),
            "pg claimed create must NOT store write_signature: {}",
            mem.metadata
        );
        assert_eq!(
            pg_ledger_count(&pg).await,
            0,
            "pg claimed create must NOT admit to replay ledger"
        );

        let bound_kp = pg_enroll(&pg, AGENT_BOUND).await;
        let (bound_body, bound_sig_b64) =
            sign_payload(&bound_kp, AGENT_BOUND, "pg-create-attested", "c2", &now);
        let (status, resp) =
            post_json(&router, "/api/v1/memories", AGENT_BOUND, bound_body.clone()).await;
        assert_eq!(status, StatusCode::CREATED, "pg bound create: {resp}");
        let id2 = resp["id"].as_str().expect("id2");
        let mem2 = pg.get(&ctx, id2).await.expect("pg get 2");
        assert_eq!(mem2.metadata[ATTEST_LEVEL], "agent_attested");
        assert_eq!(
            mem2.metadata[WRITE_SIGNATURE].as_str(),
            Some(bound_sig_b64.as_str())
        );
        assert_eq!(pg_ledger_count(&pg).await, 1);

        pg.delete(&ctx, id2).await.expect("pg delete before replay");

        let (replay_status, replay_resp) =
            post_json(&router, "/api/v1/memories", AGENT_BOUND, bound_body).await;
        assert_eq!(
            replay_status,
            StatusCode::CONFLICT,
            "pg replay: {replay_resp}"
        );
        assert_eq!(
            replay_resp["code"].as_str(),
            Some(ATTESTED_WRITE_REPLAY_CODE)
        );
    }

    #[tokio::test]
    async fn http_bulk_postgres_claimed_stores_no_sig_and_no_ledger_9510() {
        arm_permissive();
        let Some(admin_url) = pg_admin_url() else {
            return;
        };
        let (_scratch, pg, router, _f) = open_pg_router(&admin_url, "bulk").await;
        let ctx = CallerContext::for_admin("admin-9510");
        let now = ai_memory::identity::attest::now_attestable_rfc3339();

        let unbound_kp = generate_keypair(AGENT_UNBOUND).expect("unbound kp");
        let (item, _sig_b64) =
            sign_payload(&unbound_kp, AGENT_UNBOUND, "pg-bulk-claimed", "b1", &now);
        let (status, resp) = post_json(
            &router,
            "/api/v1/memories/bulk",
            AGENT_UNBOUND,
            json!([item]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "pg unbound bulk: {resp}");
        assert_eq!(resp["created"], 1, "pg unbound bulk created: {resp}");
        let (id,): (String,) =
            sqlx::query_as("SELECT id FROM memories WHERE namespace = $1 AND title = $2")
                .bind(NS_9510)
                .bind("pg-bulk-claimed")
                .fetch_one(pg.pool())
                .await
                .expect("pg find bulk claimed");
        let mem = pg.get(&ctx, &id).await.expect("pg get");
        assert_eq!(mem.metadata[ATTEST_LEVEL], "claimed");
        assert!(
            mem.metadata.get(WRITE_SIGNATURE).is_none(),
            "pg bulk claimed row must NOT store write_signature: {}",
            mem.metadata
        );
        assert_eq!(
            pg_ledger_count(&pg).await,
            0,
            "pg bulk claimed write must NOT admit to replay ledger"
        );

        let bound_kp = pg_enroll(&pg, AGENT_BOUND).await;
        let (bound_item, bound_sig_b64) =
            sign_payload(&bound_kp, AGENT_BOUND, "pg-bulk-attested", "b2", &now);
        let (status, resp) = post_json(
            &router,
            "/api/v1/memories/bulk",
            AGENT_BOUND,
            json!([bound_item.clone()]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "pg bound bulk: {resp}");
        assert_eq!(resp["created"], 1, "pg bound bulk created: {resp}");
        let (id2,): (String,) =
            sqlx::query_as("SELECT id FROM memories WHERE namespace = $1 AND title = $2")
                .bind(NS_9510)
                .bind("pg-bulk-attested")
                .fetch_one(pg.pool())
                .await
                .expect("pg find bulk attested");
        let mem2 = pg.get(&ctx, &id2).await.expect("pg get 2");
        assert_eq!(mem2.metadata[ATTEST_LEVEL], "agent_attested");
        assert_eq!(
            mem2.metadata[WRITE_SIGNATURE].as_str(),
            Some(bound_sig_b64.as_str())
        );
        assert_eq!(pg_ledger_count(&pg).await, 1);

        let (_status, replay_resp) = post_json(
            &router,
            "/api/v1/memories/bulk",
            AGENT_BOUND,
            json!([bound_item]),
        )
        .await;
        assert_eq!(
            replay_resp["created"], 0,
            "pg replayed bulk item must not be created: {replay_resp}"
        );
        assert_eq!(
            replay_resp["rejected"], 1,
            "pg replayed bulk item must be rejected: {replay_resp}"
        );
    }
}
