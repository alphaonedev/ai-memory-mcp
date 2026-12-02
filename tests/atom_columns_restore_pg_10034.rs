// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #10034 / #10031 — the `memory_atom_columns[]` restore sidecar on
//! PostgreSQL (GA standard 4, proven restore; 3-agent vote 71472661).
//!
//! The PostgreSQL admin import writes each row in its own transaction, so
//! the sidecar cannot share one with the rows. The coordinator ruling on
//! vote condition A-3 for this path, pinned here:
//!
//! 1. before any write, every sidecar id must be a row of the body; a miss
//!    refuses the whole request with the exact reason and zero rows. An
//!    `atom_of` target in neither the body nor the destination is not a
//!    refusal (#10411, 3-agent vote (71472661), vote B): the atom is
//!    restored with `atom_of` NULL, its other three columns intact, and the
//!    receipt counts and names it;
//! 2. after the row loop the whole sidecar is applied in ONE transaction or
//!    not at all;
//! 3. when a row the sidecar needs was refused by the per-row rules, no
//!    entry is applied and the answer is `409` naming the refused ids and
//!    the rows written (never a success status);
//! 4. a retry after the cause is removed restores all four columns exactly.
//!
//! The cross-backend cell runs `ai_memory::migrate::migrate` from a SQLite
//! store into a PostgreSQL one (vote A-5, A-6) and compares all four columns.
//!
//! Every expected reason is written out here as a literal, never taken from
//! the code under test.

#![cfg(feature = "sal-postgres")]
#![allow(clippy::missing_panics_doc)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt as _;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::models::{Memory, Tier};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, MemoryStore};
use sqlx::Row as _;

mod common;
use common::pg_barrier;

/// The admin every router call presents; also the owner of every row.
const ADMIN: &str = "ai:atoms-10034";
/// The admin's enrolled per-agent key, sent as `X-API-Key` (#8494).
const ADMIN_TOKEN: &str = "atoms-10034-admin-token-0123456789abcdef";
const IMPORT_ROUTE: &str = "/api/v1/import";
const BODY_LIMIT: usize = 4 * 1024 * 1024;
const SCRATCH_PREFIX: &str = "atoms10034";
const EXTENSIONS: &[&str] = &["age", "vector"];
const ISOLATE_FLAG: &str = "AI_MEMORY_TEST_PG_ISOLATE";
const NAMESPACE: &str = "atoms-10034";
/// The sidecar key, written out.
const SIDECAR_KEY: &str = "memory_atom_columns";
/// A priority the per-row validator refuses (1..=10 is the range).
const REFUSED_PRIORITY: i32 = 11;
const ENTITY: &str = "entity-atoms-10034";
const PROVENANCE: &str = "declared";

// Fixed ids, so every reason is a literal.
const PARENT_ID: &str = "a0000000-0000-4000-8000-000000000001";
const CHILD_ID: &str = "a0000000-0000-4000-8000-000000000002";
const ABSENT_ID: &str = "a0000000-0000-4000-8000-0000000000ff";
/// A written row whose entry needs no other row: on the 409 it must stay
/// NULL too, so a per-row apply (not one transaction) turns the cell red.
const SIBLING_ID: &str = "a0000000-0000-4000-8000-000000000003";

fn admin_url() -> Option<String> {
    let url = common::pg_isolate::isolated_url();
    if url.is_none() {
        assert_ne!(
            std::env::var(ISOLATE_FLAG).ok().as_deref(),
            Some("1"),
            "{ISOLATE_FLAG}=1 but no Postgres URL resolved: the PG cell must run, not skip"
        );
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
    }
    url
}

async fn scratch_store(admin: &str) -> (pg_barrier::ScratchDb, PostgresStore) {
    let db = pg_barrier::ScratchDb::create(admin, SCRATCH_PREFIX)
        .await
        .expect("create scratch database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&db.url())
        .await
        .expect("connect scratch database");
    for ext in EXTENSIONS {
        sqlx::raw_sql(&format!("CREATE EXTENSION IF NOT EXISTS {ext}"))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("CREATE EXTENSION {ext}: {e}"));
    }
    pool.close().await;
    let store = PostgresStore::connect(&db.url())
        .await
        .expect("connect store");
    (db, store)
}

fn enable_admin_header_trust() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // SAFETY: set once before any reader, never cleared for the life of
        // the test binary.
        unsafe {
            std::env::set_var(ai_memory::handlers::admin_role::ENV_ADMIN_HEADER_TRUST, "1");
        }
    });
}

fn router_for(store: PostgresStore) -> axum::Router {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch sqlite");
    let db: Db = Arc::new(Mutex::new((
        conn,
        std::path::PathBuf::from(":memory:"),
        ResolvedTtl::default(),
        true,
    )));
    let registry = Arc::new(ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty());
    registry.mutate(|m| {
        *m = std::collections::HashMap::from([(
            ai_memory::handlers::identity_binding::api_key_sha256_hex(ADMIN_TOKEN),
            ADMIN.to_string(),
        )]);
    });
    let store: Arc<dyn MemoryStore> = Arc::new(store);
    let app_state = AppState {
        db,
        embedder: Arc::new(None),
        vector_index: Arc::new(Mutex::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Postgres,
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
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(vec![ADMIN.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::clone(&registry),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: registry,
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    ai_memory::build_router(api_key_state, app_state)
}

async fn import(router: &axum::Router, body: &Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(IMPORT_ROUTE)
        .header("x-agent-id", ADMIN)
        .header("x-api-key", ADMIN_TOKEN)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(body).expect("body")))
        .expect("request");
    let resp = router.clone().oneshot(req).await.expect("router call");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), BODY_LIMIT)
        .await
        .expect("response body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn row(id: &str, title: &str, priority: i32) -> Value {
    let mem = Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: NAMESPACE.to_string(),
        title: title.to_string(),
        content: format!("content of {title}"),
        priority,
        confidence: 1.0,
        source: "import".to_string(),
        created_at: "2031-04-01T10:00:00.000000+00:00".to_string(),
        updated_at: "2031-04-01T10:00:00.000000+00:00".to_string(),
        metadata: json!({ "agent_id": ADMIN }),
        ..Memory::default()
    };
    serde_json::to_value(&mem).expect("memory json")
}

/// The sidecar the cells import: the parent sets exactly ONE column (vote
/// A-6), the child sets the other three and points at the parent.
fn sidecar() -> Value {
    json!([
        { "id": PARENT_ID, "atomised_into": 1, "atom_of": null,
          "mentioned_entity_id": null, "kind_provenance": null },
        { "id": CHILD_ID, "atomised_into": null, "atom_of": PARENT_ID,
          "mentioned_entity_id": ENTITY, "kind_provenance": PROVENANCE },
    ])
}

/// The four columns of `id` at `store`, or `None` when the row is absent.
type AtomRow = (Option<i64>, Option<String>, Option<String>, Option<String>);

async fn atom_columns(store: &PostgresStore, id: &str) -> Option<AtomRow> {
    sqlx::query(
        "SELECT atomised_into::BIGINT AS a, atom_of, mentioned_entity_id, kind_provenance \
         FROM memories WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(store.pool())
    .await
    .expect("read atom columns")
    .map(|r| {
        (
            r.get("a"),
            r.get("atom_of"),
            r.get("mentioned_entity_id"),
            r.get("kind_provenance"),
        )
    })
}

async fn memory_count(store: &PostgresStore) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM memories")
        .fetch_one(store.pool())
        .await
        .expect("count memories")
}

const ALL_NULL: AtomRow = (None, None, None, None);

fn want_parent() -> AtomRow {
    (Some(1), None, None, None)
}

fn want_child() -> AtomRow {
    (
        None,
        Some(PARENT_ID.to_string()),
        Some(ENTITY.to_string()),
        Some(PROVENANCE.to_string()),
    )
}

/// Ruling point 1 as amended by #10411 (vote B): an `atom_of` target in
/// neither the body nor the destination restores the atom with `atom_of`
/// NULL and its other three columns intact, and the receipt counts and names
/// the loss.
#[tokio::test(flavor = "multi_thread")]
async fn pg_admin_import_counts_an_absent_atom_of_10034() {
    let Some(admin) = admin_url() else { return };
    let (_db, dst) = scratch_store(&admin).await;
    enable_admin_header_trust();
    let router = router_for(dst.clone());
    let body = json!({
        "memories": [row(CHILD_ID, "child", 5)],
        SIDECAR_KEY: [{ "id": CHILD_ID, "atomised_into": null, "atom_of": ABSENT_ID,
                        "mentioned_entity_id": ENTITY, "kind_provenance": PROVENANCE }],
    });
    let (status, resp) = import(&router, &body).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(resp["atom_parents_absent"].as_u64(), Some(1), "{resp}");
    assert_eq!(
        resp["atom_parents_absent_warnings"],
        json!([
            "memory_atom_columns entry a0000000-0000-4000-8000-000000000002: atom_of parent \
             a0000000-0000-4000-8000-0000000000ff is not present at the destination; the atom \
             was restored with atom_of NULL"
        ]),
        "{resp}"
    );
    assert_eq!(
        atom_columns(&dst, CHILD_ID).await,
        Some((
            None,
            None,
            Some(ENTITY.to_string()),
            Some(PROVENANCE.to_string())
        ))
    );
    assert_eq!(memory_count(&dst).await, 1);
}

/// Ruling point 1 and vote decision 2: a sidecar id absent from the body's
/// `memories[]` refuses the whole request with zero rows.
#[tokio::test(flavor = "multi_thread")]
async fn pg_admin_import_refuses_a_sidecar_id_not_in_the_body_10034() {
    let Some(admin) = admin_url() else { return };
    let (_db, dst) = scratch_store(&admin).await;
    enable_admin_header_trust();
    let router = router_for(dst.clone());
    let body = json!({
        "memories": [row(PARENT_ID, "parent", 5)],
        SIDECAR_KEY: [{ "id": ABSENT_ID, "atomised_into": 3, "atom_of": null,
                        "mentioned_entity_id": null, "kind_provenance": null }],
    });
    let (status, resp) = import(&router, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{resp}");
    assert_eq!(
        resp["error"].as_str(),
        Some(
            "import REJECTED: memory_atom_columns entry a0000000-0000-4000-8000-0000000000ff \
             names no row in this bundle's memories[]; NO rows were applied"
        ),
        "{resp}"
    );
    assert_eq!(memory_count(&dst).await, 0, "a refused import wrote a row");
}

/// An `atomised_into` the destination `INTEGER` cannot hold refuses before
/// any write rather than truncating.
#[tokio::test(flavor = "multi_thread")]
async fn pg_admin_import_refuses_an_out_of_range_atomised_into_10034() {
    let Some(admin) = admin_url() else { return };
    let (_db, dst) = scratch_store(&admin).await;
    enable_admin_header_trust();
    let router = router_for(dst.clone());
    let body = json!({
        "memories": [row(PARENT_ID, "parent", 5)],
        SIDECAR_KEY: [{ "id": PARENT_ID, "atomised_into": 4_294_967_296_i64, "atom_of": null,
                        "mentioned_entity_id": null, "kind_provenance": null }],
    });
    let (status, resp) = import(&router, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{resp}");
    assert_eq!(
        resp["error"].as_str(),
        Some(
            "import REJECTED: memory_atom_columns entry a0000000-0000-4000-8000-000000000001 \
             has atomised_into 4294967296, outside the destination's INTEGER range; NO rows \
             were applied"
        ),
        "{resp}"
    );
    assert_eq!(memory_count(&dst).await, 0, "a refused import wrote a row");
}

/// Ruling points 3 and 4: the parent the sidecar needs is refused by the
/// per-row validator after the sibling and the child are written. The answer
/// is 409 with the exact reason, both written rows keep every atom column
/// NULL (the sibling's entry needs no other row, so only one transaction for
/// the whole sidecar keeps it NULL), and a retry
/// after the cause is removed restores all four columns exactly.
#[tokio::test(flavor = "multi_thread")]
async fn pg_admin_import_leftover_answers_409_then_a_retry_restores_10034() {
    let Some(admin) = admin_url() else { return };
    let (_db, dst) = scratch_store(&admin).await;
    enable_admin_header_trust();
    let router = router_for(dst.clone());
    let mut entries = sidecar();
    entries
        .as_array_mut()
        .expect("sidecar array")
        .push(json!({ "id": SIBLING_ID, "atomised_into": 2 }));
    let refused = json!({
        "memories": [
            row(SIBLING_ID, "sibling", 5),
            row(CHILD_ID, "child", 5),
            row(PARENT_ID, "parent", REFUSED_PRIORITY),
        ],
        SIDECAR_KEY: entries.clone(),
    });
    let (status, resp) = import(&router, &refused).await;
    assert_eq!(status, StatusCode::CONFLICT, "{resp}");
    assert_eq!(
        resp["error"].as_str(),
        Some(
            "memory_atom_columns not applied: the row(s) a0000000-0000-4000-8000-000000000001 \
             it needs were refused by this import; 2 row(s) were written without atomisation \
             columns; remove the cause and run the import again"
        ),
        "{resp}"
    );
    assert_eq!(resp["code"].as_str(), Some("CONFLICT"), "{resp}");
    assert_eq!(resp["imported"].as_u64(), Some(2), "{resp}");
    assert_eq!(memory_count(&dst).await, 2, "written-row count");
    assert_eq!(atom_columns(&dst, SIBLING_ID).await, Some(ALL_NULL));
    assert_eq!(atom_columns(&dst, CHILD_ID).await, Some(ALL_NULL));
    assert_eq!(atom_columns(&dst, PARENT_ID).await, None);

    let fixed = json!({
        "memories": [
            row(SIBLING_ID, "sibling", 5),
            row(CHILD_ID, "child", 5),
            row(PARENT_ID, "parent", 5),
        ],
        SIDECAR_KEY: entries,
    });
    let (status, resp) = import(&router, &fixed).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        atom_columns(&dst, SIBLING_ID).await,
        Some((Some(2), None, None, None))
    );
    assert_eq!(atom_columns(&dst, PARENT_ID).await, Some(want_parent()));
    assert_eq!(atom_columns(&dst, CHILD_ID).await, Some(want_child()));
}

/// Vote A-5 / A-6, the cross-backend cell: `migrate` from a SQLite store into
/// a PostgreSQL one keeps all four columns, including a row that sets only
/// one of them. A batch size of 1 makes the walk page.
#[tokio::test(flavor = "multi_thread")]
async fn migrate_sqlite_to_postgres_keeps_every_atomisation_column_10031() {
    let Some(admin) = admin_url() else { return };
    let (_db, dst) = scratch_store(&admin).await;
    let dir = tempfile::TempDir::new().expect("tempdir");
    let src_path = dir.path().join("source.db");
    let src = ai_memory::store::sqlite::SqliteStore::open(&src_path).expect("open source");
    let ctx = CallerContext::for_agent(ADMIN);
    for (id, title) in [(PARENT_ID, "parent"), (CHILD_ID, "child")] {
        let mem: Memory = serde_json::from_value(row(id, title, 5)).expect("memory");
        src.store(&ctx, &mem).await.expect("seed source row");
    }
    {
        let conn = rusqlite::Connection::open(&src_path).expect("raw source");
        conn.execute(
            "UPDATE memories SET atomised_into = 1 WHERE id = ?1",
            rusqlite::params![PARENT_ID],
        )
        .expect("parent column");
        conn.execute(
            "UPDATE memories SET atom_of = ?1, mentioned_entity_id = ?2, kind_provenance = ?3 \
             WHERE id = ?4",
            rusqlite::params![PARENT_ID, ENTITY, PROVENANCE, CHILD_ID],
        )
        .expect("child columns");
    }
    let report = ai_memory::migrate::migrate(&src, &dst, 1, None, false).await;
    assert!(
        report.errors.is_empty(),
        "migrate errors: {:?}",
        report.errors
    );
    assert_eq!(report.memories_written, 2, "{report:?}");
    assert_eq!(atom_columns(&dst, PARENT_ID).await, Some(want_parent()));
    assert_eq!(atom_columns(&dst, CHILD_ID).await, Some(want_child()));
}
