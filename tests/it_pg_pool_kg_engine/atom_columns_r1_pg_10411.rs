// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #10411 round 1 — the `memory_atom_columns[]` restore sidecar on
//! PostgreSQL (GA standard 4, proven restore). The postgres cells of the
//! SQLite file `tests/atom_columns_r1_10411.rs`, same rule on both backends:
//!
//! * F2 — a row the admin import or `migrate` MERGED into an existing row
//!   (a `(title, namespace)` collision) refuses the sidecar with the exact
//!   merged reason; nothing is applied.
//! * F3a — a row already present keeps its own columns; a present row takes
//!   its entry only when the stored content after the write is the bundle's
//!   (`written_row_takes_entry`).
//! * F3b — a quarantined `atom_of` parent counts as ABSENT, with its own
//!   warning text.
//! * F1 (3-agent vote (71472661), vote B) — an atom whose parent is absent at
//!   the destination is restored with `atom_of` NULL and its other three
//!   columns intact; the loss is counted (`atom_parents_absent`, exact) and
//!   named (`atom_parents_absent_warnings`, capped) on the export page and
//!   on the import receipt, and `migrate` reports the same two fields. A
//!   self-referencing or cyclic `atom_of` still refuses.
//!
//! Every expected reason is written out as a literal.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

use ai_memory::store::{MemoryStoreArchivePortability, MemoryStoreCore};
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

#[allow(unused_imports)]
use crate::common;
#[allow(unused_imports)]
use common::pg_barrier;
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

const ADMIN: &str = "ai:atoms-10411";
const ADMIN_TOKEN: &str = "atoms-10411-admin-token-0123456789abcdef";
const IMPORT_ROUTE: &str = "/api/v1/import";
const EXPORT_ROUTE: &str = "/api/v1/export";
const BODY_LIMIT: usize = 4 * 1024 * 1024;
const SCRATCH_PREFIX: &str = "atoms10411";
const EXTENSIONS: &[&str] = &["age", "vector"];
const ISOLATE_FLAG: &str = "AI_MEMORY_TEST_PG_ISOLATE";
const TEST_NAMESPACE: &str = "atoms-10411";
const OTHER_NAMESPACE: &str = "atoms-10411-other";
const SIDECAR_KEY: &str = "memory_atom_columns";
const ENTITY: &str = "entity-atoms-10411";
const PROVENANCE: &str = "declared";
const CHILD_TITLE: &str = "child";
const EXPIRED: &str = "expired";
const QUARANTINED: &str = "quarantined";
const TEST_CREATED_AT: &str = "2031-04-01T10:00:00.000000+00:00";
/// A destination copy written after the bundle's copy.
const NEWER_AT: &str = "2040-01-01T00:00:00.000000+00:00";

const PARENT_ID: &str = "c0000000-0000-4000-8000-000000000001";
const CHILD_ID: &str = "c0000000-0000-4000-8000-000000000002";
const OTHER_ID: &str = "c0000000-0000-4000-8000-0000000000ee";

const WARN_PARENT_ABSENT: &str = "memory_atom_columns entry \
     c0000000-0000-4000-8000-000000000002: atom_of parent c0000000-0000-4000-8000-000000000001 \
     is not present at the destination; the atom was restored with atom_of NULL";
const WARN_PARENT_QUARANTINED: &str = "memory_atom_columns entry \
     c0000000-0000-4000-8000-000000000002: atom_of parent c0000000-0000-4000-8000-000000000001 \
     is present at the destination but quarantined, so it counts as absent; the atom was \
     restored with atom_of NULL";
const WARN_PARENT_LEFT_OUT: &str = "memory_atom_columns entry \
     c0000000-0000-4000-8000-000000000002: atom_of parent c0000000-0000-4000-8000-000000000001 \
     is not in this export; an import restores the atom with atom_of NULL unless the parent is \
     present at the destination";
const REASON_SELF: &str = "import REJECTED: memory_atom_columns entry \
     c0000000-0000-4000-8000-000000000002 has atom_of c0000000-0000-4000-8000-000000000002, the \
     atom itself; NO rows were applied";
const REASON_CYCLE: &str = "import REJECTED: memory_atom_columns entry \
     c0000000-0000-4000-8000-000000000001 is on an atom_of cycle inside this sidecar; NO rows \
     were applied";
const PARENTS_ABSENT_KEY: &str = "atom_parents_absent";
const PARENTS_ABSENT_WARNINGS_KEY: &str = "atom_parents_absent_warnings";
const REASON_ADMIN_MERGED: &str = "import REJECTED: memory_atom_columns entry \
     c0000000-0000-4000-8000-000000000002 names a row this import merged into the existing row \
     c0000000-0000-4000-8000-0000000000ee; its atomisation columns cannot follow it; NO rows were \
     applied";
const REASON_MIGRATE_MERGED: &str = "atomisation columns not applied: memory_atom_columns entry \
     c0000000-0000-4000-8000-000000000002 names a row this import merged into the existing row \
     c0000000-0000-4000-8000-0000000000ee; its atomisation columns cannot follow it";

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
    let _ = key_dir_sandbox::pin();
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
    let _ = key_dir_sandbox::pin();
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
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
        recall_obs_queue: None,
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

async fn send(
    router: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<&Value>,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-agent-id", ADMIN)
        .header("x-api-key", ADMIN_TOKEN)
        .header("content-type", "application/json")
        .body(match body {
            Some(b) => Body::from(serde_json::to_vec(b).expect("body")),
            None => Body::empty(),
        })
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

async fn import(store: &PostgresStore, body: &Value) -> (StatusCode, Value) {
    send(&router_for(store.clone()), "POST", IMPORT_ROUTE, Some(body)).await
}

fn memory(id: &str, title: &str) -> Memory {
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: TEST_NAMESPACE.to_string(),
        title: title.to_string(),
        content: format!("content of {title}"),
        priority: 5,
        confidence: 1.0,
        source: "import".to_string(),
        created_at: TEST_CREATED_AT.to_string(),
        updated_at: TEST_CREATED_AT.to_string(),
        metadata: json!({ "agent_id": ADMIN }),
        ..Memory::default()
    }
}

fn row(id: &str, title: &str) -> Value {
    serde_json::to_value(memory(id, title)).expect("memory json")
}

fn sidecar() -> Value {
    json!([
        { "id": PARENT_ID, "atomised_into": 1, "atom_of": null,
          "mentioned_entity_id": null, "kind_provenance": null },
        { "id": CHILD_ID, "atomised_into": null, "atom_of": PARENT_ID,
          "mentioned_entity_id": ENTITY, "kind_provenance": PROVENANCE },
    ])
}

fn body() -> Value {
    json!({
        "memories": [row(PARENT_ID, "parent"), row(CHILD_ID, CHILD_TITLE)],
        SIDECAR_KEY: sidecar(),
    })
}

async fn seed(store: &PostgresStore, rows: &[(&str, &str)]) {
    let ctx = CallerContext::for_agent(ADMIN);
    for (id, title) in rows {
        let stored = store
            .store(&ctx, &memory(id, title))
            .await
            .expect("seed row");
        assert_eq!(stored, *id, "seeded under its own id");
    }
}

async fn exec(store: &PostgresStore, sql: &str, id: &str) {
    let done = sqlx::query(sql)
        .bind(id)
        .execute(store.pool())
        .await
        .expect("raw update");
    assert_eq!(done.rows_affected(), 1, "{sql}");
}

async fn quarantine(store: &PostgresStore, id: &str) {
    exec(
        store,
        "UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = $1",
        id,
    )
    .await;
}

type AtomRow = (Option<i64>, Option<String>, Option<String>, Option<String>);
const ALL_NULL: AtomRow = (None, None, None, None);
const OWN_COLUMNS: AtomRow = (Some(7), None, None, None);
const DIVERGED_CONTENT: &str = "the destination's own content";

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

fn want_child() -> AtomRow {
    (
        None,
        Some(PARENT_ID.to_string()),
        Some(ENTITY.to_string()),
        Some(PROVENANCE.to_string()),
    )
}

/// `(atom_parents_absent, atom_parents_absent_warnings)` of a receipt or an
/// export page.
fn parents_absent(receipt: &Value) -> (Option<u64>, Vec<String>) {
    let warnings = receipt[PARENTS_ABSENT_WARNINGS_KEY]
        .as_array()
        .map_or_default(|a| {
            a.iter()
                .map(|w| w.as_str().unwrap_or_default().to_string())
                .collect()
        });
    (receipt[PARENTS_ABSENT_KEY].as_u64(), warnings)
}

/// The child restored without its parent: `atom_of` NULL, the other three
/// columns intact.
fn want_orphan() -> AtomRow {
    (
        None,
        None,
        Some(ENTITY.to_string()),
        Some(PROVENANCE.to_string()),
    )
}

/// The child's sidecar entry exactly as the export writes it.
fn want_child_entry() -> Value {
    json!({
        "id": CHILD_ID,
        "atom_of": PARENT_ID,
        "mentioned_entity_id": ENTITY,
        "kind_provenance": PROVENANCE,
    })
}

// ── F2 ─────────────────────────────────────────────────────────────────────

/// The child collides on `(title, namespace)` with a destination row under
/// another id; the store merges it. The sidecar is refused whole (409), the
/// parent keeps NULL columns and the existing row is untouched.
#[tokio::test(flavor = "multi_thread")]
async fn pg_admin_import_refuses_a_merged_row_10411() {
    let Some(admin) = admin_url() else { return };
    let (_db, dst) = scratch_store(&admin).await;
    enable_admin_header_trust();
    seed(&dst, &[(OTHER_ID, CHILD_TITLE)]).await;
    let (status, resp) = import(&dst, &body()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{resp}");
    assert_eq!(resp["error"].as_str(), Some(REASON_ADMIN_MERGED), "{resp}");
    assert_eq!(atom_columns(&dst, OTHER_ID).await, Some(ALL_NULL));
    assert_eq!(atom_columns(&dst, PARENT_ID).await, None);
    assert_eq!(atom_columns(&dst, CHILD_ID).await, None);
}

/// `migrate` from SQLite into a postgres store that already holds a row
/// with the child's title: the report names the exact merged reason and no
/// column is applied.
#[tokio::test(flavor = "multi_thread")]
async fn migrate_refuses_the_columns_of_a_merged_row_10411() {
    let Some(admin) = admin_url() else { return };
    let (_db, dst) = scratch_store(&admin).await;
    seed(&dst, &[(OTHER_ID, CHILD_TITLE)]).await;
    let dir = tempfile::TempDir::new().expect("tempdir");
    let src_path = dir.path().join("source.db");
    let src = ai_memory::store::sqlite::SqliteStore::open(&src_path).expect("open source");
    let ctx = CallerContext::for_agent(ADMIN);
    for (id, title) in [(PARENT_ID, "parent"), (CHILD_ID, CHILD_TITLE)] {
        src.store(&ctx, &memory(id, title))
            .await
            .expect("seed source row");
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
    assert_eq!(
        report.errors,
        vec![REASON_MIGRATE_MERGED.to_string()],
        "{report:?}"
    );
    assert_eq!(atom_columns(&dst, PARENT_ID).await, Some(ALL_NULL));
    assert_eq!(atom_columns(&dst, OTHER_ID).await, Some(ALL_NULL));
}

// ── F3a ────────────────────────────────────────────────────────────────────

/// A present row that carries its own column keeps it.
#[tokio::test(flavor = "multi_thread")]
async fn pg_admin_import_skips_columns_of_a_row_already_present_10411() {
    let Some(admin) = admin_url() else { return };
    let (_db, dst) = scratch_store(&admin).await;
    enable_admin_header_trust();
    seed(&dst, &[(PARENT_ID, "parent")]).await;
    exec(
        &dst,
        "UPDATE memories SET atomised_into = 7 WHERE id = $1",
        PARENT_ID,
    )
    .await;
    let (status, resp) = import(&dst, &body()).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(atom_columns(&dst, PARENT_ID).await, Some(OWN_COLUMNS));
    assert_eq!(atom_columns(&dst, CHILD_ID).await, Some(want_child()));
}

async fn content(store: &PostgresStore, id: &str) -> String {
    sqlx::query_scalar("SELECT content FROM memories WHERE id = $1")
        .bind(id)
        .fetch_one(store.pool())
        .await
        .expect("row present")
}

async fn seed_diverged(store: &PostgresStore, updated_at: &str) {
    let mut own = memory(PARENT_ID, "parent");
    own.content = DIVERGED_CONTENT.to_string();
    own.updated_at = updated_at.to_string();
    let stored = store
        .store(&CallerContext::for_agent(ADMIN), &own)
        .await
        .expect("seed diverged row");
    assert_eq!(stored, PARENT_ID);
}

/// A present row whose content differs from the bundle's and that the
/// upsert REPLACES with the bundle's copy now is the exported row, so it
/// takes its entry (`written_row_takes_entry`, after-write read). The same
/// cell as the SQLite `admin_import_row_replaced_by_the_bundle_takes_its_entry_10411`.
#[tokio::test(flavor = "multi_thread")]
async fn pg_admin_import_row_replaced_by_the_bundle_takes_its_entry_10411() {
    let Some(admin) = admin_url() else { return };
    let (_db, dst) = scratch_store(&admin).await;
    enable_admin_header_trust();
    seed_diverged(&dst, TEST_CREATED_AT).await;
    let (status, resp) = import(&dst, &body()).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(content(&dst, PARENT_ID).await, "content of parent");
    assert_eq!(
        atom_columns(&dst, PARENT_ID).await,
        Some((Some(1), None, None, None))
    );
    assert_eq!(atom_columns(&dst, CHILD_ID).await, Some(want_child()));
}

/// A present diverged row NEWER than the bundle's copy is replaced as well
/// (the admin upsert has no last-writer-wins guard), so it too takes its entry.
#[tokio::test(flavor = "multi_thread")]
async fn pg_admin_import_newer_diverged_row_is_replaced_and_takes_its_entry_10411() {
    let Some(admin) = admin_url() else { return };
    let (_db, dst) = scratch_store(&admin).await;
    enable_admin_header_trust();
    seed_diverged(&dst, NEWER_AT).await;
    let (status, resp) = import(&dst, &body()).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(content(&dst, PARENT_ID).await, "content of parent");
    assert_eq!(
        atom_columns(&dst, PARENT_ID).await,
        Some((Some(1), None, None, None))
    );
    assert_eq!(atom_columns(&dst, CHILD_ID).await, Some(want_child()));
}

/// call-1 — the merged refusal commits the parent with NULL columns (per-row
/// commit, #10400); once the colliding row is gone the same bundle again
/// converges on the exact columns of both rows.
#[tokio::test(flavor = "multi_thread")]
async fn pg_admin_import_retry_after_a_merged_409_converges_10411() {
    let Some(admin) = admin_url() else { return };
    let (_db, dst) = scratch_store(&admin).await;
    enable_admin_header_trust();
    seed(&dst, &[(OTHER_ID, CHILD_TITLE)]).await;
    let (status, resp) = import(&dst, &body()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{resp}");
    assert_eq!(atom_columns(&dst, PARENT_ID).await, None);
    exec(&dst, "DELETE FROM memories WHERE id = $1", OTHER_ID).await;
    let (status, resp) = import(&dst, &body()).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        atom_columns(&dst, PARENT_ID).await,
        Some((Some(1), None, None, None))
    );
    assert_eq!(atom_columns(&dst, CHILD_ID).await, Some(want_child()));
    assert_eq!(memory_count(&dst).await, 2);
}

/// `migrate` from SQLite into a postgres store already holding the parent:
/// an identical all-NULL parent takes its entry, one carrying its own column
/// keeps it (the same rule and body as the sqlite cell).
#[tokio::test(flavor = "multi_thread")]
async fn migrate_applies_the_shared_present_row_rule_10411() {
    let Some(admin) = admin_url() else { return };
    let dir = tempfile::TempDir::new().expect("tempdir");
    let src_path = dir.path().join("source.db");
    let src = ai_memory::store::sqlite::SqliteStore::open(&src_path).expect("open source");
    let ctx = CallerContext::for_agent(ADMIN);
    for (id, title) in [(PARENT_ID, "parent"), (CHILD_ID, CHILD_TITLE)] {
        src.store(&ctx, &memory(id, title))
            .await
            .expect("seed source row");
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
    for (own, want) in [(false, (Some(1), None, None, None)), (true, OWN_COLUMNS)] {
        let (_db, dst) = scratch_store(&admin).await;
        seed(&dst, &[(PARENT_ID, "parent")]).await;
        if own {
            exec(
                &dst,
                "UPDATE memories SET atomised_into = 7 WHERE id = $1",
                PARENT_ID,
            )
            .await;
        }
        let report = ai_memory::migrate::migrate(&src, &dst, 10, None, false).await;
        assert!(report.errors.is_empty(), "{report:?}");
        assert_eq!(atom_columns(&dst, PARENT_ID).await, Some(want));
        assert_eq!(atom_columns(&dst, CHILD_ID).await, Some(want_child()));
    }
}

// ── F3b: a quarantined parent counts as absent ─────────────────────────────

/// The parent row exists at the destination but is quarantined: the child is
/// restored with `atom_of` NULL and the receipt names the quarantine.
#[tokio::test(flavor = "multi_thread")]
async fn pg_admin_import_counts_a_quarantined_parent_as_absent_10411() {
    let Some(admin) = admin_url() else { return };
    let (_db, dst) = scratch_store(&admin).await;
    enable_admin_header_trust();
    seed(&dst, &[(PARENT_ID, "parent")]).await;
    quarantine(&dst, PARENT_ID).await;
    let child_only = json!({
        "memories": [row(CHILD_ID, CHILD_TITLE)],
        SIDECAR_KEY: [sidecar()[1].clone()],
    });
    let (status, resp) = import(&dst, &child_only).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        parents_absent(&resp),
        (Some(1), vec![WARN_PARENT_QUARANTINED.to_string()])
    );
    assert_eq!(atom_columns(&dst, CHILD_ID).await, Some(want_orphan()));
    assert_eq!(memory_count(&dst).await, 2);
}

/// A bundle parent row that arrives quarantined is written, so the pre-check
/// counts it present, and the apply (one transaction) decides it is absent:
/// the parent keeps its own entry, the child is restored with `atom_of` NULL
/// and the receipt carries the quarantined text.
#[tokio::test(flavor = "multi_thread")]
async fn pg_admin_import_bundle_parent_arriving_quarantined_counts_as_absent_10411() {
    let Some(admin) = admin_url() else { return };
    let (_db, dst) = scratch_store(&admin).await;
    enable_admin_header_trust();
    let mut bundle = body();
    // #10646 (G-16): untrusted wire `lifecycle_state = "quarantined"` is stripped
    // on HTTP import; setting `quarantine_unverified = true` lands the unverified
    // parent as quarantined inside the same transaction so `apply_atom_columns`
    // sees the quarantined parent and restores the child with `atom_of = NULL`.
    bundle["quarantine_unverified"] = json!(true);
    let (status, resp) = import(&dst, &bundle).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        parents_absent(&resp),
        (Some(1), vec![WARN_PARENT_QUARANTINED.to_string()])
    );
    assert_eq!(memory_count(&dst).await, 2);
    assert_eq!(
        atom_columns(&dst, PARENT_ID).await,
        Some((Some(1), None, None, None))
    );
    assert_eq!(atom_columns(&dst, CHILD_ID).await, Some(want_orphan()));
}

// ── F1: a parent the export left out, into an EMPTY destination ────────────

async fn seed_atomised(store: &PostgresStore) {
    seed(store, &[(PARENT_ID, "parent"), (CHILD_ID, CHILD_TITLE)]).await;
    exec(
        store,
        "UPDATE memories SET atomised_into = 1 WHERE id = $1",
        PARENT_ID,
    )
    .await;
    exec(
        store,
        "UPDATE memories SET atom_of = 'c0000000-0000-4000-8000-000000000001', \
         mentioned_entity_id = 'entity-atoms-10411', kind_provenance = 'declared' \
         WHERE id = $1",
        CHILD_ID,
    )
    .await;
}

async fn leave_out(store: &PostgresStore, kind: &str) {
    match kind {
        EXPIRED => {
            exec(
                store,
                "UPDATE memories SET expires_at = '2001-01-01T00:00:00+00:00' WHERE id = $1",
                PARENT_ID,
            )
            .await;
        }
        QUARANTINED => quarantine(store, PARENT_ID).await,
        _ => {
            exec(
                store,
                "UPDATE memories SET namespace = 'atoms-10411-other' WHERE id = $1",
                PARENT_ID,
            )
            .await;
        }
    }
}

async fn export_page(store: &PostgresStore, namespace: Option<&str>) -> Value {
    let uri = match namespace {
        Some(ns) => format!("{EXPORT_ROUTE}?limit=100&namespace={ns}"),
        None => format!("{EXPORT_ROUTE}?limit=100"),
    };
    let (status, page) = send(&router_for(store.clone()), "GET", &uri, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    page
}

fn restore_body(page: &Value) -> Value {
    json!({
        "memories": page["memories"].clone(),
        SIDECAR_KEY: page[SIDECAR_KEY].clone(),
    })
}

/// vote A-2/A-3/A-6: a postgres store's own admin export, with the parent
/// left out (expired, quarantined, or in another namespace than the one
/// exported), counts the loss on the page, carries the child's entry
/// unchanged, and imports into an EMPTY postgres destination with the child
/// restored with `atom_of` NULL and the loss counted and named.
#[tokio::test(flavor = "multi_thread")]
async fn pg_own_backup_with_a_left_out_parent_imports_with_atom_of_null_10411() {
    let Some(admin) = admin_url() else { return };
    enable_admin_header_trust();
    for kind in [EXPIRED, QUARANTINED, OTHER_NAMESPACE] {
        let (_src_db, src) = scratch_store(&admin).await;
        seed_atomised(&src).await;
        leave_out(&src, kind).await;
        let page = export_page(&src, Some(TEST_NAMESPACE)).await;
        let ids: Vec<&str> = page["memories"]
            .as_array()
            .expect("memories")
            .iter()
            .filter_map(|m| m["id"].as_str())
            .collect();
        assert_eq!(
            ids,
            vec![CHILD_ID],
            "{kind}: the export left the parent out"
        );
        assert_eq!(
            parents_absent(&page),
            (Some(1), vec![WARN_PARENT_LEFT_OUT.to_string()]),
            "{kind}"
        );
        assert_eq!(page[SIDECAR_KEY], json!([want_child_entry()]), "{kind}");
        let (_dst_db, dst) = scratch_store(&admin).await;
        let (status, resp) = import(&dst, &restore_body(&page)).await;
        assert_eq!(status, StatusCode::OK, "{kind}: {resp}");
        assert_eq!(
            parents_absent(&resp),
            (Some(1), vec![WARN_PARENT_ABSENT.to_string()]),
            "{kind}"
        );
        assert_eq!(
            atom_columns(&dst, CHILD_ID).await,
            Some(want_orphan()),
            "{kind}"
        );
        assert_eq!(memory_count(&dst).await, 1, "{kind}");
    }
}

/// The bundle's order never decides: the parent listed after the child (in
/// memories[] and in the sidecar) is present.
#[tokio::test(flavor = "multi_thread")]
async fn pg_a_parent_later_in_the_bundle_is_not_absent_10411() {
    let Some(admin) = admin_url() else { return };
    enable_admin_header_trust();
    let (_src_db, src) = scratch_store(&admin).await;
    seed_atomised(&src).await;
    let page = export_page(&src, None).await;
    assert_eq!(parents_absent(&page), (Some(0), Vec::new()));
    let forward = restore_body(&page);
    let mut reversed = forward.clone();
    for key in ["memories", SIDECAR_KEY] {
        reversed[key].as_array_mut().expect("array").reverse();
    }
    for (order, bundle) in [("forward", forward), ("reversed", reversed)] {
        let (_dst_db, dst) = scratch_store(&admin).await;
        let (status, resp) = import(&dst, &bundle).await;
        assert_eq!(status, StatusCode::OK, "{order}: {resp}");
        assert_eq!(parents_absent(&resp), (Some(0), Vec::new()), "{order}");
        assert_eq!(
            atom_columns(&dst, CHILD_ID).await,
            Some(want_child()),
            "{order}"
        );
        assert_eq!(
            atom_columns(&dst, PARENT_ID).await,
            Some((Some(1), None, None, None)),
            "{order}"
        );
    }
}

/// vote A-7: the parent arrives in a later import. The child row is present
/// with its own columns set, so the F3 present-row rule keeps it as stored
/// (`atom_of` stays NULL, no stored row is rewritten); the parent lands with
/// its own entry. The same receipt numbers as the sqlite cell.
#[tokio::test(flavor = "multi_thread")]
async fn pg_reimport_after_the_parent_arrives_rewrites_no_stored_row_10411() {
    let Some(admin) = admin_url() else { return };
    enable_admin_header_trust();
    let (_whole_db, whole_src) = scratch_store(&admin).await;
    seed_atomised(&whole_src).await;
    let whole = restore_body(&export_page(&whole_src, None).await);
    let (_left_db, left_src) = scratch_store(&admin).await;
    seed_atomised(&left_src).await;
    leave_out(&left_src, EXPIRED).await;
    let partial = restore_body(&export_page(&left_src, None).await);
    let (_dst_db, dst) = scratch_store(&admin).await;
    let (status, first) = import(&dst, &partial).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(parents_absent(&first).0, Some(1));
    assert_eq!(atom_columns(&dst, CHILD_ID).await, Some(want_orphan()));
    let (status, second) = import(&dst, &whole).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(parents_absent(&second), (Some(0), Vec::new()));
    assert_eq!(atom_columns(&dst, CHILD_ID).await, Some(want_orphan()));
    assert_eq!(
        atom_columns(&dst, PARENT_ID).await,
        Some((Some(1), None, None, None))
    );
    assert_eq!(memory_count(&dst).await, 2);
}

/// vote A-9: a self-referencing or cyclic `atom_of` still refuses on the
/// admin path with its exact reason, writing nothing.
#[tokio::test(flavor = "multi_thread")]
async fn pg_a_self_or_cyclic_parent_is_refused_10411() {
    let Some(admin) = admin_url() else { return };
    enable_admin_header_trust();
    for (tag, reason, entry, parent) in [
        ("self", REASON_SELF, 1_usize, CHILD_ID),
        ("cycle", REASON_CYCLE, 0_usize, CHILD_ID),
    ] {
        let (_dst_db, dst) = scratch_store(&admin).await;
        let mut bundle = body();
        bundle[SIDECAR_KEY][entry]["atom_of"] = json!(parent);
        let (status, resp) = import(&dst, &bundle).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{tag}: {resp}");
        assert_eq!(resp["error"].as_str(), Some(reason), "{tag}: {resp}");
        assert_eq!(memory_count(&dst).await, 0, "{tag}");
    }
}

/// vote A-2: `migrate` into postgres counts and names the atom whose parent
/// the namespace filter left behind, and restores it with `atom_of` NULL.
#[tokio::test(flavor = "multi_thread")]
async fn pg_migrate_counts_a_parent_left_behind_10411() {
    let Some(admin) = admin_url() else { return };
    let dir = tempfile::TempDir::new().expect("tempdir");
    let src_path = dir.path().join("source.db");
    let src = ai_memory::store::sqlite::SqliteStore::open(&src_path).expect("open source");
    let ctx = CallerContext::for_agent(ADMIN);
    for (id, title) in [(PARENT_ID, "parent"), (CHILD_ID, CHILD_TITLE)] {
        src.store(&ctx, &memory(id, title))
            .await
            .expect("seed source row");
    }
    {
        let conn = rusqlite::Connection::open(&src_path).expect("raw source");
        conn.execute(
            "UPDATE memories SET atomised_into = 1, namespace = ?1 WHERE id = ?2",
            rusqlite::params![OTHER_NAMESPACE, PARENT_ID],
        )
        .expect("parent column");
        conn.execute(
            "UPDATE memories SET atom_of = ?1, mentioned_entity_id = ?2, kind_provenance = ?3 \
             WHERE id = ?4",
            rusqlite::params![PARENT_ID, ENTITY, PROVENANCE, CHILD_ID],
        )
        .expect("child columns");
    }
    let (_db, dst) = scratch_store(&admin).await;
    let report =
        ai_memory::migrate::migrate(&src, &dst, 10, Some(TEST_NAMESPACE.to_string()), false).await;
    assert!(report.errors.is_empty(), "{report:?}");
    assert_eq!(report.atom_parents_absent, 1, "{report:?}");
    assert_eq!(
        report.atom_parents_absent_warnings,
        vec![WARN_PARENT_ABSENT.to_string()]
    );
    assert_eq!(
        report.atom_parents_absent_text(),
        format!("  atom_parents_absent: 1\n    - {WARN_PARENT_ABSENT}")
    );
    assert_eq!(atom_columns(&dst, CHILD_ID).await, Some(want_orphan()));
    assert_eq!(memory_count(&dst).await, 1);
}

/// vote A-1 & A-4 on PostgreSQL: an orphan atom restored with `atom_of` NULL
/// and the other three atom columns non-NULL (`atomised_into`,
/// `mentioned_entity_id`, `kind_provenance`) keeps `metadata.atom_source_id`,
/// is read via `get`, recalled via `recall`, and re-exports via
/// `GET /api/v1/export` carrying the three columns with `atom_of` absent and
/// `atom_parents_absent == 0`.
#[tokio::test(flavor = "multi_thread")]
async fn pg_an_orphan_atom_with_other_three_non_null_is_read_recalled_and_reexported_10411() {
    let Some(admin) = admin_url() else { return };
    enable_admin_header_trust();
    let (_dst_db, dst) = scratch_store(&admin).await;
    let mut child_row = row(CHILD_ID, CHILD_TITLE);
    child_row["metadata"]["atom_source_id"] = json!(PARENT_ID);
    let sidecar_entry = json!({
        "id": CHILD_ID,
        "atomised_into": 1,
        "atom_of": PARENT_ID,
        "mentioned_entity_id": ENTITY,
        "kind_provenance": PROVENANCE,
    });
    let bundle = json!({
        "memories": [child_row],
        SIDECAR_KEY: [sidecar_entry.clone()],
    });
    let before_bytes = serde_json::to_vec(&bundle).expect("before bytes");
    let (status, resp) = import(&dst, &bundle).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        serde_json::to_vec(&bundle).expect("after bytes"),
        before_bytes,
        "vote A-3: bundle sidecar bytes unchanged"
    );
    assert_eq!(
        parents_absent(&resp),
        (Some(1), vec![WARN_PARENT_ABSENT.to_string()])
    );
    let want_three: AtomRow = (
        Some(1),
        None,
        Some(ENTITY.to_string()),
        Some(PROVENANCE.to_string()),
    );
    assert_eq!(atom_columns(&dst, CHILD_ID).await, Some(want_three));

    let ctx = CallerContext::for_agent(ADMIN);
    let got = dst.get(&ctx, CHILD_ID).await.expect("get orphan on pg");
    assert_eq!(got.content, format!("content of {CHILD_TITLE}"));
    assert_eq!(
        got.metadata.get("atom_source_id").and_then(Value::as_str),
        Some(PARENT_ID),
        "vote A-4: metadata.atom_source_id round-trips untouched on pg"
    );

    let mut filter = ai_memory::store::Filter::default();
    filter.namespace = Some(TEST_NAMESPACE.to_string());
    filter.limit = 10;
    let recalled = dst
        .search(&ctx, "content of child", &filter)
        .await
        .expect("recall orphan on pg");
    assert!(
        recalled.iter().any(|m| m.id == CHILD_ID),
        "orphan atom must be recalled on pg"
    );

    let reexport = export_page(&dst, Some(TEST_NAMESPACE)).await;
    assert_eq!(parents_absent(&reexport), (Some(0), Vec::new()));
    assert_eq!(
        reexport[SIDECAR_KEY],
        json!([{
            "id": CHILD_ID,
            "atomised_into": 1,
            "mentioned_entity_id": ENTITY,
            "kind_provenance": PROVENANCE,
        }])
    );
}

/// A mid-loop refusal inside `postgres_atom_columns::apply` (entry 1 updates
/// `PARENT_ID`, entry 2 fails `reason_row_absent` on a missing row) rolls back
/// the entire transaction so entry 1 leaves `PARENT_ID` untouched (`ALL_NULL`).
#[tokio::test(flavor = "multi_thread")]
async fn pg_apply_atom_columns_refusal_rolls_back_earlier_entry_10411() {
    let Some(admin) = admin_url() else { return };
    let (_db, dst) = scratch_store(&admin).await;
    seed(&dst, &[(PARENT_ID, "parent")]).await;
    let ctx = CallerContext::for_admin(ADMIN);
    let entries = vec![
        ai_memory::portability::dto::AtomColumnsDto {
            id: PARENT_ID.to_string(),
            atomised_into: Some(1),
            atom_of: None,
            mentioned_entity_id: None,
            kind_provenance: None,
        },
        ai_memory::portability::dto::AtomColumnsDto {
            id: OTHER_ID.to_string(),
            atomised_into: Some(1),
            atom_of: None,
            mentioned_entity_id: None,
            kind_provenance: None,
        },
    ];
    let err = dst
        .apply_atom_columns(&ctx, &entries)
        .await
        .expect_err("missing second row must refuse the sidecar apply");
    assert!(
        matches!(err, ai_memory::store::StoreError::InvalidInput { .. }),
        "expected StoreError::InvalidInput, got {err:?}"
    );
    assert_eq!(
        atom_columns(&dst, PARENT_ID).await,
        Some(ALL_NULL),
        "entry 1 must roll back when entry 2 refuses in the same transaction"
    );
}
