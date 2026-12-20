// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8890 / #4034 — PostgreSQL atomicity of the vertical promote and the
//! stale-read lock of the two update funnels.
//!
//! ## Class
//!
//! Lost update / non-atomic multi-statement write on PostgreSQL. The invariant
//! these cells pin: `pg_promote_to_namespace` commits ALL of its row and link
//! writes or NONE, and a concurrent writer of a row cannot be overwritten by a
//! decision the update funnels made on a stale read.
//!
//! * **#8890 rows** — the promote clone (`store`) and its `derived_from` link
//!   (`link`) ran as two transactions. A failure of the link statement left the
//!   clone committed; when the target namespace already held the title, the
//!   clone upsert had already rewritten that memory. A scoped `BEFORE INSERT`
//!   trigger on `memory_links` forces the failure BETWEEN the row write and the
//!   link write (the exact injection point the class names), and the p05 shape
//!   reaches the same point through the lineage cycle guard with no trigger.
//! * **#4034 rows** — the trait `update` and the If-Match funnel
//!   (`update_with_expected_version`) compose the archive snapshot decision
//!   and the metadata merge from a pre-read. A concurrent content write
//!   committed between that read and the UPDATE must be the content that is
//!   archived as the in-place-edit pre-image. The interleaving is
//!   deterministic: a raw transaction holds the row lock, the funnel is
//!   started, a `pg_blocking_pids` barrier proves it is waiting on that lock,
//!   and only then does the holder commit. No sleep decides the order.
//!
//! Gated on `feature = "sal-postgres"` with the runtime
//! `AI_MEMORY_TEST_POSTGRES_URL` soft-skip (the house pattern); never
//! `#[ignore]`.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

//
#[allow(unused_imports)]
use crate::pg_barrier;
use ai_memory::store::{MemoryStoreCore, MemoryStoreIntrospectionKg, MemoryStoreSafety};

use std::sync::Arc;

use ai_memory::models::{ConfidenceSource, Memory, MemoryLink, MemoryLinkRelation, Tier};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, StoreError, UpdatePatch};

/// Marker the injected link-insert failure raises; asserted verbatim.
const LINK_FAILURE_MARKER: &str = "forced link failure 8890";
/// SQLSTATE of a PL/pgSQL `RAISE EXCEPTION` with no explicit code.
const SQLSTATE_RAISE_EXCEPTION: &str = "P0001";
/// The error label `link_internal` gives a failed `memory_links` INSERT.
const LINK_INSERT_LABEL: &str = "insert memory_link";
/// Title the child carries and, in the same-title rows, the target holds.
const SHARED_TITLE: &str = "shared title 8890";
/// Durable text of the child being promoted.
const CHILD_CONTENT: &str = "child content 8890";
/// Durable text of the target-namespace memory that must survive.
const PARENT_CONTENT: &str = "parent content 8890";
/// Agent acting as requester of the approved promote.
const REQUESTER: &str = "ai:promoter-8890";

/// Restores process-wide `LINEAGE_DAG` on scope exit so sibling tests sharing
/// `it_pg_pool_kg_engine` never inherit leaked `LINEAGE_DAG=true` (#10749).
struct LineageDagGuard(bool);

impl Drop for LineageDagGuard {
    fn drop(&mut self) {
        ai_memory::config::set_lineage_dag(self.0);
    }
}
/// Author stamped on the seeded memories.
const AUTHOR: &str = "ai:author-8890";
/// Agent driving the #4034 lock cells.
const LOCK_AGENT: &str = "ai:lock-4034";
/// Seed content of the #4034 row.
const LOCK_SEED_CONTENT: &str = "content A 4034";
/// Content the concurrent holder commits while the funnel waits.
const LOCK_CONCURRENT_CONTENT: &str = "content B 4034";
/// Content the funnel under test writes.
const LOCK_PATCH_CONTENT: &str = "content C 4034";
/// Archive reason of an in-place edit snapshot.
const ARCHIVE_REASON_IN_PLACE_EDIT: &str = "in_place_edit";
/// Waiters the #4034 barrier must observe behind the holder.
const ONE_WAITER: i64 = 1;
/// Expected row / link counts.
const NONE: i64 = 0;
const ONE: i64 = 1;

fn pg_url() -> Option<String> {
    let url = std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.is_empty());
    let must_not_skip = std::env::var("CI").is_ok_and(|v| !v.is_empty())
        || std::env::var("AI_MEMORY_TEST_PG_ISOLATE").is_ok_and(|v| !v.is_empty());
    assert!(
        !(url.is_none() && must_not_skip),
        "CI / AI_MEMORY_TEST_PG_ISOLATE set but AI_MEMORY_TEST_POSTGRES_URL is unset"
    );
    url
}

fn pg_admin_and_target_urls(base_url: &str, db_name: &str) -> (String, String) {
    let (without_query, query) = match base_url.split_once('?') {
        Some((l, r)) => (l, Some(r)),
        None => (base_url, None),
    };
    let (prefix, _) = without_query
        .rsplit_once('/')
        .expect("AI_MEMORY_TEST_POSTGRES_URL must include a database path segment");
    let build = |name: &str| match query {
        Some(q) => format!("{prefix}/{name}?{q}"),
        None => format!("{prefix}/{name}"),
    };
    (build("postgres"), build(db_name))
}

fn quote_ident(ident: &str) -> String {
    assert!(
        !ident.is_empty()
            && ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "unsafe postgres identifier: {ident}"
    );
    format!("\"{ident}\"")
}

struct OwnedScratchDb {
    admin_url: String,
    db_name: String,
    dropped: bool,
}

impl OwnedScratchDb {
    async fn create(base_url: &str) -> (Self, String) {
        let db_name = format!("ai_memory_8890_{}_{}", std::process::id(), suffix());
        let (admin_url, db_url) = pg_admin_and_target_urls(base_url, &db_name);
        let admin_pool = sqlx::PgPool::connect(&admin_url)
            .await
            .expect("connect postgres admin database for isolated scratch DB");
        let create_sql = format!("CREATE DATABASE {}", quote_ident(&db_name));
        sqlx::query(&create_sql)
            .execute(&admin_pool)
            .await
            .expect("create isolated scratch database");
        admin_pool.close().await;

        let ext_pool = sqlx::PgPool::connect(&db_url)
            .await
            .expect("connect isolated scratch database to install extensions");
        sqlx::query("CREATE EXTENSION IF NOT EXISTS age")
            .execute(&ext_pool)
            .await
            .expect("enable age extension on isolated scratch DB");
        sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
            .execute(&ext_pool)
            .await
            .expect("enable vector extension on isolated scratch DB");
        ext_pool.close().await;

        (
            Self {
                admin_url,
                db_name,
                dropped: false,
            },
            db_url,
        )
    }

    async fn drop_db(&mut self) {
        if self.dropped {
            return;
        }
        self.dropped = true;
        if let Ok(admin_pool) = sqlx::PgPool::connect(&self.admin_url).await {
            let drop_sql = format!("DROP DATABASE IF EXISTS {}", quote_ident(&self.db_name));
            for _ in 0..10 {
                if sqlx::query(&drop_sql).execute(&admin_pool).await.is_ok() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            admin_pool.close().await;
        }
    }
}

impl Drop for OwnedScratchDb {
    fn drop(&mut self) {
        if self.dropped {
            return;
        }
        self.dropped = true;
        let admin_url = self.admin_url.clone();
        let db_name = self.db_name.clone();
        let _ = std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(async move {
                    if let Ok(admin_pool) = sqlx::PgPool::connect(&admin_url).await {
                        let drop_sql = format!("DROP DATABASE IF EXISTS {}", quote_ident(&db_name));
                        for _ in 0..10 {
                            if sqlx::query(&drop_sql).execute(&admin_pool).await.is_ok() {
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                        admin_pool.close().await;
                    }
                });
            }
        })
        .join();
    }
}

struct IsolatedPg {
    store: Arc<PostgresStore>,
    pool: sqlx::PgPool,
    scratch: OwnedScratchDb,
}

impl IsolatedPg {
    async fn cleanup(self) {
        let Self {
            store,
            pool,
            mut scratch,
        } = self;
        drop(store);
        pool.close().await;
        scratch.drop_db().await;
    }
}

async fn live_pg() -> Option<IsolatedPg> {
    let url = pg_url()?;
    let (scratch, db_url) = OwnedScratchDb::create(&url).await;
    let store = Arc::new(
        PostgresStore::connect(&db_url)
            .await
            .expect("PostgresStore::connect on isolated scratch DB"),
    );
    let pool = sqlx::PgPool::connect(&db_url)
        .await
        .expect("raw probe pool connect on isolated scratch DB");
    Some(IsolatedPg {
        store,
        pool,
        scratch,
    })
}

fn admin_ctx(agent: &str) -> CallerContext {
    let mut ctx = CallerContext::for_agent(agent);
    ctx.bypass_visibility = true;
    ctx
}

fn suffix() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..8].to_string()
}

fn memory(id: &str, namespace: &str, title: &str, content: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: namespace.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: serde_json::json!({ "agent_id": AUTHOR }),
        confidence_source: ConfidenceSource::CallerProvided,
        version: 1,
        ..Memory::default()
    }
}

/// Queue an APPROVED vertical promote of `memory_id` into `to_namespace`.
async fn queue_promote(pool: &sqlx::PgPool, memory_id: &str, from_ns: &str, to_ns: &str) -> String {
    let pending_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO pending_actions \
         (id, action_type, memory_id, namespace, payload, requested_by, requested_at, status) \
         VALUES ($1, 'promote', $2, $3, $4, $5, $6, 'approved')",
    )
    .bind(&pending_id)
    .bind(memory_id)
    .bind(from_ns)
    .bind(serde_json::json!({ "id": memory_id, "to_namespace": to_ns }))
    .bind(REQUESTER)
    .bind(chrono::Utc::now())
    .execute(pool)
    .await
    .expect("insert approved promote pending");
    pending_id
}

/// Install a `BEFORE INSERT` trigger on `memory_links` that raises
/// [`LINK_FAILURE_MARKER`] for a link whose target is `target_id` only, so no
/// other cell sharing the database is affected. Returns the trigger name.
async fn install_link_failure(pool: &sqlx::PgPool, target_id: &str) -> String {
    let name = format!("fail_link_8890_{}", suffix());
    let target = uuid::Uuid::parse_str(target_id).expect("seeded ids are uuids");
    sqlx::query(&format!(
        "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS $f$ \
         BEGIN IF NEW.target_id = '{target}' THEN RAISE EXCEPTION '{LINK_FAILURE_MARKER}'; \
         END IF; RETURN NEW; END $f$"
    ))
    .execute(pool)
    .await
    .expect("create link failure function");
    sqlx::query(&format!(
        "CREATE TRIGGER {name} BEFORE INSERT ON memory_links \
         FOR EACH ROW EXECUTE FUNCTION {name}()"
    ))
    .execute(pool)
    .await
    .expect("create link failure trigger");
    name
}

async fn drop_link_failure(pool: &sqlx::PgPool, name: &str) {
    let _ = sqlx::query(&format!("DROP TRIGGER IF EXISTS {name} ON memory_links"))
        .execute(pool)
        .await;
    let _ = sqlx::query(&format!("DROP FUNCTION IF EXISTS {name}()"))
        .execute(pool)
        .await;
}

async fn count_titled(pool: &sqlx::PgPool, namespace: &str, title: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM memories WHERE namespace = $1 AND title = $2")
        .bind(namespace)
        .bind(title)
        .fetch_one(pool)
        .await
        .expect("count titled rows")
}

async fn count_in_namespace(pool: &sqlx::PgPool, namespace: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM memories WHERE namespace = $1")
        .bind(namespace)
        .fetch_one(pool)
        .await
        .expect("count namespace rows")
}

async fn count_links_touching(pool: &sqlx::PgPool, id: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM memory_links WHERE source_id = $1 OR target_id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("count links")
}

/// Byte image of a row: content, title, version, updated_at and metadata.
async fn row_image(pool: &sqlx::PgPool, id: &str) -> (String, String, i64, String, String) {
    sqlx::query_as(
        "SELECT content, title, version::bigint, updated_at::text, metadata::text \
         FROM memories WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("row image")
}

async fn cleanup(pool: &sqlx::PgPool, pending_ids: &[&str], namespaces: &[&str]) {
    for pending in pending_ids {
        let _ = sqlx::query("DELETE FROM pending_actions WHERE id = $1")
            .bind(pending)
            .execute(pool)
            .await;
    }
    for ns in namespaces {
        let _ = sqlx::query(
            "DELETE FROM memory_links WHERE source_id IN (SELECT id FROM memories WHERE namespace = $1) \
             OR target_id IN (SELECT id FROM memories WHERE namespace = $1)",
        )
        .bind(ns)
        .execute(pool)
        .await;
        let _ = sqlx::query("DELETE FROM archived_memories WHERE namespace = $1")
            .bind(ns)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM memories WHERE namespace = $1")
            .bind(ns)
            .execute(pool)
            .await;
    }
}

fn assert_forced_link_failure(err: &StoreError) {
    match err {
        StoreError::BackendUnavailable {
            backend,
            detail,
            sqlstate,
        } => {
            assert_eq!(backend, "postgres", "backend of the forced failure");
            assert_eq!(
                sqlstate.as_deref(),
                Some(SQLSTATE_RAISE_EXCEPTION),
                "sqlstate of the forced failure"
            );
            assert!(
                detail.starts_with(LINK_INSERT_LABEL) && detail.contains(LINK_FAILURE_MARKER),
                "the failure must be the forced link insert, got: {detail}"
            );
        }
        other => panic!("expected the forced link-insert failure, got {other:?}"),
    }
}

/// #8890 row A — a fresh clone (no same-title row in the target namespace):
/// a failure of the link insert leaves NO clone and NO link behind.
#[tokio::test]
async fn pg_promote_link_failure_leaves_no_clone_8890() {
    let Some(pg) = live_pg().await else {
        eprintln!("skip: no AI_MEMORY_TEST_POSTGRES_URL");
        return;
    };
    let (store, pool) = (Arc::clone(&pg.store), pg.pool.clone());
    let parent_ns = format!("ns8890a{}", suffix());
    let child_ns = format!("{parent_ns}/team");
    let ctx = admin_ctx(REQUESTER);

    let child_id = uuid::Uuid::new_v4().to_string();
    store
        .store(
            &ctx,
            &memory(&child_id, &child_ns, SHARED_TITLE, CHILD_CONTENT),
        )
        .await
        .expect("seed child");
    let pending_id = queue_promote(&pool, &child_id, &child_ns, &parent_ns).await;
    let trigger = install_link_failure(&pool, &child_id).await;

    let result = store.execute_pending_action(&ctx, &pending_id).await;
    drop_link_failure(&pool, &trigger).await;

    let err = result.expect_err("the forced link failure must surface");
    assert_forced_link_failure(&err);
    let clones = count_titled(&pool, &parent_ns, SHARED_TITLE).await;
    let parent_rows = count_in_namespace(&pool, &parent_ns).await;
    let links = count_links_touching(&pool, &child_id).await;
    cleanup(&pool, &[&pending_id], &[&parent_ns, &child_ns]).await;

    assert_eq!(
        clones, NONE,
        "#8890: a failed link must roll the promote clone back (no row in the target namespace)"
    );
    assert_eq!(
        parent_rows, NONE,
        "#8890: the target namespace holds no row at all"
    );
    assert_eq!(links, NONE, "#8890: no derived_from link exists");
    drop(store);
    drop(pool);
    pg.cleanup().await;
}

/// #8890 row B — the target namespace already holds the title: a failure of
/// the link insert leaves that memory byte-identical (the clone upsert must
/// not commit an overwrite the caller is told failed).
#[tokio::test]
async fn pg_promote_link_failure_leaves_same_title_target_unchanged_8890() {
    let Some(pg) = live_pg().await else {
        eprintln!("skip: no AI_MEMORY_TEST_POSTGRES_URL");
        return;
    };
    let (store, pool) = (Arc::clone(&pg.store), pg.pool.clone());
    let parent_ns = format!("ns8890b{}", suffix());
    let child_ns = format!("{parent_ns}/team");
    let ctx = admin_ctx(REQUESTER);

    // Child first, then the target: the target is the NEWER row, so the
    // lineage guard (when enabled by another cell) admits the link and the
    // failure is the injected one.
    let child_id = uuid::Uuid::new_v4().to_string();
    store
        .store(
            &ctx,
            &memory(&child_id, &child_ns, SHARED_TITLE, CHILD_CONTENT),
        )
        .await
        .expect("seed child");
    let parent_id = uuid::Uuid::new_v4().to_string();
    store
        .store(
            &ctx,
            &memory(&parent_id, &parent_ns, SHARED_TITLE, PARENT_CONTENT),
        )
        .await
        .expect("seed same-title target");
    let before = row_image(&pool, &parent_id).await;
    let pending_id = queue_promote(&pool, &child_id, &child_ns, &parent_ns).await;
    let trigger = install_link_failure(&pool, &child_id).await;

    let result = store.execute_pending_action(&ctx, &pending_id).await;
    drop_link_failure(&pool, &trigger).await;

    let err = result.expect_err("the forced link failure must surface");
    assert_forced_link_failure(&err);
    let after = row_image(&pool, &parent_id).await;
    let titled = count_titled(&pool, &parent_ns, SHARED_TITLE).await;
    let links = count_links_touching(&pool, &child_id).await;
    cleanup(&pool, &[&pending_id], &[&parent_ns, &child_ns]).await;

    assert_eq!(
        after, before,
        "#8890: the same-title target must be byte-identical after a failed promote"
    );
    assert_eq!(
        after.0, PARENT_CONTENT,
        "#8890: the target keeps its own text"
    );
    assert_eq!(
        titled, ONE,
        "#8890: exactly the original target row holds the title"
    );
    assert_eq!(links, NONE, "#8890: no derived_from link exists");
}

/// #8890 row C — the exact p05 shape with no injection: P (target ns) and C
/// (child ns) share a title and C derived_from P exists. With the lineage DAG
/// on, the clone link P -> C is refused as a cycle; P must be byte-identical
/// and the only link is still C -> P.
#[tokio::test]
async fn pg_promote_refused_cycle_leaves_target_unchanged_p05_8890() {
    let Some(pg) = live_pg().await else {
        eprintln!("skip: no AI_MEMORY_TEST_POSTGRES_URL");
        return;
    };
    let (store, pool) = (Arc::clone(&pg.store), pg.pool.clone());
    let _lineage_guard = LineageDagGuard(ai_memory::config::lineage_dag_enabled());
    ai_memory::config::set_lineage_dag(true);
    let parent_ns = format!("ns8890c{}", suffix());
    let child_ns = format!("{parent_ns}/team");
    let ctx = admin_ctx(REQUESTER);

    let parent_id = uuid::Uuid::new_v4().to_string();
    store
        .store(
            &ctx,
            &memory(&parent_id, &parent_ns, SHARED_TITLE, PARENT_CONTENT),
        )
        .await
        .expect("seed parent");
    let child_id = uuid::Uuid::new_v4().to_string();
    store
        .store(
            &ctx,
            &memory(&child_id, &child_ns, SHARED_TITLE, CHILD_CONTENT),
        )
        .await
        .expect("seed child");
    store
        .link(
            &ctx,
            &MemoryLink {
                source_id: child_id.clone(),
                target_id: parent_id.clone(),
                relation: MemoryLinkRelation::DerivedFrom,
                created_at: chrono::Utc::now().to_rfc3339(),
                signature: None,
                observed_by: None,
                valid_from: None,
                valid_until: None,
                attest_level: None,
                source_cid: None,
                target_cid: None,
            },
        )
        .await
        .expect("seed C derived_from P");
    let before = row_image(&pool, &parent_id).await;
    let pending_id = queue_promote(&pool, &child_id, &child_ns, &parent_ns).await;

    let result = store.execute_pending_action(&ctx, &pending_id).await;

    let after = row_image(&pool, &parent_id).await;
    let titled = count_titled(&pool, &parent_ns, SHARED_TITLE).await;
    let links = count_links_touching(&pool, &child_id).await;
    cleanup(&pool, &[&pending_id], &[&parent_ns, &child_ns]).await;

    match result {
        Err(StoreError::LinkRefused { detail }) => assert!(
            detail.contains(&parent_id) && detail.contains(&child_id),
            "the refusal names the clone link endpoints, got: {detail}"
        ),
        other => panic!("expected the lineage cycle refusal, got {other:?}"),
    }
    assert_eq!(
        after, before,
        "#8890 p05: the same-title target must be byte-identical after a refused promote"
    );
    assert_eq!(
        titled, ONE,
        "#8890 p05: exactly the original target row holds the title"
    );
    assert_eq!(
        links, ONE,
        "#8890 p05: the only link is still C derived_from P"
    );
}

/// Which update funnel a #4034 cell drives.
#[derive(Clone, Copy, Debug)]
enum Funnel {
    TraitUpdate,
    ExpectedVersionNone,
}

async fn wait_blocked_behind(pool: &sqlx::PgPool, holder_pid: i32, n: i64) {
    let end = pg_barrier::deadline();
    loop {
        let blocked: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
        )
        .bind(holder_pid)
        .fetch_one(pool)
        .await
        .expect("barrier probe");
        if blocked >= n {
            return;
        }
        assert!(
            tokio::time::Instant::now() < end,
            "barrier not reached: {blocked}/{n} blocked"
        );
        tokio::task::yield_now().await;
    }
}

/// #4034 — a content write committed while the funnel waits on the row lock
/// is the pre-image the funnel archives; the funnel's own content is live.
async fn concurrent_content_write_is_archived(funnel: Funnel) {
    let Some(pg) = live_pg().await else {
        eprintln!("skip: no AI_MEMORY_TEST_POSTGRES_URL");
        return;
    };
    let store = Arc::clone(&pg.store);
    let pool = pg.pool.clone();
    let ns = format!("ns4034{}", suffix());
    let ctx = admin_ctx(LOCK_AGENT);
    let id = uuid::Uuid::new_v4().to_string();
    store
        .store(&ctx, &memory(&id, &ns, "lock row 4034", LOCK_SEED_CONTENT))
        .await
        .expect("seed lock row");

    let mut holder = pool.begin().await.expect("begin holder");
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await
        .expect("holder pid");
    sqlx::query("UPDATE memories SET content = $2 WHERE id = $1")
        .bind(&id)
        .bind(LOCK_CONCURRENT_CONTENT)
        .execute(&mut *holder)
        .await
        .expect("holder writes content B");

    let patch = UpdatePatch {
        content: Some(LOCK_PATCH_CONTENT.to_string()),
        ..UpdatePatch::default()
    };
    let task = {
        let store = Arc::clone(&store);
        let ctx = ctx.clone();
        let id = id.clone();
        tokio::spawn(async move {
            match funnel {
                Funnel::TraitUpdate => store.update(&ctx, &id, patch).await,
                Funnel::ExpectedVersionNone => store
                    .update_with_expected_version(&ctx, &id, patch, None)
                    .await
                    .map(|_| ()),
            }
        })
    };
    wait_blocked_behind(&pool, holder_pid, ONE_WAITER).await;
    holder.commit().await.expect("holder commits content B");
    let outcome = task.await.expect("funnel task joins");

    let live: String = sqlx::query_scalar("SELECT content FROM memories WHERE id = $1")
        .bind(&id)
        .fetch_one(&pool)
        .await
        .expect("live content");
    let archived: Vec<(String, String)> =
        sqlx::query_as("SELECT content, archive_reason FROM archived_memories WHERE id = $1")
            .bind(&id)
            .fetch_all(&pool)
            .await
            .expect("archived rows");
    cleanup(&pool, &[], &[&ns]).await;

    outcome.unwrap_or_else(|e| panic!("{funnel:?} must succeed, got {e:?}"));
    assert_eq!(
        live, LOCK_PATCH_CONTENT,
        "{funnel:?}: the funnel's content is live"
    );
    assert_eq!(
        archived,
        vec![(
            LOCK_CONCURRENT_CONTENT.to_string(),
            ARCHIVE_REASON_IN_PLACE_EDIT.to_string()
        )],
        "#4034 {funnel:?}: the concurrently committed content must be the archived pre-image"
    );
}

#[tokio::test]
async fn pg_trait_update_archives_concurrent_content_4034() {
    concurrent_content_write_is_archived(Funnel::TraitUpdate).await;
}

#[tokio::test]
async fn pg_expected_version_none_archives_concurrent_content_4034() {
    concurrent_content_write_is_archived(Funnel::ExpectedVersionNone).await;
}

// ---------------------------------------------------------------------------
// #8890 sibling — `entity_register` writes the entity row through the store
// funnel and then its alias rows. Both must commit together or not at all.
// ---------------------------------------------------------------------------

/// Marker raised by the alias-insert trigger the entity row is tested with.
const ALIAS_FAILURE_MARKER: &str = "forced alias failure 8890";
/// `to_store_err` label of the alias insert in `entity_register`.
const ALIAS_INSERT_LABEL: &str = "entity_register populate entity_aliases";
/// Canonical name (prefix) of the registered entity.
const ENTITY_NAME: &str = "entity 8890";
/// The alias that inserts cleanly before the failing one.
const GOOD_ALIAS: &str = "alias good 8890";
/// The alias whose insert the trigger refuses.
const FAILING_ALIAS: &str = "alias failing 8890";

async fn install_alias_failure(pool: &sqlx::PgPool, alias: &str) -> String {
    let name = format!("fail_alias_8890_{}", suffix());
    sqlx::query(&format!(
        "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS $f$ \
         BEGIN IF NEW.alias = '{alias}' THEN RAISE EXCEPTION '{ALIAS_FAILURE_MARKER}'; \
         END IF; RETURN NEW; END $f$"
    ))
    .execute(pool)
    .await
    .expect("create alias failure function");
    sqlx::query(&format!(
        "CREATE TRIGGER {name} BEFORE INSERT ON entity_aliases \
         FOR EACH ROW EXECUTE FUNCTION {name}()"
    ))
    .execute(pool)
    .await
    .expect("create alias failure trigger");
    name
}

async fn drop_alias_failure(pool: &sqlx::PgPool, name: &str) {
    let _ = sqlx::query(&format!("DROP TRIGGER IF EXISTS {name} ON entity_aliases"))
        .execute(pool)
        .await;
    let _ = sqlx::query(&format!("DROP FUNCTION IF EXISTS {name}()"))
        .execute(pool)
        .await;
}

async fn count_aliases(pool: &sqlx::PgPool, aliases: &[&str]) -> i64 {
    let owned: Vec<String> = aliases.iter().map(|a| (*a).to_string()).collect();
    sqlx::query_scalar("SELECT COUNT(*) FROM entity_aliases WHERE alias = ANY($1)")
        .bind(&owned)
        .fetch_one(pool)
        .await
        .expect("count aliases")
}

#[tokio::test]
async fn pg_entity_register_alias_failure_leaves_no_entity_8890() {
    let Some(pg) = live_pg().await else {
        return;
    };
    let (store, pool) = (Arc::clone(&pg.store), pg.pool.clone());
    let sfx = suffix();
    let ns = format!("entity-8890-{sfx}");
    let canonical = format!("{ENTITY_NAME} {sfx}");
    let good = format!("{GOOD_ALIAS} {sfx}");
    let failing = format!("{FAILING_ALIAS} {sfx}");
    let trigger = install_alias_failure(&pool, &failing).await;

    let result = store
        .entity_register(
            &admin_ctx(AUTHOR),
            &canonical,
            &ns,
            &[good.clone(), failing.clone()],
            &serde_json::json!({}),
            Some(AUTHOR),
        )
        .await;
    drop_alias_failure(&pool, &trigger).await;

    match result {
        Err(StoreError::BackendUnavailable {
            backend,
            detail,
            sqlstate,
        }) => {
            assert_eq!(backend, "postgres", "backend of the forced failure");
            assert_eq!(
                sqlstate.as_deref(),
                Some(SQLSTATE_RAISE_EXCEPTION),
                "sqlstate of the forced failure"
            );
            assert!(
                detail.starts_with(ALIAS_INSERT_LABEL) && detail.contains(ALIAS_FAILURE_MARKER),
                "the failure must be the forced alias insert, got: {detail}"
            );
        }
        other => panic!("expected the forced alias-insert failure, got {other:?}"),
    }
    let entity_rows = count_in_namespace(&pool, &ns).await;
    let alias_rows = count_aliases(&pool, &[&canonical, &good, &failing]).await;
    cleanup(&pool, &[], &[&ns]).await;
    let _ = sqlx::query("DELETE FROM entity_aliases WHERE alias = ANY($1)")
        .bind(vec![canonical, good, failing])
        .execute(&pool)
        .await;
    assert_eq!(
        entity_rows, NONE,
        "#8890: a failed alias insert must roll the entity row back"
    );
    assert_eq!(
        alias_rows, NONE,
        "#8890: a failed alias insert must roll the earlier alias rows back"
    );
    drop(store);
    drop(pool);
    pg.cleanup().await;
}

/// #8890 L1 — with `lineage_dag_enabled()` ON, `pg_promote_to_namespace`
/// reads both endpoint CIDs (including the newly-inserted clone's CID) on the
/// SAME transaction inside `link_internal_in_tx` and stamps non-NULL
/// `source_cid` + `target_cid` on the `derived_from` link.
#[tokio::test]
async fn pg_promote_lineage_dag_enabled_stamps_tx_cids_8890() {
    let Some(pg) = live_pg().await else {
        eprintln!("skip: no AI_MEMORY_TEST_POSTGRES_URL");
        return;
    };
    let (store, pool) = (Arc::clone(&pg.store), pg.pool.clone());
    let _lineage_guard = LineageDagGuard(ai_memory::config::lineage_dag_enabled());
    ai_memory::config::set_lineage_dag(true);
    let parent_ns = format!("ns8890dag{}", suffix());
    let child_ns = format!("{parent_ns}/team");
    let ctx = admin_ctx(REQUESTER);

    let child_id = uuid::Uuid::new_v4().to_string();
    store
        .store(
            &ctx,
            &memory(&child_id, &child_ns, SHARED_TITLE, CHILD_CONTENT),
        )
        .await
        .expect("seed child");
    let pending_id = queue_promote(&pool, &child_id, &child_ns, &parent_ns).await;

    store
        .execute_pending_action(&ctx, &pending_id)
        .await
        .expect("#8890 L1: promote with lineage_dag_enabled must succeed");

    let (source_cid, target_cid): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT source_cid, target_cid FROM memory_links \
         WHERE target_id = $1 AND relation = 'derived_from'",
    )
    .bind(&child_id)
    .fetch_one(&pool)
    .await
    .expect("read derived_from link cids");

    assert!(
        source_cid.as_deref().is_some_and(|s| !s.is_empty()),
        "#8890 L1: link_internal_in_tx must see the newly-written clone's cid on the same tx"
    );
    assert!(
        target_cid.as_deref().is_some_and(|s| !s.is_empty()),
        "#8890 L1: link_internal_in_tx must stamp the child's target_cid on the same tx"
    );
    drop(store);
    drop(pool);
    pg.cleanup().await;
}

/// #8890 L2 — cancelling a `pg_promote_to_namespace` future while it is
/// parked on `memory_links` (after `pg_store_in_tx` has already inserted the
/// clone inside the open tx) rolls the clone back completely.
#[tokio::test]
async fn pg_promote_cancelled_future_rolls_back_clone_8890() {
    let Some(pg) = live_pg().await else {
        eprintln!("skip: no AI_MEMORY_TEST_POSTGRES_URL");
        return;
    };
    let (store, pool) = (Arc::clone(&pg.store), pg.pool.clone());
    let parent_ns = format!("ns8890cancel{}", suffix());
    let child_ns = format!("{parent_ns}/team");
    let ctx = admin_ctx(REQUESTER);

    let child_id = uuid::Uuid::new_v4().to_string();
    store
        .store(
            &ctx,
            &memory(&child_id, &child_ns, SHARED_TITLE, CHILD_CONTENT),
        )
        .await
        .expect("seed child");
    let pending_id = queue_promote(&pool, &child_id, &child_ns, &parent_ns).await;

    let mut blocker = pool.begin().await.expect("begin blocker tx");
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .expect("blocker pid");
    sqlx::query("LOCK TABLE memory_links IN EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .expect("lock memory_links");

    let store_for_task = Arc::clone(&store);
    let ctx_for_task = ctx.clone();
    let pending_for_task = pending_id.clone();
    let handle = tokio::spawn(async move {
        store_for_task
            .execute_pending_action(&ctx_for_task, &pending_for_task)
            .await
    });

    wait_blocked_behind(&pool, holder_pid, ONE_WAITER).await;
    handle.abort();
    let _ = handle.await;
    blocker.commit().await.expect("release blocker lock");

    let clones = count_in_namespace(&pool, &parent_ns).await;
    let links = count_links_touching(&pool, &child_id).await;
    assert_eq!(
        clones, NONE,
        "#8890 L2: cancelling promote mid-tx must roll back the clone row"
    );
    assert_eq!(
        links, NONE,
        "#8890 L2: cancelling promote mid-tx must leave no link"
    );
    drop(store);
    drop(pool);
    pg.cleanup().await;
}

/// #8890 L2 — cancelling an `entity_register` future while it is parked on
/// `entity_aliases` (after `pg_store_in_tx` has already inserted the entity
/// memory inside the open tx) rolls the entity row back completely.
#[tokio::test]
async fn pg_entity_register_cancelled_future_rolls_back_entity_8890() {
    let Some(pg) = live_pg().await else {
        eprintln!("skip: no AI_MEMORY_TEST_POSTGRES_URL");
        return;
    };
    let (store, pool) = (Arc::clone(&pg.store), pg.pool.clone());
    let sfx = suffix();
    let ns = format!("entity-cancel-8890-{sfx}");
    let canonical = format!("{ENTITY_NAME} cancel {sfx}");
    let good = format!("{GOOD_ALIAS} cancel {sfx}");

    let mut blocker = pool.begin().await.expect("begin blocker tx");
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .expect("blocker pid");
    sqlx::query("LOCK TABLE entity_aliases IN EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .expect("lock entity_aliases");

    let store_for_task = Arc::clone(&store);
    let canonical_for_task = canonical.clone();
    let ns_for_task = ns.clone();
    let good_for_task = good.clone();
    let handle = tokio::spawn(async move {
        store_for_task
            .entity_register(
                &admin_ctx(AUTHOR),
                &canonical_for_task,
                &ns_for_task,
                &[good_for_task],
                &serde_json::json!({}),
                Some(AUTHOR),
            )
            .await
    });

    wait_blocked_behind(&pool, holder_pid, ONE_WAITER).await;
    handle.abort();
    let _ = handle.await;
    blocker.commit().await.expect("release blocker lock");

    let entity_rows = count_in_namespace(&pool, &ns).await;
    let alias_rows = count_aliases(&pool, &[&canonical, &good]).await;
    assert_eq!(
        entity_rows, NONE,
        "#8890 L2: cancelling entity_register mid-tx must roll back the entity row"
    );
    assert_eq!(
        alias_rows, NONE,
        "#8890 L2: cancelling entity_register mid-tx must leave no alias rows"
    );
    drop(store);
    drop(pool);
    pg.cleanup().await;
}
