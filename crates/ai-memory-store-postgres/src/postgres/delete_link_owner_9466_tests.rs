// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9466 — postgres half of the `delete_link` owner-read cells, over the
//! table shared with sqlite (`crate::store::delete_link_owner_9466`). Gated
//! on `AI_MEMORY_TEST_POSTGRES_URL`; run through the CI v2 per-binary
//! isolation wrapper so each run gets its own minted database.

use super::PostgresStore;
use ai_memory_sal::MemoryStoreCore;
use ai_memory_sal::delete_link_owner_9466::{
    ALICE, BOB, CASES, Caller, ENDPOINT_METADATA_SET, Endpoint, MALLORY, READ_FAULT_TABLE,
    SEED_OWNER, SET_ENDPOINT_METADATA, arm_read_fault, edge, judge, seed_memory,
};
use ai_memory_sal::{
    CallerContext, DELETE_LINK_SOURCE_LOOKUP, DELETE_LINK_TARGET_LOOKUP, StoreError,
};

/// `undefined_table` — the SQLSTATE a read of [`READ_FAULT_TABLE`] fails with.
const PG_SQLSTATE_UNDEFINED_TABLE: &str = "42P01";

/// The env var that names the base Postgres URL.
const PG_URL_ENV: &str = "AI_MEMORY_TEST_POSTGRES_URL";

fn with_database(url: &str, db: &str) -> String {
    let (base, query) = url.split_once('?').map_or((url, ""), |(b, q)| (b, q));
    let trimmed = base.trim_end_matches('/');
    let cut = trimmed.rfind('/').expect("postgres url has a path segment");
    let mut out = format!("{}/{db}", &trimmed[..cut]);
    if !query.is_empty() {
        out.push('?');
        out.push_str(query);
    }
    out
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

struct OwnedScratchDb {
    admin_url: String,
    db_name: String,
}

impl OwnedScratchDb {
    async fn create(base_url: &str) -> Self {
        let admin_url = with_database(base_url, "postgres");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let db_name = format!("ai_memory_9466_{}_{}", std::process::id(), &suffix[..8]);
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&admin_url)
            .await
            .expect("connect postgres admin db");
        sqlx::query(&format!("CREATE DATABASE {}", quote_ident(&db_name)))
            .execute(&pool)
            .await
            .expect("create scratch db");
        pool.close().await;

        let scratch_url = with_database(base_url, &db_name);
        let ext_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&scratch_url)
            .await
            .expect("connect scratch db for extensions");
        sqlx::query("CREATE EXTENSION IF NOT EXISTS age")
            .execute(&ext_pool)
            .await
            .expect("create extension age");
        sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
            .execute(&ext_pool)
            .await
            .expect("create extension vector");
        ext_pool.close().await;

        Self { admin_url, db_name }
    }

    fn url(&self) -> String {
        with_database(&self.admin_url, &self.db_name)
    }
}

impl Drop for OwnedScratchDb {
    fn drop(&mut self) {
        let admin_url = self.admin_url.clone();
        let db_name = self.db_name.clone();
        let _ = std::thread::Builder::new()
            .name("drop-9466-scratch-db".to_string())
            .spawn(move || {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    rt.block_on(async {
                        if let Ok(pool) = sqlx::postgres::PgPoolOptions::new()
                            .max_connections(1)
                            .connect(&admin_url)
                            .await
                        {
                            let _ = sqlx::query(
                                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                                 WHERE datname = $1 AND pid <> pg_backend_pid()",
                            )
                            .bind(&db_name)
                            .execute(&pool)
                            .await;
                            let _ = sqlx::query(&format!(
                                "DROP DATABASE IF EXISTS {}",
                                quote_ident(&db_name)
                            ))
                            .execute(&pool)
                            .await;
                            pool.close().await;
                        }
                    });
                }
            })
            .and_then(|h| {
                let _ = h.join();
                Ok(())
            });
    }
}

/// Isolated per-test Postgres store; `store` drops BEFORE `_db` (declaration order).
struct IsolatedPg {
    store: PostgresStore,
    _db: OwnedScratchDb,
}

impl std::ops::Deref for IsolatedPg {
    type Target = PostgresStore;

    fn deref(&self) -> &Self::Target {
        &self.store
    }
}

/// Mint an isolated scratch database for `test`, failing closed under `CI` or
/// `AI_MEMORY_TEST_PG_ISOLATE` when `AI_MEMORY_TEST_POSTGRES_URL` is absent.
async fn pg_store_9466(test: &str) -> Option<IsolatedPg> {
    let url = match std::env::var(PG_URL_ENV) {
        Ok(v) if !v.trim().is_empty() => v,
        _ => {
            let required = std::env::var("AI_MEMORY_TEST_PG_ISOLATE")
                .ok()
                .is_some_and(|v| !v.is_empty() && v != "0")
                || std::env::var("TIER").ok().as_deref() == Some("enterprise-fed");
            assert!(
                !required,
                "{test}: {PG_URL_ENV} must be set when TIER=enterprise-fed or AI_MEMORY_TEST_PG_ISOLATE is active"
            );
            eprintln!("SKIP {test}: {PG_URL_ENV} unset");
            return None;
        }
    };
    let db = OwnedScratchDb::create(&url).await;
    let store = PostgresStore::connect(&db.url()).await.expect("connect");
    Some(IsolatedPg { store, _db: db })
}

async fn set_metadata(store: &PostgresStore, id: &str, state: Endpoint) {
    let metadata = state.metadata_text().expect("present endpoint");
    let updated = sqlx::query("UPDATE memories SET metadata = $1::jsonb WHERE id = $2")
        .bind(metadata)
        .bind(id)
        .execute(&store.pool)
        .await
        .expect(SET_ENDPOINT_METADATA)
        .rows_affected();
    assert_eq!(updated, 1, "{ENDPOINT_METADATA_SET}");
}

/// Seed both endpoints and the edge between them. With both rows present the
/// edge is linked while the seed owner still owns both; with an endpoint
/// absent (a fresh id with no row) it is an ORPHAN edge, inserted with the
/// foreign keys off (`session_replication_role = replica` on one pooled
/// connection, reset before the connection returns): both `memory_links`
/// keys are `ON DELETE CASCADE`, so it cannot arise with the keys on.
async fn seed_pair(store: &PostgresStore, source: Endpoint, target: Endpoint) -> (String, String) {
    let seed = CallerContext::for_agent(SEED_OWNER);
    let mut ids = Vec::with_capacity(2);
    for (state, title) in [(source, "source"), (target, "target")] {
        let id = if state.metadata_text().is_some() {
            store
                .store(&seed, &seed_memory(title))
                .await
                .expect("seed endpoint")
        } else {
            uuid::Uuid::new_v4().to_string()
        };
        ids.push(id);
    }
    let target_id = ids.pop().expect("target id");
    let source_id = ids.pop().expect("source id");
    let both = source.metadata_text().is_some() && target.metadata_text().is_some();
    if both {
        store
            .link(&seed, &edge(&source_id, &target_id))
            .await
            .expect("seed edge");
    } else {
        let mut conn = store.pool.acquire().await.expect("acquire");
        sqlx::query("SET session_replication_role = replica")
            .execute(&mut *conn)
            .await
            .expect("foreign keys off");
        let inserted = sqlx::query(
            "INSERT INTO memory_links (source_id, target_id, relation) \
             VALUES ($1, $2, 'related_to')",
        )
        .bind(&source_id)
        .bind(&target_id)
        .execute(&mut *conn)
        .await;
        sqlx::query("RESET session_replication_role")
            .execute(&mut *conn)
            .await
            .expect("foreign keys on");
        assert_eq!(
            inserted.expect("seed orphan edge").rows_affected(),
            1,
            "orphan edge must be seeded"
        );
    }
    for (id, state) in [(&source_id, source), (&target_id, target)] {
        if state.metadata_text().is_some() {
            set_metadata(store, id, state).await;
        }
    }
    (source_id, target_id)
}

async fn edge_count(store: &PostgresStore, source_id: &str, target_id: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM memory_links WHERE source_id = $1 AND target_id = $2")
        .bind(source_id)
        .bind(target_id)
        .fetch_one(&store.pool)
        .await
        .expect("count edges")
}

/// Every row of the shared table a `jsonb` column can hold: the answer, the
/// exact refusal text, and the edge still present after every refusal.
#[tokio::test]
async fn delete_link_owner_table_pg_9466() {
    let Some(store) = pg_store_9466("delete_link_owner_table_pg_9466").await else {
        return;
    };
    let mut failures = Vec::new();
    let mut ran = 0_usize;
    for case in CASES {
        if case.source.sqlite_only() || case.target.sqlite_only() {
            continue;
        }
        ran += 1;
        let (source_id, target_id) = seed_pair(&store, case.source, case.target).await;
        let got = store
            .delete_link(&case.caller.ctx(), &source_id, &target_id)
            .await;
        let left = edge_count(&store, &source_id, &target_id).await;
        if let Err(mismatch) = judge(case, &got, left) {
            failures.push(mismatch.to_string());
        }
    }
    assert!(ran > 0, "the shared table must have postgres rows");
    assert!(
        failures.is_empty(),
        "postgres delete_link owner table: {} of {ran} case(s) wrong:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// A failed owner read is the store error, verbatim (with its SQLSTATE), and
/// removes nothing — for a caller a defaulted owner would admit.
#[tokio::test]
async fn delete_link_owner_read_error_pg_9466() {
    let Some(store) = pg_store_9466("delete_link_owner_read_error_pg_9466").await else {
        return;
    };
    let callers = [
        (Endpoint::Stamped(ALICE), Caller::Agent(ALICE)),
        (Endpoint::Unstamped, Caller::Agent(MALLORY)),
    ];
    for (state, caller) in callers {
        for (fault_source, what) in [
            (true, DELETE_LINK_SOURCE_LOOKUP),
            (false, DELETE_LINK_TARGET_LOOKUP),
        ] {
            let (source_id, target_id) = seed_pair(&store, state, state).await;
            arm_read_fault(if fault_source { &source_id } else { &target_id });
            let got = store
                .delete_link(&caller.ctx(), &source_id, &target_id)
                .await;
            let expected = format!(
                "backend unavailable: postgres: {what}: error returned from database: \
                 relation \"{READ_FAULT_TABLE}\" does not exist"
            );
            match &got {
                Err(e @ StoreError::BackendUnavailable { sqlstate, .. }) => {
                    assert_eq!(
                        e.to_string(),
                        expected,
                        "{state:?} / {caller:?}: a failed {what} must be the store error"
                    );
                    assert_eq!(
                        sqlstate.as_deref(),
                        Some(PG_SQLSTATE_UNDEFINED_TABLE),
                        "{state:?} / {caller:?}: the SQLSTATE must survive"
                    );
                }
                other => panic!(
                    "{state:?} / {caller:?}: a failed {what} must be BackendUnavailable \
                     `{expected}`, got {other:?}"
                ),
            }
            let left = edge_count(&store, &source_id, &target_id).await;
            assert_eq!(
                left, 1,
                "{state:?} / {caller:?}: a failed {what} must remove nothing"
            );
        }
    }
}

/// Bound on waiting for `delete_link` to queue behind the other session's
/// row lock; it queues within milliseconds when the owner read locks.
const LOCK_WAIT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);
/// How often the waiter re-checks `pg_blocking_pids`.
const LOCK_WAIT_POLL: std::time::Duration = std::time::Duration::from_millis(20);
/// Bound on `delete_link` finishing once the other session commits.
const DELETE_AFTER_COMMIT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// `true` once some session is blocked behind backend `pid`, `false` when
/// [`LOCK_WAIT_DEADLINE`] passes first.
async fn someone_waits_on(store: &PostgresStore, pid: i32) -> bool {
    let deadline = tokio::time::Instant::now() + LOCK_WAIT_DEADLINE;
    loop {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
             WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid)))",
        )
        .bind(pid)
        .fetch_one(&store.pool)
        .await
        .expect("read pg_blocking_pids");
        if waiting {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(LOCK_WAIT_POLL).await;
    }
}

/// #9466 (E-6) — the owner reads of `PostgresStore::delete_link` are
/// `FOR SHARE` inside the DELETE's transaction. Class: a read that feeds an
/// owner decision and the write it guards are one atomic unit. A second
/// session holds an uncommitted owner change on one endpoint; `delete_link`
/// must queue behind it (observed through `pg_blocking_pids`), then decide
/// on the committed new owner: the former owner is refused and the edge is
/// kept.
#[tokio::test]
async fn delete_link_owner_read_waits_for_owner_change_pg_9466() {
    let Some(store) = pg_store_9466("delete_link_owner_read_waits_for_owner_change_pg_9466").await
    else {
        return;
    };
    // (re-stamped endpoint, the caller who owns it before the change)
    for (restamp_source, caller) in [(true, ALICE), (false, BOB)] {
        let (source_id, target_id) =
            seed_pair(&store, Endpoint::Stamped(ALICE), Endpoint::Stamped(BOB)).await;
        let endpoint_id = if restamp_source {
            &source_id
        } else {
            &target_id
        };
        let mut other = store.pool.begin().await.expect("second session");
        let other_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *other)
            .await
            .expect("second session pid");
        let changed = sqlx::query(
            "UPDATE memories SET metadata = jsonb_set(metadata, '{agent_id}', to_jsonb($1::text)) \
             WHERE id = $2",
        )
        .bind(MALLORY)
        .bind(endpoint_id)
        .execute(&mut *other)
        .await
        .expect("second session owner change")
        .rows_affected();
        assert_eq!(changed, 1, "the second session holds the owner change");

        let ctx = CallerContext::for_agent(caller);
        let delete = store.delete_link(&ctx, &source_id, &target_id);
        let observe = async {
            let queued = someone_waits_on(&store, other_pid).await;
            other.commit().await.expect("second session commit");
            queued
        };
        let (got, queued) = tokio::join!(
            async {
                tokio::time::timeout(DELETE_AFTER_COMMIT_DEADLINE + LOCK_WAIT_DEADLINE, delete)
                    .await
                    .map(|r| r.map_err(|e| e.to_string()))
            },
            observe
        );
        let left = edge_count(&store, &source_id, &target_id).await;
        assert!(
            queued,
            "restamp source={restamp_source}: delete_link must queue behind the uncommitted \
             owner change, not decide on the old owner (delete: {got:?})"
        );
        assert_eq!(
            got,
            Ok(Ok(false)),
            "restamp source={restamp_source}: the former owner is refused after the change"
        );
        assert_eq!(left, 1, "restamp source={restamp_source}: the edge is kept");
    }
}
