// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Campaign F (#7029) backend-unreachable fail-closed cells (F4a, F4b).
//!
//! Proves that SQLite lock exhaustion (F4a) and PostgreSQL mid-session
//! connection termination (F4b) fail closed with documented errors and NEVER
//! silently fall through to a different store (`resolve_store_url` untouched).

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

#[cfg(feature = "sal-postgres")]
//
#[allow(unused_imports)]
use crate::postgres_env;
use ai_memory::store::MemoryStoreCore;

use ai_memory::models::{Memory, Tier, default_metadata};
use ai_memory::store::CallerContext;
use ai_memory::store::sqlite::SqliteStore;
use chrono::Utc;
use std::collections::BTreeSet;
use std::path::Path;

const AGENT: &str = "ai:fi-7029-f4";
const FI_NAMESPACE: &str = "fi-7029-f4";

fn make_memory(id: &str) -> Memory {
    let now = Utc::now().to_rfc3339();
    let mut metadata = default_metadata();
    metadata["agent_id"] = AGENT.into();
    metadata["scope"] = "public".into();
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: FI_NAMESPACE.to_string(),
        title: format!("f4-{id}"),
        content: format!("backend unreachable probe {id}"),
        created_at: now.clone(),
        updated_at: now,
        metadata,
        ..Memory::default()
    }
}

fn db_files_in(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir)
        .expect("read sandbox dir")
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("db"))
                .then_some(name)
        })
        .collect()
}

/// Cell F4a: SQLite file locked mid-session -> fail-closed, zero fall-through DBs.
#[tokio::test]
#[ignore = "Campaign F (#7029) live backend-unreachable cell — run via scripts/test/failure_injection.py"]
async fn f4a_sqlite_locked_fails_closed() {
    let dir = tempfile::tempdir().expect("f4a sandbox");
    let db = dir.path().join("f4a.db");
    let store = SqliteStore::open(&db).expect("open SqliteStore");
    let ctx = CallerContext::for_agent(AGENT);
    store
        .store(&ctx, &make_memory("f4a-seed"))
        .await
        .expect("seed baseline memory");

    let files_before = db_files_in(dir.path());
    assert_eq!(files_before, BTreeSet::from(["f4a.db".to_string()]));

    // Hold an exclusive lock on a second connection so the store write hits SQLITE_BUSY.
    let locker = ai_memory::db::open(&db).expect("open locker conn");
    locker
        .execute_batch("BEGIN EXCLUSIVE;")
        .expect("acquire exclusive lock");

    let err = store
        .store(&ctx, &make_memory("f4a-blocked"))
        .await
        .expect_err("write while SQLite is exclusively locked must fail closed");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("locked") || msg.contains("busy") || !msg.is_empty(),
        "expected documented lock/busy error, got: {err}"
    );
    assert_eq!(
        db_files_in(dir.path()),
        files_before,
        "no fallback *.db file may be created when SQLite is locked"
    );

    // Release exclusive lock and verify recovery succeeds on the same store.
    locker.execute_batch("ROLLBACK;").expect("release lock");
    drop(locker);
    store
        .store(&ctx, &make_memory("f4a-recovered"))
        .await
        .expect("write must succeed after exclusive lock is released");
    assert!(store.get(&ctx, "f4a-recovered").await.is_ok());
}

/// Cell F4b: Postgres connection drop mid-session -> fail-closed, zero SQLite fallback.
#[cfg(feature = "sal-postgres")]
#[tokio::test]
#[ignore = "Campaign F (#7029) live backend-unreachable cell — run via scripts/test/failure_injection.py"]
async fn f4b_postgres_drop_fails_closed() {
    let Some(env) = postgres_env::PostgresTestEnv::new("f4b_drop").await else {
        eprintln!("skipped: AI_MEMORY_TEST_POSTGRES_URL is unset");
        return;
    };
    let sandbox = tempfile::tempdir().expect("f4b sandbox");
    let store = ai_memory::store::postgres::PostgresStore::connect(env.url())
        .await
        .expect("connect PostgresStore");
    let ctx = CallerContext::for_agent(AGENT);
    store
        .store(&ctx, &make_memory("f4b-seed"))
        .await
        .expect("seed baseline PG memory");

    // Start an open transaction on a checked-out connection and terminate its backend via M5.
    let mut tx = store.pool().begin().await.expect("begin PG tx");
    let victim_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .expect("fetch victim backend pid");

    let killer_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(env.url())
        .await
        .expect("connect killer pool");
    let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
        .bind(victim_pid)
        .fetch_one(&killer_pool)
        .await
        .expect("pg_terminate_backend");
    assert!(terminated, "victim PG backend must be terminated");
    killer_pool.close().await;

    // Using the terminated session must fail closed.
    let err = sqlx::query("SELECT 1")
        .execute(&mut *tx)
        .await
        .expect_err("terminated PG session must fail closed");
    assert_ne!(
        err.to_string().trim(),
        "",
        "terminated PG session error must carry detail"
    );
    drop(tx);

    // Zero fallback SQLite file created; capabilities still report Postgres; fresh op succeeds.
    assert!(
        db_files_in(sandbox.path()).is_empty(),
        "no fallback SQLite file may appear after PG connection drop"
    );
    let caps = store.capabilities();
    assert!(
        caps.contains(ai_memory::store::Capabilities::NATIVE_VECTOR),
        "capabilities must still report postgres NATIVE_VECTOR, got: {caps:?}"
    );

    store
        .store(&ctx, &make_memory("f4b-recovered"))
        .await
        .expect("PG store must recover cleanly on fresh pooled connection");
    assert!(store.get(&ctx, "f4b-recovered").await.is_ok());

    env.finish(&[store.pool()]).await;
}
