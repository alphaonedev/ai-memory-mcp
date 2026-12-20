// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Campaign F (#7029) ENOSPC cells (F1a, F1b, F1c, F1d).
//!
//! Driven by `scripts/test/failure_injection.py` with a real ext4 loop-file
//! quota mount (`AI_MEMORY_TEST_QUOTA_DIR`) and a PostgreSQL quota tablespace
//! (`AI_MEMORY_TEST_PG_QUOTA_TABLESPACE`, H4). Zero `/tmp` or `tmpfs`.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

#[cfg(feature = "sal-postgres")]
//
#[allow(unused_imports)]
use crate::postgres_env;
use ai_memory::store::MemoryStoreCore;

use ai_memory::models::{Memory, Tier, default_metadata};
use ai_memory::storage::sqlite_integrity::{self, Soundness};
use ai_memory::store::CallerContext;
use ai_memory::store::sqlite::SqliteStore;
use chrono::Utc;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};

const ENV_QUOTA_DIR: &str = "AI_MEMORY_TEST_QUOTA_DIR";
const AGENT: &str = "ai:fi-7029-enospc";
const FI_NAMESPACE: &str = "fi-7029-enospc";

fn make_memory(id: &str, words: usize) -> Memory {
    let now = Utc::now().to_rfc3339();
    let mut metadata = default_metadata();
    metadata["agent_id"] = AGENT.into();
    metadata["scope"] = "public".into();
    let mut content = format!("enospc probe {id}");
    for i in 0..words {
        let _ = write!(content, " {id}w{i:04x}");
    }
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: FI_NAMESPACE.to_string(),
        title: format!("enospc {id}"),
        content,
        created_at: now.clone(),
        updated_at: now,
        metadata,
        ..Memory::default()
    }
}

struct DbCleanupGuard(PathBuf);

impl Drop for DbCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let _ = fs::remove_file(format!("{}-wal", self.0.display()));
        let _ = fs::remove_file(format!("{}-shm", self.0.display()));
    }
}

struct BallastGuard(Option<PathBuf>);

impl BallastGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn release(&mut self) {
        if let Some(p) = self.0.take() {
            fs::remove_file(&p).expect("remove ballast to restore free space");
        }
    }
}

impl Drop for BallastGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(&p);
        }
    }
}

/// Fill the filesystem backing `dir` with a ballast file down to the last
/// writable byte so subsequent writes hit `ENOSPC`.
fn fill_dir_until_enospc(dir: &Path, name: &str) -> BallastGuard {
    let ballast = dir.join(name);
    let mut file = File::create(&ballast).expect("create ballast file");
    for size in [64 * 1024, 4096, 512, 1] {
        let chunk = vec![0xA5u8; size];
        while file.write_all(&chunk).is_ok() {}
    }
    let _ = file.sync_all();
    BallastGuard::new(ballast)
}

fn sqlite_counts(db: &Path) -> (i64, i64) {
    let conn = ai_memory::db::open(db).expect("open sqlite for counts");
    conn.query_row(
        "SELECT (SELECT COUNT(*) FROM memories), (SELECT COUNT(*) FROM signed_events)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .expect("count memories and signed_events")
}

/// Cell F1a: Disk full (ENOSPC) during `memory_store` on SQLite.
#[tokio::test]
#[ignore = "Campaign F (#7029) live ENOSPC cell — run via scripts/test/failure_injection.py"]
async fn f1a_store_enospc_sqlite() {
    let Ok(quota_dir) = std::env::var(ENV_QUOTA_DIR) else {
        eprintln!("skipped: {ENV_QUOTA_DIR} is unset (f1a_store_enospc_sqlite)");
        return;
    };
    let dir = PathBuf::from(quota_dir.trim());
    assert!(dir.is_dir(), "quota dir must exist: {}", dir.display());
    let db = dir.join(format!("f1a-{}.db", uuid::Uuid::new_v4().simple()));
    let _db_cleanup = DbCleanupGuard(db.clone());

    let ctx = CallerContext::for_agent(AGENT);
    {
        let store = SqliteStore::open(&db).expect("open sqlite in quota dir");
        let baseline = make_memory("f1a-baseline", 16);
        store
            .store(&ctx, &baseline)
            .await
            .expect("baseline store before ENOSPC");
    }
    // With all SqliteStore handles closed, truncate WAL to 0 bytes so the next
    // write after ballast must allocate new filesystem blocks and hit ENOSPC.
    {
        let ckpt_conn = ai_memory::db::open(&db).expect("open conn for pre-ballast checkpoint");
        let (busy, _, _): (i64, i64, i64) = ckpt_conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .expect("pre-ballast checkpoint");
        assert_eq!(busy, 0, "pre-ballast WAL truncate must not be busy");
    }
    let store = SqliteStore::open(&db).expect("reopen sqlite before ENOSPC");
    let (mem_before, events_before) = sqlite_counts(&db);
    assert_eq!(mem_before, 1);

    // Exhaust all free blocks on the quota mount, then write until SQLite hits ENOSPC.
    let mut ballast = fill_dir_until_enospc(&dir, "f1a-ballast.bin");
    let mut hit_enospc = false;
    let mut failed_id = String::new();
    let mut committed_ok: i64 = 1;
    for i in 0..8 {
        let id = format!("f1a-doomed-{i}");
        let mem = make_memory(&id, 512);
        match store.store(&ctx, &mem).await {
            Ok(_) => {
                committed_ok += 1;
            }
            Err(err) => {
                assert_ne!(
                    err.to_string(),
                    "",
                    "ENOSPC failure must carry a diagnostic error"
                );
                hit_enospc = true;
                failed_id = id;
                break;
            }
        }
    }
    assert!(
        hit_enospc,
        "SQLite store under ENOSPC must fail (committed={committed_ok})"
    );

    // Free space BEFORE inspecting counts / retrying so SQLite can read WAL cleanly.
    ballast.release();
    let (mem_count, event_count) = sqlite_counts(&db);
    assert_eq!(
        mem_count, committed_ok,
        "no partial row may land under ENOSPC"
    );
    assert_eq!(
        event_count, events_before,
        "no unsigned or orphaned signed_events row may land under ENOSPC"
    );
    assert!(
        store.get(&ctx, &failed_id).await.is_err(),
        "failed row {failed_id} must not exist after ENOSPC rollback"
    );

    // Recovery after space returns.
    let recovered = make_memory("f1a-recovered", 32);
    store
        .store(&ctx, &recovered)
        .await
        .expect("store must succeed after space returns");
    for id in ["f1a-baseline", "f1a-recovered"] {
        let report = store.verify(&ctx, id).await.expect("verify recovered row");
        assert!(
            report.integrity_ok,
            "F1a verify integrity_ok failed for {id}: {:?}",
            report.findings
        );
        assert_ne!(report.cid_ok, Some(false));
    }
    let conn = ai_memory::db::open(&db).expect("reopen for chain verify");
    let chain = ai_memory::signed_events::verify_chain(&conn, None, None).expect("verify_chain");
    assert!(chain.chain_break.is_none(), "signed_events chain unbroken");
    assert!(matches!(
        sqlite_integrity::check(&conn).expect("integrity check"),
        Soundness::Sound(_)
    ));
    let _ = fs::remove_file(&db);
}

/// Cell F1c: Disk full (ENOSPC) during WAL checkpoint on SQLite.
#[tokio::test]
#[ignore = "Campaign F (#7029) live ENOSPC cell — run via scripts/test/failure_injection.py"]
async fn f1c_wal_checkpoint_enospc_sqlite() {
    let Ok(quota_dir) = std::env::var(ENV_QUOTA_DIR) else {
        eprintln!("skipped: {ENV_QUOTA_DIR} is unset (f1c_wal_checkpoint_enospc_sqlite)");
        return;
    };
    let dir = PathBuf::from(quota_dir.trim());
    assert!(dir.is_dir(), "quota dir must exist: {}", dir.display());
    let db = dir.join(format!("f1c-{}.db", uuid::Uuid::new_v4().simple()));
    let _db_cleanup = DbCleanupGuard(db.clone());

    let ctx = CallerContext::for_agent(AGENT);
    {
        let conn = ai_memory::db::open(&db).expect("open conn");
        let _: (i64, i64, i64) = conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .expect("initial checkpoint");
        conn.pragma_update(None, "wal_autocheckpoint", 0_i64)
            .expect("disable autocheckpoint");
        for i in 0..8 {
            let mem = make_memory(&format!("f1c-row-{i}"), 256);
            let inserted_id = ai_memory::storage::insert(&conn, &mem).expect("insert WAL row");
            assert_eq!(inserted_id, format!("f1c-row-{i}"));
        }
        let mut ballast = fill_dir_until_enospc(&dir, "f1c-ballast.bin");
        let ckpt: Result<(i64, i64, i64), _> =
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            });
        let failed_or_incomplete = match ckpt {
            Err(_) => true,
            Ok((busy, log, checkpointed)) => busy != 0 || checkpointed < log,
        };
        assert!(
            failed_or_incomplete,
            "WAL checkpoint under ENOSPC must fail or report incomplete frames"
        );
        for i in 0..8 {
            let id = format!("f1c-row-{i}");
            assert!(
                ai_memory::storage::get(&conn, &id)
                    .expect("read row from WAL")
                    .is_some(),
                "row {id} must remain readable after failed checkpoint"
            );
        }
        ballast.release();
        let (busy, _log, _ckpt): (i64, i64, i64) = conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .expect("recovery checkpoint must succeed");
        assert_eq!(busy, 0, "recovery checkpoint must not stay busy");
        assert!(matches!(
            sqlite_integrity::check(&conn).expect("integrity check"),
            Soundness::Sound(_)
        ));
    }
    let store = SqliteStore::open(&db).expect("open sqlite for verify");
    for i in 0..8 {
        let id = format!("f1c-row-{i}");
        let report = store.verify(&ctx, &id).await.expect("verify WAL row");
        assert!(report.integrity_ok, "F1c verify failed for {id}");
    }
    let _ = fs::remove_file(&db);
}

/// Fill a PostgreSQL quota tablespace quickly using incompressible `STORAGE EXTERNAL`
/// bytea chunks until PG returns `ENOSPC` (SQLSTATE `53100`), returning `true` when full.
#[cfg(feature = "sal-postgres")]
async fn fill_pg_tablespace_until_enospc(pool: &sqlx::PgPool, table: &str, ts: &str) -> bool {
    sqlx::query(&format!(
        "CREATE TABLE {table} (id SERIAL PRIMARY KEY, b BYTEA) TABLESPACE \"{ts}\""
    ))
    .execute(pool)
    .await
    .expect("create PG ballast table in quota tablespace");
    sqlx::query(&format!(
        "ALTER TABLE {table} ALTER COLUMN b SET STORAGE EXTERNAL"
    ))
    .execute(pool)
    .await
    .expect("disable TOAST compression on ballast");

    // 16 KiB incompressible pseudo-random bytes per row; 16 MiB fills in ~1024 rows (<0.3s).
    let mut hit_enospc = false;
    for batch in 0..64 {
        let sql = format!(
            "INSERT INTO {table} (b) \
             SELECT decode(repeat(md5((g + {offset})::text), 1024), 'hex') \
             FROM generate_series(1, 32) g",
            offset = batch * 32
        );
        if sqlx::query(&sql).execute(pool).await.is_err() {
            hit_enospc = true;
            break;
        }
    }
    // Top off remaining blocks with single 4 KiB rows until the very last block is full.
    for i in 0..512 {
        let sql =
            format!("INSERT INTO {table} (b) VALUES (decode(repeat(md5('tail-{i}'), 256), 'hex'))");
        if sqlx::query(&sql).execute(pool).await.is_err() {
            hit_enospc = true;
            break;
        }
    }
    hit_enospc
}

/// Cell F1b: Disk full (ENOSPC) during `memory_store` on Postgres via H4 quota tablespace.
#[cfg(feature = "sal-postgres")]
#[tokio::test]
#[ignore = "Campaign F (#7029) live ENOSPC cell — run via scripts/test/failure_injection.py"]
async fn f1b_store_enospc_postgres() {
    let Some(ts) = postgres_env::quota_tablespace() else {
        eprintln!(
            "skipped: {} is unset (f1b_store_enospc_postgres)",
            postgres_env::ENV_PG_QUOTA_TABLESPACE
        );
        return;
    };
    let Some(env) = postgres_env::PostgresTestEnv::new("f1b_enospc").await else {
        eprintln!("skipped: AI_MEMORY_TEST_POSTGRES_URL is unset");
        return;
    };
    let store = ai_memory::store::postgres::PostgresStore::connect(env.url())
        .await
        .expect("connect PostgresStore");
    let ctx = CallerContext::for_agent(AGENT);
    let baseline = make_memory("f1b-baseline", 16);
    store
        .store(&ctx, &baseline)
        .await
        .expect("baseline PG store");

    sqlx::query(&format!("ALTER TABLE memories SET TABLESPACE \"{ts}\""))
        .execute(store.pool())
        .await
        .expect("move memories to quota tablespace");

    // Fill quota tablespace quickly, then drive memory_store until ENOSPC.
    assert!(
        fill_pg_tablespace_until_enospc(store.pool(), "f1b_ballast", &ts).await,
        "PG quota tablespace '{ts}' must fill to ENOSPC"
    );

    let mut hit_enospc = false;
    let mut last_ok_count: i64 = 1;
    let mut failed_id = String::new();
    for i in 0..32 {
        let id = format!("f1b-doomed-{i}");
        let mem = make_memory(&id, 512);
        match store.store(&ctx, &mem).await {
            Ok(_) => {
                last_ok_count += 1;
            }
            Err(err) => {
                assert_ne!(err.to_string(), "");
                hit_enospc = true;
                failed_id = id;
                break;
            }
        }
    }
    assert!(
        hit_enospc,
        "PG memory_store in full quota tablespace '{ts}' must fail with ENOSPC"
    );

    // Restore space (drop ballast + move memories back to pg_default), verify no partial row, retry.
    sqlx::query("DROP TABLE f1b_ballast")
        .execute(store.pool())
        .await
        .expect("drop PG ballast");
    sqlx::query("ALTER TABLE memories SET TABLESPACE pg_default")
        .execute(store.pool())
        .await
        .expect("restore memories to pg_default");

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memories")
        .fetch_one(store.pool())
        .await
        .expect("count PG memories");
    assert_eq!(count, last_ok_count, "no partial row committed on ENOSPC");
    assert!(
        store.get(&ctx, &failed_id).await.is_err(),
        "failed row {failed_id} must not be present"
    );

    let recovered = make_memory("f1b-recovered", 32);
    store
        .store(&ctx, &recovered)
        .await
        .expect("PG store must succeed after space returns");
    for id in ["f1b-baseline", "f1b-recovered"] {
        let report = store.verify(&ctx, id).await.expect("PG verify");
        assert!(report.integrity_ok, "F1b PG verify failed for {id}");
        assert_ne!(report.cid_ok, Some(false));
    }
    env.finish(&[store.pool()]).await;
}

/// Cell F1d: Disk full (ENOSPC) during checkpoint/flush on Postgres via H4 quota tablespace.
#[cfg(feature = "sal-postgres")]
#[tokio::test]
#[ignore = "Campaign F (#7029) live ENOSPC cell — run via scripts/test/failure_injection.py"]
async fn f1d_wal_checkpoint_enospc_postgres() {
    let Some(ts) = postgres_env::quota_tablespace() else {
        eprintln!(
            "skipped: {} is unset (f1d_wal_checkpoint_enospc_postgres)",
            postgres_env::ENV_PG_QUOTA_TABLESPACE
        );
        return;
    };
    let Some(env) = postgres_env::PostgresTestEnv::new("f1d_enospc").await else {
        eprintln!("skipped: AI_MEMORY_TEST_POSTGRES_URL is unset");
        return;
    };
    let store = ai_memory::store::postgres::PostgresStore::connect(env.url())
        .await
        .expect("connect PostgresStore");
    let ctx = CallerContext::for_agent(AGENT);
    for i in 0..3 {
        let mem = make_memory(&format!("f1d-seed-{i}"), 16);
        store.store(&ctx, &mem).await.expect("seed PG row");
    }

    assert!(
        fill_pg_tablespace_until_enospc(store.pool(), "f1d_ballast", &ts).await,
        "PG quota tablespace '{ts}' must hit ENOSPC"
    );

    // Issue CHECKPOINT while tablespace is full, then drop ballast and verify recovery.
    let _ = sqlx::query("CHECKPOINT").execute(store.pool()).await;
    sqlx::query("DROP TABLE f1d_ballast")
        .execute(store.pool())
        .await
        .expect("drop ballast table to restore space");
    sqlx::query("CHECKPOINT")
        .execute(store.pool())
        .await
        .expect("recovery CHECKPOINT must succeed");

    store.pool().close().await;
    let fresh = ai_memory::store::postgres::PostgresStore::connect(env.url())
        .await
        .expect("reconnect PG after ENOSPC checkpoint");
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memories")
        .fetch_one(fresh.pool())
        .await
        .expect("count PG memories");
    assert_eq!(count, 3, "all 3 seeded rows survive ENOSPC checkpoint");
    for i in 0..3 {
        let id = format!("f1d-seed-{i}");
        let report = fresh.verify(&ctx, &id).await.expect("verify PG row");
        assert!(report.integrity_ok, "F1d PG verify failed for {id}");
        assert_ne!(report.cid_ok, Some(false));
    }
    env.finish(&[fresh.pool()]).await;
}
