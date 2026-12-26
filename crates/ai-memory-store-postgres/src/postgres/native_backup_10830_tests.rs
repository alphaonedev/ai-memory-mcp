// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! DATA-P0-2 (`#10830`) live PostgreSQL tests for `native_backup` / `native_restore`:
//! local timeout clearing, `atttypmod`/`embedding_dim` enforcement, read-only
//! `connect_unmigrated`, 75-edge AGE reprojection without PGPROC subxid overflow,
//! and 768d round-trip + 384d mismatch refusal.

use super::native_backup::{columns_match, native_backup_pg, native_restore_pg, reproject_links};
use ai_memory_sal::native_backup::ColumnSpec;

/// DATA-P0-2 (#10830) — `native_backup_pg` must execute
/// `SET LOCAL statement_timeout = 0; SET LOCAL lock_timeout = 0;` so a tight
/// pool `statement_timeout` (e.g. 1ms) cannot abort a dump with `57014`.
#[tokio::test]
async fn native_backup_clears_statement_timeout_locally_10830() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let opts = super::dsn::floored_connect_options(&url).expect("parse url");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                use sqlx::Executor as _;
                conn.execute("SET statement_timeout = '1ms';").await?;
                Ok(())
            })
        })
        .connect_with(opts)
        .await
        .expect("connect 1ms pool");
    let scratch_base = std::env::var_os("TMPDIR").map_or_else(
        || {
            let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../.local-runs/nb-10830");
            let _ = std::fs::create_dir_all(&p);
            p
        },
        std::path::PathBuf::from,
    );
    let dir = tempfile::Builder::new()
        .prefix("nb-10830-")
        .tempdir_in(&scratch_base)
        .expect("scratch dir");
    let data_path = dir.path().join("dump.pgdata");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(true)
        .open(&data_path)
        .expect("create data file");
    let body = native_backup_pg(&pool, file)
        .await
        .expect("native_backup_pg must clear statement_timeout locally and succeed");
    assert!(
        body.tables.iter().any(|t| t.name == "memories"),
        "dump must include memories"
    );
    assert_eq!(
        body.resolved_embedding_dim(),
        Some(super::DEFAULT_EMBEDDING_DIM),
        "dump must record memories.embedding vector dimension via atttypmod"
    );
    pool.close().await;
}

/// DATA-P0-2 (#10830) — `columns_match` enforces `type_mod` parity when
/// present (e.g. `vector(768)` vs `vector(384)`) while staying backward-
/// compatible with older v1 manifests whose `type_mod` is `None`.
#[test]
fn columns_match_enforces_vector_typmod_and_preserves_v1_compat_10830() {
    let target_768 = vec![ColumnSpec {
        name: "embedding".to_string(),
        type_name: "vector".to_string(),
        type_mod: Some(768),
    }];
    let art_768 = vec![ColumnSpec {
        name: "embedding".to_string(),
        type_name: "vector".to_string(),
        type_mod: Some(768),
    }];
    let art_384 = vec![ColumnSpec {
        name: "embedding".to_string(),
        type_name: "vector".to_string(),
        type_mod: Some(384),
    }];
    let art_v1_none = vec![ColumnSpec {
        name: "embedding".to_string(),
        type_name: "vector".to_string(),
        type_mod: None,
    }];
    assert!(columns_match(&target_768, &art_768));
    assert!(!columns_match(&target_768, &art_384));
    assert!(columns_match(&target_768, &art_v1_none));
}

/// DATA-P0-2 (#10830) — `connect_unmigrated` connects read-only without
/// running migrations or writing to `schema_version` (`#4207`), clears
/// `statement_timeout`/`lock_timeout` to `0`, and enforces
/// `default_transaction_read_only = on` at the PostgreSQL session level.
#[tokio::test]
async fn connect_unmigrated_does_not_migrate_live_primary_10830() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = super::PostgresStore::connect_unmigrated(&url)
        .await
        .expect("connect_unmigrated");
    let ver: i64 = sqlx::query_scalar("SELECT MAX(version)::int8 FROM schema_version")
        .fetch_one(store.pool())
        .await
        .expect("read schema_version");
    assert!(ver > 0);
    let st: String = sqlx::query_scalar("SHOW statement_timeout")
        .fetch_one(store.pool())
        .await
        .expect("SHOW statement_timeout");
    let lt: String = sqlx::query_scalar("SHOW lock_timeout")
        .fetch_one(store.pool())
        .await
        .expect("SHOW lock_timeout");
    let ro: String = sqlx::query_scalar("SHOW default_transaction_read_only")
        .fetch_one(store.pool())
        .await
        .expect("SHOW default_transaction_read_only");
    assert_eq!(st, "0");
    assert_eq!(lt, "0");
    assert_eq!(ro, "on");
    let write_err = sqlx::query("CREATE TEMP TABLE _should_fail_ro_10830 (x int)")
        .execute(store.pool())
        .await
        .expect_err("connect_unmigrated must refuse writes at the PG session level");
    assert!(
        write_err.to_string().contains("read-only"),
        "expected read-only transaction error, got: {write_err}"
    );
    store.pool().close().await;
}

/// DATA-P0-2 (#10830) — `reproject_links` loads AGE and ensures the graph
/// ONCE before looping, so restoring 75 links (>32 links, which used to
/// burn >64 subxids and overflow PGPROC) succeeds cleanly in one tx.
#[tokio::test]
async fn reproject_links_75_edges_without_subxid_overflow_10830() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = super::PostgresStore::connect(&url).await.expect("connect");
    let tag = uuid::Uuid::new_v4().to_string();
    let hub = format!("m-10830-hub-{tag}");
    let ts = chrono::Utc::now();
    sqlx::query(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, \
         confidence, source, created_at, updated_at, metadata) \
         VALUES ($1, 'long', 'ns-10830-reproj', $2, 'hub', '[]'::jsonb, 5, 1.0, 'test', \
                 $3, $3, '{\"agent_id\":\"ai:reproj\"}'::jsonb)",
    )
    .bind(&hub)
    .bind(format!("hub-{tag}"))
    .bind(ts)
    .execute(store.pool())
    .await
    .expect("insert hub");
    for i in 0..75_u32 {
        let leaf = format!("m-10830-leaf-{tag}-{i:03}");
        sqlx::query(
            "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, \
             confidence, source, created_at, updated_at, metadata) \
             VALUES ($1, 'long', 'ns-10830-reproj', $2, 'leaf', '[]'::jsonb, 5, 1.0, 'test', \
                     $3, $3, '{\"agent_id\":\"ai:reproj\"}'::jsonb)",
        )
        .bind(&leaf)
        .bind(format!("leaf-{tag}-{i:03}"))
        .bind(ts)
        .execute(store.pool())
        .await
        .expect("insert leaf");
        sqlx::query(
            "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
             VALUES ($1, $2, 'related_to', $3)",
        )
        .bind(&hub)
        .bind(&leaf)
        .bind(ts)
        .execute(store.pool())
        .await
        .expect("insert link");
    }
    let mut tx = store.pool().begin().await.expect("begin reproject tx");
    let projected = reproject_links(&mut tx, "public")
        .await
        .expect("reproject >= 75 links must succeed without PGPROC subxid overflow");
    tx.commit().await.expect("commit reproject tx");
    assert!(projected >= 75, "expected >= 75 projected, got {projected}");
}

/// DATA-P0-2 (#10830) — live PG 19 768-dim backup -> restore round-trip
/// succeeds when the target is provisioned at `resolved_embedding_dim()`
/// (768) and fails closed when pointed at a mismatched 384-dim target.
#[tokio::test]
async fn native_backup_restore_768d_roundtrip_and_384d_mismatch_refusal_10830() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let replace_db = |base: &str, db: &str| -> String {
        let (before_q, q) = base.split_once('?').map_or((base, ""), |(a, b)| (a, b));
        let (prefix, _) = before_q.rsplit_once('/').expect("pg url has db path");
        if q.is_empty() {
            format!("{prefix}/{db}")
        } else {
            format!("{prefix}/{db}?{q}")
        }
    };
    let admin_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect_with(super::dsn::floored_connect_options(&url).expect("parse admin url"))
        .await
        .expect("admin rw pool");
    let id = uuid::Uuid::new_v4().simple().to_string();
    let src_db = format!("ai_mem_nb768_src_{}", &id[..12]);
    let dst_384_db = format!("ai_mem_nb384_dst_{}", &id[..12]);
    let dst_768_db = format!("ai_mem_nb768_dst_{}", &id[..12]);
    for db in [&src_db, &dst_384_db, &dst_768_db] {
        sqlx::query(&format!("CREATE DATABASE \"{db}\""))
            .execute(&admin_pool)
            .await
            .expect("create scratch db");
        let p0 = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with(
                super::dsn::floored_connect_options(&replace_db(&url, db))
                    .expect("parse scratch url"),
            )
            .await
            .expect("connect scratch db for extensions");
        sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
            .execute(&p0)
            .await
            .expect("vector ext");
        sqlx::query("CREATE EXTENSION IF NOT EXISTS age")
            .execute(&p0)
            .await
            .expect("age ext");
        p0.close().await;
    }

    let run = async {
        let src_url = replace_db(&url, &src_db);
        let dst_384_url = replace_db(&url, &dst_384_db);
        let dst_768_url = replace_db(&url, &dst_768_db);

        let src_store = super::PostgresStore::connect_with_dim_and_timeout(
            &src_url,
            768,
            0,
            super::PoolConfig::default(),
        )
        .await
        .expect("connect 768d source");
        let sample_embedding = pgvector::Vector::from(vec![0.25_f32; 768]);
        let ts = chrono::Utc::now();
        sqlx::query(
            "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, \
             confidence, source, created_at, updated_at, metadata, embedding) \
             VALUES ('m-768d', 'long', 'ns-768', 't-768', 'body-768', '[]'::jsonb, 5, 1.0, \
                     'test', $1, $1, '{\"agent_id\":\"ai:nb768\"}'::jsonb, $2)",
        )
        .bind(ts)
        .bind(sample_embedding)
        .execute(src_store.pool())
        .await
        .expect("seed 768d memory");

        let scratch_base = std::env::var_os("TMPDIR").map_or_else(
            || {
                let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../.local-runs/nb768-10830");
                let _ = std::fs::create_dir_all(&p);
                p
            },
            std::path::PathBuf::from,
        );
        let dir = tempfile::Builder::new()
            .prefix("nb768-")
            .tempdir_in(&scratch_base)
            .expect("tempdir");
        let data_path = dir.path().join("backup.pgdata");
        let signing = ed25519_dalek::SigningKey::from_bytes(&[42_u8; 32]);
        let body = {
            let out = std::fs::File::create(&data_path).expect("create dump");
            let unmigrated = super::PostgresStore::connect_unmigrated(&src_url)
                .await
                .expect("connect_unmigrated src");
            let b = native_backup_pg(unmigrated.pool(), out)
                .await
                .expect("768d native_backup");
            unmigrated.pool().close().await;
            b
        };
        src_store.pool().close().await;
        assert_eq!(body.resolved_embedding_dim(), Some(768));

        let manifest =
            ai_memory_sal::native_backup::sign_pg_manifest(&body, &signing).expect("sign manifest");
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).expect("manifest json");

        // Mismatched 384-dim target MUST refuse restore fail-closed on
        // `memories.embedding` typmod mismatch!
        let dst_384 = super::PostgresStore::connect_with_dim_and_timeout(
            &dst_384_url,
            384,
            0,
            super::PoolConfig::default(),
        )
        .await
        .expect("connect 384d target");
        let verified_384 = ai_memory_sal::native_backup::verify_pg_backup(
            &manifest_bytes,
            std::fs::File::open(&data_path).expect("open dump"),
            &signing.verifying_key(),
        )
        .expect("verify backup");
        let mismatch_err = native_restore_pg(dst_384.pool(), verified_384)
            .await
            .expect_err("384d target must reject 768d backup");
        assert!(
            mismatch_err.to_string().contains("columns differ")
                || mismatch_err.to_string().contains("catalog"),
            "expected column typmod mismatch error, got: {mismatch_err}"
        );
        dst_384.pool().close().await;

        // Matching 768-dim target (provisioned via `resolved_embedding_dim()`):
        // succeeds cleanly and preserves the 768d vector!
        let dst_768 = super::PostgresStore::connect_with_dim_and_timeout(
            &dst_768_url,
            body.resolved_embedding_dim().expect("dim 768"),
            0,
            super::PoolConfig::default(),
        )
        .await
        .expect("connect 768d target");
        let verified_768 = ai_memory_sal::native_backup::verify_pg_backup(
            &manifest_bytes,
            std::fs::File::open(&data_path).expect("open dump for 768d"),
            &signing.verifying_key(),
        )
        .expect("verify backup for 768d");
        let report = native_restore_pg(dst_768.pool(), verified_768)
            .await
            .expect("768d restore succeeds");
        assert!(report.rows >= 1);
        let restored_dim: i32 =
            sqlx::query_scalar("SELECT vector_dims(embedding) FROM memories WHERE id = 'm-768d'")
                .fetch_one(dst_768.pool())
                .await
                .expect("read restored 768d vector");
        assert_eq!(restored_dim, 768);
        dst_768.pool().close().await;
    };
    run.await;

    for db in [&src_db, &dst_384_db, &dst_768_db] {
        let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS \"{db}\" WITH (FORCE)"))
            .execute(&admin_pool)
            .await;
    }
    admin_pool.close().await;
}
