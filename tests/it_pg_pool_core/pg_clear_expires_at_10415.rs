// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10415 — clearing `expires_at` via `""` or `"null"` on an update patch
//! clears the stored expiry on BOTH `SQLite` and `PostgreSQL` (both
//! `MemoryStore::update` and `PostgresStore::update_with_expected_version`),
//! while `expires_at: None` preserves the stored expiry and `tier: Long`
//! still clears expiry unconditionally (`#1626` / `#3230`).

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

use ai_memory::models::{Memory, Tier};
use ai_memory::store::{CallerContext, MemoryStore, UpdatePatch};

#[allow(unused_imports)]
use crate::common;
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

const AGENT: &str = "ai:clear-expires-10415";
const TEST_NAMESPACE: &str = "clear-expires-10415";
const FIXTURE_ROOT: &str = ".local-runs/issue-10415-clear-expires-at";
const TEST_CREATED_AT_10415: &str = "2031-04-01T10:00:00+00:00";
const INITIAL_EXPIRY: &str = "2035-06-01T00:00:00+00:00";
const UPDATED_EXPIRY: &str = "2036-07-01T12:30:00+00:00";

fn ctx() -> CallerContext {
    CallerContext::for_agent(AGENT)
}

fn mid_memory(title: &str, expires_at: Option<&str>) -> Memory {
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: TEST_NAMESPACE.to_string(),
        title: title.to_string(),
        content: format!("content for {title}"),
        created_at: TEST_CREATED_AT_10415.to_string(),
        updated_at: TEST_CREATED_AT_10415.to_string(),
        expires_at: expires_at.map(ToString::to_string),
        metadata: serde_json::json!({ "agent_id": AGENT }),
        ..Memory::default()
    }
}

async fn shared_update_clear_body<S: MemoryStore + ?Sized>(backend: &str, store: &S) {
    // 1. `expires_at: None` (absent) preserves stored expiry.
    let id_keep = store
        .store(&ctx(), &mid_memory("keep-on-none", Some(INITIAL_EXPIRY)))
        .await
        .expect("store keep-on-none");
    let before_keep = store.get(&ctx(), &id_keep).await.expect("get before keep");
    assert!(
        before_keep.expires_at.is_some(),
        "{backend}: pre-condition must have initial expires_at"
    );
    store
        .update(
            &ctx(),
            &id_keep,
            UpdatePatch {
                content: Some("updated content only".to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("update with expires_at: None");
    let after_keep = store.get(&ctx(), &id_keep).await.expect("get after keep");
    assert_eq!(
        after_keep.expires_at, before_keep.expires_at,
        "{backend}: UpdatePatch {{ expires_at: None }} must keep existing expires_at"
    );

    // 2. `expires_at: Some("")` clears stored expiry to None.
    let id_empty = store
        .store(&ctx(), &mid_memory("clear-empty", Some(INITIAL_EXPIRY)))
        .await
        .expect("store clear-empty");
    store
        .update(
            &ctx(),
            &id_empty,
            UpdatePatch {
                expires_at: Some(String::new()),
                ..Default::default()
            },
        )
        .await
        .expect("update with expires_at: Some(\"\")");
    let after_empty = store.get(&ctx(), &id_empty).await.expect("get after empty");
    assert_eq!(
        after_empty.expires_at, None,
        "{backend}: #10415 UpdatePatch {{ expires_at: Some(\"\") }} must clear expires_at to None"
    );

    // 3. `expires_at: Some("null")` clears stored expiry to None.
    let id_null = store
        .store(&ctx(), &mid_memory("clear-null", Some(INITIAL_EXPIRY)))
        .await
        .expect("store clear-null");
    store
        .update(
            &ctx(),
            &id_null,
            UpdatePatch {
                expires_at: Some("null".to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("update with expires_at: Some(\"null\")");
    let after_null = store.get(&ctx(), &id_null).await.expect("get after null");
    assert_eq!(
        after_null.expires_at, None,
        "{backend}: #10415 UpdatePatch {{ expires_at: Some(\"null\") }} must clear expires_at to None"
    );

    // 4. `expires_at: Some(UPDATED_EXPIRY)` replaces stored expiry with the new instant.
    let id_set = store
        .store(&ctx(), &mid_memory("set-new-expiry", Some(INITIAL_EXPIRY)))
        .await
        .expect("store set-new-expiry");
    store
        .update(
            &ctx(),
            &id_set,
            UpdatePatch {
                expires_at: Some(UPDATED_EXPIRY.to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("update with new RFC3339 expires_at");
    let after_set = store.get(&ctx(), &id_set).await.expect("get after set");
    let expected_ts = chrono::DateTime::parse_from_rfc3339(UPDATED_EXPIRY).expect("parse expected");
    let actual_ts = chrono::DateTime::parse_from_rfc3339(
        after_set
            .expires_at
            .as_deref()
            .expect("updated expires_at must be Some"),
    )
    .expect("parse actual");
    assert_eq!(
        actual_ts.timestamp_micros(),
        expected_ts.timestamp_micros(),
        "{backend}: UpdatePatch with explicit RFC3339 expires_at must update the stored instant"
    );

    // 5. Promoting tier -> Long clears expiry even when patch supplies expires_at (#1626/#3230).
    let id_long = store
        .store(&ctx(), &mid_memory("promote-long", Some(INITIAL_EXPIRY)))
        .await
        .expect("store promote-long");
    store
        .update(
            &ctx(),
            &id_long,
            UpdatePatch {
                tier: Some(Tier::Long),
                expires_at: Some(UPDATED_EXPIRY.to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("promote to long");
    let after_long = store.get(&ctx(), &id_long).await.expect("get after long");
    assert_eq!(
        after_long.expires_at, None,
        "{backend}: promoting to Tier::Long must always clear expires_at"
    );
}

#[test]
fn sqlite_update_clears_expires_at_on_empty_and_null_10415() {
    let _env_guard = common::MultiEnvVarGuard::apply(&[]);
    let _ = key_dir_sandbox::pin();
    let root = std::env::current_dir().expect("cwd").join(FIXTURE_ROOT);
    std::fs::create_dir_all(&root).expect("create scratch root");
    let dir = tempfile::tempdir_in(&root).expect("tempdir under .local-runs");
    let db_path = dir.path().join("clear-10415.db");
    let store = ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("open SqliteStore");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(shared_update_clear_body("sqlite", &store));
}

#[cfg(feature = "sal-postgres")]
mod pg {
    use super::{INITIAL_EXPIRY, UPDATED_EXPIRY, ctx, mid_memory, shared_update_clear_body};
    use crate::common::{pg_barrier, pg_isolate};
    use ai_memory::store::MemoryStoreCore;
    use ai_memory::store::UpdatePatch;
    use ai_memory::store::postgres::PostgresStore;

    const SCRATCH_PREFIX: &str = "clr10415";
    const EXTENSIONS: &[&str] = &["age", "vector"];
    const EMBEDDING_DIM: u32 = 768;
    const ISOLATE_FLAG: &str = "AI_MEMORY_TEST_PG_ISOLATE";

    fn admin_url() -> Option<String> {
        let url = pg_isolate::isolated_url();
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

    async fn scratch_pg(admin: &str) -> (pg_barrier::ScratchDb, PostgresStore) {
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
        let store = PostgresStore::connect_with_dim(&db.url(), EMBEDDING_DIM)
            .await
            .expect("connect store");
        (db, store)
    }

    #[test]
    fn pg_update_clears_expires_at_on_empty_and_null_10415() {
        let _env_guard = crate::common::MultiEnvVarGuard::apply(&[]);
        let Some(admin) = admin_url() else { return };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(async move {
                let (db, store) = scratch_pg(&admin).await;
                shared_update_clear_body("postgres", &store).await;
                store.pool().close().await;
                drop(store);
                drop(db);
            });
    }

    #[test]
    fn pg_update_with_expected_version_clears_expires_at_on_empty_and_null_10415() {
        let _env_guard = crate::common::MultiEnvVarGuard::apply(&[]);
        let Some(admin) = admin_url() else { return };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(async move {
                let (db, store) = scratch_pg(&admin).await;

        // 1. None preserves existing expires_at.
        let id_keep = store
            .store(&ctx(), &mid_memory("cas-keep", Some(INITIAL_EXPIRY)))
            .await
            .expect("store cas-keep");
        let before = store.get(&ctx(), &id_keep).await.expect("get cas-keep");
        store
            .update_with_expected_version(
                &ctx(),
                &id_keep,
                UpdatePatch {
                    content: Some("cas keep content".to_string()),
                    ..Default::default()
                },
                Some(before.version),
            )
            .await
            .expect("cas update keep");
        let after_keep = store
            .get(&ctx(), &id_keep)
            .await
            .expect("get after cas keep");
        assert_eq!(
            after_keep.expires_at, before.expires_at,
            "postgres update_with_expected_version(expires_at: None) must preserve expires_at"
        );

        // 2. Empty string clears expires_at.
        let id_empty = store
            .store(&ctx(), &mid_memory("cas-empty", Some(INITIAL_EXPIRY)))
            .await
            .expect("store cas-empty");
        let row_empty = store.get(&ctx(), &id_empty).await.expect("get cas-empty");
        store
            .update_with_expected_version(
                &ctx(),
                &id_empty,
                UpdatePatch {
                    expires_at: Some(String::new()),
                    ..Default::default()
                },
                Some(row_empty.version),
            )
            .await
            .expect("cas update empty");
        let after_empty = store
            .get(&ctx(), &id_empty)
            .await
            .expect("get after cas empty");
        assert_eq!(
            after_empty.expires_at, None,
            "postgres #10415 update_with_expected_version(expires_at: Some(\"\")) must clear expires_at"
        );

        // 3. Literal "null" clears expires_at.
        let id_null = store
            .store(&ctx(), &mid_memory("cas-null", Some(INITIAL_EXPIRY)))
            .await
            .expect("store cas-null");
        let row_null = store.get(&ctx(), &id_null).await.expect("get cas-null");
        store
            .update_with_expected_version(
                &ctx(),
                &id_null,
                UpdatePatch {
                    expires_at: Some("null".to_string()),
                    ..Default::default()
                },
                Some(row_null.version),
            )
            .await
            .expect("cas update null");
        let after_null = store
            .get(&ctx(), &id_null)
            .await
            .expect("get after cas null");
        assert_eq!(
            after_null.expires_at, None,
            "postgres #10415 update_with_expected_version(expires_at: Some(\"null\")) must clear expires_at"
        );

        // 4. Explicit RFC3339 replaces expires_at.
        let id_set = store
            .store(&ctx(), &mid_memory("cas-set", Some(INITIAL_EXPIRY)))
            .await
            .expect("store cas-set");
        let row_set = store.get(&ctx(), &id_set).await.expect("get cas-set");
        store
            .update_with_expected_version(
                &ctx(),
                &id_set,
                UpdatePatch {
                    expires_at: Some(UPDATED_EXPIRY.to_string()),
                    ..Default::default()
                },
                Some(row_set.version),
            )
            .await
            .expect("cas update set");
        let after_set = store.get(&ctx(), &id_set).await.expect("get after cas set");
        let expected_ts =
            chrono::DateTime::parse_from_rfc3339(UPDATED_EXPIRY).expect("parse expected");
        let actual_ts = chrono::DateTime::parse_from_rfc3339(
            after_set
                .expires_at
                .as_deref()
                .expect("cas updated expires_at must be Some"),
        )
        .expect("parse actual");
        assert_eq!(
            actual_ts.timestamp_micros(),
            expected_ts.timestamp_micros(),
            "postgres update_with_expected_version with RFC3339 expires_at must update instant"
        );

        store.pool().close().await;
        drop(store);
        drop(db);
            });
    }
}
