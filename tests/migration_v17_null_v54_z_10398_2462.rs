// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10398 + #2462 — migration parity & canonical expiry backfill pins:
//! - #10398: `migrate_v17` (`metadata.governance.inherit` backfill) treats BOTH
//!   an absent `inherit` key AND an explicit JSON `null` identically on SQLite
//!   and PostgreSQL, and is idempotent on re-run.
//! - #2462: `v54` tier-default-expiry backfill emits canonical
//!   `YYYY-MM-DDTHH:MM:SS.ffffffZ` directly (independent of `v87`), preserves
//!   `Tier::Long` NULL and already-stamped rows, and skips unparseable
//!   `created_at` fail-safe.

#![cfg(feature = "sal")]
#![allow(clippy::missing_panics_doc)]

use ai_memory::models::GovernancePolicy;
use serde_json::{Value, json};

mod common;
#[path = "common/key_dir_sandbox.rs"]
mod key_dir_sandbox;
#[path = "common/pathpin.rs"]
mod pathpin;

const TEST_AGENT_10398: &str = "ai:migrate-10398-2462";
const TEST_NS_10398: &str = "migrate-10398-2462";
const FIXTURE_ROOT_10398: &str = ".local-runs/issue-10398-2462";
const TEST_STAMP_10398: &str = "2031-04-01T10:00:00+00:00";

/// Six-row truth table for `migrate_v17`: `(case_name, input_metadata, expected_metadata)`.
fn v17_cases() -> Vec<(&'static str, Value, Value)> {
    vec![
        (
            "inherit_absent",
            json!({"agent_id": TEST_AGENT_10398, "governance": {"write": "any"}}),
            json!({"agent_id": TEST_AGENT_10398, "governance": {"write": "any", "inherit": true}}),
        ),
        (
            "inherit_explicit_null",
            json!({"agent_id": TEST_AGENT_10398, "governance": {"write": "any", "inherit": null}}),
            json!({"agent_id": TEST_AGENT_10398, "governance": {"write": "any", "inherit": true}}),
        ),
        (
            "inherit_true",
            json!({"agent_id": TEST_AGENT_10398, "governance": {"write": "any", "inherit": true}}),
            json!({"agent_id": TEST_AGENT_10398, "governance": {"write": "any", "inherit": true}}),
        ),
        (
            "inherit_false",
            json!({"agent_id": TEST_AGENT_10398, "governance": {"write": "any", "inherit": false}}),
            json!({"agent_id": TEST_AGENT_10398, "governance": {"write": "any", "inherit": false}}),
        ),
        (
            "governance_not_object",
            json!({"agent_id": TEST_AGENT_10398, "governance": "not-an-object"}),
            json!({"agent_id": TEST_AGENT_10398, "governance": "not-an-object"}),
        ),
        (
            "governance_absent",
            json!({"agent_id": TEST_AGENT_10398, "other": 1}),
            json!({"agent_id": TEST_AGENT_10398, "other": 1}),
        ),
    ]
}

fn assert_v17_case_post_migration(backend: &str, name: &str, actual: &Value, expected: &Value) {
    assert_eq!(
        actual.get("governance"),
        expected.get("governance"),
        "{backend} #10398 case `{name}` governance mismatch: actual={actual} expected={expected}"
    );
    if matches!(
        name,
        "inherit_absent" | "inherit_explicit_null" | "inherit_true" | "inherit_false"
    ) {
        let gov_val = actual
            .get("governance")
            .unwrap_or_else(|| panic!("{backend} case `{name}` missing governance"));
        let parsed: GovernancePolicy = serde_json::from_value(gov_val.clone())
            .unwrap_or_else(|e| panic!("{backend} case `{name}` must deserialize cleanly: {e}"));
        let expected_inherit = name != "inherit_false";
        assert_eq!(
            parsed.core.inherit, expected_inherit,
            "{backend} case `{name}` deserialized inherit mismatch"
        );
    }
}

#[test]
fn sqlite_v17_governance_inherit_backfill_handles_explicit_null_and_is_idempotent_10398() {
    let _env_guard = common::MultiEnvVarGuard::apply(&[]);
    let _ = key_dir_sandbox::pin();
    let root = std::env::current_dir()
        .expect("cwd")
        .join(FIXTURE_ROOT_10398);
    std::fs::create_dir_all(&root).expect("create fixture root");
    let dir = tempfile::tempdir_in(&root).expect("tempdir under .local-runs");
    let db_path = dir.path().join("v17-sqlite.db");
    let conn = ai_memory::db::open(&db_path).expect("open sqlite db");

    let cases = v17_cases();
    let mut ids = Vec::with_capacity(cases.len());
    for (name, input_meta, _) in &cases {
        let id = uuid::Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, \
             confidence, source, metadata, access_count, created_at, updated_at) \
             VALUES (?1, 'long', ?2, ?3, 'body', '[]', 5, 1.0, 'api', ?4, 0, ?5, ?5)",
            rusqlite::params![
                id,
                TEST_NS_10398,
                format!("sqlite-v17-{name}"),
                serde_json::to_string(input_meta).expect("json"),
                TEST_STAMP_10398,
            ],
        )
        .expect("seed v17 sqlite row");
        ids.push(id);
    }

    let sql_v17 = include_str!("../migrations/sqlite/0012_governance_inherit.sql");
    conn.execute_batch(sql_v17)
        .expect("apply sqlite v17 pass 1");

    let mut pass1_metas = Vec::with_capacity(cases.len());
    for ((name, _, expected), id) in cases.iter().zip(&ids) {
        let raw: String = conn
            .query_row("SELECT metadata FROM memories WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .expect("read pass 1 metadata");
        let parsed: Value = serde_json::from_str(&raw).expect("parse pass 1 json");
        assert_v17_case_post_migration("sqlite-pass1", name, &parsed, expected);
        pass1_metas.push(parsed);
    }

    // Re-run must be idempotent.
    conn.execute_batch(sql_v17)
        .expect("apply sqlite v17 pass 2");
    for ((name, _, _), (id, pass1)) in cases.iter().zip(ids.iter().zip(&pass1_metas)) {
        let raw: String = conn
            .query_row("SELECT metadata FROM memories WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .expect("read pass 2 metadata");
        let pass2: Value = serde_json::from_str(&raw).expect("parse pass 2 json");
        assert_eq!(
            &pass2, pass1,
            "sqlite #10398 v17 re-run must be idempotent for `{name}`"
        );
    }
}

/// #2462 — the v54 ladder arm in `storage::migrations` must not emit the
/// legacy non-canonical `strftime('%Y-%m-%dT%H:%M:%S+00:00', ...)` rendering.
#[test]
fn v54_arm_does_not_emit_legacy_plus_zero_strftime_2462() {
    let storage_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("storage");
    let migrations_file = pathpin::pin_file(storage_dir.join("migrations.rs"));
    let migrations_src =
        std::fs::read_to_string(&migrations_file).expect("read migrations.rs via pathpin");
    assert!(
        !migrations_src.contains("strftime('%Y-%m-%dT%H:%M:%S+00:00'"),
        "#2462: migrations.rs v54 arm must emit canonical YYYY-MM-DDTHH:MM:SS.ffffffZ instead of legacy +00:00 strftime"
    );
}

/// #2462 — running `backfill_v54_tier_default_expiry` directly (independent of
/// v87) stamps NULL-expiry mid/short rows in canonical
/// `YYYY-MM-DDTHH:MM:SS.ffffffZ`, preserves `Tier::Long` NULL and already-
/// stamped rows, skips unparseable `created_at` fail-safe, and is idempotent.
#[test]
fn sqlite_v54_tier_default_expiry_backfill_emits_canonical_z_independent_of_v87_2462() {
    use ai_memory::models::Tier;
    use ai_memory::storage::migrations::backfill_v54_tier_default_expiry;

    let _env_guard = common::MultiEnvVarGuard::apply(&[]);
    let _ = key_dir_sandbox::pin();
    let root = std::env::current_dir()
        .expect("cwd")
        .join(FIXTURE_ROOT_10398);
    std::fs::create_dir_all(&root).expect("create fixture root");
    let dir = tempfile::tempdir_in(&root).expect("tempdir under .local-runs");
    let db_path = dir.path().join("v54-canonical-z.db");
    let conn = ai_memory::db::open(&db_path).expect("open sqlite db");

    let mid_id = uuid::Uuid::new_v4().to_string();
    let short_id = uuid::Uuid::new_v4().to_string();
    let naive_mid_id = uuid::Uuid::new_v4().to_string();
    let long_id = uuid::Uuid::new_v4().to_string();
    let already_stamped_id = uuid::Uuid::new_v4().to_string();
    let bad_clock_id = uuid::Uuid::new_v4().to_string();

    let existing_expiry = "2035-01-01T00:00:00.000000Z";
    let rows: [(&str, &str, &str, Option<&str>); 6] = [
        // Non-UTC offset with micros -> must convert to UTC + mid TTL in .ffffffZ
        (&mid_id, "mid", "2031-04-01T15:30:00.123456+05:30", None),
        // Bare Z without fractional seconds -> must emit .000000Z
        (&short_id, "short", "2031-04-01T10:00:00Z", None),
        // Legacy SQLite naive datetime -> treated as UTC and emitted in .ffffffZ
        (&naive_mid_id, "mid", "2031-04-01 10:00:00", None),
        // Long tier has no default TTL -> must remain NULL
        (&long_id, "long", "2031-04-01T10:00:00Z", None),
        // Already-stamped mid row -> must remain untouched
        (
            &already_stamped_id,
            "mid",
            "2031-04-01T10:00:00Z",
            Some(existing_expiry),
        ),
        // Unparseable created_at -> fail-safe skipped, remains NULL
        (&bad_clock_id, "mid", "not-a-timestamp", None),
    ];

    for (idx, (id, tier, created_at, expires_at)) in rows.iter().enumerate() {
        conn.execute(
            "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, \
             confidence, source, metadata, access_count, created_at, updated_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, 'body', '[]', 5, 1.0, 'api', '{}', 0, ?5, ?5, ?6)",
            rusqlite::params![
                id,
                tier,
                TEST_NS_10398,
                format!("v54-row-{idx}"),
                created_at,
                expires_at,
            ],
        )
        .expect("seed v54 row");
    }

    let updated_pass1 = backfill_v54_tier_default_expiry(&conn).expect("v54 backfill pass 1");
    assert_eq!(
        updated_pass1, 3,
        "pass 1 must stamp mid, short, and naive_mid"
    );

    let fetch_expiry = |id: &str| -> Option<String> {
        conn.query_row("SELECT expires_at FROM memories WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .expect("read expires_at")
    };

    let mid_ttl = Tier::Mid.default_ttl_secs().expect("mid has default ttl");
    let short_ttl = Tier::Short
        .default_ttl_secs()
        .expect("short has default ttl");
    let base_utc = chrono::DateTime::parse_from_rfc3339("2031-04-01T10:00:00Z")
        .expect("base")
        .with_timezone(&chrono::Utc);
    let base_micros_utc = chrono::DateTime::parse_from_rfc3339("2031-04-01T10:00:00.123456Z")
        .expect("base micros")
        .with_timezone(&chrono::Utc);

    let expected_mid = (base_micros_utc + chrono::TimeDelta::seconds(mid_ttl))
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let expected_short = (base_utc + chrono::TimeDelta::seconds(short_ttl))
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let expected_naive_mid = (base_utc + chrono::TimeDelta::seconds(mid_ttl))
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true);

    let actual_mid = fetch_expiry(&mid_id).expect("mid expires_at stamped");
    let actual_short = fetch_expiry(&short_id).expect("short expires_at stamped");
    let actual_naive = fetch_expiry(&naive_mid_id).expect("naive mid expires_at stamped");

    assert_eq!(actual_mid, expected_mid);
    assert_eq!(actual_short, expected_short);
    assert_eq!(actual_naive, expected_naive_mid);
    for stamped in [&actual_mid, &actual_short, &actual_naive] {
        assert!(
            stamped.ends_with('Z') && stamped.len() == 27 && stamped.as_bytes()[19] == b'.',
            "#2462: v54 must emit canonical YYYY-MM-DDTHH:MM:SS.ffffffZ, got {stamped}"
        );
    }
    assert_eq!(fetch_expiry(&long_id), None, "Tier::Long must remain NULL");
    assert_eq!(
        fetch_expiry(&already_stamped_id).as_deref(),
        Some(existing_expiry),
        "pre-existing expires_at must remain untouched"
    );
    assert_eq!(
        fetch_expiry(&bad_clock_id),
        None,
        "unparseable created_at must be fail-safe skipped"
    );

    // Re-run must be idempotent (0 rows updated).
    let updated_pass2 = backfill_v54_tier_default_expiry(&conn).expect("v54 backfill pass 2");
    assert_eq!(updated_pass2, 0, "v54 backfill re-run must be idempotent");
}

#[cfg(feature = "sal-postgres")]
mod pg {
    use super::{
        TEST_AGENT_10398, TEST_NS_10398, TEST_STAMP_10398, assert_v17_case_post_migration,
        v17_cases,
    };
    use crate::common::{pg_barrier, pg_isolate};
    use ai_memory::models::{Memory, Tier};
    use ai_memory::store::postgres::PostgresStore;
    use ai_memory::store::{CallerContext, MemoryStore as _};
    use serde_json::Value;

    const SCRATCH_PREFIX: &str = "v17_10398";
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

    async fn create_scratch_db(admin: &str) -> pg_barrier::ScratchDb {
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
        db
    }

    #[test]
    fn pg_v17_governance_inherit_backfill_handles_explicit_null_and_is_idempotent_10398() {
        let _env_guard = crate::common::MultiEnvVarGuard::apply(&[]);
        let Some(admin) = admin_url() else { return };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(async move {
                let db = create_scratch_db(&admin).await;
                let url = db.url();

                // 1. Bootstrap schema and seed all 6 cases.
                let store1 = PostgresStore::connect_with_dim(&url, EMBEDDING_DIM)
                    .await
                    .expect("initial pg connect");
                let ctx = CallerContext::for_agent(TEST_AGENT_10398);
                let cases = v17_cases();
                let mut ids = Vec::with_capacity(cases.len());
                for (name, input_meta, _) in &cases {
                    let mem = Memory {
                        id: uuid::Uuid::new_v4().to_string(),
                        tier: Tier::Long,
                        namespace: TEST_NS_10398.to_string(),
                        title: format!("pg-v17-{name}"),
                        content: "body".to_string(),
                        created_at: TEST_STAMP_10398.to_string(),
                        updated_at: TEST_STAMP_10398.to_string(),
                        metadata: input_meta.clone(),
                        ..Memory::default()
                    };
                    let id = store1.store(&ctx, &mem).await.expect("seed pg v17 row");
                    // Restore exact input metadata (bypassing store-time metadata overlays for non-object cases).
                    sqlx::query("UPDATE memories SET metadata = $1 WHERE id = $2")
                        .bind(input_meta)
                        .bind(&id)
                        .execute(store1.pool())
                        .await
                        .expect("pin raw input metadata");
                    ids.push(id);
                }

                // Lower schema_version to 16 so the next connect executes `migrate_v17`.
                sqlx::query("DELETE FROM schema_version")
                    .execute(store1.pool())
                    .await
                    .expect("clear schema_version");
                sqlx::query("INSERT INTO schema_version (version) VALUES (16)")
                    .execute(store1.pool())
                    .await
                    .expect("stamp schema_version 16");
                store1.pool().close().await;
                drop(store1);

                // 2. Reconnect: triggers migrate_locked() -> migrate_v17() (pass 1).
                let store2 = PostgresStore::connect_with_dim(&url, EMBEDDING_DIM)
                    .await
                    .expect("reconnect to run migrate_v17 pass 1");
                let mut pass1_metas = Vec::with_capacity(cases.len());
                for id in &ids {
                    let meta: Value =
                        sqlx::query_scalar("SELECT metadata FROM memories WHERE id = $1")
                            .bind(id)
                            .fetch_one(store2.pool())
                            .await
                            .expect("read pg pass 1 metadata");
                    pass1_metas.push(meta);
                }

                // 3. Lower to 16 again and reconnect: prove idempotent re-run (pass 2).
                sqlx::query("DELETE FROM schema_version")
                    .execute(store2.pool())
                    .await
                    .expect("clear schema_version for pass 2");
                sqlx::query("INSERT INTO schema_version (version) VALUES (16)")
                    .execute(store2.pool())
                    .await
                    .expect("stamp schema_version 16 for pass 2");
                store2.pool().close().await;
                drop(store2);

                let store3 = PostgresStore::connect_with_dim(&url, EMBEDDING_DIM)
                    .await
                    .expect("reconnect to run migrate_v17 pass 2");
                let mut pass2_metas = Vec::with_capacity(cases.len());
                for id in &ids {
                    let pass2: Value =
                        sqlx::query_scalar("SELECT metadata FROM memories WHERE id = $1")
                            .bind(id)
                            .fetch_one(store3.pool())
                            .await
                            .expect("read pg pass 2 metadata");
                    pass2_metas.push(pass2);
                }

                // Close pool and drop scratch DB BEFORE assertions so even a red-phase failure drops cleanly.
                store3.pool().close().await;
                drop(store3);
                drop(db);

                for ((name, _, expected), (pass1, pass2)) in
                    cases.iter().zip(pass1_metas.iter().zip(&pass2_metas))
                {
                    assert_v17_case_post_migration("postgres-pass1", name, pass1, expected);
                    assert_eq!(
                        pass2, pass1,
                        "postgres #10398 migrate_v17 re-run must be idempotent for `{name}`"
                    );
                }
            });
    }
}
