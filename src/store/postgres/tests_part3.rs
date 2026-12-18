// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::tests_support::*;
use super::*;

/// v1.0.0 #2564 — the zeroed-stamp corroboration probe must be VALID and
/// CORRECT against a real PostgreSQL server, not merely plausible.
///
/// This is the one arm of the low-end guard that cannot be exercised by
/// simply connecting: `connect_*` and `migrate_locked` run the probe only
/// when the observed stamp is `< 1`, and a healthy test database is at the
/// tip. So the SQL would otherwise ship never having been parsed by
/// postgres — a fail-CLOSED guard whose refusal path errors on a syntax or
/// catalogue mistake is a guard that converts a repairable incident into an
/// opaque one. Run it directly instead.
///
/// It must answer `true` here: this database holds `memories` rows AND
/// carries `memories.confidence`, which is exactly the structural
/// corroboration that a stamp of 0 would be impossible. (The negative
/// cases — no relation, no rows, pre-v2 shape — are covered backend-
/// agnostically in `tests/schema_stamp_zeroed_guard_2564.rs`.)
#[tokio::test]
async fn live_schema_stamp_zero_corroboration_probe_is_valid_sql_2564() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    // Guarantee at least one durable row so the EXISTS half is true
    // regardless of what else ran against this shared database.
    let ctx = CallerContext::for_agent("ai:sal-test");
    let ns = format!("stamp-probe-2564-{}", uuid::Uuid::new_v4());
    let mem = sample_memory(
        &format!("test-{}", uuid::Uuid::new_v4()),
        &ns,
        "stamp probe row",
        "durable row so the corroboration probe has something to see",
    );
    store.store(&ctx, &mem).await.expect("store");

    let impossible = schema_stamp_zero_is_impossible(&store.pool)
        .await
        .expect("#2564: the corroboration probe must be valid postgres SQL");
    assert!(
        impossible,
        "#2564: a populated, post-v2 database must corroborate that a zero \
         schema stamp is structurally impossible"
    );

    // The half that a one-statement probe got WRONG. PostgreSQL resolves
    // relation references at PARSE time, so guarding
    // `EXISTS(SELECT 1 FROM memories …)` behind `to_regclass('memories')
    // IS NOT NULL` in ONE statement still fails with
    // `relation "memories" does not exist` on a database that has none —
    // and `connect_*` runs this gate PRE-BOOTSTRAP, where that is the
    // NORMAL state of every fresh install. A probe that errors there turns
    // an integrity guard into a total availability outage: no fresh
    // postgres deployment could ever bootstrap.
    //
    // Pin the PRODUCTION catalogue-only constant — not a restated
    // `$1 || '.memories'` cousin — under `SET LOCAL search_path` in a
    // transaction, so `to_regclass('memories')` resolves the same way
    // `connect_*` does and the pooled connection's GUC is not mutated.
    let scratch = format!("stamp_probe_2564_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA \"{scratch}\""))
        .execute(&store.pool)
        .await
        .expect("create scratch schema");

    {
        let mut tx = store
            .pool
            .begin()
            .await
            .expect("begin public-search_path tx");
        sqlx::query("SET LOCAL search_path TO public")
            .execute(&mut *tx)
            .await
            .expect("SET LOCAL search_path public");
        let public_answer: bool = sqlx::query_scalar(SELECT_SCHEMA_STAMP_MEMORIES_IS_POST_V2_SQL)
            .fetch_one(&mut *tx)
            .await
            .expect(
                "#2564: SELECT_SCHEMA_STAMP_MEMORIES_IS_POST_V2_SQL must parse \
                     under SET LOCAL search_path",
            );
        assert!(
            public_answer,
            "#2564: production catalogue-only SQL must see memories.confidence \
             on a populated public schema"
        );
        tx.rollback().await.expect("rollback public-search_path tx");
    }

    let empty_schema_answer: Result<bool, sqlx::Error> = {
        let mut tx = store
            .pool
            .begin()
            .await
            .expect("begin empty-schema search_path tx");
        sqlx::query(&format!("SET LOCAL search_path TO \"{scratch}\""))
            .execute(&mut *tx)
            .await
            .expect("SET LOCAL search_path scratch");
        let answer = sqlx::query_scalar(SELECT_SCHEMA_STAMP_MEMORIES_IS_POST_V2_SQL)
            .fetch_one(&mut *tx)
            .await;
        tx.rollback()
            .await
            .expect("rollback empty-schema search_path tx");
        answer
    };
    sqlx::query(&format!("DROP SCHEMA \"{scratch}\" CASCADE"))
        .execute(&store.pool)
        .await
        .expect("drop scratch schema");
    let answered = empty_schema_answer.expect(
        "#2564: the catalogue-only step must ANSWER for a missing relation, \
         never error — every fresh install depends on it",
    );
    assert!(
        !answered,
        "#2564: a database with no `memories` relation offers no \
         corroboration, so a zero stamp there is legitimate"
    );
}

#[tokio::test]
async fn live_store_get_roundtrip() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    // #1278 — uuid-randomize namespace so the (title, namespace)
    // upsert-by-title path can't collide with a prior test run's
    // row when the postgres DB is shared across runs.
    let ns = format!("sal-test-{}", uuid::Uuid::new_v4());
    let mem = sample_memory(
        &format!("test-{}", uuid::Uuid::new_v4()),
        &ns,
        "hello",
        "quick brown fox jumps over the lazy dog",
    );
    let returned = store.store(&ctx, &mem).await.expect("store");
    assert_eq!(returned, mem.id);
    let fetched = store.get(&ctx, &mem.id).await.expect("get");
    assert_eq!(fetched.title, "hello");
    assert_eq!(fetched.namespace, ns);
}

#[tokio::test]
async fn live_search_finds_fts_match() {
    let Some(url) = postgres_url() else {
        return;
    };
    let store = PostgresStore::connect(&url).await.unwrap();
    let ctx = CallerContext::for_agent("ai:sal-test");
    // #1278 — uuid-randomize namespace so the (title, namespace)
    // upsert path can't return a stale prior-run row id.
    let ns = format!("sal-search-{}", uuid::Uuid::new_v4());
    let id = format!("search-test-{}", uuid::Uuid::new_v4());
    let mem = sample_memory(
        &id,
        &ns,
        "uniquephrase xyzzy42",
        "body containing uniquephrase xyzzy42 as a distinctive token",
    );
    store.store(&ctx, &mem).await.unwrap();
    let filter = Filter {
        namespace: Some(ns.clone()),
        limit: 5,
        ..Filter::default()
    };
    let hits = store
        .search(&ctx, "xyzzy42", &filter)
        .await
        .expect("search");
    assert!(hits.iter().any(|m| m.id == id));
}

#[tokio::test]
async fn live_delete_removes_row() {
    let Some(url) = postgres_url() else {
        return;
    };
    let store = PostgresStore::connect(&url).await.unwrap();
    let ctx = CallerContext::for_agent("ai:sal-test");
    // #1278 — uuid-randomize namespace.
    let ns = format!("sal-del-{}", uuid::Uuid::new_v4());
    let id = format!("del-test-{}", uuid::Uuid::new_v4());
    let mem = sample_memory(&id, &ns, "to be deleted", "soon gone");
    store.store(&ctx, &mem).await.unwrap();
    store.delete(&ctx, &id).await.expect("delete");
    let err = store.get(&ctx, &id).await.unwrap_err();
    match err {
        StoreError::NotFound { id: missing } => assert_eq!(missing, id),
        other => panic!("expected NotFound, got {other:?}"),
    }
}

// ------------------------------------------------------------------
// Regression tests for v0.6.0 blockers #294, #295, #296.
// ------------------------------------------------------------------

/// Blocker #294 — upsert on (title, namespace) matches SQLite.
///
/// Two stores with identical (title, namespace) but different ids
/// must collapse into one row on Postgres (keyed by the existing
/// row's id) rather than producing two rows.
#[tokio::test]
async fn upserts_by_title_namespace_not_id() {
    let Some(url) = postgres_url() else {
        return;
    };
    let store = PostgresStore::connect(&url).await.unwrap();
    let ctx = CallerContext::for_agent("ai:sal-test");
    let ns = format!("sal-upsert-{}", uuid::Uuid::new_v4());
    // #1278 — uuid-randomize id to avoid pkey collision on test re-run
    // against a non-truncated postgres DB.
    let id_a = format!("upsert-a-{}", uuid::Uuid::new_v4());
    let id_b = format!("upsert-b-{}", uuid::Uuid::new_v4());
    let first = sample_memory(&id_a, &ns, "shared title", "first body");
    let second = sample_memory(&id_b, &ns, "shared title", "second body");
    let id_first = store.store(&ctx, &first).await.unwrap();
    let id_second = store.store(&ctx, &second).await.unwrap();
    assert_eq!(id_first, id_second, "upsert should return the same id");
    // Namespace list must contain exactly one row with the shared title.
    let filter = Filter {
        namespace: Some(ns.clone()),
        limit: 10,
        ..Filter::default()
    };
    let listed = store.list(&ctx, &filter).await.unwrap();
    assert_eq!(listed.len(), 1, "expected single upserted row");
    assert_eq!(listed[0].content, "second body");
}

/// Blocker #295 — metadata.agent_id is SQL-layer-immutable on UPSERT.
#[tokio::test]
async fn upsert_preserves_agent_id() {
    let Some(url) = postgres_url() else {
        return;
    };
    let store = PostgresStore::connect(&url).await.unwrap();
    // Use admin ctx so the SAL-level scope=private filter (#910) doesn't
    // mask the row — this test is about agent_id IMMUTABILITY (Blocker
    // #295), not visibility scoping. With `for_agent("ai:sal-test")`
    // the .get() post-filter returns NotFound against an
    // "ai:alice"-owned row.
    let ctx = CallerContext::for_admin("ai:sal-test");
    let ns = format!("sal-agent-{}", uuid::Uuid::new_v4());

    // #1278 — uuid-randomize id to avoid pkey collision on test re-run
    // against a non-truncated postgres DB.
    let id_a = format!("agent-1-{}", uuid::Uuid::new_v4());
    let id_b = format!("agent-2-{}", uuid::Uuid::new_v4());
    let mut first = sample_memory(&id_a, &ns, "owned-by-alice", "original");
    first.metadata = serde_json::json!({"agent_id": "ai:alice"});
    store.store(&ctx, &first).await.unwrap();

    // Second store with the same (title, ns) but claims a different agent_id.
    let mut second = sample_memory(&id_b, &ns, "owned-by-alice", "replayed");
    second.metadata = serde_json::json!({"agent_id": "ai:attacker"});
    store.store(&ctx, &second).await.unwrap();

    let got = store
        .get(&ctx, &store.store(&ctx, &second).await.unwrap())
        .await
        .unwrap();
    assert_eq!(
        got.metadata.get("agent_id").and_then(|v| v.as_str()),
        Some("ai:alice"),
        "agent_id must be pinned to the original writer"
    );
}

/// Blocker #296 — tier never downgrades on UPDATE.
#[tokio::test]
async fn update_refuses_tier_downgrade() {
    let Some(url) = postgres_url() else {
        return;
    };
    let store = PostgresStore::connect(&url).await.unwrap();
    let ctx = CallerContext::for_agent("ai:sal-test");

    // #1278 — uuid-randomize namespace so the (title, namespace)
    // upsert path can't return a stale prior-run row id.
    let ns = format!("sal-tier-{}", uuid::Uuid::new_v4());
    let id = format!("tier-test-{}", uuid::Uuid::new_v4());
    let mut mem = sample_memory(&id, &ns, "long-pinned", "must not downgrade");
    mem.tier = Tier::Long;
    store.store(&ctx, &mem).await.unwrap();

    // Attempt to downgrade Long -> Short via update patch.
    let patch = UpdatePatch {
        tier: Some(Tier::Short),
        ..UpdatePatch::default()
    };
    store.update(&ctx, &id, patch).await.unwrap();

    let got = store.get(&ctx, &id).await.unwrap();
    assert!(
        matches!(got.tier, Tier::Long),
        "tier must remain Long (got {:?})",
        got.tier
    );
}

/// Verify migration is idempotent: running twice produces the same result.
/// Tests that ALTER TABLE/CREATE INDEX operations are guarded with
/// IF NOT EXISTS checks, and that schema_version is correctly recorded.
#[tokio::test]
async fn migration_v15_is_idempotent() {
    let Some(url) = postgres_url() else {
        eprintln!("skipping: no AI_MEMORY_TEST_POSTGRES_URL");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");

    // Read schema version after first connect (migration runs implicitly).
    let first_version: Option<i32> =
        sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) FROM schema_version")
            .fetch_optional(&store.pool)
            .await
            .expect("read version after first connect");

    // Run migration again explicitly (should be a no-op).
    store.migrate().await.expect("migrate again");

    // Verify schema version hasn't changed (idempotent).
    let second_version: Option<i32> =
        sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) FROM schema_version")
            .fetch_optional(&store.pool)
            .await
            .expect("read version after second migrate");

    assert_eq!(
        first_version, second_version,
        "schema version must be stable across repeated migrations"
    );

    // Verify the v15 columns exist (created or already existed).
    let has_valid_from: Option<(i32,)> = sqlx::query_as(
        "SELECT 1 FROM information_schema.columns
         WHERE table_name='memory_links' AND column_name='valid_from'",
    )
    .fetch_optional(&store.pool)
    .await
    .expect("check valid_from column");
    assert!(has_valid_from.is_some(), "valid_from column must exist");

    let has_entity_aliases_idx: Option<(String,)> = sqlx::query_as(
        "SELECT indexname FROM pg_indexes WHERE indexname='idx_entity_aliases_alias'",
    )
    .fetch_optional(&store.pool)
    .await
    .expect("check entity_aliases index");
    assert!(
        has_entity_aliases_idx.is_some(),
        "idx_entity_aliases_alias must exist"
    );
}

// ------------------------------------------------------------------
// v0.7.0 Wave 2 — schema parity v17 → v28.
//
// Each test below either asserts the bootstrap shape (CREATE TABLE
// / CREATE INDEX present after `connect`) or exercises a tiny CRUD
// round-trip against the new substrate. All tests skip cleanly
// when AI_MEMORY_TEST_POSTGRES_URL is unset so the default offline
// flow stays green.
// ------------------------------------------------------------------

#[test]
fn init_schema_advertises_full_v28_shape() {
    // Sanity-check the bootstrap SQL covers every load-bearing
    // table/column added between v17 and v28. A typo'd rename or
    // an accidental drop catches here in CI rather than on the
    // first live `connect()` against a populated host.
    for needle in [
        // v17 — governance.inherit (no DDL, runtime backfill only).
        // v18 — embedding_dim columns + archive lossless.
        "embedding_dim",
        "original_tier",
        "original_expires_at",
        // v19 — webhook event_types column. The companion
        // `idx_subscriptions_event_types` is LADDER-OWNED (#2424): it indexes
        // this ALTER-added column, so it must NOT appear in the bootstrap.
        "event_types",
        // v20 — capability-expansion audit_log.
        "CREATE TABLE IF NOT EXISTS audit_log",
        "idx_audit_log_agent_id",
        // v21 — pending_actions timeout sweeper.
        "default_timeout_seconds",
        "expired_at",
        "pending_actions_status_requested_idx",
        // v22 — memory_transcripts substrate.
        "CREATE TABLE IF NOT EXISTS memory_transcripts",
        "idx_memory_transcripts_namespace_created",
        // v23 — memory_links.attest_level. The index is LADDER-OWNED (#2424).
        "attest_level",
        // v24 — memory_transcript_links join table.
        "CREATE TABLE IF NOT EXISTS memory_transcript_links",
        "idx_mtl_transcript",
        "idx_mtl_memory",
        // v25 — transcript archive lifecycle. The index is LADDER-OWNED (#2424).
        "archived_at",
        // v26 — signed_events audit chain.
        "CREATE TABLE IF NOT EXISTS signed_events",
        "idx_signed_events_agent",
        // v27 — A2A correlation IDs + DLQ.
        "CREATE TABLE IF NOT EXISTS subscription_events",
        "CREATE TABLE IF NOT EXISTS subscription_dlq",
        // `idx_subscription_events_correlation` is LADDER-OWNED (#2424).
        "correlation_id",
        "idx_subscription_dlq_correlation",
        // v28 — agent_quotas.
        "CREATE TABLE IF NOT EXISTS agent_quotas",
        "idx_agent_quotas_agent_id",
    ] {
        assert!(
            INIT_SCHEMA.contains(needle),
            "postgres_schema.sql missing expected v17-v28 fragment: {needle}"
        );
    }
}

/// #2424 — the INVERSE of the shape test above, and the half that actually
/// guards the GA blocker.
///
/// `connect()` replays `INIT_SCHEMA` on EVERY open, ALWAYS before `migrate`,
/// so an inline `CREATE INDEX` over a column the ladder `ALTER`-adds is
/// absent on a LEGACY database and CRASHES the open — v67-v73 died on
/// `memories.cid`, v74-v83 on `memories.embedding_space`. Each index below
/// is therefore LADDER-OWNED: created only by the `migrate_vN` arm that adds
/// its column (fresh installs still get it — a fresh DB reads
/// `current_version = 0` and runs every arm).
///
/// Asserting on the CREATE STATEMENT rather than the bare name is
/// deliberate: the schema file NAMES each of these in an explanatory
/// comment, so a bare-name check would pass vacuously against the comment
/// and silently stop guarding anything.
#[test]
fn init_schema_never_inlines_a_ladder_owned_index_2424() {
    for index in [
        "idx_memories_target_agent_id",
        "idx_memories_embedding_dim",
        "idx_memories_ns_dim",
        "idx_memories_cid",
        "idx_memories_embedding_space",
        "idx_links_temporal_src",
        "idx_links_temporal_tgt",
        "idx_links_relation",
        "idx_memory_links_attest_level",
        "idx_memory_transcripts_archived_at",
        "idx_recall_observations_agent_id",
        "idx_recall_observations_namespace",
        "idx_signed_events_sequence",
        "idx_subscription_events_correlation",
        "idx_subscriptions_event_types",
    ] {
        for stmt in [
            format!("CREATE INDEX IF NOT EXISTS {index}"),
            format!("CREATE UNIQUE INDEX IF NOT EXISTS {index}"),
            format!("CREATE INDEX {index}"),
            format!("CREATE UNIQUE INDEX {index}"),
        ] {
            assert!(
                !INIT_SCHEMA.contains(&stmt),
                "#2424: postgres_schema.sql creates `{index}` inline, but that index covers a \
                 column the migrate ladder ALTER-adds. The bootstrap replays over LEGACY \
                 databases BEFORE the ladder runs, so the column is absent and this DDL \
                 CRASHES connect() — the deployment cannot start. Move it back into the \
                 migrate_vN arm that adds the column."
            );
        }
    }
}

#[test]
fn current_schema_version_matches_sqlite_ladder() {
    // Pin the parity invariant: Postgres tracks the SQLite
    // CURRENT_SCHEMA_VERSION except for the postgres-only ladder
    // steps below. v29 is Postgres-only (in-place `vector(N)`
    // conversion helper); v30 is Postgres-only too (M15 —
    // `memories_metadata_is_object` CHECK; SQLite doesn't carry an
    // analogue because the SQLite metadata column has no JSON
    // type-checking primitive equivalent to `jsonb_typeof`). v31
    // mirrors SQLite v29 (`memories.reflection_depth`, v0.7.0
    // Task 1/8 — recursive learning). v32 mirrors SQLite v33 — the
    // v0.7.1-fold (#687/#688) SQL-side CHECK constraint on
    // `memory_links.relation`. v33 mirrors SQLite v34 — V-4
    // closeout (#698) signed_events cross-row hash chain.
    //
    // v42-v46 land via #894 (PG+AGE parity for provenance Gaps 1-7):
    //   v42 = memories.version BIGINT (Gap 1 #884)
    //   v43 = memories.source_uri upgrade-path + partial index (Gap 2 #885)
    //   v44 = recall_observations table (Gap 3 #886)
    //   v45 = edit_source archive metadata + lookup indexes (Gap 5 #888)
    //   v46 = memory_links temporal columns (Gap 7 / #860)
    //   v47 = memory_links persona-signing atomicity CHECK (#902)
    //   v48 = federation_push_dlq table (Track D #933)
    //   v49 = archived_memories full v0.7.0 column carry (#1025) —
    //         adds 14 columns (reflection_depth, atomised_into, atom_of,
    //         memory_kind, entity_id, persona_version, citations,
    //         source_uri, source_span, confidence_source,
    //         confidence_signals, confidence_decayed_at,
    //         mentioned_entity_id, version) so archive → restore is
    //         lossless for the full v0.7.0 Memory shape.
    //   v50 = per-namespace K8 quota dimension (#1156) — extends
    //         `agent_quotas` PRIMARY KEY from `(agent_id)` to
    //         `(agent_id, namespace)` so per-namespace allotments
    //         hold even when a single agent operates across many
    //         namespaces.
    //
    // A future bump on either side without the corresponding port
    // re-trips this assertion before the migration runner gets a
    // chance to write a partial schema to disk. No hardcoded
    // literal — the cross-adapter SSOT tripwire pins
    // `postgres::CURRENT_SCHEMA_VERSION` against the sqlite
    // `storage::migrations::current_schema_version()` accessor.
    assert_eq!(
        i64::from(CURRENT_SCHEMA_VERSION),
        crate::storage::migrations::current_schema_version(),
        "postgres CURRENT_SCHEMA_VERSION must track the sqlite SSOT \
         (storage::migrations::CURRENT_SCHEMA_VERSION). A bump on either \
         side without the corresponding port re-trips this assertion."
    );
}

#[tokio::test]
async fn live_migration_reaches_current_schema_version() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");

    let stamped: Option<i32> = sqlx::query_scalar("SELECT MAX(version) FROM schema_version")
        .fetch_optional(&store.pool)
        .await
        .expect("read max schema_version");
    assert_eq!(
        stamped,
        Some(CURRENT_SCHEMA_VERSION),
        "schema_version must reach CURRENT_SCHEMA_VERSION"
    );
}

#[tokio::test]
async fn live_migration_v17_to_current_is_idempotent() {
    // Run migrate() twice and assert the schema_version is stable;
    // the IF NOT EXISTS DDL + column-existence guards mean every
    // migrate_vN must be a no-op on a populated database.
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");

    let first: Option<i32> = sqlx::query_scalar("SELECT MAX(version) FROM schema_version")
        .fetch_optional(&store.pool)
        .await
        .expect("read first version");

    store.migrate().await.expect("migrate again");

    let second: Option<i32> = sqlx::query_scalar("SELECT MAX(version) FROM schema_version")
        .fetch_optional(&store.pool)
        .await
        .expect("read second version");

    assert_eq!(first, second, "migrate() must be idempotent");
    assert_eq!(second, Some(CURRENT_SCHEMA_VERSION));
}

#[tokio::test]
async fn live_v18_data_integrity_columns_present() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    for (table, column) in [
        ("memories", "embedding_dim"),
        ("archived_memories", "embedding"),
        ("archived_memories", "embedding_dim"),
        ("archived_memories", "original_tier"),
        ("archived_memories", "original_expires_at"),
    ] {
        assert_column_exists(&store.pool, table, column).await;
    }
    assert_index_exists(&store.pool, "idx_memories_embedding_dim").await;
    assert_index_exists(&store.pool, "idx_memories_ns_dim").await;
}

#[tokio::test]
async fn live_v19_webhook_event_types_present() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    assert_column_exists(&store.pool, "subscriptions", "event_types").await;
    assert_index_exists(&store.pool, "idx_subscriptions_event_types").await;
}

#[tokio::test]
async fn live_v20_audit_log_table_present() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    assert_relation_exists(&store.pool, "audit_log").await;
    assert_index_exists(&store.pool, "idx_audit_log_agent_id").await;
    assert_index_exists(&store.pool, "idx_audit_log_timestamp").await;
    assert_index_exists(&store.pool, "idx_audit_log_event_type").await;

    // CRUD round-trip — the K8 attested-cortex epic queries this
    // by (agent_id, timestamp). Insert / read / delete to prove the
    // table is functionally writable, not just present.
    let now = chrono::Utc::now();
    let id = format!("audit-{}", uuid::Uuid::new_v4());
    sqlx::query(
        "INSERT INTO audit_log
         (id, agent_id, event_type, requested_family, granted, attestation_tier, timestamp)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&id)
    .bind("ai:test")
    .bind("capability_expansion")
    .bind("kg")
    .bind(true)
    .bind(Option::<&str>::None)
    .bind(now)
    .execute(&store.pool)
    .await
    .expect("insert audit_log row");

    let granted: bool = sqlx::query_scalar("SELECT granted FROM audit_log WHERE id = $1")
        .bind(&id)
        .fetch_one(&store.pool)
        .await
        .expect("read audit_log row");
    assert!(granted, "round-trip should preserve granted=true");

    sqlx::query("DELETE FROM audit_log WHERE id = $1")
        .bind(&id)
        .execute(&store.pool)
        .await
        .expect("delete audit_log row");
}

#[tokio::test]
async fn live_v21_pending_actions_timeout_columns_present() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    assert_column_exists(&store.pool, "pending_actions", "default_timeout_seconds").await;
    assert_column_exists(&store.pool, "pending_actions", "expired_at").await;
    assert_index_exists(&store.pool, "pending_actions_status_requested_idx").await;
}

#[tokio::test]
async fn live_v22_memory_transcripts_table_present() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    assert_relation_exists(&store.pool, "memory_transcripts").await;
    assert_index_exists(&store.pool, "idx_memory_transcripts_namespace_created").await;
}

#[tokio::test]
async fn live_v24_transcript_links_and_kg_views_present() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    assert_relation_exists(&store.pool, "memory_transcript_links").await;
    assert_index_exists(&store.pool, "idx_mtl_transcript").await;
    assert_index_exists(&store.pool, "idx_mtl_memory").await;
    // F6 KG views are the Postgres-only addition tied to the v24 stamp.
    assert_relation_exists(&store.pool, "kg_query_view").await;
    assert_relation_exists(&store.pool, "kg_timeline_view").await;
    // kg_find_paths is a function — probe via pg_proc.
    let fn_exists: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM pg_proc WHERE proname = 'kg_find_paths'")
            .fetch_optional(&store.pool)
            .await
            .expect("query pg_proc for kg_find_paths");
    assert!(fn_exists.is_some(), "kg_find_paths function must exist");
}

#[tokio::test]
async fn live_v25_transcript_archive_lifecycle_present() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    assert_column_exists(&store.pool, "memory_transcripts", "archived_at").await;
    assert_index_exists(&store.pool, "idx_memory_transcripts_archived_at").await;
}

#[tokio::test]
async fn live_v26_signed_events_table_present() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    assert_relation_exists(&store.pool, "signed_events").await;
    for idx in [
        "idx_signed_events_agent",
        "idx_signed_events_type",
        "idx_signed_events_timestamp",
    ] {
        assert_index_exists(&store.pool, idx).await;
    }

    // Append-only round-trip — INSERT then SELECT. Mirrors the
    // single-writer contract documented on signed_events: no
    // UPDATE / DELETE call site is allowed to land in production
    // src/ (enforced by the
    // `append_only_invariant_no_mutators_in_src` test in
    // src/signed_events.rs). The test row uses a UUIDv4 id so
    // re-runs against the same disposable database accumulate
    // bounded inert rows rather than colliding.
    let id = format!("se-{}", uuid::Uuid::new_v4());
    let payload_hash = vec![0u8; 32];
    let now = chrono::Utc::now();
    sqlx::query(
        "INSERT INTO signed_events
         (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&id)
    .bind("ai:test")
    .bind("memory_link.created")
    .bind(&payload_hash)
    .bind(Option::<Vec<u8>>::None)
    .bind("unsigned")
    .bind(now)
    .execute(&store.pool)
    .await
    .expect("insert signed_events row");

    let level: String = sqlx::query_scalar("SELECT attest_level FROM signed_events WHERE id = $1")
        .bind(&id)
        .fetch_one(&store.pool)
        .await
        .expect("read signed_events row");
    assert_eq!(level, "unsigned");
}

#[tokio::test]
async fn live_v27_subscription_events_and_dlq_present() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    assert_relation_exists(&store.pool, "subscription_events").await;
    assert_relation_exists(&store.pool, "subscription_dlq").await;
    for idx in [
        "idx_subscription_events_correlation",
        "idx_subscription_events_subscription",
        "idx_subscription_dlq_subscription",
        "idx_subscription_dlq_correlation",
    ] {
        assert_index_exists(&store.pool, idx).await;
    }
    assert_column_exists(&store.pool, "subscription_events", "correlation_id").await;
}

#[tokio::test]
async fn live_v28_agent_quotas_table_present_and_writable() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    assert_relation_exists(&store.pool, "agent_quotas").await;
    assert_index_exists(&store.pool, "idx_agent_quotas_agent_id").await;

    // Round-trip — INSERT defaults, SELECT defaults, UPDATE counter,
    // DELETE. Proves the BIGINT defaults match the SQLite ones
    // (1000/100MiB/5000) byte-for-byte so the K8 sweep loop's
    // "first-write" path will produce identical rows on either
    // backend.
    let agent = format!("ai:quota-test-{}", uuid::Uuid::new_v4());
    let now = chrono::Utc::now();
    sqlx::query(
        "INSERT INTO agent_quotas
         (agent_id, day_started_at, created_at, updated_at)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&agent)
    .bind(now)
    .bind(now)
    .bind(now)
    .execute(&store.pool)
    .await
    .expect("insert agent_quotas row");

    let (max_mem, max_bytes, max_links): (i64, i64, i64) = sqlx::query_as(
        "SELECT max_memories_per_day, max_storage_bytes, max_links_per_day
         FROM agent_quotas WHERE agent_id = $1",
    )
    .bind(&agent)
    .fetch_one(&store.pool)
    .await
    .expect("read agent_quotas row");
    assert_eq!(max_mem, 1000);
    assert_eq!(max_bytes, 104_857_600);
    assert_eq!(max_links, 5000);

    sqlx::query("DELETE FROM agent_quotas WHERE agent_id = $1")
        .bind(&agent)
        .execute(&store.pool)
        .await
        .expect("delete agent_quotas row");
}
