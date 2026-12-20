// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Test helpers and rationale notes extracted from `src/cli/schema_init.rs`.
//!
//! Keeps `src/cli/schema_init.rs` under the module size ceiling while keeping
//! the `#9960` embedding-dim conversion sites and `#10091` `rusqlite` opener
//! sites anchored in their pinned file.

// --------------------------------------------------------------------
// v0.7.0 L3 — Postgres in-place `vector(N)` conversion.
//
// This integration test requires a running Postgres with pgvector
// installed. Set `AI_MEMORY_TEST_POSTGRES_URL` to the connection
// string and run with `--features sal-postgres --ignored`:
//
//   docker compose -f packaging/docker-compose.postgres.yml up -d
//   AI_MEMORY_TEST_POSTGRES_URL=postgres://ai_memory:dev_password@localhost:5433/ai_memory \
//     AI_MEMORY_NO_CONFIG=1 cargo test \
//     --features sal-postgres \
//     schema_init_postgres_embedding_dim_conversion \
//     -- --ignored --nocapture
//
// The test (1) inits at 384, (2) verifies dim=384, (3) runs
// schema-init with embedding_dim=768, (4) verifies dim=768 and
// embedding_dim_migrated=true, (5) re-runs at 768 to confirm
// idempotence (embedding_dim_migrated=false), (6) restores the
// shared column back to 384 on the way out.
//
// #2295 — this test previously left the shared
// `AI_MEMORY_TEST_POSTGRES_URL` database's `memories.embedding`
// column at `vector(768)` on exit, which broke the
// `live_store_with_embedding_*` tests (hardcoded to a 384-dim
// vector via `PostgresStore::connect`) when both landed in the
// same `cargo test --features sal-postgres --lib --
// --include-ignored --test-threads=1` binary. `RestoreDimOnDrop`
// in `schema_init::tests` is an RAII teardown guard (same shape as
// `tests/common/postgres_env.rs::SchemaCleanupGuard`) that
// restores the column to 384 even if an assertion panics
// mid-test, so the shared schema is left exactly as this test
// found it.
//
// #3888 — the teardown restore in `RestoreDimOnDrop::drop` is bounded
// at the teardown itself. It was never "unbounded": the connect is
// already bounded by the pool `acquire_timeout` (30s), and an ordinary
// DDL lock wait is bounded by the `after_connect` envelope
// (`lock_timeout` 5s). The long wait is the conversion call's BOOTSTRAP
// taking the migration ADVISORY lock on a DEDICATED connection whose
// timeouts are CLEARED by `prepare_migration_lock_connection`
// (SQL_CLEAR_*), then polling `pg_try_advisory_lock` for up to
// `MIGRATION_LOCK_WAIT_TIMEOUT_MS` = 2 * `INDEX_BUILD_TIMEOUT_MS`
// = 1800s, with DDL statements under `DDL_STATEMENT_TIMEOUT_MS`
// = 600s. So a teardown whose bootstrap finds that lock held parks
// up to ~1800 + 600 = ~2400s — i.e. this test teardown INHERITS a
// 30-minute production index-build budget that EXCEEDS the #1492 CI
// watchdog (~2100s), which then reaps the whole binary AFTER every
// test already PASSED (no summary line, no process exit). The
// `join()` blocks on that whole wait. Captured live on two
// independent runners: State S, this worker parked in `ep_poll`,
// the joiner in `futex_do_wait`, ZERO `anon_pipe_write` (a leaked
// runtime, not stdout backpressure). No PER-PHASE timeout can reach
// a budget that lives inside the store's own bootstrap, so the ONLY
// correct shape is a `tokio::time::timeout` around the WHOLE
// restore future — it bounds every phase (connect, TLS,
// `after_connect`, and the bootstrap advisory-lock poll + its DDL);
// the `enable_all()` current-thread runtime drives its own timer,
// so the bound fires even while the only pending future is parked
// on a socket or a lock. The restore is a best-effort tidy of the
// SHARED test schema — on timeout it is SKIPPED (a named,
// non-hanging failure), which can leave the column at 768 and red a
// later pg test that assumes 384; 30s trades that rare downstream
// red for the guarantee that matters (the join always returns, the
// binary always exits), and is generous headroom over a healthy
// restore while still ~70x under the migration-lock budget above.
// `budget` is `self.budget`, which the real teardown sets to
// `RESTORE_BUDGET` (30s) and the RED-first test overrides.
// --------------------------------------------------------------------

#[cfg(feature = "sal-postgres")]
use super::*;

#[cfg(feature = "sal-postgres")]
pub(super) async fn assert_v96_trigger_once(inspect: &sqlx::PgPool, msg: &str) {
    let trigger_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pg_trigger t \
         JOIN pg_class c ON c.oid = t.tgrelid \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = 'public' AND c.relname = 'memories' \
         AND t.tgname = 'memories_embed_skip_clear' AND NOT t.tgisinternal",
    )
    .fetch_one(inspect)
    .await
    .expect("inspect v96 trigger");
    assert_eq!(trigger_count, 1, "{msg}");
}

#[cfg(feature = "sal-postgres")]
pub(super) async fn run_step1_init_384_and_seed_marker(url: &str) -> sqlx::PgPool {
    // Step 1 — init at the default 384 dim.
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SchemaInitArgs {
        store_url: Some(url.to_string()),
        json: true,
        embedding_dim: Some(384),
        force_reembed: false,
    };
    run(&args, None, &mut out).await.expect("schema-init 384");
    let raw = String::from_utf8(stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).expect("parseable JSON");
    assert_eq!(v["embedding_dim"].as_i64(), Some(384), "initial dim: {v}");

    let inspect = sqlx::PgPool::connect(url)
        .await
        .expect("connect schema-init inspection pool");
    assert_v96_trigger_once(&inspect, "current v96 trigger must be installed").await;

    // Seed the derived cache behind a row with a live vector. The
    // conversion's NULL update must fire v96 BEFORE the trigger is
    // temporarily dropped, otherwise this marker would survive stale.
    sqlx::query(
        "INSERT INTO memories (id, tier, namespace, title, content, source, embedding) \
         VALUES ('issue-3491-trigger', 'mid', 'issue-3491', 'trigger', 'before', 'test', \
                 array_fill(0.25::real, ARRAY[384])::vector) \
         ON CONFLICT (id) DO UPDATE SET content = EXCLUDED.content, \
                                        embedding = EXCLUDED.embedding",
    )
    .execute(&inspect)
    .await
    .expect("seed 384-dim memory");
    sqlx::query(
        "INSERT INTO embed_skip \
         (memory_id, agent_id, key_fingerprint, reason) \
         VALUES ('issue-3491-trigger', 'ai:3491', 'fp-before', 'oversize')",
    )
    .execute(&inspect)
    .await
    .expect("seed pre-conversion embed skip marker");

    inspect
}

#[cfg(feature = "sal-postgres")]
pub(super) async fn run_step2_convert_768_and_verify_trigger(url: &str, inspect: &sqlx::PgPool) {
    // Step 2 — re-run at 768; expect conversion + WARN.
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SchemaInitArgs {
        store_url: Some(url.to_string()),
        json: true,
        embedding_dim: Some(768),
        force_reembed: true,
    };
    run(&args, None, &mut out).await.expect("schema-init 768");
    let raw = String::from_utf8(stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).expect("parseable JSON");
    assert_eq!(
        v["embedding_dim"].as_i64(),
        Some(768),
        "post-conversion: {v}"
    );
    assert_eq!(
        v["embedding_dim_migrated"], true,
        "conversion should be flagged: {v}"
    );
    let marker_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM embed_skip WHERE memory_id = 'issue-3491-trigger'",
    )
    .fetch_one(inspect)
    .await
    .expect("inspect marker invalidated by conversion");
    assert_eq!(
        marker_count, 0,
        "conversion NULL update must retain v96 cache invalidation semantics"
    );

    assert_v96_trigger_once(inspect, "v96 trigger must be recreated exactly once").await;

    // Prove the recreated trigger remains live after the type change.
    sqlx::query(
        "INSERT INTO embed_skip \
         (memory_id, agent_id, key_fingerprint, reason) \
         VALUES ('issue-3491-trigger', 'ai:3491', 'fp-after', 'oversize')",
    )
    .execute(inspect)
    .await
    .expect("seed post-conversion embed skip marker");
    sqlx::query("UPDATE memories SET content = 'after' WHERE id = 'issue-3491-trigger'")
        .execute(inspect)
        .await
        .expect("fire recreated v96 trigger");
    let marker_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM embed_skip WHERE memory_id = 'issue-3491-trigger'",
    )
    .fetch_one(inspect)
    .await
    .expect("inspect post-conversion trigger effect");
    assert_eq!(
        marker_count, 0,
        "recreated v96 trigger must clear the marker"
    );
}

#[cfg(feature = "sal-postgres")]
pub(super) async fn run_step3_idempotent_768(url: &str) {
    // Step 3 — re-run at 768 again; expect idempotent no-op.
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let args = SchemaInitArgs {
        store_url: Some(url.to_string()),
        json: true,
        embedding_dim: Some(768),
        force_reembed: false,
    };
    run(&args, None, &mut out)
        .await
        .expect("schema-init 768 idempotent");
    let raw = String::from_utf8(stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).expect("parseable JSON");
    assert_eq!(v["embedding_dim"].as_i64(), Some(768));
    assert_eq!(
        v["embedding_dim_migrated"], false,
        "second run at same dim must be no-op: {v}"
    );
}
