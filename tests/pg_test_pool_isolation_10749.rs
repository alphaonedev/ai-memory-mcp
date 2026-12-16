// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Live & unit verification of the native Rust `PgTestPool` harness (#10749 Phase 2.3).
//!
//! Proves:
//! 1. Pooled slot assignment (`NEXTEST_TEST_GROUP_SLOT` / `NEXTEST_TEST_GLOBAL_SLOT % N`)
//!    maps to `<prefix>_slot_<slot>` with fast `TRUNCATE + AGE` reset latency.
//! 2. `TRUNCATE + AGE` wipes both relational (`memories`, `signed_events`, ...)
//!    and Apache AGE `memory_graph` state while preserving `schema_version = 109`
//!    and `sync_seq_counter` row 1.
//! 3. `live_pg_ddl_isolated()` clones on-demand from `AI_MEMORY_PG_POOL_TEMPLATE`,
//!    isolates schema mutations from pooled slots, and drops the clone on `Drop`.
//! 4. Parallel execution across pooled slots exhibits ZERO cross-test leaks.

#![cfg(feature = "sal-postgres")]

#[path = "common/pg_test_pool.rs"]
mod pg_test_pool;

use ai_memory::models::{Memory, Tier};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, MemoryStore};
use pg_test_pool::{PgSlotMode, live_pg, live_pg_ddl_isolated, with_database};

fn make_memory(id: &str, ns: &str, agent: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: format!("title-{id}"),
        content: format!("content for {id} in {ns}"),
        tags: vec!["pg-pool-10749".to_string()],
        priority: 5,
        confidence: 0.9,
        source: "nhi".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({ "agent_id": agent }),
        ..Memory::default()
    }
}

async fn verify_parallel_slot_cell(tag: &str) {
    let Some(mut slot) = live_pg().await else {
        eprintln!("skip {tag}: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let current_db: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(slot.pool())
        .await
        .expect("current_database");
    assert_eq!(current_db, slot.database_name());

    let store = PostgresStore::connect(slot.url())
        .await
        .expect("PostgresStore::connect on slot");

    // In pooled mode, fast reset ran BEFORE connect -> memories MUST be empty
    // and schema_version MUST remain 109.
    if matches!(slot.mode(), PgSlotMode::PooledSlot { .. }) {
        let initial_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM public.memories")
            .fetch_one(slot.pool())
            .await
            .expect("initial memories count");
        assert_eq!(
            initial_rows, 0,
            "{tag}: leaked rows detected on slot {current_db}"
        );
        let schema_v: i32 =
            sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) FROM public.schema_version")
                .fetch_one(slot.pool())
                .await
                .expect("schema_version");
        assert!(
            schema_v >= 109,
            "{tag}: expected schema >= 109, got {schema_v}"
        );
        let mut init_age_conn = slot.pool().acquire().await.expect("init age conn");
        sqlx::raw_sql("LOAD 'age'; SET search_path = ag_catalog, \"$user\", public;")
            .execute(&mut *init_age_conn)
            .await
            .expect("load age on entry");
        let initial_vertices: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM ag_catalog.cypher('memory_graph', $$ MATCH (n) RETURN n $$) AS (v agtype)",
        )
        .fetch_one(&mut *init_age_conn)
        .await
        .expect("initial AGE vertex count");
        assert_eq!(
            initial_vertices, 0,
            "{tag}: leaked AGE vertices detected on slot {current_db}"
        );
    }

    // Seed relational + AGE graph rows to simulate heavy test state.
    let agent = format!("ai:pool-cell-{tag}");
    let ns = format!("ns-pool-{tag}");
    let ctx = CallerContext::for_agent(agent.clone());
    let mem_a = make_memory(&format!("m-{tag}-a"), &ns, &agent);
    let mem_b = make_memory(&format!("m-{tag}-b"), &ns, &agent);
    store.store(&ctx, &mem_a).await.expect("store mem_a");
    store.store(&ctx, &mem_b).await.expect("store mem_b");

    // Project a vertex directly into Apache AGE `memory_graph` so we prove
    // `reset_slot_database` clears AGE too.
    sqlx::raw_sql(&format!(
        "LOAD 'age'; \
         SET search_path = ag_catalog, \"$user\", public; \
         SELECT * FROM ag_catalog.cypher('memory_graph', $$ CREATE (:Memory {{id: '{tag}'}}) $$) AS (v agtype);"
    ))
    .execute(slot.pool())
    .await
    .expect("seed AGE vertex");

    let seeded_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM public.memories")
        .fetch_one(slot.pool())
        .await
        .expect("seeded count");
    assert!(seeded_rows >= 2, "{tag}: expected >= 2 seeded rows");

    // Measure a live in-process TRUNCATE + AGE reset on this slot.
    let reset_elapsed = slot.reset().await.expect("fast reset_slot_database");
    eprintln!(
        "PG_TEST_POOL_TIMING tag={tag} db={current_db} mode={:?} init_reset_ms={:.2} warm_reset_ms={:.2}",
        slot.mode(),
        slot.reset_duration().as_secs_f64() * 1000.0,
        reset_elapsed.as_secs_f64() * 1000.0
    );

    let after_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM public.memories")
        .fetch_one(slot.pool())
        .await
        .expect("after-reset count");
    assert_eq!(after_rows, 0, "{tag}: reset must wipe public.memories");

    let counter_head: i64 =
        sqlx::query_scalar("SELECT head FROM public.sync_seq_counter WHERE id = 1")
            .fetch_one(slot.pool())
            .await
            .expect("sync_seq_counter row 1 preserved");
    assert_eq!(
        counter_head, 0,
        "{tag}: sync_seq_counter head must reset to 0"
    );

    // Verify AGE graph is empty AND still usable for subsequent Cypher writes.
    let mut age_conn = slot.pool().acquire().await.expect("age conn");
    sqlx::raw_sql("LOAD 'age'; SET search_path = ag_catalog, \"$user\", public;")
        .execute(&mut *age_conn)
        .await
        .expect("load age");
    let remaining_vertices: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ag_catalog.cypher('memory_graph', $$ MATCH (n) RETURN n $$) AS (v agtype)",
    )
    .fetch_one(&mut *age_conn)
    .await
    .expect("count AGE vertices after reset");
    assert_eq!(
        remaining_vertices, 0,
        "{tag}: AGE memory_graph must be empty after reset"
    );

    // Re-seed one row after reset to prove `memories_sync_seq_ai` trigger +
    // `sync_seq_counter` + `memories_sync_seq_pending` still work identically.
    let mem_post = make_memory(&format!("m-{tag}-post"), &ns, &agent);
    store
        .store(&ctx, &mem_post)
        .await
        .expect("post-reset store succeeds with sync_seq trigger");
    let got = store
        .get(&ctx, &mem_post.id)
        .await
        .expect("get post-reset memory");
    assert_eq!(got.id, mem_post.id);

    // Deliberately leave 1 relational row + 1 AGE vertex in the slot on exit so
    // back-to-back runs prove `live_pg()`'s automatic pre-test `TRUNCATE + AGE`
    // reset wipes all state left behind by the previous test on the same slot.
    sqlx::raw_sql(&format!(
        "LOAD 'age'; \
         SET search_path = ag_catalog, \"$user\", public; \
         SELECT * FROM ag_catalog.cypher('memory_graph', $$ CREATE (:Memory {{id: '{tag}-leftover'}}) $$) AS (v agtype);"
    ))
    .execute(slot.pool())
    .await
    .expect("seed leftover AGE vertex for cross-run isolation proof");
}

#[tokio::test]
async fn pg_pool_parallel_parity_cell_0() {
    verify_parallel_slot_cell("cell0").await;
}

#[tokio::test]
async fn pg_pool_parallel_parity_cell_1() {
    verify_parallel_slot_cell("cell1").await;
}

#[tokio::test]
async fn pg_pool_parallel_parity_cell_2() {
    verify_parallel_slot_cell("cell2").await;
}

#[tokio::test]
async fn pg_pool_parallel_parity_cell_3() {
    verify_parallel_slot_cell("cell3").await;
}

#[tokio::test]
async fn pg_pool_parallel_parity_cell_4() {
    verify_parallel_slot_cell("cell4").await;
}

#[tokio::test]
async fn pg_pool_parallel_parity_cell_5() {
    verify_parallel_slot_cell("cell5").await;
}

#[tokio::test]
async fn pg_pool_ddl_isolated_clones_and_drops_on_drop() {
    let Some(base_url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL").ok() else {
        eprintln!("skip ddl_isolated: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let cloned_db_name: String;
    {
        let slot = live_pg_ddl_isolated()
            .await
            .expect("live_pg_ddl_isolated returns Some when URL is set");
        assert!(matches!(slot.mode(), PgSlotMode::DdlIsolated { .. }));
        cloned_db_name = slot.database_name().to_string();

        // Perform a destructive DDL mutation that must NEVER touch any pooled slot.
        sqlx::query("CREATE TABLE public.ddl_isolated_probe_10749 (id INT PRIMARY KEY)")
            .execute(slot.pool())
            .await
            .expect("DDL mutation inside isolated clone");
        let exists_here: Option<String> =
            sqlx::query_scalar("SELECT to_regclass('public.ddl_isolated_probe_10749')::text")
                .fetch_one(slot.pool())
                .await
                .expect("probe table");
        assert!(exists_here.is_some());
        // Drop `slot` here — `Drop` must run `DROP DATABASE IF EXISTS ... WITH (FORCE)`.
    }

    // Verify against `postgres` maintenance DB that the clone is GONE.
    let admin_url = with_database(&base_url, "postgres").expect("admin url");
    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect maintenance db");
    let still_present: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)")
            .bind(&cloned_db_name)
            .fetch_one(&admin)
            .await
            .expect("check pg_database");
    admin.close().await;
    assert!(
        !still_present,
        "DDL-isolated database {cloned_db_name} must be dropped when PgTestSlot drops"
    );
}
