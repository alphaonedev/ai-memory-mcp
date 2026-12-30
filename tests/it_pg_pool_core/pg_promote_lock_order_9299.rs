// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Issue #9299 — PostgreSQL `promote` transaction global lock order +
//! bounded transient deadlock (`40P01`) handling.
//!
//! Pre-fix, `pg_promote_to_namespace` ran `pg_store_in_tx` (acquiring `FOR
//! UPDATE` on the existing destination `(title, namespace)` row, e.g. `z-…`)
//! BEFORE `link_internal_in_tx` (acquiring `FOR KEY SHARE` on the source row,
//! e.g. `a-…`). Interleaved with any canonical ascending-id writer (`a-…` then
//! `z-…`), this closed a wait-for cycle and Postgres aborted one side with an
//! unretried `SQLSTATE 40P01` deadlock.
//!
//! Cell 1 pins the exact deterministic lock-order interleaving via a
//! zero-sleep `pg_advisory_xact_lock` + `pg_blocking_pids` barrier: pre-fix it
//! deadlocks with `40P01`; post-fix both transactions acquire `a-…` then `z-…`
//! in ascending `id COLLATE "C"` order and both commit cleanly.
//!
//! Cell 2 drives concurrent opposite-order `promote` + `link` + `entity_register`
//! stress waves across a `tokio::sync::Barrier` and proves zero `40P01` errors
//! and 100% consistent final rows, `derived_from` links, and entity aliases.

use std::sync::Arc;

use ai_memory::models::{ConfidenceSource, Memory, MemoryLink, MemoryLinkRelation, Tier};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{
    CallerContext, MemoryStoreCore, MemoryStoreIntrospectionKg, MemoryStoreSafety,
};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::pg_barrier::{ScratchDb, barrier_budget};

const SCRATCH_PREFIX: &str = "promote9299";
const AUTHOR_AGENT: &str = "ai:author-9299";
const REQUESTER_AGENT: &str = "ai:promoter-9299";
const SHARED_TITLE: &str = "shared-promote-title-9299";
const PARENT_NS: &str = "org9299";
const CHILD_NS: &str = "org9299/team";
const BARRIER_LOCK_CLASS: i32 = 9299;
const STRESS_WAVES: usize = 8;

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

async fn scratch_store(admin_url: &str) -> (ScratchDb, Arc<PostgresStore>) {
    let db = ScratchDb::create(admin_url, SCRATCH_PREFIX)
        .await
        .expect("create scratch database for #9299");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect(&db.url())
        .await
        .expect("connect scratch database");
    sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
        .execute(&pool)
        .await
        .expect("install vector extension");
    pool.close().await;
    let store = Arc::new(
        PostgresStore::connect(&db.url())
            .await
            .expect("PostgresStore::connect on scratch DB"),
    );
    (db, store)
}

fn admin_ctx(agent: &str) -> CallerContext {
    let mut ctx = CallerContext::for_agent(agent);
    ctx.bypass_visibility = true;
    ctx
}

fn seed_mem(id: &str, namespace: &str, title: &str, content: &str) -> Memory {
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
        metadata: serde_json::json!({ "agent_id": AUTHOR_AGENT }),
        confidence_source: ConfidenceSource::CallerProvided,
        version: 1,
        ..Memory::default()
    }
}

async fn queue_approved_promote(
    pool: &PgPool,
    memory_id: &str,
    from_ns: &str,
    to_ns: &str,
) -> String {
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
    .bind(REQUESTER_AGENT)
    .bind(chrono::Utc::now())
    .execute(pool)
    .await
    .expect("insert approved promote pending action");
    pending_id
}

async fn wait_for_blocked_pid(pool: &PgPool, holder_pid: i32) -> i32 {
    tokio::time::timeout(barrier_budget(), async {
        loop {
            let pid: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity \
                 WHERE datname = current_database() \
                   AND $1 = ANY(pg_blocking_pids(pid)) \
                 LIMIT 1",
            )
            .bind(holder_pid)
            .fetch_optional(pool)
            .await
            .expect("poll pg_blocking_pids");
            if let Some(p) = pid {
                return p;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("lock barrier must be reached before budget expires")
}

/// Deterministic lock-order barrier test:
///
/// Seeds `a-9299-…` (in `CHILD_NS`) and `z-9299-…` (in `PARENT_NS`) with the
/// same title. Promotes `a-9299-…` into `PARENT_NS` (which upserts `z-9299-…`
/// and links `z-9299-… -> a-9299-…`), parked inside a `BEFORE UPDATE` trigger
/// on `z-9299-…`. While parked, an ascending-order writer locks `a-9299-…` then
/// `z-9299-…` (`ORDER BY id COLLATE "C" FOR UPDATE`).
///
/// Pre-fix, promote locked `z-9299-…` before `a-9299-…`: the ascending writer
/// grabbed `a-9299-…`, waited on `z-9299-…`, and releasing the barrier closed
/// a wait-for cycle (`SQLSTATE 40P01`). Post-fix, promote already holds both
/// `a-9299-…` (`FOR KEY SHARE`) and `z-9299-…` (`FOR UPDATE`) in ascending
/// bytewise order before reaching `UPDATE`, so the ascending writer cleanly
/// queues behind `a-9299-…` and both transactions commit with zero deadlocks.
#[tokio::test]
async fn pg_promote_acquires_locks_in_canonical_id_order_9299() {
    let Some(admin_url) = pg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let (scratch, store) = scratch_store(&admin_url).await;
    let ctx = admin_ctx(REQUESTER_AGENT);
    let run = uuid::Uuid::new_v4().simple().to_string();

    // Bytewise `id_low < id_high`: promote source is low, existing dest is high.
    let id_low = format!("a-9299-{run}");
    let id_high = format!("z-9299-{run}");
    store
        .store(
            &ctx,
            &seed_mem(&id_low, CHILD_NS, SHARED_TITLE, "child promoted body"),
        )
        .await
        .expect("seed child row");
    store
        .store(
            &ctx,
            &seed_mem(&id_high, PARENT_NS, SHARED_TITLE, "parent prior body"),
        )
        .await
        .expect("seed parent row");

    let pending_id = queue_approved_promote(store.pool(), &id_low, CHILD_NS, PARENT_NS).await;

    // Install a zero-sleep advisory-lock barrier on BEFORE UPDATE of `id_high`.
    let mut barrier_tx = store.pool().begin().await.expect("barrier tx");
    let barrier_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *barrier_tx)
        .await
        .expect("barrier pid");
    sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
        .bind(BARRIER_LOCK_CLASS)
        .bind(barrier_pid)
        .execute(&mut *barrier_tx)
        .await
        .expect("acquire barrier advisory lock");

    let trig = format!("barrier_promote_9299_{}", &run[..8]);
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION {trig}() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM pg_advisory_xact_lock({BARRIER_LOCK_CLASS}, {barrier_pid}); \
         RETURN NEW; END $$; \
         CREATE TRIGGER {trig} BEFORE UPDATE ON memories FOR EACH ROW \
         WHEN (NEW.id = '{id_high}') EXECUTE FUNCTION {trig}()"
    ))
    .execute(store.pool())
    .await
    .expect("install promote trigger barrier");

    // Start promote; wait until it parks inside the trigger on `id_high`.
    let store_promote = Arc::clone(&store);
    let ctx_promote = ctx.clone();
    let pid_for_task = pending_id.clone();
    let promote_task = tokio::spawn(async move {
        store_promote
            .execute_pending_action(&ctx_promote, &pid_for_task)
            .await
    });
    let promote_backend_pid = wait_for_blocked_pid(store.pool(), barrier_pid).await;

    // Now start an ascending-order writer touching the exact same pair
    // `(id_low, id_high)` in `ORDER BY id COLLATE "C" FOR UPDATE`.
    let writer_pool = store.pool().clone();
    let writer_low = id_low.clone();
    let writer_high = id_high.clone();
    let writer_task = tokio::spawn(async move {
        let mut tx = writer_pool.begin().await?;
        let locked: Vec<(String,)> = sqlx::query_as(
            "SELECT id FROM memories WHERE id IN ($1, $2) ORDER BY id COLLATE \"C\" FOR UPDATE",
        )
        .bind(&writer_low)
        .bind(&writer_high)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok::<Vec<String>, sqlx::Error>(locked.into_iter().map(|(id,)| id).collect())
    });

    // Prove the ascending writer is actively waiting on `promote_backend_pid`
    // (either on `id_low` post-fix or on `id_high` pre-fix — both block on it!).
    let _writer_pid = wait_for_blocked_pid(store.pool(), promote_backend_pid).await;

    // Release the barrier! Pre-fix this immediately triggers SQLSTATE 40P01.
    barrier_tx.commit().await.expect("release barrier");

    let promote_res = promote_task.await.expect("promote task join");
    let writer_res = writer_task.await.expect("writer task join");

    sqlx::raw_sql(&format!(
        "DROP TRIGGER {trig} ON memories; DROP FUNCTION {trig}()"
    ))
    .execute(store.pool())
    .await
    .expect("cleanup trigger barrier");

    let promoted_id = promote_res
        .expect("promote must succeed without 40P01 deadlock (#9299)")
        .expect("promote returns merged clone id");
    assert_eq!(
        promoted_id, id_high,
        "promote into existing (title, namespace) slot merges into id_high"
    );

    let locked_ids = writer_res.expect("canonical ascending writer must commit without 40P01");
    assert_eq!(
        locked_ids,
        vec![id_low.clone(), id_high.clone()],
        "ascending writer must observe both rows in COLLATE C order"
    );

    // Verify final durable consistency: updated content + derived_from link.
    let merged = store.get(&ctx, &id_high).await.expect("get merged parent");
    assert_eq!(merged.content, "child promoted body");
    let links = store.get_links(&id_high).await.expect("get links");
    assert!(
        links.iter().any(|l| {
            l.source_id == id_high
                && l.target_id == id_low
                && l.relation == MemoryLinkRelation::DerivedFrom
        }),
        "derived_from link from promoted clone to source must be persisted"
    );

    store.pool().close().await;
    drop(store);
    drop(scratch);
}

/// High-contention concurrency stress test:
///
/// Fires concurrent opposite-order `promote` + `link` tasks over overlapping
/// `(a-…, z-…)` pairs AND concurrent `entity_register` calls with opposite
/// alias orderings through a `tokio::sync::Barrier` against live PG 19.
/// Proves zero untyped `40P01` errors and 100% consistent final state.
#[tokio::test]
async fn pg_promote_and_entity_register_concurrent_stress_zero_deadlocks_9299() {
    let Some(admin_url) = pg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let (scratch, store) = scratch_store(&admin_url).await;
    let ctx = admin_ctx(REQUESTER_AGENT);

    for wave in 0..STRESS_WAVES {
        let run = uuid::Uuid::new_v4().simple().to_string();
        let title = format!("stress-title-{wave}-{run}");
        let id_low = format!("a-stress-{wave}-{run}");
        let id_high = format!("z-stress-{wave}-{run}");

        store
            .store(
                &ctx,
                &seed_mem(&id_low, CHILD_NS, &title, &format!("child-wave-{wave}")),
            )
            .await
            .expect("seed child");
        store
            .store(
                &ctx,
                &seed_mem(&id_high, PARENT_NS, &title, &format!("parent-wave-{wave}")),
            )
            .await
            .expect("seed parent");

        let pending_a = queue_approved_promote(store.pool(), &id_low, CHILD_NS, PARENT_NS).await;
        let pending_b = queue_approved_promote(store.pool(), &id_low, CHILD_NS, PARENT_NS).await;
        let barrier = Arc::new(tokio::sync::Barrier::new(5));

        let t_prom_a = {
            let s = Arc::clone(&store);
            let c = ctx.clone();
            let b = Arc::clone(&barrier);
            tokio::spawn(async move {
                b.wait().await;
                s.execute_pending_action(&c, &pending_a).await
            })
        };
        let t_prom_b = {
            let s = Arc::clone(&store);
            let c = ctx.clone();
            let b = Arc::clone(&barrier);
            tokio::spawn(async move {
                b.wait().await;
                s.execute_pending_action(&c, &pending_b).await
            })
        };
        let t_link_rev = {
            let s = Arc::clone(&store);
            let c = ctx.clone();
            let b = Arc::clone(&barrier);
            let src = id_low.clone();
            let dst = id_high.clone();
            tokio::spawn(async move {
                b.wait().await;
                s.link(
                    &c,
                    &MemoryLink {
                        source_id: src,
                        target_id: dst,
                        relation: MemoryLinkRelation::RelatedTo,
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
            })
        };

        // Concurrent entity_register with opposite alias orders for the same entity.
        let entity_name = format!("Entity9299-{wave}-{run}");
        let t_ent_fwd = {
            let s = Arc::clone(&store);
            let c = ctx.clone();
            let b = Arc::clone(&barrier);
            let name = entity_name.clone();
            tokio::spawn(async move {
                b.wait().await;
                s.entity_register(
                    &c,
                    &name,
                    PARENT_NS,
                    &[
                        "alias-alpha".to_string(),
                        "alias-beta".to_string(),
                        "alias-gamma".to_string(),
                    ],
                    &serde_json::json!({}),
                    Some(REQUESTER_AGENT),
                )
                .await
            })
        };
        let t_ent_rev = {
            let s = Arc::clone(&store);
            let c = ctx.clone();
            let b = Arc::clone(&barrier);
            let name = entity_name.clone();
            tokio::spawn(async move {
                b.wait().await;
                s.entity_register(
                    &c,
                    &name,
                    PARENT_NS,
                    &[
                        "alias-gamma".to_string(),
                        "alias-beta".to_string(),
                        "alias-alpha".to_string(),
                    ],
                    &serde_json::json!({}),
                    Some(REQUESTER_AGENT),
                )
                .await
            })
        };

        let (r1, r2, r3, r4, r5) =
            tokio::join!(t_prom_a, t_prom_b, t_link_rev, t_ent_fwd, t_ent_rev);

        assert_eq!(
            r1.expect("join prom_a")
                .expect("prom_a must not fail with 40P01"),
            Some(id_high.clone())
        );
        assert_eq!(
            r2.expect("join prom_b")
                .expect("prom_b must not fail with 40P01"),
            Some(id_high.clone())
        );
        r3.expect("join link_rev")
            .expect("concurrent link must not fail with 40P01");
        let e1 = r4
            .expect("join ent_fwd")
            .expect("ent_fwd must not fail with 40P01");
        let e2 = r5
            .expect("join ent_rev")
            .expect("ent_rev must not fail with 40P01");
        assert_eq!(
            e1.entity_id, e2.entity_id,
            "concurrent entity_register calls must converge to one entity_id"
        );

        let links = store.get_links(&id_high).await.expect("get links");
        assert!(
            links.iter().any(|l| {
                l.source_id == id_high
                    && l.target_id == id_low
                    && l.relation == MemoryLinkRelation::DerivedFrom
            }),
            "wave {wave}: derived_from link must exist"
        );
        assert!(
            links.iter().any(|l| {
                l.source_id == id_low
                    && l.target_id == id_high
                    && l.relation == MemoryLinkRelation::RelatedTo
            }),
            "wave {wave}: related_to link must exist"
        );
    }

    store.pool().close().await;
    drop(store);
    drop(scratch);
}
