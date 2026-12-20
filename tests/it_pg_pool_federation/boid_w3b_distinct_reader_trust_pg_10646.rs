// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 Wave 3B (`G-06` / `#3930`) — PostgreSQL parity tests for
//! per-DISTINCT-reader trust weighting and single-agent TTL floor-extension cap.

// consolidated: promoted inner attribute to parent module

#[allow(unused_imports)]
use crate::common;
use ai_memory::store::{MemoryStoreCognition, MemoryStoreCore};

use ai_memory::models::{
    MID_TTL_EXTEND_SECS, MID_TTL_MAX_LIFETIME_SECS, Memory, SHORT_TTL_EXTEND_SECS,
    SHORT_TTL_MAX_LIFETIME_SECS, Tier,
};
use ai_memory::store::CallerContext;
use ai_memory::store::postgres::PostgresStore;
use chrono::{DateTime, Duration, Utc};
use common::postgres_env::PostgresTestEnv;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;

async fn inspection_pool(url: &str) -> sqlx::PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .connect(url)
        .await
        .expect("inspection pool")
}

const PG_NS: &str = "g06/pg";

async fn seed_pg_row(
    store: &PostgresStore,
    pool: &sqlx::PgPool,
    admin: &CallerContext,
    id: &str,
    tier: Tier,
    created_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
) {
    let mem = Memory {
        id: id.to_string(),
        tier,
        namespace: PG_NS.to_string(),
        title: format!("title-{id}"),
        content: "g06 pg distinct reader trust body".to_string(),
        priority: 5,
        access_count: 0,
        source: "boid-w3b-pg".to_string(),
        created_at: created_at.to_rfc3339(),
        updated_at: created_at.to_rfc3339(),
        expires_at: expires_at.map(|t| t.to_rfc3339()),
        metadata: json!({ "scope": "collective" }),
        ..Default::default()
    };
    store.store(admin, &mem).await.expect("store");
    sqlx::query(
        "UPDATE memories SET created_at = $1, updated_at = $1, expires_at = $2 WHERE id = $3",
    )
    .bind(created_at)
    .bind(expires_at)
    .bind(id)
    .execute(pool)
    .await
    .expect("pin timestamps");
}

async fn record_pg_obs(
    store: &PostgresStore,
    pool: &sqlx::PgPool,
    recall_id: &str,
    memory_id: &str,
    agent_id: Option<&str>,
    observed_at: DateTime<Utc>,
) {
    store
        .record_recall_observation(
            recall_id,
            &[(memory_id.to_string(), "fts5".to_string(), 1, 1.0)],
            agent_id,
            Some("g06/pg"),
        )
        .await
        .expect("record obs");
    sqlx::query(
        "UPDATE recall_observations SET observed_at = $1 WHERE recall_id = $2 AND memory_id = $3",
    )
    .bind(observed_at)
    .bind(recall_id)
    .bind(memory_id)
    .execute(pool)
    .await
    .expect("pin observed_at");
}

async fn read_pg_access_and_expiry(pool: &sqlx::PgPool, id: &str) -> (i64, Option<DateTime<Utc>>) {
    sqlx::query_as("SELECT access_count, expires_at FROM memories WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read pg row")
}

#[tokio::test]
#[ignore = "requires AI_MEMORY_TEST_POSTGRES_URL (live postgres); run with --include-ignored"]
async fn pg_g06_distinct_readers_and_ttl_cap() {
    common::permissive_attestation_for_tests();
    let Some(env) = PostgresTestEnv::new("boid_w3b_g06").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(env.url()).await.expect("connect");
    let pool = inspection_pool(env.url()).await;
    let admin = CallerContext::for_admin("operator:g06");

    // Round to whole seconds for exact TIMESTAMPTZ equality.
    let now = DateTime::from_timestamp(Utc::now().timestamp(), 0).expect("ts");
    let created = now - Duration::hours(40);
    let init_short = created + Duration::minutes(30);
    let init_mid = created + Duration::hours(12);

    seed_pg_row(&store, &pool, &admin, "pg-single", Tier::Long, now, None).await;
    seed_pg_row(&store, &pool, &admin, "pg-multi", Tier::Long, now, None).await;
    seed_pg_row(
        &store,
        &pool,
        &admin,
        "pg-anon",
        Tier::Short,
        created,
        Some(init_short),
    )
    .await;
    seed_pg_row(
        &store,
        &pool,
        &admin,
        "pg-short",
        Tier::Short,
        created,
        Some(init_short),
    )
    .await;
    seed_pg_row(
        &store,
        &pool,
        &admin,
        "pg-mid",
        Tier::Mid,
        created,
        Some(init_mid),
    )
    .await;

    // 1. Single agent recalling 50 times across 2 folds -> boost = 1.
    for i in 0..25 {
        record_pg_obs(
            &store,
            &pool,
            &format!("ps1-{i}"),
            "pg-single",
            Some("ai:sybil"),
            now,
        )
        .await;
    }
    store.fold_recall_accesses().await.expect("fold 1");
    assert_eq!(read_pg_access_and_expiry(&pool, "pg-single").await.0, 1);

    for i in 25..50 {
        record_pg_obs(
            &store,
            &pool,
            &format!("ps2-{i}"),
            "pg-single",
            Some("ai:sybil"),
            now,
        )
        .await;
    }
    store.fold_recall_accesses().await.expect("fold 2");
    assert_eq!(read_pg_access_and_expiry(&pool, "pg-single").await.0, 1);

    // 2. 5 distinct attributed agents -> boost = 5.
    for agent in ["ai:a1", "ai:a2", "ai:a3", "ai:a4", "ai:a5"] {
        for r in 0..3 {
            record_pg_obs(
                &store,
                &pool,
                &format!("pm-{agent}-{r}"),
                "pg-multi",
                Some(agent),
                now,
            )
            .await;
        }
    }
    store.fold_recall_accesses().await.expect("fold multi");
    assert_eq!(read_pg_access_and_expiry(&pool, "pg-multi").await.0, 5);

    // 3. Anonymous / header-less reads -> 0 boost, 0 TTL extension.
    for (idx, anon) in [None, Some("anonymous"), Some("anonymous:req-deadbeef")]
        .into_iter()
        .enumerate()
    {
        record_pg_obs(
            &store,
            &pool,
            &format!("pa-{idx}"),
            "pg-anon",
            anon,
            created + Duration::hours(5),
        )
        .await;
    }
    store.fold_recall_accesses().await.expect("fold anon");
    let (anon_ac, anon_exp) = read_pg_access_and_expiry(&pool, "pg-anon").await;
    assert_eq!(anon_ac, 0);
    assert_eq!(anon_exp.unwrap(), init_short);

    // 4. Single-agent TTL cap (1h short / 1d mid) + 2-reader hard ceiling (24h short / 14d mid).
    record_pg_obs(
        &store,
        &pool,
        "pt-s1",
        "pg-short",
        Some("ai:solo"),
        created + Duration::hours(5),
    )
    .await;
    record_pg_obs(
        &store,
        &pool,
        "pt-m1",
        "pg-mid",
        Some("ai:solo"),
        created + Duration::days(5),
    )
    .await;
    store.fold_recall_accesses().await.expect("fold solo ttl");
    assert_eq!(
        read_pg_access_and_expiry(&pool, "pg-short")
            .await
            .1
            .unwrap(),
        created + Duration::seconds(SHORT_TTL_EXTEND_SECS)
    );
    assert_eq!(
        read_pg_access_and_expiry(&pool, "pg-mid").await.1.unwrap(),
        created + Duration::seconds(MID_TTL_EXTEND_SECS)
    );

    record_pg_obs(
        &store,
        &pool,
        "pt-s2",
        "pg-short",
        Some("ai:peer2"),
        created + Duration::hours(30),
    )
    .await;
    record_pg_obs(
        &store,
        &pool,
        "pt-m2",
        "pg-mid",
        Some("ai:peer2"),
        created + Duration::days(20),
    )
    .await;
    store.fold_recall_accesses().await.expect("fold multi ttl");
    assert_eq!(
        read_pg_access_and_expiry(&pool, "pg-short")
            .await
            .1
            .unwrap(),
        created + Duration::seconds(SHORT_TTL_MAX_LIFETIME_SECS)
    );
    assert_eq!(
        read_pg_access_and_expiry(&pool, "pg-mid").await.1.unwrap(),
        created + Duration::seconds(MID_TTL_MAX_LIFETIME_SECS)
    );
}
