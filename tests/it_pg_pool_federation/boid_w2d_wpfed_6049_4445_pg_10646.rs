// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 Wave 2D (`G-14`) — PostgreSQL parity tests for:
//! - `#3945`: `list_quarantined` returning both `quarantined` and `contaminated` with `lifecycle_state`
//! - `#9150`: `get_content_for_quarantine_release` content-hash binding
//! - `#6162`: `dequarantine_verified` refusing auto-release for peer-reputation holds

// consolidated: promoted inner attribute to parent module

#[allow(unused_imports)]
use crate::common;
use ai_memory::store::{MemoryStoreCore, MemoryStoreSafety};

use ai_memory::federation::peer_reputation::{
    QUARANTINE_REASON_KEY, REASON_PEER_REPUTATION_DEGRADED, content_hash_matches,
    sha256_content_hex,
};
use ai_memory::models::{LifecycleState, Memory, Tier};
use ai_memory::store::CallerContext;
use ai_memory::store::postgres::PostgresStore;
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

#[tokio::test]
#[ignore = "requires AI_MEMORY_TEST_POSTGRES_URL (live postgres); run with --include-ignored"]
async fn pg_g14_quarantine_list_hash_binding_and_reputation_hold() {
    common::permissive_attestation_for_tests();
    let Some(env) = PostgresTestEnv::new("boid_w2d_g14").await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(env.url()).await.expect("connect");
    let pool = inspection_pool(env.url()).await;
    let admin = CallerContext::for_admin("operator:g14");
    let ns = "g14/pg";
    let now = chrono::Utc::now().to_rfc3339();

    let q_mem = Memory {
        id: "pg-q-14".to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: "pg quarantined".to_string(),
        content: "pg quarantined content".to_string(),
        source: "federation".to_string(),
        metadata: json!({
            "scope": "collective",
            (QUARANTINE_REASON_KEY): REASON_PEER_REPUTATION_DEGRADED,
        }),
        created_at: now.clone(),
        updated_at: now.clone(),
        ..Default::default()
    };
    let c_mem = Memory {
        id: "pg-c-14".to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: "pg contaminated".to_string(),
        content: "pg contaminated content".to_string(),
        source: "federation".to_string(),
        metadata: json!({"scope": "collective"}),
        created_at: now.clone(),
        updated_at: now,
        ..Default::default()
    };
    store.store(&admin, &q_mem).await.expect("store q");
    store.store(&admin, &c_mem).await.expect("store c");

    sqlx::query("UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = 'pg-q-14'")
        .execute(&pool)
        .await
        .expect("set q");
    sqlx::query("UPDATE memories SET lifecycle_state = 'contaminated' WHERE id = 'pg-c-14'")
        .execute(&pool)
        .await
        .expect("set c");

    // 1. #3945: list_quarantined returns BOTH quarantined and contaminated with lifecycle_state.
    let listed = store
        .list_quarantined(Some(ns), 50)
        .await
        .expect("list_quarantined");
    assert_eq!(listed.len(), 2);
    let q_row = listed.iter().find(|r| r.id == "pg-q-14").expect("q row");
    let c_row = listed.iter().find(|r| r.id == "pg-c-14").expect("c row");
    assert_eq!(q_row.lifecycle_state, LifecycleState::Quarantined.as_str());
    assert_eq!(c_row.lifecycle_state, LifecycleState::Contaminated.as_str());

    // 2. #9150: get_content_for_quarantine_release returns exact stored content for hash check.
    let content = store
        .get_content_for_quarantine_release(&admin, "pg-q-14")
        .await
        .expect("get content")
        .expect("row present");
    let expected = sha256_content_hex("pg quarantined content");
    assert!(content_hash_matches(&content, &expected));
    assert!(!content_hash_matches(
        &content,
        &sha256_content_hex("wrong")
    ));

    // 3. #6162: dequarantine_verified refuses auto-release on peer-reputation hold.
    let released = store
        .dequarantine_verified("pg-q-14", &q_mem)
        .await
        .expect("dequarantine_verified");
    assert!(
        !released,
        "PG peer-reputation quarantine hold must not auto-release"
    );

    pool.close().await;
    drop(store);
}
