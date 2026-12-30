// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Issue #8259 — embedding dimension as a fail-closed corpus property on
//! PostgreSQL startup, plus `ai-memory doctor` mismatch reporting.
//!
//! Live PostgreSQL 19 regression tests proving:
//! (a) empty corpus converts cleanly on mismatch, and matching dim boots cleanly;
//! (b) populated corpus (live + archived vectors) refuses startup fail-closed
//!     with typed `StoreError::InvalidInput` naming both dimensions, the stored
//!     embedding count, and the explicit operator opt-in
//!     (`ai-memory schema-init --embedding-dim <M> --force-reembed`), preserving
//!     100% of stored live and archived vectors byte-for-byte intact;
//! (c) explicit operator opt-in (`schema-init --embedding-dim <M> --force-reembed`)
//!     re-types cleanly and accepts subsequent writes at the new dimension;
//! (d) `probe_embedding_dim_corpus` + `assemble_postgres_embedding_dim_section_8259`
//!     accurately reports `Severity::Critical` + `embedding_dimension_mismatch=true`
//!     before re-type and `Severity::Info` + `embedding_dimension_mismatch=false`
//!     once matching.

use ai_memory::cli::CliOutput;
use ai_memory::cli::doctor::{Severity, assemble_postgres_embedding_dim_section_8259};
use ai_memory::cli::schema_init::{SchemaInitArgs, run as schema_init_run};
use ai_memory::models::Memory;
use ai_memory::store::postgres::{
    EmbeddingDimIntent, PoolConfig, PostgresStore, probe_embedding_dim_corpus,
};
use ai_memory::store::{CallerContext, MemoryStoreArchivePortability, MemoryStoreCore, StoreError};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::pg_barrier::ScratchDb;

const SCRATCH_PREFIX: &str = "embdim8259";
const LIVE_DIM: u32 = 768;
const OTHER_DIM: u32 = 384;
const LIVE_ROWS: usize = 2;
const ARCHIVED_ROWS: usize = 1;
const TOTAL_AT_RISK: usize = LIVE_ROWS + ARCHIVED_ROWS;
const TIMEOUT_SECS: u64 = 30;
const SEED_NAMESPACE: &str = "issue-8259";
const SEED_AGENT: &str = "issue-8259-agent";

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

async fn inspection_pool(url: &str) -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect(url)
        .await
        .expect("inspection pool connect")
}

async fn scratch_db(admin_url: &str) -> ScratchDb {
    let db = ScratchDb::create(admin_url, SCRATCH_PREFIX)
        .await
        .expect("create scratch database for #8259");
    let pool = inspection_pool(&db.url()).await;
    sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
        .execute(&pool)
        .await
        .expect("install vector extension");
    pool.close().await;
    db
}

fn deterministic_vec(seed: usize, dim: u32) -> Vec<f32> {
    let n = usize::try_from(dim).expect("dim fits usize");
    let s = f32::from(u16::try_from(seed + 1).expect("seed fits u16"));
    (0..n)
        .map(|i| {
            let idx = f32::from(u16::try_from(i).expect("index fits u16"));
            s * 0.002 + idx * 0.000_001
        })
        .collect()
}

fn sample_memory(id: &str, title: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        namespace: SEED_NAMESPACE.to_string(),
        title: title.to_string(),
        content: format!("corpus property content for {id}"),
        source: "test".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: serde_json::json!({ "agent_id": SEED_AGENT }),
        ..Memory::default()
    }
}

async fn read_table_vectors(pool: &PgPool, table: &str) -> Vec<(String, Option<Vec<f32>>)> {
    sqlx::query_as::<_, (String, Option<Vec<f32>>)>(&format!(
        "SELECT id, embedding::real[] FROM {table} WHERE namespace = $1 ORDER BY id"
    ))
    .bind(SEED_NAMESPACE)
    .fetch_all(pool)
    .await
    .unwrap_or_else(|e| panic!("read vectors from {table}: {e}"))
}

fn fact<'a>(sec: &'a ai_memory::cli::doctor::ReportSection, key: &str) -> Option<&'a str> {
    sec.facts
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// (a) Empty corpus converts cleanly on dimension mismatch, and matching
/// dimension boots cleanly without touching stored vectors.
#[tokio::test]
async fn pg_empty_corpus_converts_and_matching_dim_boots_cleanly_8259() {
    let Some(admin_url) = pg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let scratch = scratch_db(&admin_url).await;
    let url = scratch.url();

    // Bootstrap empty corpus at OTHER_DIM (384).
    let initial = PostgresStore::connect_with_dim(&url, OTHER_DIM)
        .await
        .expect("bootstrap empty 384 corpus");
    assert_eq!(
        initial.current_embedding_dim().await.expect("probe dim"),
        Some(i32::try_from(OTHER_DIM).expect("dim fits i32"))
    );
    initial.pool().close().await;
    drop(initial);

    // Boot with configured LIVE_DIM (768) over empty corpus -> converts cleanly.
    let converted = PostgresStore::connect_with_dim_and_timeout_auto_migrate(
        &url,
        EmbeddingDimIntent::Configured(LIVE_DIM),
        TIMEOUT_SECS,
        PoolConfig::default(),
        true,
    )
    .await
    .expect("empty corpus must convert cleanly to 768");
    assert_eq!(
        converted.current_embedding_dim().await.expect("probe dim"),
        Some(i32::try_from(LIVE_DIM).expect("dim fits i32"))
    );

    // Seed one 768-dim vector, then re-boot with matching 768 -> boots cleanly
    // and keeps the vector intact.
    let ctx = CallerContext::for_agent(SEED_AGENT);
    let expected_vec = deterministic_vec(0, LIVE_DIM);
    converted
        .store_with_embedding(
            &ctx,
            &sample_memory("match-8259-0", "match-8259-title-0"),
            Some(&expected_vec),
            Some("nomic#none"),
        )
        .await
        .expect("store 768-dim vector");
    converted.pool().close().await;
    drop(converted);

    let matched = PostgresStore::connect_with_dim_and_timeout_auto_migrate(
        &url,
        EmbeddingDimIntent::Configured(LIVE_DIM),
        TIMEOUT_SECS,
        PoolConfig::default(),
        true,
    )
    .await
    .expect("matching dim over populated corpus must boot cleanly");
    let got = read_table_vectors(matched.pool(), "memories").await;
    assert_eq!(got, vec![("match-8259-0".to_string(), Some(expected_vec))]);

    let probed = probe_embedding_dim_corpus(matched.pool())
        .await
        .expect("probe corpus");
    assert_eq!(probed, (Some(i32::try_from(LIVE_DIM).expect("i32")), 1));
    let sec = assemble_postgres_embedding_dim_section_8259(Some(LIVE_DIM), Ok(probed));
    assert_eq!(sec.severity, Severity::Info);
    assert_eq!(fact(&sec, "embedding_dimension_mismatch"), Some("false"));

    matched.pool().close().await;
    drop(matched);
    drop(scratch);
}

/// (b) Populated corpus (live + archived vectors) refuses startup fail-closed
/// on mismatched dimension preserving 100% of stored vectors intact, reports
/// `doctor` `embedding_dimension_mismatch = true` (`Severity::Critical`), and
/// (c) explicit operator opt-in (`schema-init --embedding-dim 384
/// --force-reembed`) re-types cleanly and accepts 384-dim writes.
#[tokio::test]
async fn pg_populated_corpus_refuses_mismatch_preserves_vectors_and_explicit_opt_in_retypes_8259() {
    let Some(admin_url) = pg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let scratch = scratch_db(&admin_url).await;
    let url = scratch.url();

    // Seed LIVE_ROWS live + ARCHIVED_ROWS archived embeddings at LIVE_DIM (768).
    let store = PostgresStore::connect_with_dim(&url, LIVE_DIM)
        .await
        .expect("bootstrap 768 corpus");
    let ctx = CallerContext::for_agent(SEED_AGENT);
    let mut expected_live = Vec::new();
    let mut expected_archived = Vec::new();
    for idx in 0..TOTAL_AT_RISK {
        let id = format!("corpus-8259-{idx}");
        let vec_data = deterministic_vec(idx, LIVE_DIM);
        store
            .store_with_embedding(
                &ctx,
                &sample_memory(&id, &format!("corpus-8259-title-{idx}")),
                Some(&vec_data),
                Some("nomic#none"),
            )
            .await
            .expect("seed 768 vector");
        if idx < LIVE_ROWS {
            expected_live.push((id, Some(vec_data)));
        } else {
            expected_archived.push((id, Some(vec_data)));
        }
    }
    let archive_ids: Vec<String> = expected_archived.iter().map(|(id, _)| id.clone()).collect();
    let archived_count = store
        .archive_by_ids(&ctx, &archive_ids, Some("issue-8259 archive coverage"))
        .await
        .expect("archive row");
    assert_eq!(archived_count, ARCHIVED_ROWS);
    store.pool().close().await;
    drop(store);

    // (b) Mismatched startup at OTHER_DIM (384) must fail closed with typed
    // StoreError::InvalidInput naming both dims, exact count, and explicit opt-in.
    let Err(err) = PostgresStore::connect_with_dim_and_timeout_auto_migrate(
        &url,
        EmbeddingDimIntent::Configured(OTHER_DIM),
        TIMEOUT_SECS,
        PoolConfig::default(),
        true,
    )
    .await
    else {
        panic!("mismatched startup over populated corpus must refuse fail-closed");
    };
    match &err {
        StoreError::InvalidInput { detail } => {
            assert!(
                detail.contains("vector(768)") && detail.contains("vector(384)"),
                "refusal must name both dimensions, got: {detail}"
            );
            assert!(
                detail.contains(&format!("{TOTAL_AT_RISK} stored embeddings")),
                "refusal must name exact stored embedding count, got: {detail}"
            );
            assert!(
                detail.contains("ai-memory schema-init --embedding-dim 384 --force-reembed"),
                "refusal must name explicit operator opt-in, got: {detail}"
            );
        }
        other => panic!("expected StoreError::InvalidInput refusal, got {other:?}"),
    }

    // Verify 100% of live AND archived vectors survived byte-for-byte intact
    // AND doctor probe reports Critical embedding_dimension_mismatch.
    let inspect = inspection_pool(&url).await;
    assert_eq!(
        read_table_vectors(&inspect, "memories").await,
        expected_live
    );
    assert_eq!(
        read_table_vectors(&inspect, "archived_memories").await,
        expected_archived
    );
    let probed_before = probe_embedding_dim_corpus(&inspect)
        .await
        .expect("probe mismatched corpus");
    assert_eq!(
        probed_before,
        (
            Some(i32::try_from(LIVE_DIM).expect("i32")),
            i64::try_from(TOTAL_AT_RISK).expect("i64")
        )
    );
    let sec_before =
        assemble_postgres_embedding_dim_section_8259(Some(OTHER_DIM), Ok(probed_before));
    assert_eq!(sec_before.severity, Severity::Critical);
    assert_eq!(fact(&sec_before, "embedding_dimension_stored"), Some("768"));
    assert_eq!(
        fact(&sec_before, "embedding_dimension_configured"),
        Some("384")
    );
    assert_eq!(fact(&sec_before, "embeddings_at_risk"), Some("3"));
    assert_eq!(
        fact(&sec_before, "embedding_dimension_mismatch"),
        Some("true")
    );
    inspect.close().await;

    // (c) Explicit operator opt-in via `ai-memory schema-init --embedding-dim 384 --force-reembed`
    // re-types cleanly from vector(768) -> vector(384).
    let args = SchemaInitArgs {
        store_url: Some(url.clone()),
        json: true,
        embedding_dim: Some(OTHER_DIM),
        force_reembed: true,
    };
    let mut stdout_buf = Vec::<u8>::new();
    let mut stderr_buf = Vec::<u8>::new();
    {
        let mut out = CliOutput::from_std(&mut stdout_buf, &mut stderr_buf);
        schema_init_run(&args, None, &mut out)
            .await
            .expect("explicit schema-init --embedding-dim 384 --force-reembed must succeed");
    }

    // Boot at OTHER_DIM (384) now succeeds and accepts new 384-dim embeddings.
    let retyped = PostgresStore::connect_with_dim_and_timeout_auto_migrate(
        &url,
        EmbeddingDimIntent::Configured(OTHER_DIM),
        TIMEOUT_SECS,
        PoolConfig::default(),
        true,
    )
    .await
    .expect("boot at 384 after explicit re-type must succeed");
    assert_eq!(
        retyped.current_embedding_dim().await.expect("probe dim"),
        Some(i32::try_from(OTHER_DIM).expect("i32"))
    );
    let new_vec = deterministic_vec(9, OTHER_DIM);
    retyped
        .store_with_embedding(
            &ctx,
            &sample_memory("post-retype-8259", "post-retype-title-8259"),
            Some(&new_vec),
            Some("minilm#none"),
        )
        .await
        .expect("384-dim write after explicit re-type must succeed");

    // Doctor probe now reports Info with embedding_dimension_mismatch = false.
    let probed_after = probe_embedding_dim_corpus(retyped.pool())
        .await
        .expect("probe retyped corpus");
    assert_eq!(
        probed_after,
        (Some(i32::try_from(OTHER_DIM).expect("i32")), 1)
    );
    let sec_after = assemble_postgres_embedding_dim_section_8259(Some(OTHER_DIM), Ok(probed_after));
    assert_eq!(sec_after.severity, Severity::Info);
    assert_eq!(
        fact(&sec_after, "embedding_dimension_mismatch"),
        Some("false")
    );

    retyped.pool().close().await;
    drop(retyped);
    drop(scratch);
}
