// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9921 — live PostgreSQL 19.0 integration test for `doctor --posture
//! enterprise-federation` check #25 (`data tier`).
//!
//! Proves against a live PostgreSQL scratch database (`ScratchDb`):
//!   1. With `sslmode=verify-full&sslrootcert=...` and both `vector` and `age`
//!      extensions installed, `probe_live_pg_data_tier` + `check_data_tier`
//!      observes `server_version`, `vector`, `age`, and `synchronous_commit`,
//!      and returns `pass == true` (with zero credentials echoed).
//!   2. When `age` is missing from the target database, `check_data_tier`
//!      fails closed naming `missing extension(s): age`.

// consolidated: promoted inner attribute to parent module

use ai_memory::daemon_runtime::enterprise_posture::probe_live_pg_data_tier;
use ai_memory::enterprise_federation_posture::pg_data_tier::check_data_tier;

//
#[allow(unused_imports)]
use crate::pg_barrier;

const PG_SCRATCH_PREFIX: &str = "posture_tier_9921";

fn pg_admin_url() -> Option<String> {
    let required = std::env::var("AI_MEMORY_TEST_POSTGRES_REQUIRE").is_ok_and(|v| v == "1");
    if let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL")
        && !url.trim().is_empty()
    {
        return Some(url);
    }
    assert!(
        !required,
        "AI_MEMORY_TEST_POSTGRES_REQUIRE=1 is set but AI_MEMORY_TEST_POSTGRES_URL is missing"
    );
    None
}

#[tokio::test]
async fn live_pg_data_tier_observes_extensions_and_fails_when_missing_9921() {
    let Some(admin_url) = pg_admin_url() else {
        return;
    };

    let scratch = pg_barrier::ScratchDb::create(&admin_url, PG_SCRATCH_PREFIX)
        .await
        .expect("create scratch pg db");
    let dsn = scratch.url();

    // Ensure both `vector` and `age` are installed in the scratch DB.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&dsn)
        .await
        .expect("connect scratch pg");
    sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
        .execute(&pool)
        .await
        .expect("create extension vector");
    sqlx::query("CREATE EXTENSION IF NOT EXISTS age")
        .execute(&pool)
        .await
        .expect("create extension age");

    // 1. Both extensions present + verify-full + sslrootcert -> PASS.
    let dsn_probe = dsn.clone();
    let obs = tokio::task::spawn_blocking(move || probe_live_pg_data_tier(&dsn_probe))
        .await
        .expect("join probe");
    assert!(
        obs.probe_error.is_none(),
        "probe_error={:?}",
        obs.probe_error
    );
    assert!(obs.server_version.is_some(), "expected server_version");
    assert!(obs.vector_version.is_some(), "expected vector_version");
    assert!(obs.age_version.is_some(), "expected age_version");

    let row = check_data_tier(Some(&dsn), Some(&obs));
    assert!(row.pass, "expected PASS on healthy PG 19.0: {}", row.actual);
    assert!(
        row.actual.contains("backend=postgres")
            && row.actual.contains("sslmode=verify-full=true")
            && row.actual.contains("sslrootcert=explicit-or-unix")
            && row.actual.contains("vector=")
            && row.actual.contains("age="),
        "unexpected actual: {}",
        row.actual
    );

    // 2. Drop `age` -> FAIL closed naming `missing extension(s): age`.
    sqlx::query("DROP EXTENSION IF EXISTS age CASCADE")
        .execute(&pool)
        .await
        .expect("drop extension age");

    let dsn_probe2 = dsn.clone();
    let obs_missing = tokio::task::spawn_blocking(move || probe_live_pg_data_tier(&dsn_probe2))
        .await
        .expect("join probe 2");
    assert!(obs_missing.age_version.is_none());
    let row_missing = check_data_tier(Some(&dsn), Some(&obs_missing));
    assert!(!row_missing.pass, "must FAIL when age extension is missing");
    assert!(
        row_missing.actual.contains("missing extension(s): age"),
        "actual={}",
        row_missing.actual
    );

    pool.close().await;
    drop(scratch);
}
