// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10430 — `memory_links` caller and inbound timestamps normalize through
//! `models::write_clock::WriteClock` on both SQLite and PostgreSQL:
//!
//! 1. Local `MemoryStore::link` (`create_link_signed_with_window` on SQLite,
//!    `PostgresStore::link_internal_in_tx` on PostgreSQL) folds leap seconds
//!    (`:60`), floors sub-microsecond digits, converts offsets to UTC `+00:00`,
//!    and refuses out-of-range years (`0000..=9999`), over-64B inputs, and
//!    malformed timestamps with `StoreError::IntegrityFailed`.
//! 2. Inbound `MemoryStore::apply_remote_link` (`create_link_inbound` on
//!    SQLite, `apply_remote_link_inner` on PostgreSQL) refuses malformed,
//!    over-64B, and out-of-range `created_at` / `valid_from` / `valid_until`
//!    fail-closed (never silently coercing garbage to `NULL` on PG or landing
//!    unparseable text on SQLite), while preserving valid peer-signed bytes on
//!    SQLite.

#![cfg(feature = "sal")]
#![allow(clippy::missing_panics_doc)]

use ai_memory::models::{Memory, MemoryKind, MemoryLink, MemoryLinkRelation, Tier};
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{CallerContext, MemoryStore, StoreError};
use serde_json::json;

mod common;
#[path = "common/key_dir_sandbox.rs"]
mod key_dir_sandbox;

const TEST_AGENT_10430: &str = "ai:link-clock-10430";
const TEST_NS_10430: &str = "link-clock-10430";
const FIXTURE_ROOT_10430: &str = ".local-runs/issue-10430-link-write-clock";
const SEED_STAMP_10430: &str = "2031-04-01T10:00:00+00:00";

const LEAP_FRAC_IN_10430: &str = "2031-06-30T23:59:60.500+00:00";
const LEAP_FRAC_OUT_10430: &str = "2031-07-01T00:00:00.500+00:00";
const LEAP_WHOLE_IN_10430: &str = "2031-06-30T23:59:60Z";
const LEAP_WHOLE_OUT_10430: &str = "2031-07-01T00:00:00+00:00";
const LEAP_YEAR_END_IN_10430: &str = "2031-12-31T23:59:60+00:00";
const LEAP_YEAR_END_OUT_10430: &str = "2032-01-01T00:00:00+00:00";

const OFFSET_NANOS_IN_10430: &str = "2031-04-02T17:00:00.123456789+05:30";
const OFFSET_NANOS_OUT_10430: &str = "2031-04-02T11:30:00.123456+00:00";

const YEAR_PAST_MAX_10430: &str = "9999-12-31T23:59:59-01:00";
const YEAR_BEFORE_MIN_10430: &str = "0000-01-01T00:00:00+01:00";
const CAP_PLUS_ONE_10430: &str =
    "2031-04-02T11:30:00.00000000000000000000000000000000000000000000Z";
const GARBAGE_10430: &str = "not-a-time";
const VALID_Z_10430: &str = "2031-04-02T11:30:00Z";

fn seed_memory(id: &str) -> Memory {
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: TEST_NS_10430.to_string(),
        title: format!("endpoint-{id}"),
        content: format!("body-{id}"),
        created_at: SEED_STAMP_10430.to_string(),
        updated_at: SEED_STAMP_10430.to_string(),
        memory_kind: MemoryKind::Observation,
        metadata: json!({"agent_id": TEST_AGENT_10430}),
        ..Memory::default()
    }
}

fn make_link(
    src: &str,
    dst: &str,
    relation: MemoryLinkRelation,
    created_at: &str,
    valid_from: Option<&str>,
    valid_until: Option<&str>,
) -> MemoryLink {
    MemoryLink {
        source_id: src.to_string(),
        target_id: dst.to_string(),
        relation,
        created_at: created_at.to_string(),
        valid_from: valid_from.map(str::to_string),
        valid_until: valid_until.map(str::to_string),
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    }
}

fn assert_integrity_refusal(
    backend: &str,
    label: &str,
    res: Result<(), StoreError>,
    expected_substr: &str,
) {
    match res {
        Err(StoreError::IntegrityFailed { detail }) => {
            assert!(
                detail.contains(expected_substr),
                "{backend} #10430 `{label}` expected IntegrityFailed containing {expected_substr:?}, got {detail:?}"
            );
        }
        other => panic!(
            "{backend} #10430 `{label}` expected Err(StoreError::IntegrityFailed) containing {expected_substr:?}, got {other:?}"
        ),
    }
}

type BadClockCase = (
    &'static str,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
    &'static str,
);

/// Shared refusal matrix for both local `link()` and inbound `apply_remote_link()`.
fn bad_clock_cases() -> Vec<BadClockCase> {
    vec![
        (
            "created_at_year_past_max",
            YEAR_PAST_MAX_10430,
            Some(SEED_STAMP_10430),
            None,
            "outside the years 0000 to 9999",
        ),
        (
            "created_at_year_before_min",
            YEAR_BEFORE_MIN_10430,
            Some(SEED_STAMP_10430),
            None,
            "outside the years 0000 to 9999",
        ),
        (
            "created_at_over_64b",
            CAP_PLUS_ONE_10430,
            Some(SEED_STAMP_10430),
            None,
            "over the 64-byte ceiling",
        ),
        (
            "created_at_garbage",
            GARBAGE_10430,
            Some(SEED_STAMP_10430),
            None,
            "invalid rfc3339 timestamp",
        ),
        (
            "valid_from_year_past_max",
            SEED_STAMP_10430,
            Some(YEAR_PAST_MAX_10430),
            None,
            "outside the years 0000 to 9999",
        ),
        (
            "valid_from_over_64b",
            SEED_STAMP_10430,
            Some(CAP_PLUS_ONE_10430),
            None,
            "over the 64-byte ceiling",
        ),
        (
            "valid_from_garbage",
            SEED_STAMP_10430,
            Some(GARBAGE_10430),
            None,
            "invalid rfc3339 timestamp",
        ),
        (
            "valid_until_year_past_max",
            SEED_STAMP_10430,
            Some(SEED_STAMP_10430),
            Some(YEAR_PAST_MAX_10430),
            "outside the years 0000 to 9999",
        ),
        (
            "valid_until_over_64b",
            SEED_STAMP_10430,
            Some(SEED_STAMP_10430),
            Some(CAP_PLUS_ONE_10430),
            "over the 64-byte ceiling",
        ),
        (
            "valid_until_garbage",
            SEED_STAMP_10430,
            Some(SEED_STAMP_10430),
            Some(GARBAGE_10430),
            "invalid rfc3339 timestamp",
        ),
    ]
}

#[test]
fn sqlite_link_and_inbound_link_enforce_write_clock_10430() {
    let _env_guard = common::MultiEnvVarGuard::apply(&[]);
    let _ = key_dir_sandbox::pin();
    let root = std::env::current_dir()
        .expect("cwd")
        .join(FIXTURE_ROOT_10430);
    std::fs::create_dir_all(&root).expect("create fixture root");
    let dir = tempfile::tempdir_in(&root).expect("tempdir under .local-runs");
    let db_path = dir.path().join("sqlite-10430.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite store");
    let ctx = CallerContext::for_agent(TEST_AGENT_10430);

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(async {
            let src = uuid::Uuid::new_v4().to_string();
            let dst = uuid::Uuid::new_v4().to_string();
            store.store(&ctx, &seed_memory(&src)).await.expect("seed src");
            store.store(&ctx, &seed_memory(&dst)).await.expect("seed dst");

            // 1. Local link(): leap-second folding and offset+nanos normalization.
            let leap_link = make_link(
                &src,
                &dst,
                MemoryLinkRelation::RelatedTo,
                LEAP_FRAC_IN_10430,
                Some(LEAP_WHOLE_IN_10430),
                Some(LEAP_YEAR_END_IN_10430),
            );
            store.link(&ctx, &leap_link).await.expect("store leap link");

            let offset_link = make_link(
                &src,
                &dst,
                MemoryLinkRelation::DerivedFrom,
                OFFSET_NANOS_IN_10430,
                Some(OFFSET_NANOS_IN_10430),
                None,
            );
            store
                .link(&ctx, &offset_link)
                .await
                .expect("store offset link");

            {
                let conn = ai_memory::db::open(&db_path).expect("open conn");
                let (c, vf, vu): (String, Option<String>, Option<String>) = conn
                    .query_row(
                        "SELECT created_at, valid_from, valid_until FROM memory_links \
                         WHERE source_id = ?1 AND target_id = ?2 AND relation = 'related_to'",
                        [&src, &dst],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .expect("read leap link");
                assert_eq!(c, LEAP_FRAC_OUT_10430, "sqlite leap created_at must fold");
                assert_eq!(
                    vf.as_deref(),
                    Some(LEAP_WHOLE_OUT_10430),
                    "sqlite leap valid_from must fold"
                );
                assert_eq!(
                    vu.as_deref(),
                    Some(LEAP_YEAR_END_OUT_10430),
                    "sqlite leap valid_until must fold"
                );

                let (oc, ovf): (String, Option<String>) = conn
                    .query_row(
                        "SELECT created_at, valid_from FROM memory_links \
                         WHERE source_id = ?1 AND target_id = ?2 AND relation = 'derived_from'",
                        [&src, &dst],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .expect("read offset link");
                assert_eq!(oc, OFFSET_NANOS_OUT_10430);
                assert_eq!(ovf.as_deref(), Some(OFFSET_NANOS_OUT_10430));
            }

            // 2. Local link() and inbound apply_remote_link() refuse every bad clock fail-closed.
            for (label, created_at, valid_from, valid_until, expected_substr) in bad_clock_cases() {
                let bad_local = make_link(
                    &src,
                    &dst,
                    MemoryLinkRelation::DependsOn,
                    created_at,
                    valid_from,
                    valid_until,
                );
                assert_integrity_refusal(
                    "sqlite-local",
                    label,
                    store.link(&ctx, &bad_local).await,
                    expected_substr,
                );

                let bad_inbound = make_link(
                    &src,
                    &dst,
                    MemoryLinkRelation::Supersedes,
                    created_at,
                    valid_from,
                    valid_until,
                );
                assert_integrity_refusal(
                    "sqlite-inbound",
                    label,
                    store.apply_remote_link(&ctx, &bad_inbound, "unsigned").await,
                    expected_substr,
                );
            }

            // 3. Valid inbound link preserves peer-signed bytes verbatim on SQLite.
            let valid_inbound = make_link(
                &src,
                &dst,
                MemoryLinkRelation::Contradicts,
                VALID_Z_10430,
                Some(VALID_Z_10430),
                None,
            );
            store
                .apply_remote_link(&ctx, &valid_inbound, "unsigned")
                .await
                .expect("valid inbound link");
            {
                let conn = ai_memory::db::open(&db_path).expect("open conn");
                let bad_rows: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM memory_links WHERE relation IN ('depends_on', 'supersedes')",
                        [],
                        |r| r.get(0),
                    )
                    .expect("count refused links");
                assert_eq!(bad_rows, 0, "sqlite refused links must never land");

                let (ic, ivf): (String, Option<String>) = conn
                    .query_row(
                        "SELECT created_at, valid_from FROM memory_links \
                         WHERE source_id = ?1 AND target_id = ?2 AND relation = 'contradicts'",
                        [&src, &dst],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .expect("read valid inbound link");
                assert_eq!(ic, VALID_Z_10430, "sqlite inbound preserves signed created_at");
                assert_eq!(
                    ivf.as_deref(),
                    Some(VALID_Z_10430),
                    "sqlite inbound preserves signed valid_from"
                );
            }
        });
}

#[cfg(feature = "sal-postgres")]
mod pg {
    use super::{
        LEAP_FRAC_IN_10430, LEAP_FRAC_OUT_10430, LEAP_WHOLE_IN_10430, LEAP_WHOLE_OUT_10430,
        LEAP_YEAR_END_IN_10430, LEAP_YEAR_END_OUT_10430, OFFSET_NANOS_IN_10430,
        OFFSET_NANOS_OUT_10430, TEST_AGENT_10430, VALID_Z_10430, assert_integrity_refusal,
        bad_clock_cases, make_link, seed_memory,
    };
    use crate::common::{pg_barrier, pg_isolate};
    use ai_memory::models::MemoryLinkRelation;
    use ai_memory::store::postgres::PostgresStore;
    use ai_memory::store::{CallerContext, MemoryStore, StoreError};
    use chrono::{DateTime, Utc};

    const SCRATCH_PREFIX: &str = "lnk_10430";
    const EXTENSIONS: &[&str] = &["age", "vector"];
    const EMBEDDING_DIM: u32 = 768;
    const ISOLATE_FLAG: &str = "AI_MEMORY_TEST_PG_ISOLATE";
    type PgLinkTimestamps = (DateTime<Utc>, Option<DateTime<Utc>>, Option<DateTime<Utc>>);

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
    fn pg_link_and_inbound_link_enforce_write_clock_10430() {
        let _env_guard = crate::common::MultiEnvVarGuard::apply(&[]);
        let Some(admin) = admin_url() else { return };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(async move {
                let db = create_scratch_db(&admin).await;
                let store = PostgresStore::connect_with_dim(&db.url(), EMBEDDING_DIM)
                    .await
                    .expect("connect pg store");
                let ctx = CallerContext::for_agent(TEST_AGENT_10430);

                let src = uuid::Uuid::new_v4().to_string();
                let dst = uuid::Uuid::new_v4().to_string();
                store.store(&ctx, &seed_memory(&src)).await.expect("seed src");
                store.store(&ctx, &seed_memory(&dst)).await.expect("seed dst");

                // 1. Local link(): leap-second folding and offset+nanos normalization.
                let leap_res = store
                    .link(
                        &ctx,
                        &make_link(
                            &src,
                            &dst,
                            MemoryLinkRelation::RelatedTo,
                            LEAP_FRAC_IN_10430,
                            Some(LEAP_WHOLE_IN_10430),
                            Some(LEAP_YEAR_END_IN_10430),
                        ),
                    )
                    .await;
                let offset_res = store
                    .link(
                        &ctx,
                        &make_link(
                            &src,
                            &dst,
                            MemoryLinkRelation::DerivedFrom,
                            OFFSET_NANOS_IN_10430,
                            Some(OFFSET_NANOS_IN_10430),
                            None,
                        ),
                    )
                    .await;

                let leap_row: Option<PgLinkTimestamps> =
                    sqlx::query_as(
                        "SELECT created_at, valid_from, valid_until FROM memory_links \
                         WHERE source_id = $1 AND target_id = $2 AND relation = 'related_to'",
                    )
                    .bind(&src)
                    .bind(&dst)
                    .fetch_optional(store.pool())
                    .await
                    .expect("read pg leap link");

                let offset_row: Option<(DateTime<Utc>, Option<DateTime<Utc>>)> = sqlx::query_as(
                    "SELECT created_at, valid_from FROM memory_links \
                     WHERE source_id = $1 AND target_id = $2 AND relation = 'derived_from'",
                )
                .bind(&src)
                .bind(&dst)
                .fetch_optional(store.pool())
                .await
                .expect("read pg offset link");

                // 2. Collect refusal results for both local link() and inbound apply_remote_link().
                let mut local_refusals: Vec<(&'static str, Result<(), StoreError>, &'static str)> =
                    Vec::new();
                let mut inbound_refusals: Vec<(&'static str, Result<(), StoreError>, &'static str)> =
                    Vec::new();
                for (label, created_at, valid_from, valid_until, expected_substr) in bad_clock_cases() {
                    let r_local = store
                        .link(
                            &ctx,
                            &make_link(
                                &src,
                                &dst,
                                MemoryLinkRelation::DependsOn,
                                created_at,
                                valid_from,
                                valid_until,
                            ),
                        )
                        .await;
                    local_refusals.push((label, r_local, expected_substr));

                    let r_inbound = store
                        .apply_remote_link(
                            &ctx,
                            &make_link(
                                &src,
                                &dst,
                                MemoryLinkRelation::Supersedes,
                                created_at,
                                valid_from,
                                valid_until,
                            ),
                            "unsigned",
                        )
                        .await;
                    inbound_refusals.push((label, r_inbound, expected_substr));
                }

                let bad_rows: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM memory_links WHERE relation IN ('depends_on', 'supersedes')",
                )
                .fetch_one(store.pool())
                .await
                .expect("count pg refused rows");

                // 3. Valid inbound link succeeds and lands exact instant.
                let valid_inbound_res = store
                    .apply_remote_link(
                        &ctx,
                        &make_link(
                            &src,
                            &dst,
                            MemoryLinkRelation::Contradicts,
                            VALID_Z_10430,
                            Some(VALID_Z_10430),
                            None,
                        ),
                        "unsigned",
                    )
                    .await;

                // Close pool and drop scratch DB BEFORE assertions so even RED runs drop cleanly.
                store.pool().close().await;
                drop(store);
                drop(db);

                leap_res.expect("pg leap link must succeed");
                offset_res.expect("pg offset link must succeed");
                valid_inbound_res.expect("pg valid inbound link must succeed");

                let (lc, lvf, lvu) = leap_row.expect("pg leap link stored");
                assert_eq!(lc.to_rfc3339(), LEAP_FRAC_OUT_10430);
                assert_eq!(
                    lvf.map(|t| t.to_rfc3339()).as_deref(),
                    Some(LEAP_WHOLE_OUT_10430)
                );
                assert_eq!(
                    lvu.map(|t| t.to_rfc3339()).as_deref(),
                    Some(LEAP_YEAR_END_OUT_10430)
                );

                let (oc, ovf) = offset_row.expect("pg offset link stored");
                assert_eq!(oc.to_rfc3339(), OFFSET_NANOS_OUT_10430);
                assert_eq!(
                    ovf.map(|t| t.to_rfc3339()).as_deref(),
                    Some(OFFSET_NANOS_OUT_10430)
                );

                for (label, res, expected_substr) in local_refusals {
                    assert_integrity_refusal("pg-local", label, res, expected_substr);
                }
                for (label, res, expected_substr) in inbound_refusals {
                    assert_integrity_refusal("pg-inbound", label, res, expected_substr);
                }
                assert_eq!(bad_rows, 0, "pg refused links must never land");
            });
    }
}
