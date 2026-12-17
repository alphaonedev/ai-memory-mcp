// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10406 — PostgreSQL `merge_inbound` (existing-id UPDATE path) and
//! `apply_remote_memory` (new-id INSERT path) MUST bind `updated_at` through
//! the same canonical `WriteClock` normalization rule, and MUST match SQLite.
//!
//! Before #10403/#10406, `PostgresStore::merge_inbound` bound
//! `parse_rfc3339_required(&merged.updated_at)?` directly, so a pre-2000
//! timestamp with sub-microsecond digits (`1999-12-31T23:59:59.123456789+00:00`)
//! was truncated toward zero from 2000-01-01 by `sqlx-postgres` (`-876543 us`,
//! `.123457`) instead of floored (`-876544 us`, `.123456`) as in
//! `apply_remote_memory` and SQLite.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

use ai_memory::models::field_names::VERSION_VECTOR;
use ai_memory::models::{Memory, Tier};
use ai_memory::store::{CallerContext, MemoryStore, StoreError};
use serde_json::{Value, json};

#[allow(unused_imports)]
use crate::common;

const MERGE_AGENT_10406: &str = "ai:merge-clock-parity-10406";
const MERGE_NAMESPACE_10406: &str = "merge-clock-parity-10406";
const SOURCE_PEER: &str = "peer:source-10406";
const SOURCE_AT: &str = "2020-01-01T00:00:00+00:00";
const SEED_CREATED_AT: &str = "1970-01-01T00:00:00+00:00";
const SEED_UPDATED_AT: &str = "1970-01-01T00:00:00+00:00";
const MERGE_CREATED_AT_10406: &str = "1999-01-01T00:00:00+00:00";

struct ValidClockCase {
    label: &'static str,
    input: &'static str,
    expected: &'static str,
    seed_updated_at: &'static str,
}

/// Every valid past/current clock shape exercised through BOTH
/// `apply_remote_memory` (new id) and `merge_inbound_authorized` (existing id),
/// including the exact #10406 pre-2000 sub-microsecond regression case.
const VALID_CLOCK_CASES: [ValidClockCase; 14] = [
    ValidClockCase {
        label: "pre_2000_nanos_10406",
        input: "1999-12-31T23:59:59.123456789+00:00",
        expected: "1999-12-31T23:59:59.123456+00:00",
        seed_updated_at: SEED_UPDATED_AT,
    },
    ValidClockCase {
        label: "pre_2000_submicro_only",
        input: "1999-12-31T23:59:59.000000500+00:00",
        expected: "1999-12-31T23:59:59+00:00",
        seed_updated_at: SEED_UPDATED_AT,
    },
    ValidClockCase {
        label: "pre_2000_leap_fraction",
        input: "1999-06-30T23:59:60.500+00:00",
        expected: "1999-07-01T00:00:00.500+00:00",
        seed_updated_at: SEED_UPDATED_AT,
    },
    ValidClockCase {
        label: "post_2000_micros",
        input: "2020-04-02T11:30:00.123456+00:00",
        expected: "2020-04-02T11:30:00.123456+00:00",
        seed_updated_at: SEED_UPDATED_AT,
    },
    ValidClockCase {
        label: "post_2000_nanos",
        input: "2020-04-02T11:30:00.123456789+00:00",
        expected: "2020-04-02T11:30:00.123456+00:00",
        seed_updated_at: SEED_UPDATED_AT,
    },
    ValidClockCase {
        label: "post_2000_submicro_only",
        input: "2020-04-02T11:30:00.000000500+00:00",
        expected: "2020-04-02T11:30:00+00:00",
        seed_updated_at: SEED_UPDATED_AT,
    },
    ValidClockCase {
        label: "non_utc_offset",
        input: "2020-04-02T17:00:00.123456+05:30",
        expected: "2020-04-02T11:30:00.123456+00:00",
        seed_updated_at: SEED_UPDATED_AT,
    },
    ValidClockCase {
        label: "leap_fraction",
        input: "2020-06-30T23:59:60.500+00:00",
        expected: "2020-07-01T00:00:00.500+00:00",
        seed_updated_at: SEED_UPDATED_AT,
    },
    ValidClockCase {
        label: "leap_whole",
        input: "2020-06-30T23:59:60+00:00",
        expected: "2020-07-01T00:00:00+00:00",
        seed_updated_at: SEED_UPDATED_AT,
    },
    ValidClockCase {
        label: "leap_non_utc_offset",
        input: "2020-07-01T01:59:60.250+02:00",
        expected: "2020-07-01T00:00:00.250+00:00",
        seed_updated_at: SEED_UPDATED_AT,
    },
    ValidClockCase {
        label: "year_end_leap",
        input: "2020-12-31T23:59:60+00:00",
        expected: "2021-01-01T00:00:00+00:00",
        seed_updated_at: SEED_UPDATED_AT,
    },
    ValidClockCase {
        label: "mid_day_leap",
        input: "2020-06-30T12:34:60+00:00",
        expected: "2020-06-30T12:35:00+00:00",
        seed_updated_at: SEED_UPDATED_AT,
    },
    ValidClockCase {
        label: "leap_submicro_floor",
        input: "2020-06-30T23:59:60.9999999+00:00",
        expected: "2020-07-01T00:00:00.999999+00:00",
        seed_updated_at: SEED_UPDATED_AT,
    },
    ValidClockCase {
        label: "min_rfc3339",
        input: "0000-01-01T00:00:00+00:00",
        expected: "0000-01-01T00:00:00+00:00",
        seed_updated_at: "0000-01-01T00:00:00+00:00",
    },
];

const INVALID_CREATED_CASES: [(&str, &str); 2] = [
    ("hour_24", "2020-06-30T24:00:00+00:00"),
    ("before_min_utc", "0000-01-01T00:00:00+01:00"),
];

fn ctx() -> CallerContext {
    CallerContext::for_agent(MERGE_AGENT_10406)
}

fn source_clock() -> Value {
    json!({ "entries": { SOURCE_PEER: SOURCE_AT } })
}

fn make_memory(id: &str, created_at: &str, updated_at: &str, content: &str) -> Memory {
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: MERGE_NAMESPACE_10406.to_string(),
        title: format!("title-{id}"),
        content: content.to_string(),
        tags: vec!["merge-10406".to_string()],
        priority: 5,
        confidence: 0.75,
        source: MERGE_AGENT_10406.to_string(),
        created_at: created_at.to_string(),
        updated_at: updated_at.to_string(),
        metadata: json!({ "agent_id": MERGE_AGENT_10406, VERSION_VECTOR: source_clock() }),
        ..Memory::default()
    }
}

async fn assert_merge_inbound_clock_parity<S: MemoryStore>(backend: &str, store: &S) {
    let ctx = ctx();
    let allow_all = |_: &str| true;

    for (idx, case) in VALID_CLOCK_CASES.iter().enumerate() {
        let fresh_id = format!("m-10406-fresh-{idx}-{}", case.label);
        let merge_id = format!("m-10406-merge-{idx}-{}", case.label);

        // 1. New-id path: `apply_remote_memory`
        let fresh_mem = make_memory(
            &fresh_id,
            MERGE_CREATED_AT_10406,
            case.input,
            &format!("inbound-fresh-{}", case.label),
        );
        store
            .apply_remote_memory(&ctx, &fresh_mem)
            .await
            .unwrap_or_else(|e| panic!("{backend} apply_remote_memory {}: {e}", case.label));
        let fresh_row = store
            .get(&ctx, &fresh_id)
            .await
            .unwrap_or_else(|e| panic!("{backend} get fresh {}: {e}", case.label));
        assert_eq!(
            fresh_row.updated_at, case.expected,
            "{backend} apply_remote_memory {} updated_at mismatch",
            case.label
        );

        // 2. Existing-id path: seed an older row, then `merge_inbound_authorized`
        let seed_mem = make_memory(
            &merge_id,
            SEED_CREATED_AT,
            case.seed_updated_at,
            "seed-content-before-merge",
        );
        store
            .apply_remote_memory(&ctx, &seed_mem)
            .await
            .unwrap_or_else(|e| panic!("{backend} seed {}: {e}", case.label));

        let inbound_content = format!("inbound-merged-{}", case.label);
        let inbound_mem = make_memory(
            &merge_id,
            MERGE_CREATED_AT_10406,
            case.input,
            &inbound_content,
        );
        let outcome = store
            .merge_inbound_authorized(&ctx, &inbound_mem, false, &allow_all)
            .await
            .unwrap_or_else(|e| panic!("{backend} merge_inbound_authorized {}: {e}", case.label));
        assert!(
            matches!(outcome, ai_memory::storage::InboundMergeOutcome::Applied(_)),
            "{backend} merge_inbound_authorized {} must apply; got {outcome:?}",
            case.label
        );

        let merged_row = store
            .get(&ctx, &merge_id)
            .await
            .unwrap_or_else(|e| panic!("{backend} get merged {}: {e}", case.label));
        assert_eq!(
            merged_row.updated_at, case.expected,
            "{backend} merge_inbound {} updated_at mismatch (input={})",
            case.label, case.input
        );
        assert_eq!(
            merged_row.updated_at, fresh_row.updated_at,
            "{backend} merge_inbound vs apply_remote_memory parity mismatch for {}",
            case.label
        );
        if case.seed_updated_at != case.expected {
            assert_eq!(
                merged_row.content, inbound_content,
                "{backend} merge_inbound {} must overwrite seed content to prove UPDATE path ran",
                case.label
            );
        }
        assert_eq!(
            merged_row.metadata.get(VERSION_VECTOR),
            Some(&source_clock()),
            "{backend} merge_inbound {} must preserve source version_vector without local stamp",
            case.label
        );
    }

    // 3. Invalid write clocks must fail closed on existing-id merge_inbound and leave seed intact.
    for (idx, (label, bad_created)) in INVALID_CREATED_CASES.iter().enumerate() {
        let id = format!("m-10406-invalid-{idx}-{label}");
        let seed_mem = make_memory(&id, SEED_CREATED_AT, SEED_UPDATED_AT, "seed-intact");
        store
            .apply_remote_memory(&ctx, &seed_mem)
            .await
            .unwrap_or_else(|e| panic!("{backend} seed invalid {label}: {e}"));

        let bad_inbound = make_memory(
            &id,
            bad_created,
            "2020-04-02T11:30:00+00:00",
            "must-not-land",
        );
        let err = store
            .merge_inbound_authorized(&ctx, &bad_inbound, false, &allow_all)
            .await
            .expect_err(&format!(
                "{backend} merge_inbound_authorized must refuse invalid created_at {label}"
            ));
        assert!(
            matches!(err, StoreError::IntegrityFailed { .. }),
            "{backend} merge_inbound_authorized {label} must return IntegrityFailed; got {err:?}"
        );
        let after = store
            .get(&ctx, &id)
            .await
            .unwrap_or_else(|e| panic!("{backend} get after invalid {label}: {e}"));
        assert_eq!(
            after.content, "seed-intact",
            "{backend} refused merge_inbound {label} must leave seeded row untouched"
        );
    }
}

#[tokio::test]
async fn sqlite_merge_inbound_clock_parity_10406() {
    let dir = tempfile::tempdir().expect("sqlite tempdir");
    let db_path = dir.path().join("merge_clock_10406.db");
    let store = ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("open sqlite store");
    assert_merge_inbound_clock_parity("sqlite", &store).await;
}

#[cfg(feature = "sal-postgres")]
mod pg {
    use super::assert_merge_inbound_clock_parity;
    use crate::common::{pg_barrier, pg_isolate};
    use ai_memory::store::postgres::PostgresStore;

    const SCRATCH_PREFIX: &str = "mi10406";
    const EXTENSIONS: &[&str] = &["age", "vector"];
    const EMBEDDING_DIM: u32 = 768;
    const ISOLATE_FLAG: &str = "AI_MEMORY_TEST_PG_ISOLATE";
    const REQUIRE_FLAG: &str = "AI_MEMORY_TEST_POSTGRES_REQUIRE";

    fn admin_url() -> Option<String> {
        let url = pg_isolate::isolated_url();
        if url.is_none() {
            assert_ne!(
                std::env::var(ISOLATE_FLAG).ok().as_deref(),
                Some("1"),
                "{ISOLATE_FLAG}=1 but no Postgres URL resolved: PG test must run, not skip"
            );
            assert_ne!(
                std::env::var(REQUIRE_FLAG).ok().as_deref(),
                Some("1"),
                "{REQUIRE_FLAG}=1 but no Postgres URL resolved: PG test must run, not skip"
            );
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        }
        url
    }

    #[tokio::test]
    async fn pg_merge_inbound_clock_parity_10406() {
        let Some(admin) = admin_url() else { return };
        let db = pg_barrier::ScratchDb::create(&admin, SCRATCH_PREFIX)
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
        let store = PostgresStore::connect_with_dim(&db.url(), EMBEDDING_DIM)
            .await
            .expect("connect store");
        assert_merge_inbound_clock_parity("postgres", &store).await;
        drop(store);
        drop(db);
    }
}
