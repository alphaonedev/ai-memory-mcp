// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #7030 campaign X, cells X2a (sqlite) / X2b (postgres):
//! `consolidate_with_expected_versions` failure semantics. Source `k` of the
//! input is missing; the call must fail without touching state on both
//! backends, and a healthy retry (lineage tombstoning ON) must leave the same
//! durable state.
//!
//! Ignore-gated cross-backend assertions:
//! * `x2_parity_error_variant` - sqlite flattens a missing source to
//!   `Backend`, postgres returns `NotFound` (#7091).
//! * `x2_parity_tombstone_audit` - the sqlite tombstone audit event is
//!   dropped under a nested `BEGIN IMMEDIATE` (#7092).
//!
//! Postgres cells skip with a reason when `AI_MEMORY_TEST_POSTGRES_URL` is unset.

// consolidated: promoted inner attribute to parent module

#[allow(unused_imports)]
use crate::common;
#[cfg(feature = "sal-postgres")]
use ai_memory::store::MemoryStoreCore;
//
#[allow(unused_imports)]
use crate::parity_fault;
//
#[allow(unused_imports)]
use crate::parity_oracle;

use ai_memory::models::Tier;
use ai_memory::store::{CallerContext, MemoryStore, StoreError};
use parity_fault::{CALLER, PoisonKind, poison_row, row_id};
use parity_oracle::{RawDb, StateDigest, state_digest};

const X2_SOURCE_LEN_7100: usize = 3;
const X2_POISON_IDX_7100: usize = 1;
const X2_PREFIX_7100: &str = "x2";
const X2_NS_7100: &str = "parity/x2";

struct Run {
    seeded: StateDigest,
    fault_err: Option<StoreError>,
    after_fault: StateDigest,
    retry: Result<String, StoreError>,
    after_retry: StateDigest,
}

async fn run_x2(store: &dyn MemoryStore, raw: &RawDb) -> Run {
    let _guard = parity_oracle::LineageGuard::enable().await;

    let poison = poison_row(X2_POISON_IDX_7100, PoisonKind::MissingSource);
    let caller = CallerContext::for_agent(CALLER);
    let sources: Vec<_> = (0..X2_SOURCE_LEN_7100)
        .map(|i| {
            parity_fault::memory(
                &row_id(X2_PREFIX_7100, i),
                &format!("{X2_PREFIX_7100}-title-{i:02}"),
                X2_NS_7100,
                CALLER,
            )
        })
        .collect();
    store
        .store_batch(&caller, &sources)
        .await
        .expect("seed sources");
    let ids: Vec<String> = sources.iter().map(|m| m.id.clone()).collect();
    let versions = vec![1_i64; X2_SOURCE_LEN_7100];
    let seeded = state_digest(raw).await;

    let consolidate = |ids: Vec<String>, versions: Vec<i64>| {
        let caller = caller.clone();
        async move {
            store
                .consolidate_with_expected_versions(
                    &caller,
                    &ids,
                    "x2 merged",
                    "x2 summary",
                    X2_NS_7100,
                    &Tier::Long,
                    "parity",
                    CALLER,
                    Some(&versions),
                )
                .await
        }
    };

    let (bad_ids, bad_versions) = poison.consolidate_inputs(&ids, &versions);
    let fault_err = consolidate(bad_ids, bad_versions).await.err();
    let after_fault = state_digest(raw).await;
    let retry = consolidate(ids, versions).await;
    let after_retry = state_digest(raw).await;

    Run {
        seeded,
        fault_err,
        after_fault,
        retry,
        after_retry,
    }
}

/// Replace the (random) consolidated id so digests compare across backends.
#[cfg(feature = "sal-postgres")]
fn mask(d: &StateDigest, id: &str) -> StateDigest {
    let mut out = d.clone();
    for rows in out.0.values_mut() {
        for row in rows {
            for cell in row {
                if cell == id {
                    *cell = "<consolidated>".to_string();
                }
            }
        }
    }
    for rows in out.0.values_mut() {
        rows.sort();
    }
    out
}

fn assert_atomic(run: &Run, backend: &str) {
    assert!(
        run.fault_err.is_some(),
        "{backend}: consolidating a missing source {X2_POISON_IDX_7100} must fail"
    );
    assert_eq!(
        run.after_fault, run.seeded,
        "{backend}: a failed consolidation must leave NO durable change"
    );
    let id = run
        .retry
        .as_ref()
        .expect("healthy consolidation must commit");
    assert!(
        run.after_retry
            .section("memories")
            .iter()
            .any(|r| &r[0] == id),
        "{backend}: the consolidated memory must exist"
    );
}

async fn sqlite_run() -> Run {
    let (_dir, store, raw) = parity_oracle::sqlite_scratch();
    run_x2(&store, &raw).await
}

/// F3: a panic in a cell must restore both process-global flags.
#[tokio::test]
async fn x2_flags_reset_after_panic() {
    let failed = tokio::spawn(async {
        let (dir, store, _raw) = parity_oracle::sqlite_scratch();
        // The first digest fails after the run has enabled both flags.
        let raw = RawDb::Sqlite(dir.path().join("absent.db"));
        run_x2(&store, &raw).await;
    })
    .await;
    assert!(
        failed.expect_err("oracle open must panic").is_panic(),
        "F3 panic control"
    );
    let _guard = parity_oracle::LINEAGE_FLAGS.lock().await;
    let lineage = ai_memory::config::lineage_dag_enabled();
    // Inspect the sub-flag while its master is on, then reset even on red.
    ai_memory::config::set_lineage_dag(true);
    let tombstones = ai_memory::config::consolidate_tombstone_sources_enabled();
    ai_memory::config::set_lineage_dag(false);
    ai_memory::config::set_consolidate_tombstone_sources(false);
    assert_eq!(
        (lineage, tombstones),
        (false, false),
        "F3: flags reset on unwind"
    );
}

/// F1: a run owns its database and must not erase the provisioning lane.
#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn x2_postgres_preserves_lane_sentinel() {
    const SENTINEL: &str = "x2-lane-sentinel";
    let base = match std::env::var("AI_MEMORY_TEST_POSTGRES_URL") {
        Ok(base) => base,
        Err(std::env::VarError::NotPresent) => {
            eprintln!(
                "skip: x2_postgres_preserves_lane_sentinel: AI_MEMORY_TEST_POSTGRES_URL unset"
            );
            return;
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            panic!("AI_MEMORY_TEST_POSTGRES_URL must be valid Unicode");
        }
    };
    common::lane_db::assert_lane_database(&base);
    let url = common::pg_isolate::isolated_url().expect("configured postgres URL");
    common::lane_db::assert_lane_database(&url);
    let store = ai_memory::store::postgres::PostgresStore::connect(&url)
        .await
        .expect("lane sentinel");
    let caller = CallerContext::for_agent(CALLER);
    store
        .store(
            &caller,
            &parity_fault::memory(SENTINEL, SENTINEL, X2_NS_7100, CALLER),
        )
        .await
        .expect("seed lane sentinel");
    let run = pg_run().await.expect("postgres configured");
    assert_atomic(&run, "postgres sentinel run");
    let retained = store.get(&caller, SENTINEL).await;
    store.pool().close().await;
    assert_eq!(
        retained
            .expect("F1: lane sentinel survives a sibling run")
            .id,
        SENTINEL,
        "F1: the provisioning lane retains its sentinel"
    );
}

/// A private database per run avoids #7101's AGE schema-path defect without
/// sharing or truncating the provisioning lane's public tables.
#[cfg(feature = "sal-postgres")]
async fn pg_run() -> Option<Run> {
    let (_scratch, store, raw) = parity_oracle::pg_scratch(X2_PREFIX_7100).await?;
    let run = run_x2(&store, &raw).await;
    store.pool().close().await;
    Some(run)
}

/// X2a: sqlite consolidation is atomic and retry-clean.
#[tokio::test]
async fn x2a_sqlite_consolidate_atomic() {
    assert_atomic(&sqlite_run().await, "sqlite");
}

/// F5: an audit-only partial commit must fail the atomicity assertion.
#[tokio::test]
async fn x2_atomicity_rejects_audit_only_change() {
    let mut run = sqlite_run().await;
    run.after_fault.0.insert(
        "signed_events".to_string(),
        vec![vec!["memory_link.created".to_string(), "1".to_string()]],
    );
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert_atomic(&run, "F5 audit-only mutation");
    }));
    assert!(
        caught.is_err(),
        "F5: signed_events must participate in atomicity"
    );
}

/// X2b: postgres consolidation is atomic and retry-clean.
#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn x2b_postgres_consolidate_atomic() {
    if let Some(run) = pg_run().await {
        assert_atomic(&run, "postgres");
    }
}

/// Cross-backend: same durable state after the fault and after the retry,
/// excluding the audit sections the two gated cells own.
#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn x2_parity() {
    let Some(pg) = pg_run().await else { return };
    let sq = sqlite_run().await;
    let skip = ["signed_events", "quota"];
    parity_oracle::assert_digest_parity(
        "X2 after the faulted consolidation",
        &sq.after_fault.without(&["quota"]),
        &pg.after_fault.without(&["quota"]),
    );
    let (sid, pid) = (
        sq.retry.as_ref().expect("sqlite retry"),
        pg.retry.as_ref().expect("pg retry"),
    );
    parity_oracle::assert_digest_parity(
        "X2 after the healthy consolidation",
        &mask(&sq.after_retry, sid).without(&skip),
        &mask(&pg.after_retry, pid).without(&skip),
    );
}

/// Cross-backend error variant for the missing source (#7091).
#[cfg(feature = "sal-postgres")]
#[tokio::test]
#[ignore = "X2 divergence tracked in issue #7091 — un-ignore when fixed"]
async fn x2_parity_error_variant() {
    let Some(pg) = pg_run().await else { return };
    let sq = sqlite_run().await;
    parity_oracle::assert_err_parity(
        "X2 missing consolidation source",
        sq.fault_err.as_ref().expect("sqlite err"),
        pg.fault_err.as_ref().expect("pg err"),
    );
}

/// The tombstone-path consolidation links every source to the new memory; each
/// link must leave a `memory_link.created` audit row on BOTH backends, the same
/// number on each (#7092: sqlite warn-drops it, postgres never writes it).
#[cfg(feature = "sal-postgres")]
#[tokio::test]
#[ignore = "X2 divergence tracked in issue #7092 — un-ignore when fixed"]
async fn x2_parity_tombstone_audit() {
    let Some(pg) = pg_run().await else { return };
    let sq = sqlite_run().await;
    let audited = |d: &StateDigest| -> usize {
        d.section("signed_events")
            .iter()
            .filter(|r| r[0] == "memory_link.created")
            .map(|r| r[1].parse::<usize>().expect("count"))
            .sum()
    };
    let links = |d: &StateDigest| d.section("links").len();
    for (name, run) in [("sqlite", &sq), ("postgres", &pg)] {
        assert_eq!(
            audited(&run.after_retry),
            links(&run.after_retry),
            "X2 {name}: one memory_link.created audit row per derived_from link"
        );
    }
    assert_eq!(
        sq.after_retry.section("signed_events"),
        pg.after_retry.section("signed_events"),
        "X2 signed_events (event_type, count) after a tombstoning consolidation"
    );
}
