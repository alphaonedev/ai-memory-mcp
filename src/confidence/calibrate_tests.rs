// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::confidence::shadow::observe;
use crate::models::ConfidenceSignals;
use crate::storage::open as open_storage;

fn open_tmp() -> (Connection, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tmpdir");
    let path = dir.path().join("test.db");
    let _ = open_storage(&path).expect("open storage");
    let conn = Connection::open(&path).expect("open conn");
    (conn, dir)
}

fn seed_mem(conn: &Connection, id: &str, ns: &str, source: &str) {
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, source, created_at, updated_at)
         VALUES (?1, 'mid', ?2, ?1, 'c', ?3, '2026-05-15T00:00:00Z', '2026-05-15T00:00:00Z')",
        params![id, ns, source],
    )
    .expect("seed mem");
}

fn signals() -> ConfidenceSignals {
    ConfidenceSignals::default()
}

#[test]
fn calibrate_emits_per_source_baselines() {
    let (conn, _dir) = open_tmp();
    seed_mem(&conn, "m1", "ns", "user");
    seed_mem(&conn, "m2", "ns", "user");
    seed_mem(&conn, "m3", "ns", "claude");
    observe(&conn, "m1", "ns", "user", 0.9, 0.5, &signals(), None).unwrap();
    observe(&conn, "m2", "ns", "user", 0.9, 0.7, &signals(), None).unwrap();
    observe(&conn, "m3", "ns", "claude", 0.9, 0.3, &signals(), None).unwrap();

    let report = calibrate_from_shadow(&conn, 30, Utc::now(), &CalibrationAudience::admin())
        .expect("calibrate");
    assert_eq!(report.total_observations, 3);
    assert_eq!(report.baselines.len(), 2);
    let user = report
        .baselines
        .iter()
        .find(|b| b.source == "user")
        .expect("user baseline");
    assert_eq!(user.count, 2);
    assert!(
        (user.median - 0.6).abs() < 1e-6,
        "median got {}",
        user.median
    );
    let claude = report
        .baselines
        .iter()
        .find(|b| b.source == "claude")
        .expect("claude baseline");
    assert!((claude.median - 0.3).abs() < 1e-6);
}

#[test]
fn calibrate_median_correct_for_larger_even_and_odd_groups() {
    // #1905 — regression test for the O(1)-memory running-index
    // median that replaced the removed per-group `Vec<f64>`. Uses
    // groups large enough that an off-by-one in the running index
    // (`row_idx == mid` / `row_idx + 1 == mid`) would misalign the
    // captured central value(s) and silently corrupt the median.
    let (conn, _dir) = open_tmp();
    seed_mem(&conn, "m-odd", "ns-big", "odd-src");
    seed_mem(&conn, "m-even", "ns-big", "even-src");

    // Odd group: 101 values, 0.00..=1.00 step 0.01. True median
    // (middle of 101 sorted values, index 50) is 0.50.
    for i in 0..101 {
        let v = f64::from(i) / 100.0;
        observe(
            &conn,
            "m-odd",
            "ns-big",
            "odd-src",
            0.9,
            v,
            &signals(),
            None,
        )
        .unwrap();
    }
    // Even group: 100 values, 0.00..=0.99 step 0.01. True median is
    // the mean of index 49 (0.49) and index 50 (0.50) -> 0.495.
    for i in 0..100 {
        let v = f64::from(i) / 100.0;
        observe(
            &conn,
            "m-even",
            "ns-big",
            "even-src",
            0.9,
            v,
            &signals(),
            None,
        )
        .unwrap();
    }

    let report = calibrate_from_shadow(&conn, 30, Utc::now(), &CalibrationAudience::admin())
        .expect("calibrate");
    let odd = report
        .baselines
        .iter()
        .find(|b| b.source == "odd-src")
        .expect("odd baseline");
    assert_eq!(odd.count, 101);
    assert!(
        (odd.median - 0.50).abs() < 1e-9,
        "odd-group median got {}",
        odd.median
    );

    let even = report
        .baselines
        .iter()
        .find(|b| b.source == "even-src")
        .expect("even baseline");
    assert_eq!(even.count, 100);
    assert!(
        (even.median - 0.495).abs() < 1e-9,
        "even-group median got {}",
        even.median
    );
}

#[test]
fn calibrate_buckets_cover_full_range() {
    let (conn, _dir) = open_tmp();
    seed_mem(&conn, "m1", "ns", "user");
    for v in &[0.05, 0.25, 0.45, 0.55, 0.95] {
        observe(&conn, "m1", "ns", "user", 0.9, *v, &signals(), None).unwrap();
    }
    let report = calibrate_from_shadow(&conn, 30, Utc::now(), &CalibrationAudience::admin())
        .expect("calibrate");
    let b = &report.baselines[0];
    // One value in each of buckets 0, 2, 4, 5, 9
    assert_eq!(b.buckets[0], 1);
    assert_eq!(b.buckets[2], 1);
    assert_eq!(b.buckets[4], 1);
    assert_eq!(b.buckets[5], 1);
    assert_eq!(b.buckets[9], 1);
    assert_eq!(b.count, 5);
}

#[test]
fn calibrate_filters_by_window() {
    let (conn, _dir) = open_tmp();
    seed_mem(&conn, "m1", "ns", "user");
    // Insert one row with a very old observed_at by direct INSERT.
    conn.execute(
        "INSERT INTO confidence_shadow_observations
            (memory_id, namespace, source, caller_confidence, derived_confidence,
             signals, recall_outcome, observed_at)
         VALUES ('m1', 'ns', 'user', 0.9, 0.5, '{}', NULL, '2020-01-01T00:00:00Z')",
        [],
    )
    .unwrap();
    observe(&conn, "m1", "ns", "user", 0.9, 0.7, &signals(), None).unwrap();
    let report = calibrate_from_shadow(&conn, 1, Utc::now(), &CalibrationAudience::admin())
        .expect("calibrate");
    // Old row outside the 1-day window drops out.
    assert_eq!(report.total_observations, 1);
    let b = &report.baselines[0];
    assert!((b.median - 0.7).abs() < 1e-6);
}

#[test]
fn calibrate_empty_table_returns_empty_report() {
    let (conn, _dir) = open_tmp();
    let report = calibrate_from_shadow(&conn, 30, Utc::now(), &CalibrationAudience::admin())
        .expect("calibrate");
    assert_eq!(report.total_observations, 0);
    assert!(report.baselines.is_empty());
}

/// v0.9.0 §11.5 (#1706) — no `recall_observations` ledger entry for
/// any shadow row in the window ⇒ `consumption_utility` stays
/// `None` (an honest "no evidence yet", never a misleading `0.0`).
#[test]
fn consumption_utility_is_none_without_ledger_evidence() {
    let (conn, _dir) = open_tmp();
    seed_mem(&conn, "m1", "ns", "user");
    observe(&conn, "m1", "ns", "user", 0.9, 0.5, &signals(), None).unwrap();

    let report = calibrate_from_shadow(&conn, 30, Utc::now(), &CalibrationAudience::admin())
        .expect("calibrate");
    let b = &report.baselines[0];
    assert_eq!(
        b.consumption_utility, None,
        "no ledger row correlated ⇒ None, not 0.0"
    );
}

/// v0.9.0 §11.5 (#1706) — `calibrate_from_shadow` rides the offline
/// sweep: it backfills `recall_outcome` from the
/// `recall_observations` ledger BEFORE aggregating, so
/// `consumption_utility` reflects consumption that happened after
/// the shadow row was first observed.
#[test]
fn calibrate_from_shadow_backfills_and_computes_consumption_utility() {
    let (conn, _dir) = open_tmp();
    seed_mem(&conn, "m1", "ns", "user");
    seed_mem(&conn, "m2", "ns", "user");
    seed_mem(&conn, "consumer", "ns", "user");
    observe(&conn, "m1", "ns", "user", 0.9, 0.5, &signals(), None).unwrap();
    observe(&conn, "m2", "ns", "user", 0.9, 0.6, &signals(), None).unwrap();

    crate::observations::record_recall(
        &conn,
        "r1",
        &[
            crate::observations::Candidate {
                memory_id: "m1",
                retriever: "hybrid",
                rank: 1,
                score: 0.9,
            },
            crate::observations::Candidate {
                memory_id: "m2",
                retriever: "hybrid",
                rank: 2,
                score: 0.8,
            },
        ],
    )
    .unwrap();
    // Only m1 gets cited downstream — m2 was recalled but unused.
    crate::observations::mark_consumed(&conn, "r1", &["m1"], "consumer").unwrap();

    let report = calibrate_from_shadow(&conn, 30, Utc::now(), &CalibrationAudience::admin())
        .expect("calibrate");
    let b = &report.baselines[0];
    assert_eq!(b.source, "user");
    // 1 of 2 judged rows consumed ⇒ 0.5.
    assert!(
        (b.consumption_utility.expect("must have evidence") - 0.5).abs() < 1e-9,
        "got {:?}",
        b.consumption_utility
    );

    // The backfill is durable in the substrate, not just report-local:
    // a fresh read of the shadow table shows the stamped outcomes.
    let rows =
        crate::confidence::shadow::observations_since(&conn, Some("ns"), None).expect("read back");
    let m1_outcome = rows
        .iter()
        .find(|r| r.memory_id == "m1")
        .and_then(|r| r.recall_outcome.clone());
    let m2_outcome = rows
        .iter()
        .find(|r| r.memory_id == "m2")
        .and_then(|r| r.recall_outcome.clone());
    assert_eq!(m1_outcome.as_deref(), Some("consumed"));
    assert_eq!(m2_outcome.as_deref(), Some("unconsumed"));
}
