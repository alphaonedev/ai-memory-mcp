// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 3 / Stream E — `ai-memory bench` workload runner.
//!
//! Measures hot-path operations against the budgets published in
//! `PERFORMANCE.md` and returns p50/p95/p99 latencies plus a pass/fail
//! verdict per operation. The CI guard (Stream F) enforces the same
//! 10% p95 tolerance documented in `PERFORMANCE.md`.
//!
//! Coverage in this build:
//! - Embedding-free CRUD: `memory_store` (no embedding), `memory_search`
//!   (FTS5), `memory_recall` (hot, depth=1).
//! - Handler-layer rerank stage: `memory_recall` (rerank stage) — keyword
//!   recall + the cross-encoder rerank pass the MCP/HTTP handler runs
//!   above `db::recall`, so the p95 gate can fire on reranker changes
//!   (#1871; a lexical cross-encoder stands in for the neural model).
//! - Knowledge-graph traversal:
//!     - `memory_kg_query` (depth=1) and `memory_kg_timeline` against a
//!       fan-out fixture (50 sources × 4 outbound links each, every
//!       link `valid_from`-stamped).
//!     - `memory_kg_query` (depth=3, depth=5) against a chain fixture
//!       (50 chains × 5 hops each = 300 memories + 250 links). depth=3
//!       hits the "depth ≤ 3" 100 ms budget bucket; depth=5 hits the
//!       "depth ≤ 5" 250 ms tail-case bucket.
//!
//! Both fixtures live in the same in-process disposable `SQLite` — no
//! external service required.
//!
//! Embedding-bound paths (`memory_store` with embedding,
//! `memory_recall` cold/full hybrid) still require an embedder process
//! and are tracked as follow-up Stream E work — they don't belong on
//! the hot path of a `cargo test` invocation.

mod report;
mod types;
mod workloads;

pub use report::{
    BaselineRecord, Regression, compare_against_baseline, load_baseline, render_regression_table,
    render_table, verdict,
};
pub use types::{
    BENCH_NAMESPACE, BenchConfig, CI_SCALE_GATE_ROWS, DEFAULT_ITERATIONS,
    DEFAULT_REGRESSION_THRESHOLD_PCT, DEFAULT_WARMUP, MACOS_BUDGET_MULT, MAX_ITERATIONS,
    MAX_REGRESSION_THRESHOLD_PCT, MAX_SCALE, MAX_WARMUP, Operation, OperationResult, P95_TOLERANCE,
    SCALE_BUDGETS, ScaleBudgets, Status, VERIFIED_SIGN_HEADROOM_MS, VERIFIED_VERIFY_HEADROOM_MS,
    scale_budgets_for,
};

use anyhow::Result;
use rusqlite::Connection;
use workloads::{
    run_kg_query_chain, run_kg_query_depth1, run_kg_timeline, run_recall_hot,
    run_recall_rerank_hot, run_search_fts, run_store_no_embedding, run_verified_recall,
    run_verified_store, seed_corpus, seed_kg_chain_fixture, seed_kg_fixture,
};

/// Run the bench workload and return per-operation results.
///
/// Each operation seeds its own data inside the supplied connection so
/// callers can hand in either a fresh in-memory DB (for tests) or a
/// disposable on-disk DB (for the CLI).
///
/// # Errors
///
/// Returns the underlying [`crate::db`] error if any of the seeded inserts
/// or queries fail.
pub fn run(conn: &Connection, config: &BenchConfig) -> Result<Vec<OperationResult>> {
    // #1579 B8 — seed the scratch corpus FIRST so every operation
    // below (FTS5 search, hybrid-keyword recall, the store upsert
    // probe) runs against a table of ~`scale` rows, not the ~500-row
    // default that hid the 100k-corpus budget blowouts from the P1
    // audit. The corpus shares the bench namespace and the
    // `topic-N / category-M` vocabulary the search/recall queries use,
    // so the queries genuinely scan it.
    if let Some(rows) = config.scale {
        seed_corpus(conn, &config.namespace, "scale", rows)?;
    }
    let store = run_store_no_embedding(conn, config)?;
    let search = run_search_fts(conn, config)?;
    let recall = run_recall_hot(conn, config)?;
    let recall_rerank = run_recall_rerank_hot(conn, config)?;
    let kg_sources = seed_kg_fixture(conn, &config.namespace)?;
    let kg_query = run_kg_query_depth1(conn, config, &kg_sources)?;
    let kg_chain_sources = seed_kg_chain_fixture(conn, &config.namespace)?;
    let kg_query_d3 =
        run_kg_query_chain(conn, config, &kg_chain_sources, Operation::KgQueryDepth3, 3)?;
    let kg_query_d5 =
        run_kg_query_chain(conn, config, &kg_chain_sources, Operation::KgQueryDepth5, 5)?;
    let kg_timeline = run_kg_timeline(conn, config, &kg_sources)?;
    let mut results = vec![
        store,
        search,
        recall,
        recall_rerank,
        kg_query,
        kg_query_d3,
        kg_query_d5,
        kg_timeline,
    ];
    // #1961 (R23/R7) — the VERIFIED/attested path is opt-in (`--verified`)
    // so the default 8-operation result set stays byte-for-byte. When on,
    // the two crypto-bearing operations are appended AFTER the legacy set.
    if config.verified {
        results.push(run_verified_store(conn, config)?);
        results.push(run_verified_recall(conn, config)?);
    }
    Ok(results)
}

/// Append a benchmark result to a JSONL history file.
/// Creates the file and parent directories if missing.
/// Each line is a self-describing JSON object with `captured_at`, `iterations`,
/// `warmup`, and `results` array.
pub fn append_history(
    path: &std::path::Path,
    captured_at: &str,
    iterations: usize,
    warmup: usize,
    // #1579 B8 — corpus scale of the recorded run (`null` = default
    // workload) so downstream regression tooling can stratify history
    // entries per scale bucket.
    scale: Option<usize>,
    results: &[OperationResult],
) -> Result<()> {
    use std::fs::OpenOptions;
    use std::io::Write;

    // Create parent directories if needed
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let entry = serde_json::json!({
        "captured_at": captured_at,
        "iterations": iterations,
        "warmup": warmup,
        "scale": scale,
        "results": results,
    });

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;

    writeln!(file, "{}", serde_json::to_string(&entry)?)?;
    Ok(())
}

#[allow(clippy::wildcard_imports)]
mod tests {
    #[cfg(test)]
    use super::workloads::{
        KG_CHAIN_FIXTURE_CHAINS, KG_CHAIN_FIXTURE_HOPS, KG_FIXTURE_LINKS_PER_SOURCE,
        KG_FIXTURE_SOURCES, percentile, seed_kg_chain_fixture, seed_kg_fixture,
    };
    use super::*;
    use crate::db;
    use std::path::Path;

    #[allow(dead_code)]
    fn fresh_conn() -> Connection {
        db::open(Path::new(":memory:")).unwrap()
    }

    #[allow(dead_code)]
    fn small_config() -> BenchConfig {
        BenchConfig {
            iterations: 30,
            warmup: 5,
            namespace: "bench-test".to_string(),
            scale: None,
            verified: false,
        }
    }

    #[test]
    fn percentile_interpolates() {
        let s = vec![1.0, 2.0, 3.0, 4.0];
        assert!((percentile(&s, 0.50) - 2.5).abs() < 1e-9);
        assert!((percentile(&s, 0.0) - 1.0).abs() < 1e-9);
        assert!((percentile(&s, 1.0) - 4.0).abs() < 1e-9);
    }

    #[test]
    fn percentile_handles_singleton_and_empty() {
        assert!((percentile(&[], 0.5) - 0.0).abs() < 1e-9);
        assert!((percentile(&[42.0], 0.99) - 42.0).abs() < 1e-9);
    }

    #[test]
    fn run_returns_all_eight_results() {
        let conn = fresh_conn();
        let results = run(&conn, &small_config()).unwrap();
        assert_eq!(results.len(), 8);
        assert_eq!(results[0].operation, Operation::StoreNoEmbedding);
        assert_eq!(results[1].operation, Operation::SearchFts);
        assert_eq!(results[2].operation, Operation::RecallHot);
        // #1871 — the handler-layer rerank stage sits right after recall.
        assert_eq!(results[3].operation, Operation::RecallRerankHot);
        assert_eq!(results[4].operation, Operation::KgQueryDepth1);
        assert_eq!(results[5].operation, Operation::KgQueryDepth3);
        assert_eq!(results[6].operation, Operation::KgQueryDepth5);
        assert_eq!(results[7].operation, Operation::KgTimeline);
        for r in &results {
            assert_eq!(r.samples, 30);
            assert!(r.measured_p50_ms <= r.measured_p95_ms);
            assert!(r.measured_p95_ms <= r.measured_p99_ms);
            assert!(r.target_p95_ms > 0.0);
        }
    }

    /// #1871 — the rerank-stage bench op actually runs the cross-encoder
    /// rerank pass on top of recall (STAGE is in the timed path) and
    /// reports a well-formed, in-budget result on the default workload.
    #[test]
    fn recall_rerank_stage_op_runs_and_is_reported() {
        let conn = fresh_conn();
        let results = run(&conn, &small_config()).unwrap();
        let rr = results
            .iter()
            .find(|r| r.operation == Operation::RecallRerankHot)
            .expect("rerank-stage op must be reported");
        assert_eq!(rr.label, "memory_recall (rerank stage, depth=1)");
        assert!(rr.measured_p95_ms >= 0.0);
        assert!(rr.samples > 0);
        // Default-workload budget is the recall budget + rerank headroom.
        assert!((rr.target_p95_ms - 60.0).abs() < 1e-9);
    }

    #[test]
    fn status_is_fail_when_p95_over_tolerance() {
        let r = OperationResult {
            operation: Operation::StoreNoEmbedding,
            label: Operation::StoreNoEmbedding.label(),
            target_p95_ms: 20.0,
            measured_p50_ms: 5.0,
            measured_p95_ms: 25.0,
            measured_p99_ms: 30.0,
            samples: 100,
            status: Status::Fail,
        };
        assert_eq!(r.status, Status::Fail);
        // 25 > 20 * 1.10 = 22 → Fail
        let recomputed = if 25.0_f64 <= 20.0 * P95_TOLERANCE {
            Status::Pass
        } else {
            Status::Fail
        };
        assert_eq!(recomputed, Status::Fail);
    }

    #[test]
    fn status_is_pass_within_tolerance() {
        // 21 ms over 20 ms budget = 5% over → still PASS (under 10%).
        let recomputed = if 21.0_f64 <= 20.0 * P95_TOLERANCE {
            Status::Pass
        } else {
            Status::Fail
        };
        assert_eq!(recomputed, Status::Pass);
    }

    #[test]
    fn render_table_includes_all_operations() {
        let conn = fresh_conn();
        let results = run(&conn, &small_config()).unwrap();
        let table = render_table(&results);
        assert!(table.contains("memory_store (no embedding)"));
        assert!(table.contains("memory_search (FTS5)"));
        assert!(table.contains("memory_recall (hot, depth=1)"));
        assert!(table.contains("memory_recall (rerank stage, depth=1)"));
        assert!(table.contains("memory_kg_query (depth=1)"));
        assert!(table.contains("memory_kg_query (depth=3)"));
        assert!(table.contains("memory_kg_query (depth=5)"));
        assert!(table.contains("memory_kg_timeline"));
        assert!(table.contains("Status"));
    }

    #[test]
    fn operation_targets_match_performance_md() {
        // Pinned to PERFORMANCE.md — if you change a budget, change both.
        assert!((Operation::StoreNoEmbedding.target_p95_ms() - 20.0).abs() < 1e-9);
        assert!((Operation::SearchFts.target_p95_ms() - 100.0).abs() < 1e-9);
        assert!((Operation::RecallHot.target_p95_ms() - 50.0).abs() < 1e-9);
        assert!((Operation::RecallRerankHot.target_p95_ms() - 60.0).abs() < 1e-9);
        assert!((Operation::KgQueryDepth1.target_p95_ms() - 100.0).abs() < 1e-9);
        assert!((Operation::KgQueryDepth3.target_p95_ms() - 100.0).abs() < 1e-9);
        assert!((Operation::KgQueryDepth5.target_p95_ms() - 250.0).abs() < 1e-9);
        assert!((Operation::KgTimeline.target_p95_ms() - 100.0).abs() < 1e-9);
    }

    /// Issue #1193 — the effective budget the pass/fail verdict uses
    /// is the canonical budget × `MACOS_BUDGET_MULT`. On Linux
    /// the multiplier is 1.0 (effective == canonical); on macOS the
    /// multiplier is 3.0 (effective == 3 × canonical). Regression-pins
    /// the wiring so a future refactor can't silently revert the
    /// platform-aware verdict path.
    #[test]
    fn effective_target_applies_macos_multiplier() {
        for op in [
            Operation::StoreNoEmbedding,
            Operation::SearchFts,
            Operation::RecallHot,
            Operation::KgQueryDepth1,
            Operation::KgQueryDepth3,
            Operation::KgQueryDepth5,
            Operation::KgTimeline,
        ] {
            let expected = op.target_p95_ms() * MACOS_BUDGET_MULT;
            assert!(
                (op.effective_target_p95_ms() - expected).abs() < 1e-9,
                "effective budget for {:?} = {} (expected {})",
                op,
                op.effective_target_p95_ms(),
                expected,
            );
        }
        #[cfg(target_os = "macos")]
        assert!((MACOS_BUDGET_MULT - 3.0).abs() < 1e-9);
        #[cfg(not(target_os = "macos"))]
        assert!((MACOS_BUDGET_MULT - 1.0).abs() < 1e-9);
    }

    /// #1579 B8 — pins the per-scale budget table to the values
    /// published in `PERFORMANCE.md` §"Corpus-scale budgets". If you
    /// change a scale budget, change both.
    #[test]
    fn operation_scale_targets_match_performance_md() {
        let at_gate_scale = Some(CI_SCALE_GATE_ROWS);
        assert!(
            (Operation::StoreNoEmbedding.target_p95_ms_at_scale(at_gate_scale) - 120.0).abs()
                < 1e-9
        );
        assert!((Operation::SearchFts.target_p95_ms_at_scale(at_gate_scale) - 60.0).abs() < 1e-9);
        assert!((Operation::RecallHot.target_p95_ms_at_scale(at_gate_scale) - 80.0).abs() < 1e-9);
        assert!(
            (Operation::RecallRerankHot.target_p95_ms_at_scale(at_gate_scale) - 100.0).abs() < 1e-9
        );
        // KG fixtures are scale-independent → canonical budgets hold.
        for op in [
            Operation::KgQueryDepth1,
            Operation::KgQueryDepth3,
            Operation::KgQueryDepth5,
            Operation::KgTimeline,
        ] {
            assert!(
                (op.target_p95_ms_at_scale(at_gate_scale) - op.target_p95_ms()).abs() < 1e-9,
                "{op:?} must keep its canonical budget at scale"
            );
        }
        // `None` (default workload) keeps the legacy budgets.
        assert!((Operation::RecallHot.target_p95_ms_at_scale(None) - 50.0).abs() < 1e-9);
        assert!((Operation::RecallRerankHot.target_p95_ms_at_scale(None) - 60.0).abs() < 1e-9);
    }

    /// #1579 B8 — bucket resolution: a request at or below a pinned
    /// scale selects that row; a request beyond the largest pinned
    /// scale falls back to the largest row (best-effort).
    #[test]
    fn issue_1579_b8_scale_budget_bucket_resolution() {
        assert_eq!(scale_budgets_for(500).scale, CI_SCALE_GATE_ROWS);
        assert_eq!(
            scale_budgets_for(CI_SCALE_GATE_ROWS).scale,
            CI_SCALE_GATE_ROWS
        );
        assert_eq!(scale_budgets_for(MAX_SCALE).scale, CI_SCALE_GATE_ROWS);
    }

    /// #1579 B8 — a `--scale` run actually seeds the scratch corpus
    /// (the P1 failure mode was a bench that never grew the table) and
    /// gates the three corpus-sensitive ops against the scale budgets.
    #[test]
    fn issue_1579_b8_scale_run_seeds_corpus_and_uses_scale_budgets() {
        let conn = fresh_conn();
        let ns = "bench-scale-test";
        let config = BenchConfig {
            iterations: 10,
            warmup: 2,
            namespace: ns.to_string(),
            scale: Some(300),
            verified: false,
        };
        let results = run(&conn, &config).unwrap();
        assert_eq!(results.len(), 8);
        let seeded: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE namespace = ?1",
                [ns],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            seeded >= 300,
            "scale run must seed the scratch corpus; found {seeded} rows"
        );
        // Scale budgets reported (300 resolves into the 10k bucket).
        let store = &results[0];
        assert_eq!(store.operation, Operation::StoreNoEmbedding);
        assert!((store.target_p95_ms - 120.0).abs() < 1e-9);
        let search = &results[1];
        assert!((search.target_p95_ms - 60.0).abs() < 1e-9);
        let recall = &results[2];
        assert!((recall.target_p95_ms - 80.0).abs() < 1e-9);
        // #1871 — the rerank-stage op carries the scale-aware recall+rerank
        // budget (recall_hot 80 + rerank headroom 20).
        let recall_rerank = &results[3];
        assert_eq!(recall_rerank.operation, Operation::RecallRerankHot);
        assert!((recall_rerank.target_p95_ms - 100.0).abs() < 1e-9);
        // KG rows keep canonical budgets (now shifted to indices 4..7).
        assert_eq!(results[4].operation, Operation::KgQueryDepth1);
        assert!((results[4].target_p95_ms - 100.0).abs() < 1e-9);
        assert_eq!(results[6].operation, Operation::KgQueryDepth5);
        assert!((results[6].target_p95_ms - 250.0).abs() < 1e-9);
    }

    #[test]
    fn seed_kg_chain_fixture_traverses_to_max_depth() {
        let conn = fresh_conn();
        let sources = seed_kg_chain_fixture(&conn, "kg-chain-fixture-test").unwrap();
        assert_eq!(sources.len(), KG_CHAIN_FIXTURE_CHAINS);
        // Every chain must yield exactly `KG_CHAIN_FIXTURE_HOPS` reachable
        // nodes at depth=KG_CHAIN_FIXTURE_HOPS — that's what justifies the
        // depth=5 budget bucket. depth=3 must reach exactly 3 nodes.
        for src in &sources {
            let depth5 =
                db::kg_query(&conn, src, KG_CHAIN_FIXTURE_HOPS, None, None, None, false).unwrap();
            assert_eq!(
                depth5.len(),
                KG_CHAIN_FIXTURE_HOPS,
                "depth={KG_CHAIN_FIXTURE_HOPS} on a {KG_CHAIN_FIXTURE_HOPS}-hop chain must reach every node"
            );
            let depth3 = db::kg_query(&conn, src, 3, None, None, None, false).unwrap();
            assert_eq!(
                depth3.len(),
                3,
                "depth=3 on a {KG_CHAIN_FIXTURE_HOPS}-hop chain must reach exactly 3 follow-on nodes"
            );
        }
    }

    #[test]
    fn seed_kg_fixture_populates_sources_and_links() {
        let conn = fresh_conn();
        let sources = seed_kg_fixture(&conn, "kg-fixture-test").unwrap();
        assert_eq!(sources.len(), KG_FIXTURE_SOURCES);
        // Every source carries the expected fan-out, every link has a
        // non-null `valid_from` (otherwise `kg_timeline` would skip it).
        for src in &sources {
            let nodes = db::kg_query(&conn, src, 1, None, None, None, false).unwrap();
            assert_eq!(nodes.len(), KG_FIXTURE_LINKS_PER_SOURCE);
            let timeline = db::kg_timeline(&conn, src, None, None, None).unwrap();
            assert_eq!(timeline.len(), KG_FIXTURE_LINKS_PER_SOURCE);
            for ev in &timeline {
                // `kg_timeline` filters out NULL `valid_from` rows in SQL,
                // so any returned event must carry a non-empty stamp.
                assert!(
                    !ev.valid_from.is_empty(),
                    "kg fixture must stamp valid_from on every link"
                );
            }
        }
    }

    #[allow(dead_code)]
    fn synthetic_result(op: Operation, p95: f64) -> OperationResult {
        OperationResult {
            operation: op,
            label: op.label(),
            target_p95_ms: op.target_p95_ms(),
            measured_p50_ms: p95 / 2.0,
            measured_p95_ms: p95,
            measured_p99_ms: p95 * 1.1,
            samples: 100,
            status: Status::Pass,
        }
    }

    #[allow(dead_code)]
    fn synthetic_baseline(op: Operation, p95: f64) -> BaselineRecord {
        BaselineRecord {
            operation: op,
            measured_p95_ms: p95,
        }
    }

    #[test]
    fn baseline_compare_flags_above_threshold() {
        // 12% slowdown over baseline at default 10% threshold → REGRESSION.
        let current = vec![synthetic_result(Operation::StoreNoEmbedding, 11.2)];
        let baseline = vec![synthetic_baseline(Operation::StoreNoEmbedding, 10.0)];
        let rows = compare_against_baseline(&current, &baseline, 10.0);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].regressed);
        assert!((rows[0].delta_pct - 12.0).abs() < 1e-9);
    }

    #[test]
    fn baseline_compare_passes_within_threshold() {
        // 8% slowdown over baseline at default 10% threshold → OK.
        let current = vec![synthetic_result(Operation::StoreNoEmbedding, 10.8)];
        let baseline = vec![synthetic_baseline(Operation::StoreNoEmbedding, 10.0)];
        let rows = compare_against_baseline(&current, &baseline, 10.0);
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].regressed);
    }

    #[test]
    fn baseline_compare_speedup_is_negative_delta() {
        // Faster than baseline → negative delta, never a regression.
        let current = vec![synthetic_result(Operation::SearchFts, 8.0)];
        let baseline = vec![synthetic_baseline(Operation::SearchFts, 10.0)];
        let rows = compare_against_baseline(&current, &baseline, 10.0);
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].regressed);
        assert!((rows[0].delta_pct + 20.0).abs() < 1e-9);
    }

    #[test]
    fn baseline_compare_skips_ops_missing_in_baseline() {
        // A new op added since the baseline was captured shouldn't crash
        // or appear as a regression.
        let current = vec![
            synthetic_result(Operation::StoreNoEmbedding, 10.0),
            synthetic_result(Operation::KgQueryDepth5, 200.0),
        ];
        let baseline = vec![synthetic_baseline(Operation::StoreNoEmbedding, 10.0)];
        let rows = compare_against_baseline(&current, &baseline, 10.0);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].operation, Operation::StoreNoEmbedding);
    }

    #[test]
    fn baseline_compare_handles_zero_baseline() {
        // Pathological zero baseline: report 0% delta rather than
        // dividing by zero. Absolute-budget guard still catches
        // genuinely-broken measurements.
        let current = vec![synthetic_result(Operation::SearchFts, 5.0)];
        let baseline = vec![synthetic_baseline(Operation::SearchFts, 0.0)];
        let rows = compare_against_baseline(&current, &baseline, 10.0);
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].regressed);
        assert!((rows[0].delta_pct - 0.0).abs() < 1e-9);
    }

    #[test]
    fn load_baseline_round_trips_json_payload() {
        // Mirror the shape `bench --json` actually emits — it must
        // round-trip through `load_baseline` so CI artifacts work as
        // baselines without preprocessing.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("baseline.json");
        let payload = serde_json::json!({
            "iterations": 200,
            "warmup": 20,
            "results": [
                {
                    "operation": "store_no_embedding",
                    "label": "memory_store (no embedding)",
                    "target_p95_ms": 20.0,
                    "measured_p50_ms": 4.0,
                    "measured_p95_ms": 9.0,
                    "measured_p99_ms": 11.0,
                    "samples": 200,
                    "status": "pass"
                },
                {
                    "operation": "search_fts",
                    "label": "memory_search (FTS5)",
                    "target_p95_ms": 100.0,
                    "measured_p50_ms": 12.0,
                    "measured_p95_ms": 31.0,
                    "measured_p99_ms": 45.0,
                    "samples": 200,
                    "status": "pass"
                }
            ]
        });
        std::fs::write(&path, serde_json::to_string_pretty(&payload).unwrap()).unwrap();
        let loaded = load_baseline(&path).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].operation, Operation::StoreNoEmbedding);
        assert!((loaded[0].measured_p95_ms - 9.0).abs() < 1e-9);
        assert_eq!(loaded[1].operation, Operation::SearchFts);
        assert!((loaded[1].measured_p95_ms - 31.0).abs() < 1e-9);
    }

    /// #1961 (R23/R7) — `--verified` appends the two attested-path ops so
    /// the default 8-op set becomes 10, and the verified ops actually sign +
    /// verify (they report well-formed, in-budget results on the default
    /// workload).
    #[test]
    fn verified_run_appends_attested_path_ops() {
        let conn = fresh_conn();
        let config = BenchConfig {
            iterations: 20,
            warmup: 3,
            namespace: "bench-verified-test".to_string(),
            scale: None,
            verified: true,
        };
        let results = run(&conn, &config).unwrap();
        assert_eq!(results.len(), 10, "verified run appends 2 ops (8 -> 10)");
        assert_eq!(results[8].operation, Operation::VerifiedStore);
        assert_eq!(results[9].operation, Operation::VerifiedRecall);
        for r in &results[8..] {
            assert!(r.samples > 0);
            assert!(r.measured_p50_ms <= r.measured_p95_ms);
            assert!(r.target_p95_ms > 0.0);
        }
        // Verified budgets = plain budget + fixed crypto headroom.
        assert!(
            (results[8].target_p95_ms - (20.0 + VERIFIED_SIGN_HEADROOM_MS)).abs() < 1e-9,
            "verified-store budget = store (20) + sign headroom"
        );
        assert!(
            (results[9].target_p95_ms - (50.0 + VERIFIED_VERIFY_HEADROOM_MS)).abs() < 1e-9,
            "verified-recall budget = recall (50) + verify headroom"
        );
    }

    /// #1961 — the default (non-verified) run stays byte-for-byte 8 ops so
    /// the attested path is strictly opt-in.
    #[test]
    fn default_run_omits_verified_ops() {
        let conn = fresh_conn();
        let results = run(&conn, &small_config()).unwrap();
        assert_eq!(results.len(), 8);
        assert!(!results.iter().any(|r| matches!(
            r.operation,
            Operation::VerifiedStore | Operation::VerifiedRecall
        )));
    }

    /// #1961 — verified scale budgets carry the corpus-sensitive store/recall
    /// portion PLUS the scale-invariant crypto headroom.
    #[test]
    fn verified_scale_budgets_add_crypto_headroom() {
        let at_gate = Some(CI_SCALE_GATE_ROWS);
        // store 120 + sign headroom; recall 80 + verify headroom.
        assert!(
            (Operation::VerifiedStore.target_p95_ms_at_scale(at_gate)
                - (120.0 + VERIFIED_SIGN_HEADROOM_MS))
                .abs()
                < 1e-9
        );
        assert!(
            (Operation::VerifiedRecall.target_p95_ms_at_scale(at_gate)
                - (80.0 + VERIFIED_VERIFY_HEADROOM_MS))
                .abs()
                < 1e-9
        );
    }

    #[test]
    fn render_regression_table_marks_regressions() {
        let rows = vec![
            Regression {
                operation: Operation::StoreNoEmbedding,
                label: Operation::StoreNoEmbedding.label(),
                baseline_p95_ms: 10.0,
                measured_p95_ms: 12.0,
                delta_pct: 20.0,
                threshold_pct: 10.0,
                regressed: true,
            },
            Regression {
                operation: Operation::SearchFts,
                label: Operation::SearchFts.label(),
                baseline_p95_ms: 30.0,
                measured_p95_ms: 31.0,
                delta_pct: 3.3,
                threshold_pct: 10.0,
                regressed: false,
            },
        ];
        let table = render_regression_table(&rows);
        assert!(table.contains("memory_store (no embedding)"));
        assert!(table.contains("memory_search (FTS5)"));
        assert!(table.contains("REGRESSION"));
        assert!(table.contains("OK"));
    }

    /// One synthetic over-budget row, reused by the `verdict` tests below.
    #[allow(dead_code)]
    fn failing_result() -> OperationResult {
        OperationResult {
            operation: Operation::StoreNoEmbedding,
            label: Operation::StoreNoEmbedding.label(),
            target_p95_ms: 10.0,
            measured_p50_ms: 40.0,
            measured_p95_ms: 50.0,
            measured_p99_ms: 60.0,
            samples: 5,
            status: Status::Fail,
        }
    }

    #[test]
    fn verdict_fails_on_budget_without_report_only() {
        // Fatal semantics when the flag is absent stay byte-identical: an
        // over-budget row is an error carrying the documented message.
        let err = verdict(&[failing_result()], None, 10.0, false)
            .expect_err("an over-budget row must fail the run");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("exceeded its p95 budget"),
            "unexpected message: {msg}"
        );
    }

    #[test]
    fn verdict_report_only_downgrades_budget_failure() {
        // `--report-only` measures and reports the same `Fail` status but
        // never fails the process, so a CLI smoke on non-reference hardware
        // is not an undeclared perf gate (CI run 32556214239).
        verdict(&[failing_result()], None, 10.0, true)
            .expect("report-only must not fail on an over-budget row");
    }

    #[test]
    fn verdict_report_only_downgrades_regression_failure() {
        let rows = vec![Regression {
            operation: Operation::StoreNoEmbedding,
            label: Operation::StoreNoEmbedding.label(),
            baseline_p95_ms: 10.0,
            measured_p95_ms: 30.0,
            delta_pct: 200.0,
            threshold_pct: 10.0,
            regressed: true,
        }];
        let err = verdict(&[], Some(&rows), 10.0, false)
            .expect_err("a regressed row must fail the run without report-only");
        assert!(
            format!("{err:#}").contains("regressed"),
            "unexpected message: {err:#}"
        );
        verdict(&[], Some(&rows), 10.0, true)
            .expect("report-only must not fail on a regressed row");
    }

    #[test]
    fn verdict_passes_when_nothing_failed() {
        let ok = OperationResult {
            status: Status::Pass,
            ..failing_result()
        };
        verdict(&[ok], None, 10.0, false).expect("a passing run exits zero");
    }
}
