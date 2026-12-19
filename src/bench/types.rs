// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core types, constants, and p95 budget tables for `ai-memory bench`.

use serde::{Deserialize, Serialize};

/// #1961 (R23/R7) — fixed per-write Ed25519 SIGN cost headroom (ms) the
/// verified write path adds on top of the plain `memory_store` budget. The
/// signature is over the six-field `SignableWrite` envelope (bounded
/// `sha256(content)`), so the crypto cost is corpus-scale-INVARIANT — it is
/// a constant addend regardless of how many rows the table holds.
pub const VERIFIED_SIGN_HEADROOM_MS: f64 = 10.0;

/// #1961 (R23/R7) — fixed per-recall Ed25519 VERIFY cost headroom (ms) the
/// verified recall path adds on top of the plain `memory_recall` budget: one
/// `verify_write` per returned candidate (bounded by the recall `limit`), so
/// again corpus-scale-invariant.
pub const VERIFIED_VERIFY_HEADROOM_MS: f64 = 20.0;

/// CI guard tolerance — measured p95 may exceed budget by this factor
/// before the run is marked `Fail`. Mirrors `PERFORMANCE.md`.
pub const P95_TOLERANCE: f64 = 1.10;

/// macOS-runner budget multiplier (issue #1193).
///
/// Apple's `macos-latest` GHA runner pool has substantially higher
/// I/O scheduling variance and cold-start latency than `ubuntu-latest`.
/// At a small iteration count the macOS tail can blow the absolute
/// `target_p95_ms` budgets even when the underlying code is healthy.
/// (The test that originally surfaced this,
/// `tests/integration.rs::test_cli_bench_emits_json_with_eight_results_report_only`,
/// no longer asserts the budget verdict — it runs `--report-only`, because a
/// required `Check` leg is the wrong place for a perf assertion. The
/// multiplier stays load-bearing regardless: it still decides the
/// `Status::Pass`/`Fail` every result reports, on every platform and in every
/// caller.) Per #1193 "Proposed fix" option 1 (preferred):
/// apply a centralized multiplier inside the runner-effective budget
/// path so the pass/fail verdict is platform-aware while the canonical
/// `target_p95_ms` reported in the JSON envelope still reflects the
/// PERFORMANCE.md numbers (unchanged for dashboards / regression
/// trackers). Multiplier of 3 mirrors the same headroom applied to the
/// timing-sensitive hooks tests under the same issue.
#[cfg(target_os = "macos")]
pub const MACOS_BUDGET_MULT: f64 = 3.0;
#[cfg(not(target_os = "macos"))]
pub const MACOS_BUDGET_MULT: f64 = 1.0;

/// Default seeded namespace for the bench workload.
pub const BENCH_NAMESPACE: &str = "ai-memory-bench";

/// Default workload size — keep small enough for `cargo test`, large
/// enough that p99 has signal.
pub const DEFAULT_ITERATIONS: usize = 200;

/// Default warmup iterations discarded from the percentile sample.
pub const DEFAULT_WARMUP: usize = 20;

/// Hard ceiling on `--iterations` — bounds bench wall-clock on a
/// mistyped flag.
pub const MAX_ITERATIONS: usize = 100_000;

/// Hard ceiling on `--warmup` iterations.
pub const MAX_WARMUP: usize = 10_000;

/// Hard ceiling on `--regression-threshold` (percent) — values above
/// this are clamped; a 1000% allowance already means "no gate".
pub const MAX_REGRESSION_THRESHOLD_PCT: f64 = 1000.0;

/// #1579 B8 — canonical corpus scale (rows) for the scale-gate run
/// (`ai-memory bench --scale 10000`). The P1 perf-audit proved the
/// default workload (~500 rows after per-op seeding) cannot see
/// corpus-scale budget blowouts (recall p95 361 ms vs the 50 ms budget
/// at 100k rows was invisible to the built-in bench).
pub const CI_SCALE_GATE_ROWS: usize = 10_000;

/// #1579 B8 — hard ceiling on `--scale` rows. Bounds seeding wall-clock
/// + RAM on a mistyped flag (1M rows ≈ the largest corpus the perf
/// audit exercised).
pub const MAX_SCALE: usize = 1_000_000;

/// #1579 B8 — one row of the per-scale p95 budget table published in
/// `PERFORMANCE.md` §"Corpus-scale budgets". Only the three
/// corpus-sensitive operations carry scale-specific budgets; the KG
/// operations run against fixed-size fixtures (50×4 fan-out, 50×5
/// chains) whose cost is independent of the seeded corpus scale, so
/// they keep their canonical budgets at every scale.
#[derive(Debug, Clone, Copy)]
pub struct ScaleBudgets {
    /// Seeded corpus rows this row's budgets apply to (upper bound —
    /// a requested scale selects the first table row whose `scale` is
    /// `>=` the request).
    pub scale: usize,
    /// `memory_store` (no embedding) p95 budget, ms.
    pub store_no_embedding_ms: f64,
    /// `memory_search` (FTS5) p95 budget, ms.
    pub search_fts_ms: f64,
    /// `memory_recall` (hot, keyword) p95 budget, ms.
    pub recall_hot_ms: f64,
    /// #1871 — `memory_recall` through the handler-layer rerank stage
    /// (keyword recall + cross-encoder rerank) p95 budget, ms. Carries
    /// headroom over [`Self::recall_hot_ms`] for the added rerank stage
    /// so the corpus-scale gate stays green while the STAGE COST becomes
    /// visible to the Bench p95 rule.
    pub recall_rerank_hot_ms: f64,
}

/// #1579 B8 — the per-scale budget table (SSOT; `PERFORMANCE.md`
/// §"Corpus-scale budgets" narrates these numbers and the
/// `operation_scale_targets_match_performance_md` test pins them).
///
/// 10k-row budgets were pinned from a measured release-build run on
/// this branch (`ai-memory bench --scale 10000`, Linux x86_64) with
/// ≥50% headroom over the measurement, capped at the operator-approved
/// conservative ceilings from the #1579 remediation plan (store ≤120,
/// recall ≤80, search ≤60).
pub const SCALE_BUDGETS: &[ScaleBudgets] = &[ScaleBudgets {
    scale: CI_SCALE_GATE_ROWS,
    store_no_embedding_ms: 120.0,
    search_fts_ms: 60.0,
    recall_hot_ms: 80.0,
    // #1871 — recall_hot (80) + rerank-stage headroom (20). The rerank
    // stage operates on the fixed top-K candidate cap so it is scale-
    // invariant; the recall portion carries the same corpus sensitivity
    // as `recall_hot_ms`, hence the +20 over that row.
    recall_rerank_hot_ms: 100.0,
}];

/// #1579 B8 — resolve the budget row for a requested scale: the first
/// table row whose `scale >= requested`, else the largest pinned row
/// (best-effort; pin a new table row before gating larger scales).
#[must_use]
pub fn scale_budgets_for(requested: usize) -> ScaleBudgets {
    for row in SCALE_BUDGETS {
        if row.scale >= requested {
            return *row;
        }
    }
    *SCALE_BUDGETS
        .last()
        .expect("SCALE_BUDGETS table must be non-empty")
}

/// Default tolerance applied when comparing a fresh run against a
/// `--baseline` JSON file: a measured p95 may grow by this percentage
/// before the run is flagged as a regression. Independent of
/// [`P95_TOLERANCE`] (which guards against the absolute budget). The
/// baseline guard catches drift that stays inside the absolute budget
/// but trends in the wrong direction across releases.
pub const DEFAULT_REGRESSION_THRESHOLD_PCT: f64 = 10.0;

/// Hot-path operations covered by this iteration of the bench tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// `memory_store` without embedding — pure `SQLite` write path.
    StoreNoEmbedding,
    /// `memory_search` — FTS5 keyword baseline.
    SearchFts,
    /// `memory_recall` hot path, depth=1 (no hierarchy expansion).
    RecallHot,
    /// #1871 — `memory_recall` through the handler-layer rerank stage:
    /// keyword recall followed by the SAME `BatchedReranker::rerank`
    /// cross-encoder pass the MCP/HTTP recall handler runs above
    /// `db::recall`. Closes the bench-gap where the p95 rule could never
    /// fire on a reranker change because the rerank stage lived above the
    /// `db::recall` the bench timed. A lexical cross-encoder stands in
    /// for the neural model (the target is the STAGE COST being visible,
    /// not model quality — no HF-Hub download on the CI hot path).
    RecallRerankHot,
    /// `memory_kg_query` recursive-CTE traversal at depth=1 (the
    /// shallowest path through the depth ≤ 3 budget bucket).
    KgQueryDepth1,
    /// `memory_kg_query` recursive-CTE traversal at depth=3 (the
    /// deepest path inside the "depth ≤ 3" 100 ms budget bucket). Driven
    /// against a chain fixture so the recursive CTE actually visits
    /// three hops per query.
    KgQueryDepth3,
    /// `memory_kg_query` recursive-CTE traversal at depth=5 (the tail
    /// case for the "depth ≤ 5" 250 ms budget bucket). Driven against
    /// the same chain fixture as depth=3.
    KgQueryDepth5,
    /// `memory_kg_timeline` — ordered timeline for a single source.
    KgTimeline,
    /// #1961 (R23/R7) — the VERIFIED/attested write path: mint the six-field
    /// `SignableWrite` envelope, Ed25519-`sign_write` it, then persist.
    /// Exercises the attestation crypto cost the plain `StoreNoEmbedding` op
    /// omits (the #1961 gap: today's bench has no verify in the path). Only
    /// present when the bench is run with `--verified`.
    VerifiedStore,
    /// #1961 (R23/R7) — the VERIFIED/attested recall path: keyword recall
    /// followed by an Ed25519 `verify_write` over each returned candidate's
    /// signed envelope (the attested-read cost). Only present with
    /// `--verified`.
    VerifiedRecall,
}

impl Operation {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::StoreNoEmbedding => "memory_store (no embedding)",
            Self::SearchFts => "memory_search (FTS5)",
            Self::RecallHot => "memory_recall (hot, depth=1)",
            Self::RecallRerankHot => "memory_recall (rerank stage, depth=1)",
            Self::KgQueryDepth1 => "memory_kg_query (depth=1)",
            Self::KgQueryDepth3 => "memory_kg_query (depth=3)",
            Self::KgQueryDepth5 => "memory_kg_query (depth=5)",
            Self::KgTimeline => crate::mcp::registry::tool_names::MEMORY_KG_TIMELINE,
            Self::VerifiedStore => "memory_store (verified/attested)",
            Self::VerifiedRecall => "memory_recall (verified/attested)",
        }
    }

    /// p95 budget in milliseconds, sourced from `PERFORMANCE.md`.
    ///
    /// `KgQueryDepth1` and `KgQueryDepth3` both fall in the
    /// "depth ≤ 3" (100 ms) bucket; `KgQueryDepth5` is the tail case
    /// at "depth ≤ 5" (250 ms). `SearchFts` and `KgTimeline` happen to
    /// share the same numeric budget as the depth ≤ 3 bucket despite
    /// belonging to different table rows in `PERFORMANCE.md`.
    ///
    /// This is the canonical published budget; the runner-effective
    /// pass/fail verdict uses [`Self::effective_target_p95_ms`] which
    /// applies the [`MACOS_BUDGET_MULT`] platform multiplier on top.
    #[must_use]
    #[allow(clippy::match_same_arms)]
    pub fn target_p95_ms(self) -> f64 {
        match self {
            Self::StoreNoEmbedding => 20.0,
            Self::SearchFts => 100.0,
            Self::RecallHot => 50.0,
            // #1871 — recall_hot (50) + rerank-stage headroom (10).
            Self::RecallRerankHot => 60.0,
            Self::KgQueryDepth1 => 100.0,
            Self::KgQueryDepth3 => 100.0,
            Self::KgQueryDepth5 => 250.0,
            Self::KgTimeline => 100.0,
            // #1961 — verified path = plain budget + fixed crypto headroom.
            Self::VerifiedStore => {
                Self::StoreNoEmbedding.target_p95_ms() + VERIFIED_SIGN_HEADROOM_MS
            }
            Self::VerifiedRecall => Self::RecallHot.target_p95_ms() + VERIFIED_VERIFY_HEADROOM_MS,
        }
    }

    /// Runner-effective p95 budget — equal to [`Self::target_p95_ms`] on
    /// Linux, but multiplied by [`MACOS_BUDGET_MULT`] on
    /// macOS targets per issue #1193. The pass/fail verdict in the
    /// CLI bench tool uses this value; the JSON envelope's
    /// `target_p95_ms` field continues to report the canonical
    /// PERFORMANCE.md number so regression dashboards stay stable.
    #[must_use]
    pub fn effective_target_p95_ms(self) -> f64 {
        self.target_p95_ms() * MACOS_BUDGET_MULT
    }

    /// #1579 B8 — canonical p95 budget at a given corpus scale.
    /// `None` (the default workload) keeps the legacy
    /// [`Self::target_p95_ms`] budgets byte-for-byte. `Some(rows)`
    /// swaps in the [`SCALE_BUDGETS`] row for the three
    /// corpus-sensitive operations; the KG operations keep their
    /// canonical budgets because their fixtures are scale-independent
    /// (see [`ScaleBudgets`]).
    #[must_use]
    pub fn target_p95_ms_at_scale(self, scale: Option<usize>) -> f64 {
        let Some(rows) = scale else {
            return self.target_p95_ms();
        };
        let budgets = scale_budgets_for(rows);
        match self {
            Self::StoreNoEmbedding => budgets.store_no_embedding_ms,
            Self::SearchFts => budgets.search_fts_ms,
            Self::RecallHot => budgets.recall_hot_ms,
            Self::RecallRerankHot => budgets.recall_rerank_hot_ms,
            // #1961 — the verified path carries the SAME corpus sensitivity as
            // its plain sibling (the store/recall portion scales with the
            // corpus) PLUS the scale-INVARIANT crypto headroom.
            Self::VerifiedStore => budgets.store_no_embedding_ms + VERIFIED_SIGN_HEADROOM_MS,
            Self::VerifiedRecall => budgets.recall_hot_ms + VERIFIED_VERIFY_HEADROOM_MS,
            Self::KgQueryDepth1 | Self::KgQueryDepth3 | Self::KgQueryDepth5 | Self::KgTimeline => {
                self.target_p95_ms()
            }
        }
    }

    /// #1579 B8 — runner-effective sibling of
    /// [`Self::target_p95_ms_at_scale`] (applies the #1193 macOS
    /// multiplier, same as [`Self::effective_target_p95_ms`]).
    #[must_use]
    pub fn effective_target_p95_ms_at_scale(self, scale: Option<usize>) -> f64 {
        self.target_p95_ms_at_scale(scale) * MACOS_BUDGET_MULT
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct OperationResult {
    pub operation: Operation,
    /// Pretty label, duplicated for JSON consumers.
    pub label: &'static str,
    pub target_p95_ms: f64,
    pub measured_p50_ms: f64,
    pub measured_p95_ms: f64,
    pub measured_p99_ms: f64,
    pub samples: usize,
    pub status: Status,
}

#[derive(Debug, Clone)]
pub struct BenchConfig {
    pub iterations: usize,
    pub warmup: usize,
    pub namespace: String,
    /// #1579 B8 — corpus scale. `None` keeps the legacy default
    /// workload (~500 rows after per-op seeding) and the legacy
    /// budgets; `Some(rows)` seeds a scratch corpus of `rows` rows
    /// into the bench namespace before the operations run and gates
    /// the verdict against the [`SCALE_BUDGETS`] table instead.
    pub scale: Option<usize>,
    /// #1961 (R23/R7) — when `true`, additionally run the VERIFIED/attested
    /// write+recall path operations ([`Operation::VerifiedStore`] +
    /// [`Operation::VerifiedRecall`]) so the p95 gate covers the attestation
    /// crypto cost the plain hot-path ops omit. `false` (default) keeps the
    /// legacy 8-operation result set byte-for-byte.
    pub verified: bool,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            iterations: DEFAULT_ITERATIONS,
            warmup: DEFAULT_WARMUP,
            namespace: BENCH_NAMESPACE.to_string(),
            scale: None,
            verified: false,
        }
    }
}
