// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Benchmark and `recover-previous-session` CLI helpers extracted from `src/daemon_runtime.rs`.

#[cfg(feature = "bench-cli")]
use std::io::Write as _;
#[cfg(feature = "bench-cli")]
use std::path::Path;

use anyhow::Result;

use crate::cli;
use crate::config::AppConfig;
#[cfg(feature = "bench-cli")]
use crate::{bench, db};

#[cfg(feature = "bench-cli")]
use super::cli_subargs::BenchArgs;
#[cfg(feature = "bench-cli")]
use super::serve;
#[cfg(feature = "sal")]
use super::store_factory::build_curator_store;

/// #1389 / #1693 — dispatch the `recover-previous-session` subcommand.
///
/// Graceful by design: the SessionStart-hook chain MUST NOT wedge the agent
/// boot, so per-line parse errors surface in the report rather than as `Err`.
///
/// A `--store-url postgres://…` routes L2 recovery through the SAL
/// `recover_turn_idempotent` path so a postgres-backed daemon rehydrates from
/// transcripts (parity with the sqlite `--db` path); the async store build
/// runs BEFORE the stdout lock is taken so no `!Send` lock is held across an
/// `.await`. In the default (non-`sal`) build the postgres path is unavailable,
/// so it WARNs and falls back to the local sqlite `--db` path rather than
/// hard-failing on an unsupported flag.
///
/// Extracted from the `Command::RecoverPreviousSession` match arm so the
/// sqlite routing is unit-testable (coverage of the lock/emit wrapper).
pub(super) async fn dispatch_recover_previous_session(
    a: &cli::commands::recover_previous_session::RecoverPreviousSessionArgs,
    db_path: &std::path::Path,
    app_config: &AppConfig,
) -> Result<i32> {
    // `app_config` only feeds the postgres store build, which is `sal`-only.
    #[cfg(not(feature = "sal"))]
    let _ = app_config;
    // #4600 — any two set channels (FILE, ENV, flag) that differ are refused
    // here, before any store is built or connection opened (vote 71472661).
    let resolved = crate::store_url_writer::resolve(a.store_url.as_deref())?;
    match resolved.as_deref().filter(|u| u.starts_with("postgres")) {
        Some(url) => {
            #[cfg(feature = "sal")]
            let c = {
                let store = build_curator_store(Some(url), db_path, app_config).await?;
                let stdout = std::io::stdout();
                let stderr = std::io::stderr();
                let mut so = stdout;
                let mut se = stderr;
                let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                cli::commands::recover_previous_session::run_store(store.as_ref(), a, &mut out)
                    .await?
            };
            #[cfg(not(feature = "sal"))]
            let c = {
                tracing::warn!(
                    // #1926 (CWE-532) / #3711 — the store URL reaches the durable
                    // log sink only through the allowlist renderer (scheme /
                    // host / port / database), as at every sibling site.
                    store_url = %crate::url_display::store_url_display(url),
                    "recover-previous-session --store-url requires the 'sal' build feature; using local sqlite db path"
                );
                let stdout = std::io::stdout();
                let stderr = std::io::stderr();
                let mut so = stdout;
                let mut se = stderr;
                let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                cli::commands::recover_previous_session::run(db_path, a, &mut out)?
            };
            Ok(c)
        }
        None => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            Ok(cli::commands::recover_previous_session::run(
                db_path, a, &mut out,
            )?)
        }
    }
}

#[cfg(feature = "bench-cli")]
pub(super) fn cmd_bench(args: &BenchArgs) -> Result<()> {
    // L10 (Wave-2) — the relevance-at-scale harness is a distinct sub-mode
    // that reports ranking quality (precision@k / nDCG@k / contamination),
    // not latency, so it short-circuits before the latency workload runs.
    if args.relevance {
        return serve::cmd_bench_relevance(args.k, args.scale, args.json);
    }
    let iterations = args.iterations.clamp(1, crate::bench::MAX_ITERATIONS);
    let warmup = args.warmup.min(crate::bench::MAX_WARMUP);
    let regression_threshold = args
        .regression_threshold
        .clamp(0.0, crate::bench::MAX_REGRESSION_THRESHOLD_PCT);
    // Bench always seeds a disposable in-memory DB so the operator's
    // main DB (and disk) are untouched. SQLite's `:memory:` URL and
    // WAL-less mode keep the workload bounded by RAM and CPU.
    let conn = db::open(Path::new(":memory:"))?;
    // #1579 B8 — corpus scale (None = legacy default workload).
    let scale = args.scale.map(|s| s.clamp(1, crate::bench::MAX_SCALE));
    let config = bench::BenchConfig {
        iterations,
        warmup,
        namespace: bench::BENCH_NAMESPACE.to_string(),
        scale,
        // #1961 (R23/R7) — opt-in verified/attested path.
        verified: args.verified,
    };
    let results = bench::run(&conn, &config)?;

    let regressions = if let Some(path) = &args.baseline {
        let baseline = bench::load_baseline(Path::new(path))?;
        Some(bench::compare_against_baseline(
            &results,
            &baseline,
            regression_threshold,
        ))
    } else {
        None
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "iterations": iterations,
                "warmup": warmup,
                "scale": scale,
                "verified": args.verified,
                "report_only": args.report_only,
                "results": results,
                "regressions": regressions,
            }))?
        );
    } else {
        print!("{}", bench::render_table(&results));
        if let Some(rows) = &regressions {
            println!();
            print!("{}", bench::render_regression_table(rows));
        }
        if args.report_only {
            // stderr, mirroring the `--history` notice below, so the rendered
            // table on stdout stays byte-identical for downstream consumers.
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(
                stderr,
                "bench: --report-only — measured and reported, budgets NOT enforced (they are calibrated to ubuntu-latest per PERFORMANCE.md and gated only by .github/workflows/bench.yml, which runs there)"
            );
        }
    }

    if let Some(history_path) = &args.history {
        let captured_at = chrono::Utc::now().to_rfc3339();
        bench::append_history(
            history_path,
            &captured_at,
            iterations,
            warmup,
            scale,
            &results,
        )?;
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(
            stderr,
            "bench: appended run to history file {}",
            history_path.display()
        );
    }

    // The verdict lives in `bench::verdict` so the fatal-vs-advisory decision
    // is unit-testable without spawning the binary. `--report-only` downgrades
    // both gates to advisory; every status/regression row above is printed
    // either way.
    bench::verdict(
        &results,
        regressions.as_deref(),
        regression_threshold,
        args.report_only,
    )
}
