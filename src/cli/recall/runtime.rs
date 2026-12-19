// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Validation, scope resolution, embedder bootstrap, HNSW seeding, DB recall, and ledger append.

use super::args::RecallArgs;
use super::filters::should_build_cli_hnsw;
use crate::cli::CliOutput;
use crate::config::{AppConfig, FeatureTier, ResolvedScoring, ResolvedTtl};
use crate::embeddings::Embed;
use crate::{daemon_runtime, db, embeddings, hnsw, models, validate};
use anyhow::Result;
use std::path::Path;

/// Output tuple shared by keyword and hybrid recall executions.
pub(super) type RecallExecResult = (
    Vec<(models::Memory, f64)>,
    db::BudgetOutcome,
    &'static str,
    models::RecallTelemetry,
);

/// Effective scope and parsed filter inputs resolved from CLI args and config defaults.
pub(super) struct ResolvedRecallScope {
    pub effective_namespace: Option<String>,
    pub effective_since: Option<String>,
    pub effective_until: Option<String>,
    pub effective_limit_usize: usize,
    pub kinds_filter: Option<Vec<models::MemoryKind>>,
}

/// Bundled read parameters shared by keyword and hybrid DB recall invocations.
pub(super) struct RecallQueryCtx<'a> {
    pub args: &'a RecallArgs,
    pub scope: &'a ResolvedRecallScope,
    pub resolved_ttl: ResolvedTtl,
    pub resolved_scoring: ResolvedScoring,
    pub vis_caller: Option<&'a str>,
}

/// Validate CLI recall flags before opening the database.
pub(super) fn validate_recall_args(args: &RecallArgs) -> Result<()> {
    // #151: validate --as-agent namespace
    if let Some(ref a) = args.as_agent {
        validate::validate_namespace(a)?;
    }
    // v1.0.0 #1834 — RFC3339-validate --valid-at at the CLI entry.
    if let Some(ref v) = args.valid_at {
        validate::validate_valid_at(v)?;
    }
    // v1.0.0 #3366 — --since/--until are TEXT bounds on created_at.
    if let Some(ref v) = args.since {
        validate::validate_rfc3339_timestamp("since", v)?;
    }
    if let Some(ref v) = args.until {
        validate::validate_rfc3339_timestamp("until", v)?;
    }
    // v1.0.1 #10741 — reject non-finite or negative --min-score up front.
    if let Some(v) = args.min_score {
        validate::validate_min_score(v)?;
    }
    Ok(())
}

/// Resolve `--session-default` config fallbacks, canonicalize time bounds, and parse `--kind`.
pub(super) fn resolve_scope_and_filters(
    args: &RecallArgs,
    app_config: &AppConfig,
) -> Result<ResolvedRecallScope> {
    // v0.7.0 (issue #518) — when `--session-default` is passed AND a
    // given filter axis is absent on the CLI, splice in the
    // `[agents.defaults.recall_scope]` value from config.toml.
    let scope = if args.session_default {
        app_config.effective_recall_scope()
    } else {
        None
    };
    let effective_namespace: Option<String> = args.namespace.clone().or_else(|| {
        scope
            .and_then(|s| s.namespaces.as_ref())
            .and_then(|v| v.first())
            .cloned()
    });
    let effective_since: Option<String> = args.since.clone().or_else(|| {
        scope.and_then(|s| {
            s.since.as_deref().and_then(|d| {
                crate::config::parse_duration_string(d).map(|dur| {
                    let cutoff = chrono::Utc::now() - dur;
                    cutoff.to_rfc3339()
                })
            })
        })
    });
    for (field, value) in [
        ("since", effective_since.as_deref()),
        ("until", args.until.as_deref()),
    ] {
        if let Some(value) = value {
            validate::validate_rfc3339_timestamp(field, value)?;
        }
    }
    // v1.0.0 #3366 — bind micros+`Z` so an RFC3339 offset is an instant.
    let effective_since = effective_since.map(|s| validate::canonical_rfc3339(&s));
    let effective_until = args.until.as_deref().map(validate::canonical_rfc3339);
    let effective_limit_usize = if args.limit == 10
        && let Some(v) = scope.and_then(|s| s.limit)
    {
        usize::try_from(v).unwrap_or(usize::MAX)
    } else {
        args.limit
    };
    let _effective_recall_tier: Option<String> = scope.and_then(|s| s.tier.clone());

    // v0.7.x Form 6 — parse the optional --kind filter. Treat the
    // literal "all" as "no filter" to match the MCP `kinds: "all"`
    // shorthand, and accept comma-separated tokens otherwise.
    let kinds_filter: Option<Vec<crate::models::MemoryKind>> = args.kind.as_deref().and_then(|s| {
        if s.trim().eq_ignore_ascii_case("all") {
            None
        } else {
            crate::models::MemoryKind::parse_csv(s)
        }
    });
    Ok(ResolvedRecallScope {
        effective_namespace,
        effective_since,
        effective_until,
        effective_limit_usize,
        kinds_filter,
    })
}

/// Drive [`daemon_runtime::build_embedder`] on a dedicated OS thread to avoid tokio deadlocks.
pub(super) fn build_embedder_blocking(
    feature_tier: FeatureTier,
    app_config: &AppConfig,
    db_path: &Path,
) -> Result<Option<embeddings::Embedder>> {
    let embedder = {
        // #1182: `build_embedder` internally `.await`s a `spawn_blocking`
        // for the candle / HF-Hub model load. Driving it via
        // `block_in_place(|| handle.block_on(..))` on the ambient
        // multi-thread runtime (the case when `run()` is reached through
        // `#[tokio::main]`) can deadlock under a scheduling race: the
        // main thread parks inside `block_on` while every worker is idle
        // and no thread is left to drive the blocking task to completion.
        // A standalone `std::thread` is never a tokio runtime worker, so
        // creating a fresh current-thread runtime and `block_on`-ing it
        // there is always safe regardless of whether `run()` was invoked
        // from inside `#[tokio::main]` (the CLI) or a sync `#[test]`. This
        // unifies both prior branches into one deadlock-free path.
        let built = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map(|rt| {
                            rt.block_on(daemon_runtime::build_embedder(
                                feature_tier,
                                app_config,
                                db_path,
                            ))
                        })
                })
                .join()
        });
        match built {
            Ok(Ok(embedder)) => embedder,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => anyhow::bail!("embedder build thread panicked"),
        }
    };
    Ok(embedder)
}

/// Emit the embedder-load status line and run batched backfill when an embedder is active.
pub(super) fn report_embedder_and_backfill(
    conn: &mut rusqlite::Connection,
    app_config: &AppConfig,
    tier_has_embedding_model: bool,
    embedder: Option<&dyn Embed>,
    embedder_model_description: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if let Some(desc) = embedder_model_description {
        writeln!(out.stderr, "ai-memory: embedder loaded ({desc})")?;
    } else if tier_has_embedding_model {
        writeln!(
            out.stderr,
            "ai-memory: embedder failed to load, falling back to keyword"
        )?;
    }

    // Backfill embeddings for memories that don't have them.
    //
    // #1579 B6-CLI — routed through the same batched helper the MCP
    // boot path uses (`run_embedding_backfill_with_batch_size`:
    // `embed_batch` chunks + `set_embeddings_batch`) instead of the
    // legacy per-row `emb.embed` loop. On the local candle backend a
    // true batched forward is ~10-20× faster than row-at-a-time
    // (PERF-5), and the batch size follows the canonical #1146
    // `[embeddings].backfill_batch` resolver instead of being
    // implicitly 1.
    if let Some(emb) = embedder {
        let batch_size = app_config.resolve_embeddings().backfill_batch as usize;
        if let Err(e) = crate::mcp::run_embedding_backfill_with_batch_size(conn, emb, batch_size) {
            writeln!(out.stderr, "ai-memory: backfill failed: {e}")?;
        }
    }
    Ok(())
}

/// Build the one-shot CLI HNSW index only when the corpus clears the row threshold.
pub(super) fn build_cli_vector_index(
    conn: &rusqlite::Connection,
    embedder: Option<&dyn Embed>,
) -> (Option<String>, Option<hnsw::VectorIndex>) {
    // Build HNSW vector index if embedder is available.
    //
    // #1579 B3 — but ONLY above the SSOT row threshold
    // (`hnsw::CLI_HNSW_BUILD_MIN_ENTRIES`). A one-shot CLI recall
    // pays the full graph-construction cost per invocation (P1
    // audit: ~40 s at 10k vectors) while the recall pipeline's
    // linear-scan fallback answers in ≤ 35 ms at that scale — so
    // below the threshold we skip the build entirely (pass `None`;
    // the semantic phase linear-scans the embedding column). The
    // cheap COUNT probe avoids even decoding the blobs when the
    // build is going to be skipped.
    // v1.0.0 #2167 §3.3 layer 1 — the CLI-local HNSW seed set is filtered
    // to the active embedder's space (foreign vectors never enter the
    // graph). `None` when there is no embedder (keyword-only).
    // v1.0.0 #2606 — the fingerprint omits the vector dim, so the seed set is
    // narrowed by the live embedder's width too; otherwise a config-only dim
    // change seeds the CLI graph with two dim populations under one stamp.
    // The width is tracked SEPARATELY from the fingerprint on purpose: an
    // embedder that cannot report its width must not also drop the #2167 §3
    // space gate below, which is a different (and still-correct) control.
    let cli_active_space: Option<String> = embedder.as_ref().map(|e| e.space_fingerprint());
    // `None` for an embedder that reports no width. The index is then NOT
    // built — the semantic phase linear-scans the embedding column with the
    // fail-closed full-dim rescoring, which is slower and always correct;
    // seeding a graph at a guessed width is the failure this closes.
    let cli_active_dim: Option<usize> = embedder.as_ref().and_then(|e| e.embedding_dim());
    let vector_index = if let (Some(active), Some(active_dim)) =
        (cli_active_space.as_deref(), cli_active_dim)
        && db::count_embedded_memories(conn).is_ok_and(should_build_cli_hnsw)
    {
        match db::get_all_embeddings(conn, active, active_dim) {
            Ok(entries) if !entries.is_empty() => Some(hnsw::VectorIndex::build(entries)),
            _ => Some(hnsw::VectorIndex::empty()),
        }
    } else {
        None
    };
    (cli_active_space, vector_index)
}

/// Execute keyword-only recall through `db::recall`.
pub(super) fn execute_keyword_recall(
    conn: &mut rusqlite::Connection,
    ctx: &RecallQueryCtx<'_>,
) -> Result<RecallExecResult> {
    let (results, outcome) = db::recall(
        conn,
        &ctx.args.context,
        ctx.scope.effective_namespace.as_deref(),
        ctx.scope.effective_limit_usize,
        ctx.args.tags.as_deref(),
        ctx.scope.effective_since.as_deref(),
        ctx.scope.effective_until.as_deref(),
        ctx.resolved_ttl.short_extend_secs,
        ctx.resolved_ttl.mid_extend_secs,
        ctx.args.as_agent.as_deref(),
        ctx.args.budget_tokens,
        ctx.args.include_archived,
        ctx.args.source_uri_prefix.as_deref(),
        ctx.vis_caller,
        ctx.args.valid_at.as_deref(),
    )?;
    Ok((
        results,
        outcome,
        "keyword",
        crate::models::RecallTelemetry::default(),
    ))
}

/// Execute hybrid recall through `db::recall_hybrid_with_telemetry` with optional reranking.
pub(super) fn execute_hybrid_recall(
    conn: &mut rusqlite::Connection,
    ctx: &RecallQueryCtx<'_>,
    query_emb: &[f32],
    vector_index: Option<&hnsw::VectorIndex>,
    cli_active_space: Option<&str>,
    reranker: Option<&crate::reranker::BatchedReranker>,
) -> Result<RecallExecResult> {
    let (results, outcome, telemetry) = db::recall_hybrid_with_telemetry(
        conn,
        &ctx.args.context,
        query_emb,
        ctx.scope.effective_namespace.as_deref(),
        ctx.scope.effective_limit_usize.min(50),
        ctx.args.tags.as_deref(),
        ctx.scope.effective_since.as_deref(),
        ctx.scope.effective_until.as_deref(),
        // v0.9 #1005 — coerce the concrete CLI-local index to
        // the seam trait object at the pipeline boundary.
        vector_index.map(|i| i as &dyn hnsw::VectorSearchIndex),
        ctx.resolved_ttl.short_extend_secs,
        ctx.resolved_ttl.mid_extend_secs,
        ctx.args.as_agent.as_deref(),
        ctx.args.budget_tokens,
        &ctx.resolved_scoring,
        ctx.args.include_archived,
        ctx.args.source_uri_prefix.as_deref(),
        ctx.vis_caller,
        // v1.0.0 #2167 §3 — active embedder fingerprint gate.
        cli_active_space,
        // v1.0.0 #1834 — claim-bitemporal AS-OF instant.
        ctx.args.valid_at.as_deref(),
    )?;
    Ok(if let Some(ce) = reranker {
        (
            ce.rerank(&ctx.args.context, results),
            outcome,
            crate::models::RECALL_MODE_HYBRID_RERANK,
            telemetry,
        )
    } else {
        (results, outcome, "hybrid", telemetry)
    })
}

/// Record the returned post-filter recall set in `recall_observations` when the table exists.
pub(super) fn record_recall_observations(
    conn: &rusqlite::Connection,
    results: &[(models::Memory, f64)],
    mode: &str,
    vis_caller: Option<&str>,
    effective_namespace: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if crate::observations::table_exists(conn) {
        let recall_id = uuid::Uuid::new_v4().to_string();
        #[allow(clippy::cast_possible_wrap)]
        let candidates: Vec<crate::observations::Candidate<'_>> = results
            .iter()
            .enumerate()
            .map(|(i, (m, s))| crate::observations::Candidate {
                memory_id: m.id.as_str(),
                retriever: mode,
                rank: (i + 1) as i64,
                score: *s,
            })
            .collect();
        // #2988 — bind the RECALLING agent's identity into the ledger, NOT
        // `--as-agent` (a NAMESPACE). The MCP/HTTP recall path stamps the
        // read-visibility caller (`resolve_read_visibility_caller`) here
        // (see `mcp::tools::recall::record_recall_observations`, which passes
        // `caller`); reuse the same `vis_caller` so the #1705 cross-agent
        // replay guard (`mark_consumed_guarded`: `agent_id IS NULL OR
        // agent_id = ?`) is bound to the true recaller (or `NULL` when no
        // stable identity is set) instead of a namespace in the identity
        // column. Pre-fix `args.as_agent.as_deref()` wrote the namespace into
        // the identity slot, making the guard inert on the CLI surface.
        // `--as-agent` remains the namespace-scope visibility knob.
        if let Err(e) = crate::observations::record_recall_with_identity(
            conn,
            &recall_id,
            &candidates,
            vis_caller,
            effective_namespace,
        ) {
            writeln!(out.stderr, "ai-memory: recall ledger append failed: {e}")?;
        }
    }
    Ok(())
}
