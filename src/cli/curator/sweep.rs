// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Store-backed sweep, consolidation, reflection-pass, and decorrelation-probe execution.

#![cfg_attr(not(feature = "sal"), allow(dead_code, unused_imports))]

use super::reports::print_reflection_report;
#[cfg(feature = "sal")]
use super::reports::{log_store_backed_consolidation, print_decorrelation_report};
use super::types::{CuratorArgs, build_curator_llm, curator_compaction_config, curator_store_url};
use crate::cli::CliOutput;
use crate::curator::reflection_pass;
use crate::identity::keypair as identity_keypair;
#[cfg(feature = "sal")]
use crate::store::{CallerContext, Filter, MemoryStore};
use crate::{autonomy, config, curator};
use anyhow::Result;
use std::path::Path;

/// v0.7.0 #1548 — `--once` / `--daemon` upkeep against a SAL store
/// (Postgres or SQLite by `--store-url` scheme). Runs the reflection
/// pass over every operator-enabled namespace through the
/// [`crate::store::MemoryStore`] trait, so a federated Postgres-backed
/// curator performs the same recursive-refinement upkeep the SQLite
/// daemon does via `run_reflection_pass`.
///
/// `--once` runs a single sweep and prints the report; `--daemon` loops
/// every `--interval-secs` until SIGINT / SIGTERM, logging each cycle.
///
/// The reflection pass is LLM-backed; when no LLM client is configured
/// the sweep returns a populated report carrying the configured-but-
/// unreachable error (matching the `--reflect` no-LLM contract) rather
/// than hard-failing the daemon.
#[cfg(feature = "sal")]
pub(super) async fn run_store_backed_sweep(
    db_path: &Path,
    args: &CuratorArgs,
    app_config: &config::AppConfig,
    out: &mut CliOutput<'_>,
    install_stop: fn() -> crate::stop_signal::StopListener,
) -> Result<()> {
    let store =
        crate::daemon_runtime::build_curator_store(curator_store_url(args), db_path, app_config)
            .await?;

    let keypair = curator_signing_keypair()?;
    let feature_tier = app_config.effective_tier(None);
    let llm = build_curator_llm(feature_tier, db_path);

    // v0.8.0 Pillar-2.5 slice-3c1 (#1747) — config for the store-backed
    // consolidation sweep. `compaction.enabled` resolved from operator config
    // (#1749, env > [curator.compaction] > default false); the gate mirrors the
    // sqlite `run_once` path.
    let curator_cfg = curator::CuratorConfig {
        interval_secs: args.interval_secs,
        max_ops_per_cycle: args.max_ops,
        dry_run: args.dry_run,
        include_namespaces: args.include_namespaces.clone(),
        exclude_namespaces: args.exclude_namespaces.clone(),
        compaction: curator_compaction_config(app_config),
    };
    if args.once {
        // v1.1.0 (#10817) — deterministic zero-LLM parked-note review sweep.
        let review_cfg = curator::review_due::ReviewDueSweepConfig {
            max_per_cycle: args.max_ops.max(1),
            dry_run: args.dry_run,
            ..curator::review_due::ReviewDueSweepConfig::default()
        };
        if let Err(e) = curator::review_due::execute_review_due_sweep_sal(
            store.as_ref(),
            chrono::Utc::now(),
            &review_cfg,
        )
        .await
        {
            tracing::warn!("curator SAL review_due sweep failed: {e}");
        }
        // Consolidation BEFORE reflection (dedup, then reflect over survivors).
        let consolidation = store_backed_consolidation_sweep(
            store.as_ref(),
            llm.as_ref().map(|c| c as &dyn crate::autonomy::AutonomyLlm),
            &curator_cfg,
        )
        .await;
        log_store_backed_consolidation(&consolidation);
        let report = store_backed_reflection_sweep(
            store.as_ref(),
            llm.as_ref().map(|c| c as &dyn crate::autonomy::AutonomyLlm),
            keypair.as_ref(),
            args,
        )
        .await;
        if args.json {
            writeln!(out.stdout, "{}", serde_json::to_string_pretty(&report)?)?;
        } else {
            print_reflection_report(&report, out)?;
        }
        return Ok(());
    }

    // Daemon mode — loop the SAL reflection sweep until shutdown.
    // SIGINT / SIGTERM flip the shared shutdown flag; the loop checks it
    // before each cycle and the `select!` wakes the interval sleep early.
    let shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
    let shutdown_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let shutdown_for_signal = shutdown.clone();
    let flag_for_signal = shutdown_flag.clone();
    // #8193: install before spawning so an early signal is not lost.
    let mut stop = install_stop();
    tokio::spawn(async move {
        // #2119 — honour BOTH SIGINT and (unix) SIGTERM so a process
        // manager's default stop signal triggers the clean shutdown.
        stop.wait().await;
        flag_for_signal.store(true, std::sync::atomic::Ordering::Relaxed);
        shutdown_for_signal.notify_one();
    });

    // Clamp the interval to the same [60, 86400] band the SQLite
    // `curator::run_daemon` loop enforces, so a stray small / huge value
    // can't busy-spin or stall the federated upkeep sweep.
    let interval_secs = args.interval_secs.clamp(60, crate::SECS_PER_DAY as u64);
    tracing::info!(
        "curator SAL daemon started (store-url backend, interval={interval_secs}s, \
         max_ops={}, dry_run={})",
        args.max_ops,
        args.dry_run,
    );

    while !shutdown_flag.load(std::sync::atomic::Ordering::Relaxed) {
        // v1.1.0 (#10817) — deterministic zero-LLM parked-note review sweep.
        let review_cfg = curator::review_due::ReviewDueSweepConfig {
            max_per_cycle: args.max_ops.max(1),
            dry_run: args.dry_run,
            ..curator::review_due::ReviewDueSweepConfig::default()
        };
        if let Err(e) = curator::review_due::execute_review_due_sweep_sal(
            store.as_ref(),
            chrono::Utc::now(),
            &review_cfg,
        )
        .await
        {
            tracing::warn!("curator SAL review_due sweep failed: {e}");
        }
        // Consolidation BEFORE reflection (dedup, then reflect over survivors).
        let consolidation = store_backed_consolidation_sweep(
            store.as_ref(),
            llm.as_ref().map(|c| c as &dyn crate::autonomy::AutonomyLlm),
            &curator_cfg,
        )
        .await;
        log_store_backed_consolidation(&consolidation);
        let report = store_backed_reflection_sweep(
            store.as_ref(),
            llm.as_ref().map(|c| c as &dyn crate::autonomy::AutonomyLlm),
            keypair.as_ref(),
            args,
        )
        .await;
        tracing::info!(
            "curator SAL cycle: namespaces={} observations={} clusters_eligible={} \
             reflections_persisted={} depth_refusals={} errors={} (dry_run={})",
            report.namespaces_visited,
            report.observations_scanned,
            report.clusters_eligible,
            report.reflections_persisted,
            report.depth_refusals,
            report.errors.len(),
            report.dry_run,
        );

        // Sleep the interval, waking early on shutdown.
        tokio::select! {
            () = tokio::time::sleep(std::time::Duration::from_secs(interval_secs)) => {}
            () = shutdown.notified() => break,
        }
    }

    tracing::info!("curator SAL daemon shutdown");
    Ok(())
}

/// Run a single reflection-pass sweep over a SAL store. Shared by the
/// `--once` and `--daemon` arms of [`run_store_backed_sweep`]. Returns
/// a populated [`reflection_pass::ReflectionPassReport`] regardless of
/// outcome — an unreachable LLM is surfaced as a report error, not a
/// propagated failure, so the daemon loop never aborts on a transient
/// provider outage.
///
/// All non-reserved namespaces are swept (the `--daemon` upkeep
/// contract); per-namespace `reflection_pass.enabled` config-file
/// gating is a v0.7.1 follow-up, identical to the `--reflect
/// --all-namespaces` posture.
#[cfg(feature = "sal")]
pub(super) async fn store_backed_reflection_sweep(
    store: &dyn crate::store::MemoryStore,
    llm: Option<&dyn crate::autonomy::AutonomyLlm>,
    keypair: Option<&identity_keypair::AgentKeypair>,
    args: &CuratorArgs,
) -> reflection_pass::ReflectionPassReport {
    // Upkeep mode sweeps every non-reserved namespace (matching the
    // `--all-namespaces` reflection contract).
    run_reflection_pass_with_optional_llm(
        store,
        llm,
        keypair,
        None,
        args.max_depth,
        args.dry_run,
        |_ns: &str| true,
    )
    .await
}

/// v0.8.0 Pillar-2.5 slice-3c1 (#1747) — run the SAL `ConsolidationPass` over a
/// store-backed (postgres or `--store-url` sqlite) curator tick: the
/// backend-agnostic twin of [`store_backed_reflection_sweep`]. Gated on
/// `cfg.compaction.enabled` (default `false` → no-op, production byte-unchanged).
/// Iterates non-reserved namespaces via [`MemoryStore::list_namespaces`], gathers
/// + filters candidates (`needs_curation`, capped at `max_ops_per_cycle` so a
/// store-backed cycle consolidates the same population the sqlite path would),
/// and runs [`ConsolidationPass::run`] real (respecting `cfg.dry_run`). A missing
/// LLM folds into the report rather than aborting the daemon (mirrors
/// [`run_reflection_pass_with_optional_llm`]).
///
/// **Run BEFORE reflection** in the sweep so consolidation's hard-DELETE of
/// near-duplicate sources happens before reflection links over the surviving
/// corpus — avoiding dangling `reflects_on` edges to consolidated-away rows.
///
/// **Rollback (#1748, slice-3c2):** the operator-reversible rollback rows the
/// pass writes ARE reversible on both backends — `ai-memory curator --rollback
/// [--store-url postgres://…]` dispatches to
/// [`crate::autonomy::reverse_rollback_entry_store`] over the `MemoryStore`
/// trait. (The slice-3c1 remote-store WARN is gone now that reversal works.)
///
/// Decision provenance: 5-agent vote `4d3ea1c5` (#1747).
#[cfg(feature = "sal")]
pub(super) async fn store_backed_consolidation_sweep(
    store: &dyn MemoryStore,
    llm: Option<&dyn autonomy::AutonomyLlm>,
    cfg: &curator::CuratorConfig,
) -> curator::compaction::ConsolidationRunReport {
    let mut report = curator::compaction::ConsolidationRunReport::default();
    if !cfg.compaction.enabled {
        return report; // default-off → true no-op
    }
    let Some(llm) = llm else {
        report
            .errors
            .push("no LLM client configured — consolidation skipped".to_string());
        return report;
    };
    // #9220 — read consolidation candidates as the curator principal (no
    // visibility bypass, mirroring `reflection_pass::curator_read_context`
    // #8850): owner-private memories of other agents never enter the sweep or
    // reach the LLM.
    let ctx = CallerContext::for_agent(crate::identity::sentinels::AI_CURATOR);
    let namespaces = match store.list_namespaces().await {
        Ok(ns) => ns,
        Err(e) => {
            report
                .errors
                .push(format!("consolidation: list_namespaces failed: {e}"));
            return report;
        }
    };

    // Gather candidates across non-reserved namespaces, applying the SAME
    // `needs_curation` filter the sqlite path uses, capped at max_ops_per_cycle.
    let cap = cfg.max_ops_per_cycle.max(1);
    let mut candidates: Vec<crate::models::Memory> = Vec::new();
    'ns: for nsc in &namespaces {
        if nsc.namespace.starts_with('_') {
            continue;
        }
        let filter = {
            let mut __f = Filter::default();
            __f.namespace = Some(nsc.namespace.clone());
            __f.limit = cap;
            __f
        };
        match store.list(&ctx, &filter).await {
            Ok(rows) => {
                for m in rows {
                    if curator::candidates::needs_curation(&m, cfg) {
                        candidates.push(m);
                        if candidates.len() >= cap {
                            break 'ns;
                        }
                    }
                }
            }
            Err(e) => report.errors.push(format!(
                "consolidation: list({}) failed: {e}",
                nsc.namespace
            )),
        }
    }

    if candidates.is_empty() {
        return report;
    }

    // #1750 — thread the operator-resolved cosine gate into the clusterer.
    let pass = curator::compaction::ConsolidationPass::new(store, llm, cfg.dry_run)
        .with_cosine_threshold(cfg.compaction.cosine_threshold)
        .with_pre_compaction_gate(crate::mcp::governance_gates::pre_compaction_gate());
    match pass.run(&candidates).await {
        Ok(out) => {
            // Preserve any list/namespace errors gathered above.
            let mut merged = out;
            merged.errors.splice(0..0, report.errors.clone());
            report = merged;
        }
        Err(e) => report
            .errors
            .push(format!("consolidation pass failed: {e}")),
    }
    report
}

/// v0.7.0 #1548 — run the reflection pass over a SAL store with an
/// OPTIONAL LLM, folding any pass error into the returned report rather
/// than propagating it (so a daemon sweep never aborts on a transient
/// provider outage); when `llm` is `None` the report carries the
/// no-LLM-configured error. Shared by [`run_reflect`] +
/// [`store_backed_reflection_sweep`]; taking `&dyn AutonomyLlm` lets the
/// unit tests drive it with a deterministic stub instead of a live
/// Ollama (which `build_curator_llm` cannot construct in CI).
#[cfg(feature = "sal")]
pub(super) async fn run_reflection_pass_with_optional_llm(
    store: &dyn crate::store::MemoryStore,
    llm: Option<&dyn crate::autonomy::AutonomyLlm>,
    keypair: Option<&identity_keypair::AgentKeypair>,
    namespace: Option<&str>,
    max_depth: Option<u32>,
    dry_run: bool,
    enabled_check: impl Fn(&str) -> bool,
) -> reflection_pass::ReflectionPassReport {
    let stamp = || chrono::Utc::now().to_rfc3339();
    let Some(llm_client) = llm else {
        let mut empty = reflection_pass::ReflectionPassReport {
            started_at: stamp(),
            completed_at: stamp(),
            dry_run,
            ..Default::default()
        };
        empty.errors.push(
            "no LLM client configured — set a feature tier that provides an llm_model".into(),
        );
        return empty;
    };
    match reflection_pass::run_reflection_pass(
        store,
        llm_client,
        keypair,
        namespace,
        max_depth,
        dry_run,
        enabled_check,
    )
    .await
    {
        Ok(report) => report,
        Err(e) => {
            let mut report = reflection_pass::ReflectionPassReport {
                started_at: stamp(),
                completed_at: stamp(),
                dry_run,
                ..Default::default()
            };
            report.errors.push(format!("reflection pass failed: {e}"));
            report
        }
    }
}

/// v0.7.0 L2-1 — reflection-pass entry point. Wires the operator's
/// CLI flags to [`reflection_pass::run_reflection_pass`] and prints
/// the structured report.
///
/// Per #666 acceptance:
///
/// * `--namespace foo` runs the pass on one namespace; `--all-
///   namespaces` enumerates every observable namespace.
/// * Per-namespace `reflection_pass.enabled` config gates which
///   namespaces actually run (defaults to `false`). The CLI does NOT
///   load the per-namespace config from `ai-memory.toml` yet — that's
///   a v0.7.1 follow-up; for now, the operator-supplied
///   `--namespace` is treated as "operator opted in for this run"
///   so a single-namespace invocation always proceeds. The
///   `--all-namespaces` path applies the strict `enabled` gate (no
///   external config loaded → no namespaces enabled → zero rows
///   written), which is the safe default until the config-file
///   wiring lands.
/// * `--dry-run` reports proposed clusters without writing anything.
/// * `--max-depth` is the curator-side guard rail on top of the
///   substrate's per-namespace policy cap.
///
/// v0.7.0 #1548 — the reflection pass operates over the SAL
/// [`crate::store::MemoryStore`] trait, which is `sal`-gated. The
/// `not(sal)` variant below returns a clear capability error so a
/// binary built without `--features sal` fails loudly rather than
/// silently dropping `--reflect`.
#[cfg(feature = "sal")]
pub(super) async fn run_reflect_sal(
    db_path: &Path,
    args: &CuratorArgs,
    app_config: &config::AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if args.namespace.is_none() && !args.all_namespaces {
        anyhow::bail!("--reflect requires either --namespace <ns> or --all-namespaces");
    }
    if args.namespace.is_some() && args.all_namespaces {
        anyhow::bail!("--reflect: --namespace and --all-namespaces are mutually exclusive");
    }

    // v0.7.0 #1548 — resolve the SAL store handle from `--store-url`
    // (Postgres or SQLite) when supplied, else a SQLite store at the
    // `--db` path. The reflection pass operates over the
    // `MemoryStore` trait so `--reflect` works against a federated
    // Postgres store identically to the local SQLite path.
    let store = build_reflect_store(db_path, args, app_config).await?;

    // #8863 / #9185 (L-G) — resolve the curator's signing keypair: the
    // daemon label key (`daemon.pub` / `daemon.priv`) in the default key
    // directory, minted on first use with a WARN naming its key id and path.
    // With it loaded, every reflection is owned by and every `reflects_on`
    // edge is signed as the `daemon` principal. Under `asi-hard` a missing or
    // unusable daemon key refuses the pass. In the default posture a key that
    // cannot be minted or loaded degrades to an unsigned pass (WARN with the
    // reason) attributed to `"ai:curator"`.
    let keypair = curator_signing_keypair()?;

    let feature_tier = app_config.effective_tier(None);
    let llm = build_curator_llm(feature_tier, db_path);

    // Single-namespace invocations bypass the per-namespace `enabled`
    // gate (operator explicitly asked). #1671 — `--all-namespaces` now
    // consults the per-namespace `[curator.reflection_namespaces]`
    // config: a namespace participates only when it carries
    // `enabled = true`. Absent / disabled namespaces are skipped, so the
    // fan-out is opt-in (and `--all-namespaces` is no longer an inert
    // no-op once the operator enables namespaces in config).
    let scope_single = args.namespace.is_some();
    let enabled_check =
        |ns: &str| -> bool { scope_single || app_config.reflection_namespace_enabled(ns) };

    let report = run_reflection_pass_with_optional_llm(
        store.as_ref(),
        llm.as_ref().map(|c| c as &dyn crate::autonomy::AutonomyLlm),
        keypair.as_ref(),
        args.namespace.as_deref(),
        args.max_depth,
        args.dry_run,
        enabled_check,
    )
    .await;

    if args.json {
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        print_reflection_report(&report, out)?;
    }

    // #1393 sub-unit 2 — transcript-classify pass, opt-in via
    // `AI_MEMORY_TRANSCRIPT_CLASSIFY_ENABLED`. Reuses the same SAL store +
    // LLM + keypair-derived identity the reflection pass just ran with, so
    // `curator --reflect` reclassifies recovered Observations the LLM refines
    // (Decision/Claim/Event…) via the audited `reclassify_memory_kind` path.
    // `classify_kind` is a no-op on stub/abstaining backends, so the pass is
    // inert without a real LLM — skip with a note rather than scan for nothing.
    if app_config.resolve_transcript_classify_enabled() {
        if let Some(client) = llm.as_ref() {
            let agent_id = keypair.as_ref().map_or_else(
                || crate::identity::sentinels::AI_CURATOR.to_string(),
                |k| k.agent_id.clone(),
            );
            let tc_result = crate::curator::transcript_classify_pass::run_transcript_classify_pass(
                store.as_ref(),
                client as &dyn crate::autonomy::AutonomyLlm,
                &agent_id,
                args.namespace.as_deref(),
                args.dry_run,
                0, // default per-cycle cap
            )
            .await;
            match tc_result {
                Ok(tc) => {
                    if args.json {
                        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&tc)?)?;
                    } else {
                        writeln!(
                            out.stdout,
                            "transcript-classify: scanned={} classified={} reclassified={} \
                             abstained={} errors={} (dry_run={})",
                            tc.observations_scanned,
                            tc.classified,
                            tc.reclassified,
                            tc.abstained,
                            tc.errors.len(),
                            tc.dry_run,
                        )?;
                    }
                }
                Err(e) => writeln!(out.stderr, "transcript-classify pass error: {e}")?,
            }
        } else {
            writeln!(
                out.stderr,
                "transcript-classify: skipped (AI_MEMORY_TRANSCRIPT_CLASSIFY_ENABLED set but no LLM backend configured)"
            )?;
        }
    }

    // #1764 (v0.8.0 slice) — reflection-corpus decorrelation VISIBILITY probe,
    // opt-in via `AI_MEMORY_REFLECT_DECORRELATION_MODE` (default `off`). Reuses
    // the same SAL store + keypair-derived curator identity the reflection pass
    // ran with; read-only (no writes). Called unconditionally — the step
    // early-returns when the mode is `off` (the default), so the curator's
    // output + DB are byte-unchanged when disabled. Design: 5-agent vote
    // (4d3ea1c5).
    let decorrelation_agent_id = keypair.as_ref().map_or_else(
        || crate::identity::sentinels::AI_CURATOR.to_string(),
        |k| k.agent_id.clone(),
    );
    // v0.10.0 Gate-1' (#1952 / #1972) — one-shot advisory when the probe mode
    // is unset/off: v1.0.0 defaults the decorrelation probe to advisory (per
    // D3-021) and enforce-as-default is the tracked v1.x lane. No behaviour
    // change; the probe step below still early-returns when the mode is off.
    config::warn_reflect_decorrelation_default_once();
    run_decorrelation_probe_step(
        store.as_ref(),
        &decorrelation_agent_id,
        args.namespace.as_deref(),
        args.json,
        config::reflect_decorrelation_mode(),
        config::reflect_decorrelation_dominance_threshold(),
        out,
    )
    .await?;

    Ok(())
}

/// #1764 (v0.8.0 slice) — run the reflection-corpus decorrelation VISIBILITY
/// probe and render its report. Early-returns (no output, no scan) when `mode`
/// is `off` (the default). Split out of [`run_reflect`] so the active path is
/// unit-testable by passing `mode` directly — no env mutation, no test races.
/// `enforce` is INERT at v0.8.0 (the runner degrades it to advisory with a
/// one-shot WARN) — write-time N≥3 model-family-distinct REFUSAL is the tracked
/// v0.9 lane (#1719 / #1171).
///
/// # RQ-PARITY-01 (#1872) — the loop-callable per-cycle seam
///
/// This is the SINGLE backend-blind entry point RQ-11 later wires into all four
/// curator cycle arms (sqlite `--once`, sqlite daemon loop, SAL `--once`, SAL
/// daemon loop). Its parameters are the only cycle-varying inputs — `store`
/// (`&dyn MemoryStore`, so it is byte-identical on SQLite and Postgres),
/// `agent_id`, `namespace`, `json`, `mode`, `threshold` — deliberately decoupled
/// from `&CuratorArgs` so a loop can call it without the CLI arg struct.
/// RQ-PARITY-01 lands only the seam + the live-Postgres equivalence proof
/// (`tests/decorrelation_probe_postgres_parity.rs`); it does NOT wire the four
/// cycle arms — that is RQ-11's work. SEAM-HONESTY NOTE: the sqlite daemon arm
/// (`cli/curator.rs` → `run_curator_daemon_with_primitives` → blocking
/// `curator::run_daemon` via `spawn_blocking`) has NO per-cycle async hook;
/// bridging it (a cycle callback in `run_daemon` or a documented interval
/// sidecar) is RQ-11's recorded problem, not silently assumed solved here.
/// `AI_MEMORY_REFLECT_DECORRELATION_MODE=off` (the default) keeps every path
/// byte-silent; this item adds no new flags or env vars.
///
/// # S2 (#1767) fail-safe consumption contract — PROVISIONAL input to S2's own design vote
///
/// When S2 activates `enforce` it MUST first verify attestation readability on
/// the bound store via the S1/#1870 SAL read; a `StoreError::UnsupportedCapability`
/// ⇒ enforce MUST NOT activate — a hard step error (non-zero `--once`; per-cycle
/// ERROR + NO reflection writes that cycle in daemon mode), never a silent
/// degrade to advisory, and never enforcement over CLAIMED `producer_signal`
/// tiers (the v0.8 degrade WARN in `decorrelation_probe.rs` is superseded by S2).
/// Unattested rows count as NON-diverse toward the N≥3 quorum (missing evidence
/// can only cause refusal, never satisfy the gate). A `scan_capped` namespace is
/// partial coverage: under enforce it resolves toward refusal / advisory-WARN,
/// never toward "diverse". S2 must also resolve the step-ordering tension
/// (pre-sweep probe when enforce is active, or an explicitly recorded one-cycle
/// lag). This whole block is PROVISIONAL input to S2's design decision, not S2's
/// decided contract.
#[cfg(feature = "sal")]
pub(super) async fn run_decorrelation_probe_step(
    store: &dyn crate::store::MemoryStore,
    agent_id: &str,
    namespace: Option<&str>,
    json: bool,
    mode: config::ReflectDecorrelationMode,
    threshold: f64,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if !mode.is_active() {
        return Ok(());
    }
    let probe_result = crate::curator::decorrelation_probe::run_decorrelation_probe(
        store,
        agent_id,
        namespace,
        mode,
        threshold,
        crate::curator::decorrelation_probe::MIN_REFLECTIONS_FLOOR,
    )
    .await;
    match probe_result {
        // In `--json` mode stdout is reserved for the caller's PRIMARY report
        // (e.g. the `curator --reflect` JSON): now that decorrelation defaults to
        // Advisory (#1952), emitting the probe report to stdout too would make
        // `--reflect --json` a concatenation of two JSON documents (unparseable).
        // The advisory VISIBILITY signal is the probe's `tracing::warn`; the
        // structured report is a diagnostic, so route it to stderr in json mode
        // (mirrors the probe-error path below). Text mode keeps stdout (a
        // human-readable addendum concatenates cleanly).
        Ok(probe) if json => {
            writeln!(out.stderr, "{}", serde_json::to_string_pretty(&probe)?)?;
        }
        Ok(probe) => print_decorrelation_report(&probe, json, out)?,
        Err(e) => writeln!(out.stderr, "decorrelation-probe error: {e}")?,
    }
    Ok(())
}

/// v0.7.0 #1548 — resolve the SAL store handle for the `--reflect` mode.
/// Mirrors [`run_store_backed_sweep`]'s builder: binds to the
/// `--store-url` adapter (Postgres or SQLite) when supplied, else a
/// SQLite store at the `--db` path.
#[cfg(feature = "sal")]
pub(super) async fn build_reflect_store(
    db_path: &Path,
    args: &CuratorArgs,
    app_config: &config::AppConfig,
) -> Result<std::sync::Arc<dyn crate::store::MemoryStore>> {
    crate::daemon_runtime::build_curator_store(curator_store_url(args), db_path, app_config).await
}

/// #8863 — the curator's ONE signing identity for this process, resolved
/// from the default key directory under the active security posture.
///
/// # Errors
///
/// See [`curator_signing_keypair_in`].
#[cfg_attr(not(feature = "sal"), allow(dead_code))]
pub(super) fn curator_signing_keypair() -> Result<Option<identity_keypair::AgentKeypair>> {
    curator_signing_keypair_in(
        identity_keypair::default_key_dir(),
        crate::security_profile::is_asi_hard(),
    )
}

/// #8863 — resolve the curator signing identity from `dir`.
///
/// The curator signs and owns derived rows as the daemon identity
/// ([`identity_keypair::DAEMON_KEYPAIR_LABEL`]), the same key the curator
/// daemon loop signs with, minted on first use. Other agents' keys in a
/// shared directory are never considered, so directory sort order can no
/// longer pick the signer.
///
/// # Errors
///
/// Under `asi-hard`, the exact no-signing-identity refusal when `dir` is
/// unusable, the curator key cannot be minted or loaded, or only its public
/// half is on disk. The default posture degrades those arms to `Ok(None)`
/// (unsigned) with a WARN and never falls through to another key.
#[cfg_attr(not(feature = "sal"), allow(dead_code))]
pub(super) fn curator_signing_keypair_in(
    dir: Result<std::path::PathBuf>,
    asi_hard: bool,
) -> Result<Option<identity_keypair::AgentKeypair>> {
    Ok(identity_keypair::ensure_and_load_label_keypair_in(
        dir,
        identity_keypair::DAEMON_KEYPAIR_LABEL,
        asi_hard,
    )?
    .0)
}
