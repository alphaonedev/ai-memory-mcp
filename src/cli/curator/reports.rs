// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Human and JSON report rendering for `ai-memory curator`.

#![cfg_attr(not(feature = "sal"), allow(dead_code, unused_imports))]

use crate::cli::CliOutput;
use crate::curator::reflection_pass;
use crate::{autonomy, curator};
use anyhow::Result;

pub(super) fn print_curator_report(
    r: &curator::CuratorReport,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    writeln!(out.stdout, "curator cycle report")?;
    writeln!(out.stdout, "  started_at:        {}", r.started_at)?;
    writeln!(out.stdout, "  completed_at:      {}", r.completed_at)?;
    writeln!(out.stdout, "  duration_ms:       {}", r.cycle_duration_ms)?;
    writeln!(out.stdout, "  memories_scanned:  {}", r.memories_scanned)?;
    writeln!(out.stdout, "  memories_eligible: {}", r.memories_eligible)?;
    writeln!(
        out.stdout,
        "  operations:        {}",
        r.operations_attempted
    )?;
    writeln!(out.stdout, "  auto_tagged:       {}", r.auto_tagged)?;
    writeln!(
        out.stdout,
        "  contradictions:    {}",
        r.contradictions_found
    )?;
    writeln!(
        out.stdout,
        "  skipped (cap):     {}",
        r.operations_skipped_cap
    )?;
    // v1.0.0 — starvation gauge: zero here on a cycle with eligible
    // memories means Pass-1 consolidation got no budget at all.
    writeln!(out.stdout, "  autonomy budget:   {}", r.autonomy_ops_budget)?;
    writeln!(out.stdout, "  errors:            {}", r.errors.len())?;
    writeln!(out.stdout, "  dry_run:           {}", r.dry_run)?;
    for e in &r.errors {
        writeln!(out.stdout, "    - {e}")?;
    }
    Ok(())
}

/// Emit a `tracing` line summarising a store-backed consolidation sweep, mirroring
/// the reflection-sweep cycle log. No-op-quiet when compaction is disabled (the
/// report is all-zero).
#[cfg(feature = "sal")]
pub(super) fn log_store_backed_consolidation(report: &curator::compaction::ConsolidationRunReport) {
    if report.clusters_formed == 0 && report.memories_consolidated == 0 && report.errors.is_empty()
    {
        return;
    }
    tracing::info!(
        target: curator::compaction::COMPACTION_TRACE_TARGET,
        "curator SAL consolidation: clusters_formed={} eligible={} consolidated={} \
         rollback_entries={} rolled_back={} errors={}",
        report.clusters_formed,
        report.eligible_clusters,
        report.memories_consolidated,
        report.rollback_entries_written,
        report.rolled_back,
        report.errors.len(),
    );
}

/// #1764 — render a [`crate::curator::decorrelation_probe::DecorrelationProbeReport`]
/// to `out` as pretty JSON (`json = true`) or a one-line summary + an indented
/// `ADVISORY` line per dominated namespace (each carrying the CLAIMED-not-attested
/// caveat).
#[cfg(feature = "sal")]
pub(super) fn print_decorrelation_report(
    probe: &crate::curator::decorrelation_probe::DecorrelationProbeReport,
    json: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if json {
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(probe)?)?;
        return Ok(());
    }
    writeln!(
        out.stdout,
        "decorrelation-probe: mode={} threshold={:.2} namespaces={} \
         reflections={} advisories={} capped={}{}",
        probe.mode,
        probe.threshold,
        probe.namespaces_scanned,
        probe.reflections_scanned,
        probe.advisories.len(),
        probe.namespaces_capped,
        if probe.enforce_degraded_to_advisory {
            " (enforce INERT at v0.8.0 → advisory)"
        } else {
            ""
        },
    )?;
    for adv in &probe.advisories {
        writeln!(
            out.stdout,
            "  ADVISORY ns={} dominance={:.2} dominant={} distinct={}{} — {}",
            adv.namespace,
            adv.report.dominance_ratio,
            adv.report.dominant_producer.as_deref().unwrap_or("?"),
            adv.report.distinct_producers,
            if adv.scan_capped {
                " [SCAN CAPPED — dominance over newest window only]"
            } else {
                ""
            },
            adv.caveat,
        )?;
    }
    Ok(())
}

#[cfg_attr(not(feature = "sal"), allow(dead_code))]
pub(super) fn print_reflection_report(
    r: &reflection_pass::ReflectionPassReport,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    writeln!(out.stdout, "reflection pass report")?;
    writeln!(out.stdout, "  started_at:            {}", r.started_at)?;
    writeln!(out.stdout, "  completed_at:          {}", r.completed_at)?;
    writeln!(
        out.stdout,
        "  namespaces_visited:    {}",
        r.namespaces_visited
    )?;
    writeln!(
        out.stdout,
        "  observations_scanned:  {}",
        r.observations_scanned
    )?;
    writeln!(out.stdout, "  clusters_formed:       {}", r.clusters_formed)?;
    writeln!(
        out.stdout,
        "  clusters_eligible:     {}",
        r.clusters_eligible
    )?;
    writeln!(
        out.stdout,
        "  reflections_persisted: {}",
        r.reflections_persisted
    )?;
    writeln!(out.stdout, "  depth_refusals:        {}", r.depth_refusals)?;
    writeln!(out.stdout, "  errors:                {}", r.errors.len())?;
    writeln!(out.stdout, "  dry_run:               {}", r.dry_run)?;
    for e in &r.errors {
        writeln!(out.stdout, "    - {e}")?;
    }
    for proposal in &r.dry_run_proposals {
        writeln!(
            out.stdout,
            "  proposal: ns='{}' title='{}' sources={}",
            proposal.namespace,
            proposal.proposed_title,
            proposal.source_ids.len()
        )?;
    }
    Ok(())
}

/// v1.0.0 #3345 — render a [`curator::reports::PruneReport`] for an operator.
///
/// Both arms print through here so the sqlite and store-backed paths report
/// the collapse in the same words and the same JSON shape.
pub(super) fn print_prune_report(
    report: &curator::reports::PruneReport,
    json: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if json {
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(report)?)?;
        return Ok(());
    }
    if report.dry_run {
        writeln!(
            out.stdout,
            "curator report backlog (DRY RUN): {} per-sweep row(s) in {} carry no expiry.",
            report.backlog,
            autonomy::CURATOR_REPORTS_NAMESPACE
        )?;
        writeln!(
            out.stdout,
            "Re-run with --apply to fold each affected UTC day into {} and stamp the {}h \
             retention on those rows. Nothing is deleted: expired rows are reaped (and \
             archived, when archive_on_gc is on) by the ordinary GC.",
            autonomy::CURATOR_REPORTS_DAILY_NAMESPACE,
            autonomy::CURATOR_REPORT_TTL_HOURS
        )?;
        return Ok(());
    }
    writeln!(
        out.stdout,
        "curator report backlog collapsed: {} row(s) found, {} day(s) rolled up, {} row(s) \
         stamped with the {}h retention. Reaping is the GC's — run `ai-memory gc` or let the \
         daemon tick.",
        report.backlog,
        report.days_rolled_up,
        report.stamped,
        autonomy::CURATOR_REPORT_TTL_HOURS
    )?;
    Ok(())
}
