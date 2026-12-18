// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Autonomous curator daemon (v0.6.1).
//!
//! Runs a periodic sweep over stored memories, invoking `auto_tag` and
//! `detect_contradiction` via the configured LLM and persisting results
//! into each memory's metadata. Complements the synchronous post-store
//! hooks shipped in v0.6.0.0 (#265) — those fire inline on writes; the
//! curator catches memories that were stored before hooks were enabled,
//! or when the LLM was temporarily offline, or that only become
//! interesting later as more context accumulates.
//!
//! The curator is intentionally bounded:
//!
//! - Hard cap on operations per cycle — never runs unbounded work.
//! - Skips internal (`_`-prefixed) namespaces.
//! - Honours include / exclude namespace lists.
//! - Dry-run mode emits the report without touching any row.
//! - Each operation is best-effort; LLM errors are logged but never
//!   abort the cycle.
//!
//! ## Layout (v0.7.0 Layer 0.5)
//!
//! Originally a single 1649-line `src/curator.rs`; split into a
//! `src/curator/` sub-tree by Task L0.5-1. Pure refactor — public
//! surface unchanged, every previously-`pub` item still resolves at
//! `crate::curator::<name>`.
//!
//! - `candidates` — per-cycle row collection + eligibility filter.
//! - `persist` — write-back helpers (`persist_auto_tags`,
//!   `persist_contradiction`).
//! - `reflection_pass` — empty placeholder for Layer 2 Task L2-1.

#[cfg(all(test, feature = "sal"))]
mod bench_6043_tests;
pub(crate) mod candidates;
pub(crate) mod cluster;
/// #8758 — `ConsolidationPass` and `ConsolidationRunReport` are exposed so
/// integration tests (e.g. `tests/curator_owner_scope_partition_8758_pg.rs`)
/// can drive the backend-agnostic compaction pass directly; internal items
/// stay `pub(crate)`.
pub mod compaction;
pub(crate) mod persist;
pub(crate) mod pipeline;
/// v1.0.0 #3345 — curator self-report retention: the per-cycle daily rollup
/// and the `--prune-reports` historical-backlog collapse. Public because the
/// CLI (`ai-memory curator --prune-reports`) and the regression suites drive
/// it directly.
pub mod reports;
// v0.7.0 L2-1 — `reflection_pass` exposes a small public surface
// (`ReflectionPassConfig`, `ReflectionPassReport`, `DryRunProposal`,
// `run_reflection_pass`) consumed by the integration test crate plus
// the CLI's `--reflect` mode. Items inside the module that should
// stay crate-private use `pub(crate)` directly.
#[cfg(all(test, feature = "sal"))]
mod consolidation_pass_tests_1746;
/// #1764 (v0.8.0 slice) — reflection-corpus decorrelation VISIBILITY probe.
/// The pure dominance analyzer (`compute_producer_dominance` /
/// `evaluate_namespace`) is backend-agnostic; the `sal`-gated
/// `run_decorrelation_probe` scans the Reflection corpus through the
/// `MemoryStore` trait. Opt-in via `AI_MEMORY_REFLECT_DECORRELATION_MODE`.
pub mod decorrelation_probe;
/// #8758 — partition invariant tests (owner x scope x namespace x backend).
#[cfg(test)]
pub(crate) mod issue_8758_tests;
mod passes;
pub mod reflection_pass;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests_core;
#[cfg(test)]
mod tests_llm;
#[cfg(test)]
mod tests_sweeps;
/// #1393 sub-unit 2 — curator transcript-classify pass. Entirely
/// `sal`-gated: it operates exclusively through the `MemoryStore` trait
/// (`reclassify_memory_kind` + `list`), so it only exists in `sal` builds.
#[cfg(feature = "sal")]
pub mod transcript_classify_pass;

use anyhow::Result;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::llm::OllamaClient;
use crate::models::Memory;

use persist::{persist_auto_tags, persist_contradiction};

/// Default curator sweep interval (1 hour).
pub const DEFAULT_INTERVAL_SECS: u64 = crate::SECS_PER_HOUR as u64;

/// Default per-cycle operation cap (stops runaway LLM calls).
pub const DEFAULT_MAX_OPS_PER_CYCLE: usize = 100;

/// v1.0.0 — divisor fixing the autonomy passes' RESERVED share of
/// [`CuratorConfig::max_ops_per_cycle`].
///
/// The auto-tag / contradiction loop and the autonomy passes draw on ONE
/// cycle budget, and both are fed by the same `needs_curation` predicate.
/// Without a reservation the loop runs first and can legitimately spend the
/// entire cap, handing the autonomy passes a budget of exactly zero — and it
/// does so on EVERY cycle for as long as the untagged backlog stays at or
/// above the cap, which is permanent whenever those rows keep yielding empty
/// auto-tags (an empty tag list persists nothing, so the row stays eligible
/// forever). Consolidation would then never run again on a busy corpus.
///
/// Reserving `max_ops_per_cycle / AUTONOMY_OP_RESERVE_DIVISOR` ops for the
/// passes makes that starvation structurally impossible while keeping
/// `max_ops_per_cycle` a TRUE hard cap: the reserve is carved OUT of the cap
/// (the loop's own budget shrinks by the same amount), never added on top of
/// it, so a cycle can still never exceed the operator's authorised LLM spend.
pub const AUTONOMY_OP_RESERVE_DIVISOR: usize = 4;

/// Minimum content length before the curator will touch a memory —
/// matches the synchronous hook threshold in `src/mcp.rs`.
pub const MIN_CONTENT_LEN: usize = 50;

/// Per-namespace compaction configuration.
///
/// Defaults to `enabled = false` to match ROADMAP §7.5: compaction is
/// opt-in because it depends on the Ollama LLM being available at
/// consolidation time.  Operators enable it per-namespace in
/// `ai-memory.toml` once they have confirmed Ollama is reachable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionConfig {
    /// When `false` (the default), the compaction pipeline skips this
    /// namespace entirely.  Set to `true` to opt in.
    #[serde(default)]
    pub enabled: bool,
    /// Cosine similarity threshold for cluster formation (the cosine gate in
    /// [`crate::curator::cluster::ConsolidationClustering`]).
    /// Defaults to `0.75` when omitted.
    #[serde(default = "default_cosine_threshold")]
    pub cosine_threshold: f32,
    /// v0.7.0 L2-1 — per-namespace reflection-pass configuration.
    /// Defaults to `enabled = false` per #666 acceptance: the
    /// reflection pass is opt-in because (a) it depends on the Ollama
    /// LLM being available at the time the pass runs, and (b) it
    /// writes typed Reflection memories to the namespace which
    /// operators may want to gate per-namespace rather than enable
    /// globally.
    #[serde(default)]
    pub reflection_pass: reflection_pass::ReflectionPassConfig,
    /// v0.8.0 Pillar-2.5 (#1709) — corpus byte-cap for size-GC eviction.
    ///
    /// `None` (the default) disables byte-pressure eviction entirely,
    /// matching the `enabled = false` opt-in posture of the rest of the
    /// compaction surface. When `Some(cap)` with `cap > 0`, the curator's
    /// size-GC pass evicts (archive-before-delete, restorable) the
    /// lowest-value memories in each scanned namespace whose live corpus
    /// (`length(title)+length(content)+length(metadata)` summed) exceeds
    /// `cap`, until the namespace is back under the cap. Pure SQL ranking
    /// — deterministic and LLM-free. Distinct from the per-agent K8 write
    /// quota (`AI_MEMORY_MAX_STORAGE_BYTES`): this is a per-namespace
    /// eviction trigger, not a write gate.
    #[serde(default)]
    pub max_corpus_bytes: Option<i64>,
}

fn default_cosine_threshold() -> f32 {
    crate::curator::cluster::DEFAULT_COSINE_THRESHOLD
}

impl Default for CompactionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cosine_threshold: default_cosine_threshold(),
            reflection_pass: reflection_pass::ReflectionPassConfig::default(),
            max_corpus_bytes: None,
        }
    }
}

/// Curator configuration (surfaced to CLI + config file).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CuratorConfig {
    /// Seconds between sweeps in daemon mode. Clamped at runtime to
    /// `[60, 86400]` to avoid pathological values.
    pub interval_secs: u64,
    /// Hard cap on LLM-invoking operations per cycle.
    pub max_ops_per_cycle: usize,
    /// When true, emits the report but never writes back to the DB.
    pub dry_run: bool,
    /// When non-empty, only these namespaces are curated. Exact match.
    pub include_namespaces: Vec<String>,
    /// Namespaces to skip. Exact match. Always also skips `_`-prefixed.
    pub exclude_namespaces: Vec<String>,
    /// Per-namespace compaction configuration.  Defaults to
    /// `enabled = false` per ROADMAP §7.5 (opt-in due to Ollama dep).
    #[serde(default)]
    pub compaction: CompactionConfig,
}

impl Default for CuratorConfig {
    fn default() -> Self {
        Self {
            interval_secs: DEFAULT_INTERVAL_SECS,
            max_ops_per_cycle: DEFAULT_MAX_OPS_PER_CYCLE,
            dry_run: false,
            include_namespaces: Vec::new(),
            exclude_namespaces: Vec::new(),
            compaction: CompactionConfig::default(),
        }
    }
}

/// Structured report produced by a single curator cycle. Serialises
/// cleanly to JSON for CLI output, systemd journald, or Prometheus
/// text-format conversion.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CuratorReport {
    pub started_at: String,
    pub completed_at: String,
    pub cycle_duration_ms: u128,
    pub memories_scanned: usize,
    pub memories_eligible: usize,
    pub auto_tagged: usize,
    pub contradictions_found: usize,
    pub operations_attempted: usize,
    pub operations_skipped_cap: usize,
    /// v0.6.1 autonomy passes — consolidation, forget-superseded,
    /// priority feedback, rollback-log. All zero when autonomy is not
    /// enabled or not reached for this cycle.
    #[serde(default)]
    pub autonomy: crate::autonomy::AutonomyPassReport,
    /// Issue #816 — count of `__persona_<entity_id>_v<n>` rows the
    /// curator's auto-persona sweep produced this cycle. Zero when:
    /// the cycle has no fresh-entity reflections to distil, the
    /// daemon was started without a signing keypair (sweep skipped to
    /// avoid emitting unsigned persona rows), the LLM is unreachable,
    /// or every candidate entity already has an up-to-date persona row.
    /// Surfaces in the cycle's tracing line and in the
    /// `_curator/reports` JSON self-report.
    #[serde(default)]
    pub personas_generated: usize,
    /// v0.8.0 Pillar-2.5 (#1709) — count of memories evicted by the
    /// size-GC (corpus byte-cap) pass this cycle. Zero when
    /// `compaction.max_corpus_bytes` is `None`, in dry-run, or when no
    /// scanned namespace exceeded its cap. The pass archives victims
    /// before deleting them, so the count is restorable from the archive.
    #[serde(default)]
    pub memories_evicted_size_gc: usize,
    /// v0.8.0 Pillar-2.5 (#1738/#1746) — clusters the SAL `ConsolidationPass`
    /// found eligible to consolidate this cycle, when
    /// `compaction.enabled = true`. Post-#1746 cutover the pass is the LIVE
    /// consolidator (autonomy Pass-1 is suppressed); this counts the clusters
    /// it acted on (or, in a dry-run cycle, would act on). Zero when compaction
    /// is disabled (the default) or on an in-memory DB. The consolidation
    /// counts themselves fold into `autonomy.{clusters_formed,
    /// memories_consolidated, rollback_entries_written}` so the self-report
    /// stays accurate regardless of which consolidator ran.
    #[serde(default)]
    pub compaction_pass_clusters_eligible: usize,
    /// v0.8.0 Pillar-2.5 (#1746) — clusters the SAL `ConsolidationPass` rolled
    /// back this cycle after a Stage-6 (#664) verify failure (sources restored,
    /// unverifiable summary removed). Preserved as a distinct safety counter —
    /// `AutonomyPassReport` has no field for it. Zero when compaction is
    /// disabled or no verify failed.
    #[serde(default)]
    pub compaction_pass_rolled_back: usize,
    /// v1.0.0 — LLM-op budget the autonomy passes were handed this cycle,
    /// i.e. what was left of `max_ops_per_cycle` after the auto-tag /
    /// contradiction loop, floored at the
    /// [`AUTONOMY_OP_RESERVE_DIVISOR`] reserve. This is the operator's
    /// starvation gauge: a ZERO here on a cycle with a non-zero
    /// `memories_eligible` means Pass-1 consolidation could not run at all.
    /// Read it together with `operations_skipped_cap` (auto-tag work
    /// deferred to the next cycle because the loop's share ran out) —
    /// sustained non-zero deferrals mean the corpus is growing faster than
    /// the configured cap can curate it and `max_ops_per_cycle` needs
    /// raising.
    #[serde(default)]
    pub autonomy_ops_budget: usize,
    pub errors: Vec<String>,
    pub dry_run: bool,
}

impl CuratorReport {
    fn new(dry_run: bool) -> Self {
        let now = chrono::Utc::now().to_rfc3339();
        Self {
            started_at: now.clone(),
            completed_at: now,
            dry_run,
            ..Self::default()
        }
    }
}

/// Ops carved out of `max_ops_per_cycle` and held for the autonomy passes.
///
/// Returns `max_ops_per_cycle / AUTONOMY_OP_RESERVE_DIVISOR`, floored at one
/// op so a small-but-splittable cap still reaches Pass 1, and zero when the
/// cap is `0` or `1` (nothing to split — a one-op cycle can only afford the
/// auto-tag loop's first op, which is the pre-v1.0.0 behaviour).
#[must_use]
fn autonomy_op_reserve(max_ops_per_cycle: usize) -> usize {
    if max_ops_per_cycle <= 1 {
        return 0;
    }
    (max_ops_per_cycle / AUTONOMY_OP_RESERVE_DIVISOR).max(1)
}

/// Run one curator cycle. Safe to call repeatedly. Returns a structured
/// report regardless of outcome — LLM failures are recorded in
/// `report.errors` rather than propagated.
///
/// Issue #816 — `active_keypair` carries the daemon's signing keypair
/// for the auto-persona sweep. When `Some` AND the LLM is reachable,
/// the sweep at the end of the cycle scans freshly-tagged reflections
/// (rows with `mentioned_entity_id` set, in non-reserved namespaces)
/// and calls [`crate::persona::PersonaGenerator`] for each entity that
/// lacks a current persona row, within the operator's configured
/// namespace scope. When `None`, the sweep skips entirely
/// — the substrate refuses to emit unsigned persona rows from the
/// curator path, matching the pre-#816 posture for daemons started
/// without a keypair on disk.
pub fn run_once(
    conn: &Connection,
    llm: Option<&OllamaClient>,
    cfg: &CuratorConfig,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
) -> Result<CuratorReport> {
    let mut report = CuratorReport::new(cfg.dry_run);
    let started = Instant::now();

    let candidates::CandidateBatch {
        memories: candidates,
        truncated,
    } = candidates::collect_candidates(conn, cfg)?;
    report.memories_scanned = candidates.len();
    candidates::record_truncation(&mut report, truncated, cfg);

    let eligible: Vec<&Memory> = candidates
        .iter()
        .filter(|m| candidates::needs_curation(m, cfg))
        .collect();
    report.memories_eligible = eligible.len();

    // v0.8.0 Pillar-2.5 (#1709) — size-GC (corpus byte-cap eviction).
    // Pure SQL, LLM-free, and independent of the autonomy pass output, so
    // it runs on EVERY cycle that has `compaction.max_corpus_bytes` set —
    // including cycles with no LLM configured. Placed before the no-LLM
    // early-return below precisely so byte-pressure eviction is NOT
    // silently skipped on LLM-less deployments (the helper itself gates on
    // cap.is_some() && !dry_run). Best-effort: per-namespace errors land
    // in report.errors, never aborting the cycle.
    passes::run_size_gc_pass(conn, &candidates, cfg, &mut report);

    let Some(llm_client) = llm else {
        report.errors.push("no LLM client configured".to_string());
        report.completed_at = chrono::Utc::now().to_rfc3339();
        report.cycle_duration_ms = started.elapsed().as_millis();
        return Ok(report);
    };

    // v1.0.0 — the auto-tag / contradiction loop draws on its SHARE of the
    // cycle budget, not the whole cap: `autonomy_op_reserve` is withheld for
    // the autonomy passes below (see `AUTONOMY_OP_RESERVE_DIVISOR`). Deferred
    // rows are counted in `operations_skipped_cap` and picked up next cycle;
    // no eligible row is dropped, only postponed.
    let autonomy_reserve = autonomy_op_reserve(cfg.max_ops_per_cycle);
    let autotag_op_budget = cfg.max_ops_per_cycle.saturating_sub(autonomy_reserve);
    for mem in eligible {
        if report.operations_attempted >= autotag_op_budget {
            report.operations_skipped_cap += 1;
            continue;
        }
        report.operations_attempted += 1;

        match llm_client.auto_tag(&mem.title, &mem.content, None) {
            Ok(tags) if !tags.is_empty() => {
                let tag_list: Vec<String> = tags.into_iter().take(8).collect::<Vec<String>>();
                if !cfg.dry_run
                    && let Err(e) = persist_auto_tags(conn, mem, &tag_list)
                {
                    report
                        .errors
                        .push(format!("auto_tag persist failed for {}: {e}", mem.id));
                    continue;
                }
                report.auto_tagged += 1;
            }
            Ok(_) => {}
            Err(e) => {
                report
                    .errors
                    .push(format!("auto_tag failed for {}: {e}", mem.id));
            }
        }

        // Look for one adjacent memory in the same namespace that could
        // contradict this one. We don't do an N^2 scan — just the nearest
        // sibling by created_at. Broader contradiction analysis remains
        // an explicit `memory_detect_contradiction` call.
        // ERRORS-19 — a DB failure here must NOT masquerade as "no sibling":
        // the pre-fix `if let Ok(Some(..))` discarded the `Err` half with no
        // report entry, so a transient read failure silently skipped
        // contradiction detection while the cycle report looked clean.
        let sibling = match candidates::adjacent_memory(conn, mem) {
            Ok(s) => s,
            Err(e) => {
                report
                    .errors
                    .push(format!("adjacent_memory failed for {}: {e}", mem.id));
                None
            }
        };
        if let Some(sibling) = sibling {
            match llm_client.detect_contradiction(&mem.content, &sibling.content) {
                Ok(true) => {
                    if !cfg.dry_run
                        && let Err(e) = persist_contradiction(conn, mem, &sibling)
                    {
                        report
                            .errors
                            .push(format!("contradiction persist failed for {}: {e}", mem.id));
                        continue;
                    }
                    report.contradictions_found += 1;
                }
                Ok(false) => {}
                Err(e) => {
                    report.errors.push(format!(
                        "detect_contradiction failed ({} vs {}): {e}",
                        mem.id, sibling.id
                    ));
                }
            }
        }
    }

    // v0.6.1 autonomy passes — consolidate, forget-superseded, priority
    // feedback, rollback-log. Only run when the LLM is available
    // (otherwise run_once would have early-returned already).
    let autonomy_candidates: Vec<crate::models::Memory> = candidates
        .iter()
        .filter(|m| candidates::needs_curation(m, cfg))
        .cloned()
        .collect();
    // v0.8.0 Pillar-2.5 (#1746) — single-source cutover predicate. When
    // `compaction.enabled`, the SAL `ConsolidationPass` OWNS consolidation:
    // autonomy Pass-1 is suppressed AND the SAL pass runs live, BOTH driven
    // from this one bool so they can never drift into double-consolidation
    // (both run) or zero-consolidation (neither runs). Default false → autonomy
    // Pass-1 runs and the SAL pass is a no-op (production byte-unchanged).
    let compaction_owns_consolidation = cfg.compaction.enabled;
    // v1.0.0 — `max_ops_per_cycle` is documented as a HARD cap on
    // LLM-invoking operations per cycle, but the autonomy passes used to
    // run outside it entirely: Pass 1 issued one `summarize_memories` call
    // per cluster over a candidate batch capped at `max_ops_per_cycle * 4`,
    // so a cycle could exceed the operator's authorised LLM budget several
    // times over. Hand the passes what is LEFT of the cycle budget after
    // the auto_tag / contradiction loop above, and fold the ops they spend
    // back into the cycle counters so the persona sweep below sees a true
    // remaining budget.
    //
    // The subtraction below CANNOT reach zero on a cycle with a non-empty
    // budget: the loop above is bounded by `autotag_op_budget ==
    // max_ops_per_cycle - autonomy_reserve`, and it is the only writer of
    // `operations_attempted` before this point, so at least
    // `autonomy_reserve` ops always survive for the passes. That structural
    // floor is the fix for the starvation described on
    // `AUTONOMY_OP_RESERVE_DIVISOR`; `report.autonomy_ops_budget` publishes
    // the figure so an operator can see it in the cycle report.
    let remaining_ops = cfg
        .max_ops_per_cycle
        .saturating_sub(report.operations_attempted);
    debug_assert!(
        remaining_ops >= autonomy_reserve,
        "autonomy reserve must survive the auto-tag loop"
    );
    report.autonomy_ops_budget = remaining_ops;
    let pass_report = crate::autonomy::run_autonomy_passes(
        conn,
        llm_client,
        &autonomy_candidates,
        cfg.dry_run,
        /* skip_consolidation = */ compaction_owns_consolidation,
        /* llm_op_budget = */ remaining_ops,
        active_keypair,
    );
    report.errors.extend(pass_report.errors.clone());
    report.operations_attempted = report
        .operations_attempted
        .saturating_add(pass_report.operations_attempted);
    report.operations_skipped_cap = report
        .operations_skipped_cap
        .saturating_add(pass_report.operations_skipped_cap);
    report.autonomy = pass_report;

    // SAL `ConsolidationPass`. When `compaction.enabled` it is the LIVE
    // consolidator (real writes, respecting `cfg.dry_run`), and its counts fold
    // into `report.autonomy` so the self-report is accurate. When disabled it is
    // a no-op (autonomy Pass-1 above did the consolidation). `llm_client:
    // &OllamaClient` coerces to `&dyn AutonomyLlm`. Best-effort: errors land in
    // report.errors.
    run_consolidation_pass(conn, &autonomy_candidates, cfg, llm_client, &mut report);

    // Issue #816 — auto-persona sweep. After auto_tag has populated
    // `mentioned_entity_id` on this cycle's reflections, scan for
    // entities that lack a current persona row and synthesise one via
    // [`PersonaGenerator`]. Pre-#816 this work was deferred: the
    // post_reflect hook surface in `storage::reflect` accepted a
    // keypair-aware callback (see `src/hooks/post_reflect/auto_persona.rs`)
    // but no caller installed it on the curator path, so operators had
    // to call `memory_persona_generate` explicitly for every entity.
    //
    // Sweep is gated on `active_keypair.is_some()` — without a keypair
    // we'd emit unsigned persona rows that look like legacy data and
    // muddy the attestation audit trail. The pre-#816 contract was
    // "no persona at all", which is more honest than "unsigned
    // persona", so we stay no-op when the daemon hasn't been issued a
    // keypair. The `personas_generated` counter on `CuratorReport`
    // reflects the count and lands in the `_curator/reports` JSON.
    passes::persona_sweep(
        conn,
        llm_client,
        &candidates,
        cfg,
        active_keypair,
        &mut report,
    );

    report.completed_at = chrono::Utc::now().to_rfc3339();
    report.cycle_duration_ms = started.elapsed().as_millis();

    // Self-report: write the cycle's outcome as a memory in
    // _curator/reports. Never runs in dry-run (we must not touch the
    // DB there). Best-effort — a failure here gets logged but does
    // not fail the cycle.
    if !cfg.dry_run
        && let Err(e) = crate::autonomy::persist_self_report(
            conn,
            report.cycle_duration_ms,
            &report.autonomy,
            report.auto_tagged,
            report.contradictions_found,
            report.personas_generated,
            report.errors.len(),
        )
    {
        tracing::warn!("self-report persist failed: {e}");
    }

    // v1.0.0 #3345 — fold TODAY's cycles into ONE daily summary row.
    //
    // The per-sweep report now expires after `CURATOR_REPORT_TTL_HOURS`, so
    // without this the day's detail would simply be reaped. Recomputing the
    // whole day on every cycle (rather than incrementing) keeps the fold
    // idempotent and self-healing, and guarantees the last fold of a day runs
    // while every one of that day's rows is still live — so the frozen summary
    // is complete. Best-effort, exactly like the self-report above: a rollup
    // failure degrades the summary, it never fails the cycle.
    if !cfg.dry_run
        && let Err(e) = crate::curator::reports::roll_up_today(conn)
    {
        tracing::warn!("curator daily rollup failed (#3345): {e}");
    }

    crate::metrics::curator_cycle_completed(
        report.operations_attempted,
        report.auto_tagged,
        report.contradictions_found,
        report.errors.len(),
    );

    Ok(report)
}

/// Thin entry point keeping the `src/curator/mod.rs::run_consolidation_pass`
/// anchor (cited in `docs/reference/ARCHITECTURE_REFERENCE.md`) stable while
/// delegating the implementation to [`passes::run_consolidation_pass`].
fn run_consolidation_pass(
    conn: &Connection,
    candidates: &[Memory],
    cfg: &CuratorConfig,
    llm: &dyn crate::autonomy::AutonomyLlm,
    report: &mut CuratorReport,
) {
    passes::run_consolidation_pass(conn, candidates, cfg, llm, report);
}

/// #3283 — stable, greppable marker for a CONTAINED `ConsolidationPass` panic.
///
/// A panic in the SAL consolidation pass (LLM clustering, nested runtime, or
/// any callee) is caught at the `run_consolidation_pass` boundary and recorded
/// under this prefix instead of unwinding out of the `spawn_blocking` closure
/// the daemon drivers await — where the `JoinError` would TERMINATE the curator
/// daemon. One bad cycle degrades to this reported failure, not a dead daemon.
/// One named const so the production log and the regression assertion share a
/// single spelling (pm-v3.1 lint-gate).
#[cfg(feature = "sal")]
pub(crate) const CONSOLIDATION_PASS_PANIC_CONTAINED: &str =
    "consolidation pass: PANIC contained (cycle degraded, curator daemon preserved)";

/// Long-running daemon loop. Polls `shutdown` between cycles so SIGINT
/// / SIGTERM lands cleanly.
///
/// Arguments are taken by value because this function is designed to be
/// handed to `tokio::task::spawn_blocking`, which requires owned data.
#[allow(clippy::needless_pass_by_value)]
#[allow(dead_code)] // called via lib crate (daemon_runtime); bin sees it as unused
pub fn run_daemon(
    db_path: PathBuf,
    llm: Option<Arc<OllamaClient>>,
    cfg: CuratorConfig,
    shutdown: Arc<AtomicBool>,
    // Issue #816 — daemon signing keypair, threaded to `run_once` for
    // the auto-persona sweep. `None` disables the sweep (the curator
    // refuses to emit unsigned persona rows on this path); `Some`
    // lets every cycle synthesise signed persona artifacts for fresh
    // entities. The daemon-runtime loader at
    // `daemon_runtime::ensure_and_load_daemon_keypair` resolves this
    // from `DAEMON_KEYPAIR_LABEL` on disk, auto-generating when absent.
    active_keypair: Option<Arc<crate::identity::keypair::AgentKeypair>>,
    // v1.0.0 #3345 — the operator's resolved `[storage].archive_on_gc`
    // posture, threaded as a primitive (the daemon body has no `AppConfig`,
    // exactly like `compaction_enabled`). It is NOT defaulted to `true` here:
    // an explicit `archive_on_gc = false` is an ERASURE posture (#1775 /
    // #3272), and archiving rows an operator asked to be destroyed would be a
    // compliance violation in the opposite direction from data loss.
    archive_on_gc: bool,
) {
    let interval = cfg.interval_secs.clamp(60, crate::SECS_PER_DAY as u64);
    tracing::info!(
        "curator daemon started (interval={}s, max_ops={}, dry_run={}, auto_persona={})",
        interval,
        cfg.max_ops_per_cycle,
        cfg.dry_run,
        active_keypair.is_some()
    );

    while !shutdown.load(Ordering::Relaxed) {
        match crate::storage::open_armed(&db_path) {
            Ok(conn) => {
                // #2445 — this cycle-loop open is off `db::open` so the
                // daemon does not pay bootstrap + ladder every interval.
                // Guard schema-ahead immediately (ERRORS-01, ERRORS-19).
                if let Err(e) =
                    crate::storage::assert_schema_not_ahead(&conn, &db_path.display().to_string())
                {
                    tracing::error!(
                        "curator refused db {} (schema-ahead): {e}",
                        db_path.display()
                    );
                    // Fall through to the interval sleep; next cycle retries.
                } else {
                    let llm_ref = llm.as_deref();
                    let kp_ref = active_keypair.as_deref();
                    match run_once(&conn, llm_ref, &cfg, kp_ref) {
                        // v1.0.0 — `deferred` / `autonomy_budget` are the
                        // budget-pressure pair. A steady non-zero `deferred` means
                        // the corpus is growing faster than `max_ops_per_cycle`
                        // can curate it; an `autonomy_budget` of 0 against a
                        // non-zero `eligible` means Pass-1 consolidation did not
                        // run at all this cycle. Neither was visible from the
                        // daemon log before, which is how the Pass-1 starvation
                        // this reserve fixes could have run unnoticed for the life
                        // of a deployment.
                        Ok(report) => tracing::info!(
                            "curator cycle: scanned={} eligible={} tagged={} contradictions={} personas={} deferred={} autonomy_budget={} errors={} ({}ms, dry_run={})",
                            report.memories_scanned,
                            report.memories_eligible,
                            report.auto_tagged,
                            report.contradictions_found,
                            report.personas_generated,
                            report.operations_skipped_cap,
                            report.autonomy_ops_budget,
                            report.errors.len(),
                            report.cycle_duration_ms,
                            report.dry_run
                        ),
                        Err(e) => tracing::error!("curator cycle errored: {e}"),
                    }
                    // v1.0.0 #3345 — THE MISSING REAPER. Expiry stamps are
                    // inert without a GC tick, and `spawn_gc_loop*` is pushed
                    // only from `bootstrap_serve`: a host running nothing but
                    // `ai-memory curator --daemon` (the measured f1 topology)
                    // ran NO GC at all, so every TTL in the store — the new
                    // report TTL included — was a promise nothing kept.
                    // `gc_if_needed` short-circuits on a bounded EXISTS probe,
                    // so a store with nothing expired pays one read per cycle.
                    match crate::storage::gc_if_needed(&conn, archive_on_gc) {
                        Ok(0) => {}
                        Ok(n) => tracing::info!(
                            "curator gc: reaped {n} expired memories (archive={archive_on_gc})"
                        ),
                        Err(e) => tracing::warn!("curator gc failed: {e}"),
                    }
                }
            }
            Err(e) => tracing::error!("curator could not open db {}: {e}", db_path.display()),
        }

        let deadline = Instant::now() + Duration::from_secs(interval);
        while Instant::now() < deadline {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    tracing::info!("curator daemon shutdown");
}
