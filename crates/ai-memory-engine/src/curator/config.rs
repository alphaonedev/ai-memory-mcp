// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Curator configuration, constants, and per-cycle report types.
//!
//! Leaf submodule extracted from `src/curator/mod.rs` so `candidates` and
//! sibling curator submodules can depend on these types without creating an
//! upward import cycle to `curator/mod.rs`. All items are re-exported at
//! `crate::curator::*`.

use serde::{Deserialize, Serialize};

use super::cluster::DEFAULT_COSINE_THRESHOLD;
use super::reflection_pass::ReflectionPassConfig;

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
    pub reflection_pass: ReflectionPassConfig,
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
    DEFAULT_COSINE_THRESHOLD
}

impl Default for CompactionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cosine_threshold: default_cosine_threshold(),
            reflection_pass: ReflectionPassConfig::default(),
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
    pub(super) fn new(dry_run: bool) -> Self {
        let now = chrono::Utc::now().to_rfc3339();
        Self {
            started_at: now.clone(),
            completed_at: now,
            dry_run,
            ..Self::default()
        }
    }
}
