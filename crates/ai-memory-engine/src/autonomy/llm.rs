// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use anyhow::Result;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::llm::OllamaClient;
use crate::models::Memory;

use super::rollback_log::{persist_rollback_entry, rollback_log_write_failed};

/// LLM surface the autonomy passes use. Implemented for `OllamaClient`
/// in prod and stubbed in tests. The `auto_tag` and `detect_contradiction`
/// methods are here for completeness — the autonomy passes themselves
/// currently only call `summarize_memories`, but exposing the three
/// together keeps the trait a single, testable LLM boundary that the
/// curator's `run_once` path can switch to in a follow-up PR.
#[allow(dead_code)]
pub trait AutonomyLlm {
    /// Generate tags for a memory.
    fn auto_tag(&self, title: &str, content: &str) -> Result<Vec<String>>;

    /// Return true iff the two pieces of content contradict each other.
    fn detect_contradiction(&self, mem_a: &str, mem_b: &str) -> Result<bool>;

    /// Produce a consolidated summary of N memories.
    fn summarize_memories(&self, memories: &[(String, String)]) -> Result<String>;

    /// #8443 — summarise with the role-grounding block rendered for `owner`
    /// (the principal of the store, never taken from content). Callers pass
    /// sources already labelled by [`crate::role_grounding::summary_inputs`].
    /// The default delegates to [`Self::summarize_memories`] so the stub
    /// impls compile unchanged (the labelled sources still reach the model);
    /// the real [`OllamaClient`] overrides it to render the pinned block.
    ///
    /// # Errors
    /// Propagates the underlying LLM client error.
    fn summarize_memories_grounded(
        &self,
        _owner: Option<&str>,
        memories: &[(String, String)],
    ) -> Result<String> {
        self.summarize_memories(memories)
    }

    /// #1393 — classify a recovered transcript turn into a refined
    /// [`crate::models::MemoryKind`] (the "decision-detector": is this
    /// observation actually a Decision / Claim / Event …?). Returns `None`
    /// to ABSTAIN — the caller leaves the existing kind untouched. The default
    /// abstains so the 17 stub/mock impls compile unchanged; only the real
    /// LLM-backed [`OllamaClient`] overrides it (mirrors the curator's other
    /// LLM passes, which run only against the real backend).
    ///
    /// # Errors
    /// Propagates the underlying LLM client error.
    fn classify_kind(
        &self,
        _title: &str,
        _content: &str,
    ) -> Result<Option<crate::models::MemoryKind>> {
        Ok(None)
    }
}

impl AutonomyLlm for OllamaClient {
    fn auto_tag(&self, title: &str, content: &str) -> Result<Vec<String>> {
        // L15: autonomy-tier trait passes None so the client uses its
        // configured default; callers that want a dedicated tag model
        // call `OllamaClient::auto_tag` directly with `Some(model)`.
        Self::auto_tag(self, title, content, None)
    }
    fn detect_contradiction(&self, mem_a: &str, mem_b: &str) -> Result<bool> {
        Self::detect_contradiction(self, mem_a, mem_b)
    }
    fn summarize_memories(&self, memories: &[(String, String)]) -> Result<String> {
        Self::summarize_memories(self, memories)
    }
    fn summarize_memories_grounded(
        &self,
        owner: Option<&str>,
        memories: &[(String, String)],
    ) -> Result<String> {
        Self::summarize_memories_grounded(self, owner, memories)
    }
    fn classify_kind(
        &self,
        title: &str,
        content: &str,
    ) -> Result<Option<crate::models::MemoryKind>> {
        Self::classify_kind(self, title, content)
    }
}

/// Rollback-log entry stored as a memory in `_curator/rollback/<rfc3339>`.
///
/// Serialised as JSON in the memory's `content`. The memory's `metadata`
/// carries the `action` discriminator so operators can filter the
/// rollback log by kind via the normal `memory_list` + `tags_filter`
/// path.
///
/// The `Consolidate` variant is deliberately large (carries full
/// pre-merge memory snapshots) compared to `PriorityAdjust`. That's the
/// cost of being able to reverse a merge without network round-trips.
///
/// **Recovery scope (#1771).** A rollback restores the pre-merge memory
/// ROWS only. It does NOT restore the merged sources' `memory_links`
/// edges or other `ON DELETE CASCADE` provenance (`recall_observations`,
/// confidence-calibration rows, `memory_transcript_links`): those were
/// cascade-reaped when the sources were deleted at merge time and are not
/// captured in `originals`. So a reversed merge returns the text but
/// leaves the relationship graph of the merged sources destroyed, until
/// archive-link preservation lands (#1771 structural fix).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum RollbackEntry {
    /// A consolidation was applied. `originals` are the full Memory
    /// snapshots pre-merge; `result_id` is the consolidated memory id.
    /// NOTE (#1771): `originals` carries the memory ROWS only — NOT the
    /// merged sources' cascade-deleted `memory_links` / provenance edges,
    /// which a rollback therefore cannot restore yet.
    Consolidate {
        originals: Vec<Memory>,
        result_id: String,
    },
    /// A memory was forgotten (archived). `snapshot` is the memory as
    /// it was immediately before forgetting.
    Forget { snapshot: Memory },
    /// A priority adjustment. `memory_id`, `before`, `after`.
    PriorityAdjust {
        memory_id: String,
        before: i32,
        after: i32,
    },
    /// v0.9.0 G7 (#1824) — a confirmed contradiction was CONSERVED (both
    /// memories retained) instead of hard-deleting the loser. Reversal
    /// removes the canonical `contradicts` edge and clears the three
    /// `contradiction_*` marker keys on the loser; it appends NO
    /// compensating revision leaf (the one SUPERSEDE leaf emitted at
    /// conserve time is the permanent record of the event).
    /// `canonical_src`/`canonical_tgt` are the ordered
    /// (min-id, max-id) endpoints of that single edge.
    ConserveContradiction {
        loser_id: String,
        winner_id: String,
        canonical_src: String,
        canonical_tgt: String,
    },
}

impl RollbackEntry {
    pub(super) fn action_tag(&self) -> &'static str {
        match self {
            Self::Consolidate { .. } => crate::audit::OP_CONSOLIDATE,
            Self::Forget { .. } => "forget",
            Self::PriorityAdjust { .. } => "priority_adjust",
            Self::ConserveContradiction { .. } => "conserve_contradiction",
        }
    }
}

/// Structured outcome of a single autonomy pass. Aggregated into the
/// curator cycle's `CuratorReport` and also written back as a self-
/// report memory.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AutonomyPassReport {
    pub clusters_formed: usize,
    pub memories_consolidated: usize,
    pub memories_forgotten: usize,
    pub priority_adjustments: usize,
    /// Rollback rows actually PERSISTED this pass. A dry-run persists
    /// nothing, so this stays `0` there (the would-be count lands in
    /// [`Self::rollback_entries_simulated`]); a live pass whose
    /// rollback-log write FAILED does not count the row either.
    pub rollback_entries_written: usize,
    /// v1.0.0 — dry-run companion to [`Self::rollback_entries_written`]:
    /// rollback rows a live cycle WOULD have written. Split out so
    /// `rollback_entries_written` can keep meaning "rows persisted"
    /// (the pre-fix code incremented it on the dry-run path, so an
    /// operator reading a `--dry-run` report saw writes that never
    /// happened).
    #[serde(default)]
    pub rollback_entries_simulated: usize,
    /// v1.0.0 — LLM-invoking operations this pass actually attempted,
    /// charged against the caller's `max_ops_per_cycle` budget.
    #[serde(default)]
    pub operations_attempted: usize,
    /// v1.0.0 — LLM-invoking operations skipped because the per-cycle op
    /// budget was exhausted. Non-zero means work deferred to the next
    /// cycle, NOT work lost.
    #[serde(default)]
    pub operations_skipped_cap: usize,
    /// v1.0.0 — set when a rollback-log write FAILED during this pass.
    /// The already-applied mutation is then irreversible, so the passes
    /// HALT rather than compounding un-reversible changes; see
    /// [`super::run_autonomy_passes`].
    #[serde(default)]
    pub rollback_log_degraded: bool,
    pub errors: Vec<String>,
}

/// Record the outcome of a rollback-log write for one just-applied action.
///
/// Returns `true` when the pass may CONTINUE, `false` when it must halt.
///
/// Reversibility is the whole point of the rollback log: once an autonomy
/// action has mutated the corpus and its rollback row failed to persist,
/// that action is irreversible. The pre-fix code pushed one line into
/// `report.errors` and carried straight on, so a single failing log write
/// could be followed by an unbounded run of further irreversible
/// mutations. We now HALT the destructive passes for the rest of the
/// cycle (fail-closed: fewer actions, never un-reversible ones) and flag
/// `rollback_log_degraded` so the condition is visible in the
/// self-report, not just buried in an error string.
pub(super) fn note_rollback_write(
    conn: &Connection,
    entry: &RollbackEntry,
    dry_run: bool,
    report: &mut AutonomyPassReport,
) -> bool {
    if dry_run {
        // Dry-run persists nothing; count the would-be row separately so
        // `rollback_entries_written` keeps meaning "rows persisted".
        report.rollback_entries_simulated += 1;
        return true;
    }
    match persist_rollback_entry(conn, entry) {
        Ok(()) => {
            report.rollback_entries_written += 1;
            true
        }
        Err(e) => {
            report.errors.push(rollback_log_write_failed(&e));
            report.rollback_log_degraded = true;
            report.errors.push(
                "autonomy passes halted for this cycle: the last action is irreversible \
                 (its rollback row did not persist); remaining destructive work is deferred"
                    .to_string(),
            );
            false
        }
    }
}
